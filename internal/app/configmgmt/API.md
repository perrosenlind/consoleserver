# Config management API (`/api/v1/configs`)

Requirements §62–66. Mounted by `(*configmgmt.Service).Register(mux)`. Conventions follow
`docs/02-interfaces.md` §5: JSON bodies, `{"error": contracts.Error}` envelopes, status mapped from the
error code (`approval_required` → 202, `risk_blocked` → 403, `conflict`/`tx_denied` → 409,
`resource_limit` → 429, `unavailable` → 503), list responses are `contracts.Page`. Durations are Go
strings (`"30s"`). Request bodies are capped at 5 MiB and unknown fields are rejected.
Principal: `anonymous`, with source `WEB` when `X-CSD-Client: web` is set and `REST` otherwise.
`X-CSD-Client-Id` is recorded.

Long-running operations (capture, deploy) are **async jobs**: the POST returns `202` with a `Job`, and
you poll `GET /api/v1/configs/jobs/{id}`. Only one job runs per device at a time (a second one gets `409`
with `details.job_id`). Concurrency is bounded (default 2) and the job table is bounded (default 256,
oldest finished jobs are evicted).

## Endpoints

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/api/v1/configs/captured?device_id=&cursor=&limit=` | — | `Page<ConfigMeta>`, newest first |
| GET | `/api/v1/configs/captured/{id}` | — | `ConfigMeta` |
| GET | `/api/v1/configs/captured/{id}/content` | — | `text/plain` config; header `X-Config-SHA256` |
| POST | `/api/v1/configs/capture` | `CaptureRequest` | `202 Job` (kind `capture`, `config_id` when done) |
| POST | `/api/v1/configs/preview` | `PreviewRequest` | `201 Change` (state `previewed`) |
| POST | `/api/v1/configs/deploy` | `DeployRequest` | `202 Job` (kind `deploy`, `change_id`) |
| GET | `/api/v1/configs/changes?device_id=&cursor=&limit=` | — | `Page<Change>`, newest first |
| GET | `/api/v1/configs/changes/{id}` | — | `Change` |
| GET | `/api/v1/configs/jobs` | — | `Page<Job>` (retained jobs) |
| GET | `/api/v1/configs/jobs/{id}` | — | `Job` |

Captured config IDs are `<device_id>~<UTC ts>-<reason>`. Files live at
`files/configs/<device_id>/<ts>-<reason>.conf`, with a `.json` metadata sibling. Reasons are `manual`,
`pre-change`, `scheduled` and `candidate`. A `candidate` is a config submitted for deploy; it is
excluded from "latest capture".

## Types

```jsonc
// CaptureRequest
{"device_id":"r1", "session_id":"<broker session>", "vendor":"cisco", "platform":"", "reason":"manual"}
// session_id defaults to the device's first active session (serial first); vendor defaults to inventory.

// ConfigMeta
{"id":"r1~20261128T101500.000000000Z-manual","device_id":"r1","vendor":"cisco","platform":"ios",
 "method":"serial","session_id":"...","reason":"manual","change_id":"","sha256":"...","size":487,
 "lines":27,"captured_at":"2026-11-28T10:15:00Z","captured_by":"anonymous","path":"configs/r1/....conf"}

// PreviewRequest: exactly one of config_id / content
{"device_id":"r1","session_id":"...","vendor":"cisco","content":"ntp server 192.0.2.123\n",
 "strategy":"merge",            // paste | merge | replace | commit; default per vendor
 "confirm_minutes":5,           // commit/replace (Junos commit confirmed N)
 "save":false,                  // send vendor save commands (e.g. write memory) after success
 "pacing":{"line_delay":"50ms","chunk_size":16,"char_delay":"5ms","line_timeout":"20s"},
 "verification":[               // default: [{"type":"prompt"}]
   {"type":"ping","target":"192.0.2.1","count":3,"timeout":"10s","delay":"5s","retries":2},
   {"type":"ssh","target":"192.0.2.1:22"},
   {"type":"prompt"},
   {"type":"expect","command":"show running-config | include ntp","expect":"ntp server 192\\.0\\.2\\.123"}]}

// DeployRequest
{"change_id":"chg_...",
 "acknowledge_no_backup":false, "no_backup_reason":"",   // both required to deploy without backup
 "approval_id":"",                                        // when the preview flagged approval commands
 "no_rollback":false}
```

`Change` (see `change.go`) carries `id`, `device_id`, `vendor`, `session_id`, `principal`, `state`,
`preview` (diff, exact commands with per-command risk, target, operation, estimated duration,
warnings), `backup` (`config_id`, `sha256`, `skipped`, `skip_reason`, `capture_error`, `checkpoint`),
`deploy` (lines sent, failed command, CLI error line, Junos compare output), `verify`, `rollback`
(`path` vendor|generic|none, session/method used, commands, post-rollback check) and bounded `events`.
Every command and diff stored in a change is passed through the `Redactor`.

State machine:

```
previewed → backing_up → deploying → verifying → succeeded
     any of the above → failed → rolling_back → rolled_back | rollback_failed
```

`failed` is final when nothing reached the device. Examples: the backup failed, the first config-mode
command was rejected, or a Junos load/commit failed and the private candidate was discarded.

## Safety rules

- **Mandatory pre-change backup (§64).** Every deploy first captures the running config
  (`reason=pre-change`, linked by `change_id`). If that capture fails, the deploy aborts. It continues
  only with `acknowledge_no_backup=true` and a non-empty `no_backup_reason`. The skip is then recorded
  on the change (`backup.skipped`, `skip_reason`, `capture_error`), added as a `warning` change event,
  and emitted as the system event `config.backup.skipped`.
- **Preview binding.** A deploy refuses (`409`) when the candidate's sha256 differs from the previewed
  one.
- **Risk.**
  - The preview evaluates every command with the `RiskEvaluator`.
  - Any `block` makes a deploy fail with `403 risk_blocked`.
  - Any `approval` makes it return `202 approval_required` with `details.approval_id` (a new
    `config.apply` approval). Retry with `approval_id` once it is approved.
  - The broker's own TX pipeline can still deny a line mid-deploy. That stops the deploy, and a
    rollback follows.
- **TX mode.** The deploy session (and the rollback session) switches to `exclusive`, owned by client
  `configmgmt:<change_id>`. The previous mode and owner are restored afterwards, even on cancellation.
- **Rollback (§66).**
  - The rollback session is the device's active **serial** session when one exists (via
    `DeviceSessions`), otherwise the deploy session.
  - Path `vendor` uses native rollback: Junos `rollback 1`/`commit`, or Cisco
    `configure replace flash:csd-rollback.cfg force`, which needs the on-device checkpoint taken during
    backup.
  - Path `generic` re-sends the pre-change backup with the vendor's generic strategy. This is best
    effort for additive CLIs.
