# 06 — Public REST API (v1)

Status: design baseline. This document extends the M1 subset fixed in [`02-interfaces.md`](02-interfaces.md) §5 to the
full v1 surface required by §31 ("essentially all meaningful operations"). Where this document and
02-interfaces overlap, they are identical; 02 is binding for M1. Conventions follow ADR-006
([`01-architecture.md`](01-architecture.md) §8). Entities and field names are those of [`05-data-model.md`](05-data-model.md)
and `internal/contracts`. MCP maps onto the same services ([`07-mcp.md`](07-mcp.md)).

## 1. Scope and principles

- **One API for every client.** The Web UI is a client of `/api/v1` (marked `X-CSD-Client: web`, so its
  source is `WEB`); REST clients are `REST`; MCP calls the same service layer with source `MCP`. There
  are no UI-only backdoors (§31, §32).
- **Resource-oriented**, plural kebab-case nouns, nested only where ownership is strict
  (`/sessions/{id}/bookmarks`). Actions that are not CRUD are sub-resources with a verb
  (`POST /sessions/{id}/break`, `POST /jobs/{id}/cancel`).
- **Every mutating operation passes** the Principal middleware → `authz.Allow(principal, action, resource)`
  (always allow in v1, §33/ADR-006) → service-level policy (TX mode, config lock, risk pipeline, admission
  control) → audit event.
- **Listeners are explicit** (§33, §90). The API is served only on configured `listeners` rows; see §8.

## 2. Conventions

### 2.1 Base path and versioning

- Base: `https://<listener>/api/v1`. The major version is in the path. Within v1, changes are additive only:
  new resources, new optional request fields, new response fields, new enum values (clients must ignore
  unknown fields and treat unknown enum values as opaque).
- Breaking changes require `/api/v2`, served side by side for at least one minor release.
- `GET /api/v1` returns `{"version":"1","build":"<semver>","features":["serial","ssh",...]}` so clients can
  detect optional capabilities (e.g. PostgreSQL-only features, plugins).
- Deprecated fields are announced with the response header `Deprecation: true` and `Sunset: <date>` on
  endpoints that still return them.

### 2.2 Media types

| Use | Type |
|---|---|
| Request/response bodies | `application/json; charset=utf-8` |
| PATCH | `application/merge-patch+json` (RFC 7396); `application/json` accepted as alias |
| File upload | `multipart/form-data` or raw `application/octet-stream` with `?path=` |
| Downloads | the file's type; `Content-Disposition: attachment`; `Range` supported for files, logs and PCAPs |
| Event streams | `text/event-stream` (SSE) |
| Terminal streams | WebSocket (`/sessions/{id}/stream`, protocol in 02 §5) |

Binary data in JSON is base64 (`data_b64`). Text input may be given as `text` (UTF-8) and is converted to
bytes without normalization.

### 2.3 Request headers

| Header | Meaning |
|---|---|
| `X-CSD-Client: web` | Marks Web UI requests → `Principal.Source = WEB` (otherwise `REST`). |
| `X-CSD-Client-Id` | Stable client id (`Principal.ClientID`); required for operations that bind to an attachment (TX exclusive owner, config-lock holder). If absent, the server generates one per request and returns it in `X-CSD-Client-Id`. |
| `Idempotency-Key` | See §2.6. |
| `If-Match` | Optimistic concurrency on PUT/PATCH/DELETE of configuration resources (§2.7). |
| `X-CSD-Dry-Run: 1` | Supported on operations listed in §5 as *dry-runnable*: validates, evaluates risk and returns an impact preview without side effects (§37). |
| `X-CSD-Approval-Id` | Re-submits an operation previously answered with `approval_required` after approval (§2.9). |
| `Authorization` | Ignored in v1; reserved for future auth (§9). |

### 2.4 Identifiers and time

- Ids are ULIDs. Path segments that accept a name also accept `name:<name>` (e.g. `/devices/name:FGT-LAB-A`).
- All timestamps on the wire are RFC3339Nano UTC (`2026-11-28T09:15:02.123Z`). Query parameters accept
  RFC3339 or relative durations (`-15m`). Display timezone is a UI concern (`settings.timezone`, §16, §53).
- Durations are Go duration strings (`"30s"`, `contracts.Duration`).

### 2.5 Pagination, filtering, sorting

- List endpoints return `contracts.Page[T]`: `{"items":[...],"next_cursor":"..."}`.
- Query: `limit` (default 50, max 500), `cursor` (opaque, from `next_cursor`). Cursors are stable under
  inserts (keyset on `(sort_key, id)`); they expire after 1 h (`invalid_argument` with `details.reason="cursor_expired"`).
- Filtering: field equality `?state=present&configured=false`, multi-value `?category=usb,lock`, time range
  `?since=…&until=…`, free text `?q=…` where documented. Unknown filter parameters → `invalid_argument`
  (prevents silently ignored typos).
- Sorting: `?sort=name` / `?sort=-created_at` among documented keys only.
- `?fields=id,name` sparse field sets are supported on list endpoints.

### 2.6 Idempotency

- `Idempotency-Key` (1–128 chars) is honoured on every `POST` (and ignored on idempotent verbs).
- The server stores `(key, method, path, sha256(body))` with the response for **24 h** (`idempotency_keys`
  table, [`05-data-model.md`](05-data-model.md) §5.13).
- Same key + same body → the stored response is replayed (header `Idempotent-Replayed: true`).
- Same key + different body → `409 conflict`, `details.reason="idempotency_key_reuse"`.
- A key whose original request is still executing → `409 conflict`, `details.reason="in_progress"`.
- `POST /sessions/{id}/input` with an idempotency key guarantees the bytes are enqueued at most once
  (essential for MCP/REST retries over flaky links).
- Opening a serial session is naturally idempotent: one session per physical port (`contracts.OpenSessionRequest`).

### 2.7 Concurrency control

Configuration resources return `ETag: "<revision>"`. `PUT`/`PATCH`/`DELETE` with `If-Match` that does not
match → `412 Precondition Failed` with code `conflict` and `details.current_revision`. Without `If-Match` the
write is last-writer-wins (acceptable for a no-auth single-tenant v1 but the Web UI always sends it).

### 2.8 Errors

Body: `{"error": contracts.Error}` = `{"error":{"code":"…","message":"…","details":{…}}}`.

| Code | HTTP | Typical details |
|---|---|---|
| `invalid_argument` | 400 | `field`, `reason` |
| `forbidden` | 403 | v1: interface/listener policy denial (e.g. service not enabled on this listener) |
| `not_found` | 404 | `resource`, `id` |
| `conflict` | 409 (412 for `If-Match`) | `reason`, `current_revision` |
| `locked` | 409 | `holder`, `source`, `expires_at` (config lock held, §10) |
| `tx_denied` | 409 | `mode`, `owner` (§9, ADR-018) |
| `risk_blocked` | 403 | `rule_id`, `rule_name`, `matched` (redacted), `targets` |
| `approval_required` | 202 | `approval_id`, `expires_at`, `rule_id` (see §2.9) |
| `resource_limit` | 429 | `limit`, `current`, `retry_after` (also `Retry-After` header) — admission control, [`15-pi3-constraints.md`](15-pi3-constraints.md) |
| `unavailable` | 503 | `component` (`broker`, `agent`, `vault`), `reason` (`vault sealed`, `agent unreachable`) |
| `internal` | 500 | `request_id` |

Every response carries `X-Request-Id`; it is also logged and attached to audit events.

### 2.9 Risk policy and approvals on REST

Operations that send bytes to equipment or change devices (session input, broadcast, macro/workflow/script
runs, config deploy; BREAK is not risk-checked but is audited) run the risk pipeline (§43,
ADR-019, [`10-session-broker.md`](10-session-broker.md)):

1. `allow` → normal response.
2. `block` → `403 risk_blocked`; nothing was sent.
3. `approval` → `202 Accepted`, body `{"error":{"code":"approval_required",...,"details":{"approval_id":"…"}}}`,
   `Location: /api/v1/approvals/{id}`. Nothing was sent. The caller either
   - polls/streams the approval, then re-submits with `X-CSD-Approval-Id` (single use, must match the same
     redacted command and target), or
   - for job-type operations (runs, deploys) does nothing: the job state is `waiting_approval` and continues
     automatically when approved.

`approval_required` is returned with HTTP 202 (02 §5) because the request is accepted for consideration.

### 2.10 Limits

- Request body ≤ 1 MiB except uploads (configurable, default 4 GiB streamed to disk, never buffered).
- `POST /sessions/{id}/input` ≤ 64 KiB per call.
- Output reads `max_bytes` ≤ 1 MiB; `wait` ≤ 60 s.
- Concurrent long-polls/SSE per listener: 64 (admission control → `resource_limit`).

## 3. Long-running operations: `jobs`

Anything that may exceed ~2 s, or that waits on devices, approvals or the network, returns
`202 Accepted` + `Location: /api/v1/jobs/{id}` and a `Job` body.

```json
{
  "id": "01JD3M0A9X4Q6W8E2R4T6Y8U0I",
  "kind": "config.deploy",
  "state": "waiting_approval",
  "progress": {"done": 1, "total": 5, "message": "pre-change backup captured"},
  "created_at": "2026-11-28T09:15:02.123Z",
  "started_at": "2026-11-28T09:15:02.180Z",
  "finished_at": null,
  "principal": {"name": "anonymous", "source": "REST", "client_id": "c-7f2"},
  "target": "device:01JD2Z...",
  "result": null,
  "error": null,
  "links": {"self": "/api/v1/jobs/01JD3M...", "cancel": "/api/v1/jobs/01JD3M.../cancel",
            "artifact": "/api/v1/config-deployments/01JD3M..."}
}
```

| Endpoint | Purpose |
|---|---|
| `GET /jobs?kind=&state=&since=` | list |
| `GET /jobs/{id}` | status; `?wait=30s` long-polls until state changes |
| `GET /jobs/{id}/events` | SSE: `progress`, `state`, `log` (bounded text lines), `done` |
| `POST /jobs/{id}/cancel` | request cancel → `202`; job reaches `canceled` (or finishes if past the point of no return; e.g. a config apply mid-write completes the current atomic unit and then rolls back per §66) |
| `DELETE /jobs/{id}` | remove a finished job record |

Job states: `queued → running ⇄ waiting_approval → succeeded | failed | canceled`. Jobs survive `csd-app`
restarts: on start, jobs in `running` whose owner supports resume (workflow runs unless the workflow sets `resume: manual`, ADR-023; transfers that can restart,
backups) are resumed; others become `failed` with `details.reason="interrupted"`.

Workflow runs are first-class (`/runs`) and each references its `job_id`; macro and script runs likewise
(`/runs`, `/script-runs`).

## 4. Streaming endpoints

| Endpoint | Transport | Purpose |
|---|---|---|
| `WS /sessions/{id}/stream?client_id=&from_seq=&interactive=1` | WebSocket, JSON text frames (02 §5) | Interactive terminal. Server keeps a per-socket bounded send queue (default 1 MiB); a slow client receives `{"t":"ev","ev":{"type":"gap","count":N}}` and skips ahead (§92). Pings keep the config-lock heartbeat alive. |
| `GET /sessions/{id}/output?from_seq=&wait=&max_bytes=&strip_ansi=&redact=` | long-poll JSON | Cursor reads for REST/MCP. Returns `{"frames":[Frame],"next_seq":N,"gap":{"lost":N}?}`. |
| `GET /events/stream?category=&severity_min=&since_id=` | SSE | System events; `id:` is the event id, so `Last-Event-ID` resumes. |
| `GET /jobs/{id}/events` | SSE | Job progress. |
| `GET /runs/{id}/events` | SSE | Step transitions, variable updates (secret-typed values masked). |
| `GET /approvals/stream` | SSE | New/decided approvals for the approval queue UI (§44). |
| `GET /syslog/messages/stream?listener=&source=&q=` | SSE | Live syslog tail (§54). |
| `GET /system/health/stream` | SSE | Health dashboard metrics every 2 s (§76). |
| `GET /pcap/captures/{id}/stats` (`?wait=`) | long-poll | Packet/byte/drop counters. |

SSE streams send `: keepalive` every 15 s and have a bounded per-stream queue (256 events); overflow
closes the stream with a final `event: overflow` so the client resumes with `Last-Event-ID`.

## 5. Resource reference

Notation: **D** = dry-runnable (`X-CSD-Dry-Run`), **J** = returns a job, **R** = runs the risk pipeline,
**L** = requires the caller to hold the session config lock (§10). Bodies reference
[`05-data-model.md`](05-data-model.md) column names (JSON uses the same snake_case names, with `_json`
suffix dropped and the value embedded as an object).

### 5.1 System, health, settings, listeners, certificates (§33, §34, §53, §76, §83)

| Method & path | Body → Response | Notes |
|---|---|---|
| `GET /health` | → `{status, components:[contracts.Health]}` | Liveness of app, broker, agent, vault state. |
| `GET /system/info` | → version, hostname, platform, arch, uptime, time_synced | 02 §5. |
| `GET /system/health` | → CPU, RAM, temperature, storage, interfaces, USB devices, power flags (undervoltage, throttled), service states | §76. |
| `GET /system/time` · `PUT /system/time` | `{timezone}` | Display timezone; storage stays UTC (§53). NTP config is under `/network/ntp`. |
| `POST /system/reboot` · `POST /system/shutdown` | `{delay:"10s", reason}` → J | Audited; refuses while an update is installing. |
| `GET /system/services` · `POST /system/services/{name}/restart` | | csd units and managed daemons (dnsmasq/hostapd/chrony instances). |
| `GET/PATCH /settings` | key-value object | Terminal defaults, theme (§83), shortcuts (§28), limits ([`15-pi3-constraints.md`](15-pi3-constraints.md)). |
| `GET /listeners` · `POST` · `PATCH /listeners/{id}` · `DELETE` | `{service, address, tls_mode, certificate_id}` | Changing the listener serving the current request requires `confirm_within:"120s"`; the change auto-reverts unless `POST /listeners/changes/{id}/confirm` arrives on the new address (§33, ADR-006). |
| `GET /certificates` · `POST /certificates` (generate self-signed `{kind:"self-signed", sans}`, upload `{kind:"uploaded", cert_pem, key_pem}` — key goes straight to the vault, ACME `{kind:"acme", directory_url, sans, contact}`) · `POST /certificates/{id}/renew` (J) · `DELETE` | | §34. Private keys are never returned. |

### 5.2 Adapters, USB, devices, groups (§5, §6, §7, §14, §22)

| Method & path | Body → Response | Notes |
|---|---|---|
| `GET /adapters` | `?configured=&state=&q=` → `Page<contracts.Adapter>` | 02 §5. |
| `GET /adapters/{id}` · `PATCH` · `DELETE` (only when absent) | `{name, settings, background_logging, device_id, configured, ring_size}` | Changing `settings` while a session is open goes through the session (`PUT /sessions/{id}/settings`, L). |
| `POST /adapters/{id}/identify` | `{duration:"10s"}` | §6; `invalid_argument` if not identifiable. |
| `POST /adapters/{id}/baud-detect` | `{candidates:[9600,19200,38400,57600,115200], dwell:"2s", accept:false}` → J (result: per-rate score) · L | §7. With `accept:true` the best score is stored. |
| `GET /usb/topology` | → `contracts.USBNode` | §6. |
| `GET /usb/health` | → per-hub/port reconnect counters, unstable flags | §6. |
| `GET/POST /devices`, `GET/PATCH/DELETE /devices/{id}` | `{name, inventory:{field:{value,locked}}, vendor_profile_id, vendor_profile_locked, labels, mgmt_address, groups}` | §22: setting a field sets `source=manual`; `locked` stops fingerprint overwrites. |
| `POST /devices/{id}/fingerprint` | `{session_id?}` → J | Run fingerprinting now (sends vendor probe commands only if the profile allows and the risk pipeline permits; R). |
| `GET/POST /groups`, `GET/PATCH/DELETE /groups/{id}` | `{name, kind, selector, description}` | §14. |
| `GET /groups/{id}/members` · `PUT /groups/{id}/members` | `{device_ids:[...]}` | static groups. |

### 5.3 Sessions and terminals (§8–§11, §15, §16, §18–§20, §29, §30)

| Method & path | Body → Response | Notes |
|---|---|---|
| `GET /sessions` | `?kind=&target=&state=` → `Page<contracts.Session>` | |
| `POST /sessions` | `{kind, target, title, cols, rows}` → `contracts.Session` | serial: target = adapter id (returns existing session); ssh/telnet: target = profile id or ad-hoc `{connection:{host,port,bind_interface}, credentials_secret_id}`; shell: target `local`. Credentials are resolved server-side (ADR-011). |
| `GET /sessions/{id}` · `DELETE /sessions/{id}` | | Closing a serial session with background logging on keeps the port open in the broker (logging continues, §8). |
| `POST /sessions/{id}/input` | `{text}` \| `{data_b64}`, `append_newline?`, `acquire_tx?` → `{accepted_bytes, seq?}` · R | 02 §5. Line-oriented → authoritative risk check (ADR-019). |
| `POST /sessions/{id}/send-expect` | `{text, expect_regex, timeout:"30s", strip_ansi:true, max_bytes}` → `{matched, match, groups, output, next_seq}` · R | Synchronous convenience (≤ 120 s); for longer use a macro. |
| `GET /sessions/{id}/output` | see §4 | |
| `GET /sessions/{id}/screen` | → `{rows:[...], cursor}` | Server-side snapshot from the broker's line tracker (last N lines, ANSI stripped). |
| `POST /sessions/{id}/resize` | `{cols, rows}` | |
| `PUT /sessions/{id}/tx-mode` | `{mode, owner, readonly_allow_sources?}` | §9, ADR-018; audited. |
| `POST/PUT/DELETE /sessions/{id}/config-lock` | `{ttl}` | acquire / heartbeat / release (§10). |
| `POST /sessions/{id}/config-lock/force-release` · `/force-takeover` | `{ttl?}` | audited. |
| `PUT /sessions/{id}/settings` | `contracts.SerialSettings` · L | §7. |
| `PUT /sessions/{id}/lines` | `{dtr, rts}` · L | §7. |
| `POST /sessions/{id}/break` | `{duration:"250ms"}` | Audited; no lock (contracts.Broker). |
| `PUT /sessions/{id}/logging` | `{enabled}` | §16. |
| `GET/POST /sessions/{id}/bookmarks` | `{comment, ts?}` | §18; `ts` lets a bookmark be placed at a past point. |
| `GET /sessions/{id}/log` | `?from=&to=&from_bookmark=&to_bookmark=&format=text\|raw\|csl\|asciicast&timestamps=utc\|local\|none&redact=true` | 02 §5 + bookmark boundaries (§17, §18). |
| `POST /broadcasts` | `{session_ids?, group_id?, text\|data_b64, append_newline, risk_mode:"atomic"\|"per_target"}` → `{broadcast_id, results:[{session_id, status, error?}]}` · R | §15, ADR-018. |
| `GET /bookmarks` | `?q=&session_id=&device_id=&since=&until=` | global bookmark search (§18). |
| `PATCH/DELETE /bookmarks/{id}` | `{comment}` | |
| `GET /logs` | `?owner_key=&adapter_id=&device_id=&kind=&since=&until=` → `Page<LogSegment>` | `log_segments` browser. |
| `POST /logs/export` | `{session_id\|owner_key, from, to, from_bookmark?, to_bookmark?, format, redact}` → J (artifact in `files/exports/`) | §17. |
| `GET /replay/{session_id}` | `?from=&to=` → asciicast-v2 compatible stream with timings | §19; UI handles play/pause/seek/speed client-side; `?seek=` jumps via `.idx`. |
| `POST /search` | `{scope:{live_sessions?, owner_keys?, since, until}, query, regex:false, case_insensitive, max_results:200}` → J or inline `{hits:[{session_id, ts, seq, line, context}]}` | §20. RE2 regex, timeout 10 s, bounded results. Inline when scope is live buffers only. |

### 5.4 Connection profiles and workspaces (§12, §13, §29)

| Method & path | Body → Response | Notes |
|---|---|---|
| `GET/POST /connection-profiles`, `GET/PATCH/DELETE /connection-profiles/{id}` | `{name, kind:"ssh"\|"telnet", host, port, username, password_secret_id, private_key_secret_id, key_passphrase_secret_id, bind_interface, device_id, options, background_logging, auto_reconnect}` | §29. Inline `password` in a POST is accepted only to create a new secret (write-only) and the response contains only the resulting `password_secret_id`. |
| `POST /connection-profiles/{id}/test` | → J `{reachable, auth_ok, host_key_fingerprint}` | |
| `POST /connection-profiles/{id}/host-key/reset` | | Clears TOFU pin (ADR-011); audited. |
| `GET/POST /workspaces`, `GET/PUT/PATCH/DELETE /workspaces/{id}` | `{name, layout, group_id, service_interface_id, network_services, start_logging}` | §13. |
| `POST /workspaces/{id}/open` | → J (result: session ids per pane, started services) · D | Dry run lists the sessions and services it would open. |

### 5.5 Macros, workflows, runs, schedules, scripts (§36–§39)

| Method & path | Body → Response | Notes |
|---|---|---|
| `GET/POST /macros`, `GET/PUT/PATCH/DELETE /macros/{id}` | `{name, description, vendor_profile_id, group_id, steps, default_timeout, on_failure, acquire_tx}` | §36. |
| `POST /macros/{id}/run` | `{session_id\|session_ids\|group_id, vars}` → J + run id · D · R | Macros execute as lightweight runs ([`11-workflow-engine.md`](11-workflow-engine.md)). |
| `GET/POST /workflows`, `GET/PATCH/DELETE /workflows/{id}` | `{name, description, enabled, concurrency_policy, max_concurrent}` | |
| `GET /workflows/{id}/versions` · `POST /workflows/{id}/versions` | `{definition, editor_layout}` → new version (validated; errors list node ids) | Versions are immutable. |
| `GET /workflows/{id}/versions/{v}` | | |
| `POST /workflows/{id}/validate` | `{definition}` → `{valid, errors:[{node, field, message}]}` | |
| `POST /workflows/{id}/run` | `{version?, inputs}` → `{run_id, job_id}` (202) · D · R | §37. Typed inputs validated; `secret` inputs accept only `secret_id`. Dry run returns the impact preview (§37) as `impact`. |
| `GET /runs` | `?workflow_id=&state=&trigger_kind=&since=` | |
| `GET /runs/{id}` · `GET /runs/{id}/steps` · `GET /runs/{id}/steps/{step_id}/output` | | Step outputs > 64 KiB are downloadable. |
| `POST /runs/{id}/cancel` · `POST /runs/{id}/resume` (interrupted runs) · `POST /runs/{id}/inputs` (`waiting:input` steps) | | |
| `GET/POST /schedules`, `GET/PATCH/DELETE /schedules/{id}` | `{name, kind:"once"\|"interval"\|"cron", spec, timezone, target_kind, target_id, inputs, enabled, catch_up, allow_unsynced}` | §38, ADR-017. `PATCH {enabled:false}` disables without deletion. |
| `GET /schedules/{id}/next?count=5` | → upcoming fire times | |
| `GET/POST /scripts`, `GET/PUT/PATCH/DELETE /scripts/{id}` | `{name, description, interpreter, body\|file_id, params, timeout, network, env_secrets, output_limit_bytes}` | §39. |
| `POST /scripts/{id}/run` | `{params}` → `{script_run_id, job_id}` · D · R | Executed by the agent runner as `csd-script` (ADR-012). |
| `GET /script-runs` · `GET /script-runs/{id}` · `GET /script-runs/{id}/stdout` · `/stderr` · `POST /script-runs/{id}/cancel` | | |

### 5.6 Triggers, events, notifications (§40–§42, §54, §76)

| Method & path | Body → Response | Notes |
|---|---|---|
| `GET/POST /triggers`, `GET/PATCH/DELETE /triggers/{id}` | `{name, source_kind, scope, match_kind, pattern, case_insensitive, cooldown, max_per_hour, pre_buffer, post_buffer, pre_buffer_mode, actions:[{type, params}], notification_target_ids, enabled}` | §40, §41, ADR-014. Regexes are RE2 (linear time). |
| `POST /triggers/{id}/test` | `{sample_text}` → `{matched, captures, actions_preview}` | No side effects. |
| `GET /events` | `?since=&until=&since_id=&category=&severity_min=&device_id=&session_id=&q=` | 02 §5 extended. |
| `GET /events/{id}` | | |
| `GET /events/stream` | SSE (§4) | |
| `GET /timeline` | `?device_id=&session_ids=&syslog_listener_ids=&since=&until=` → merged chronological items `{ts, kind:"console"\|"syslog"\|"event"\|"bookmark", ...}` | §54 optional combined timeline; never merged into the terminal stream. |
| `GET/POST /notification-targets`, `GET/PATCH/DELETE /notification-targets/{id}` | `{name, kind:"webhook"\|"ntfy", url, method, headers, token_secret_id, ntfy_topic, ntfy_priority, template, bind_interface, timeout, retry_max, enabled, health_events}` | §42. |
| `POST /notification-targets/{id}/test` | → `{delivered, status, latency_ms}` | |

### 5.7 Risk, approvals, maintenance windows, redaction (§21, §43–§45)

| Method & path | Body → Response | Notes |
|---|---|---|
| `GET/POST /risk-rules`, `GET/PATCH/DELETE /risk-rules/{id}` | `contracts.RiskRule` (`action`: `block`\|`confirm`\|`approval`\|`allow`; optional `consequence`, `critical`) + `priority`, `description` | Built-in (vendor/global/plugin) rules: only `enabled` and `action` are patchable; the change is stored as an override (`overridden: true`, `action_override` when the action differs from the default) and `DELETE` reverts both to the default. |
| `POST /risk-rules/evaluate` | `{text, session_id?, device_id?, source}` → `{action, rule_id, matched_rules:[...]}` | Side-effect-free policy test. |
| `GET /approvals` | `?state=pending&source=&device_id=` → `Page<contracts.Approval>` | §44. |
| `GET /approvals/{id}` · `POST /approvals/{id}/approve` `{comment, confirm}` · `POST /approvals/{id}/deny` `{comment}` | | Audited; `decided_by` = principal string. Approving an approval whose `context.critical` is true requires `confirm` = `context.confirm_phrase` (case-insensitive), else 400 `invalid` with `details.field = "confirm"`, `details.confirm_phrase`. In-pane confirmations of interactive lines (`context.mode = "confirm"`, `context.self_decidable`) use the same endpoints; `{id}` may also be the broker's approval id from the WS refusal (resolved to its app-side mirror, `context.broker_approval_id`, waiting up to 5 s for the mirror); Cancel is `^U` sent on the terminal stream. Web route to focus a rule: `#/policy/risk/<rule id>`. |
| `GET /approvals/stream` | SSE | |
| `GET/POST /maintenance-windows`, `GET/PATCH/DELETE /maintenance-windows/{id}` | `{name, starts_at, ends_at \| recurrence + duration, timezone, scope, enabled}` | §45. `GET /maintenance-windows/active` lists active ones. |
| `GET/POST /redaction-rules`, `GET/PATCH/DELETE /redaction-rules/{id}` | `contracts.RedactionRule` + `kind`, `replacement` | §21. `POST /redaction-rules/test {text}` → redacted text. |

### 5.8 Files, editor, diff, transfers (§57–§61)

| Method & path | Body → Response | Notes |
|---|---|---|
| `GET /files?path=/configs/&recursive=false` | → `Page<FileObject>` | Paths are relative to the files root; `..`, absolute paths, symlinks out of root and NUL are rejected (`invalid_argument`). |
| `GET /files/content?path=` | download (Range) | |
| `PUT /files/content?path=&overwrite=false` | raw body → `FileObject` (with `sha256`) | Text editor save uses `If-Match: "<sha256>"` (§58). |
| `POST /files/upload?path=` | multipart → `FileObject` | |
| `POST /files/mkdir` `{path}` · `POST /files/move` `{from, to}` · `POST /files/copy` · `DELETE /files?path=&recursive=` | | §57 rename/move/delete. Protected objects require `?force=true`. |
| `GET /files/checksum?path=&algo=sha256` | → `{sha256}` (J for > 64 MiB) | §57. |
| `POST /files/search` `{path, q, regex}` | | |
| `POST /diff` | `{left:{path\|snapshot_id\|text}, right:{…}, context_lines:3, ignore_whitespace}` → `{hunks:[{op:"add"\|"del"\|"mod", left_range, right_range, lines}] , stats}` | §59. Size limit 4 MiB per side. |
| `GET/POST /transfer/services`, `GET/DELETE /transfer/services/{name}` | `{kind, bind_address, port, interface_id, root, writable, username, password_secret_id, certificate_id, persist, expires_in}` | §60. `bind_address` mandatory. Shapes: `internal/app/transfer/API.md`. |
| `POST /transfer/services/{name}/start` · `/stop` | | |
| `GET/POST /transfers` · `GET /transfers/{id}` · `DELETE /transfers/{id}` (cancel) | `{protocol, direction, remote_host, remote_port, remote_path, local_path, connection_profile_id?, username?, password_secret_id?, bind_interface}` → J | §61. |

### 5.9 Packet capture and console→PCAP (§41, §55, §56)

| Method & path | Body → Response | Notes |
|---|---|---|
| `GET /pcap/captures` · `GET /pcap/captures/{id}` | | |
| `POST /pcap/captures` | `{interface, filter, snaplen, duration_limit, size_limit, mode:"live"\|"ring", ring_file_bytes, ring_files, pre_trigger, post_trigger, persist}` → `PcapCapture` (202) | §55. Admission control vs global disk quota ([`15-pi3-constraints.md`](15-pi3-constraints.md)) → `resource_limit`. |
| `POST /pcap/captures/{id}/stop` · `POST /pcap/captures/{id}/trigger` (ring → keep pre+post window) · `DELETE` | | §41. |
| `GET /pcap/captures/{id}/download` | `.pcap` | |
| `GET /pcap/converters` | → available console→pcap parsers (vendor + plugin) | §56. |
| `POST /pcap/conversions` | `{source:{session_id, from, to}\|{file_path}\|{text}, converter?:"fortinet.diagnose_sniffer", link_type?}` → J (artifact `.pcap` in `files/pcap/`, plus `{packets, skipped_lines, warnings}`) | §56. |

### 5.10 Configuration management (§62–§66)

| Method & path | Body → Response | Notes |
|---|---|---|
| `GET /config-snapshots?device_id=` · `GET /config-snapshots/{id}` · `GET /config-snapshots/{id}/content` · `DELETE` | | |
| `POST /config-snapshots` | `{device_id, session_id?, transport?, procedure?}` → J | §62 capture via vendor procedure; noise stripped. R (capture commands are checked too, normally `allow`). |
| `POST /config-deployments` | `{device_id, candidate:{path\|snapshot_id\|text}, transport, procedure?, verification:[{type:"ping"\|"ssh"\|"prompt"\|"expect", params}], rollback:"auto"\|"manual"\|"none"}` → `ConfigDeployment` in `previewed` | §63, §65: response includes `preview` = diff, exact commands, target, expected operation. |
| `GET /config-deployments/{id}` | | |
| `POST /config-deployments/{id}/apply` | `{}` → J · R | Executes: mandatory backup (§64) → apply → verify (§66) → rollback on failure. If backup is impossible the job stops with `conflict`, `details.reason="backup_impossible"`. |
| `POST /config-deployments/{id}/acknowledge-no-backup` | `{reason}` | Explicit user acknowledgement (§64); audited; then `apply` may proceed. |
| `POST /config-deployments/{id}/rollback` | → J · R | Manual rollback to the backup snapshot. |

### 5.11 Network configuration and tools (§46–§53)

All changes are applied by the agent transactionally; changes affecting the interface carrying the
management session require a confirm-with-auto-revert step ([`09-host-agent-api.md`](09-host-agent-api.md)).

| Method & path | Body → Response | Notes |
|---|---|---|
| `GET /network/interfaces` · `GET /network/interfaces/{id}` (desired + observed) | | §46. |
| `PATCH /network/interfaces/{id}` | `{role, addressing, addresses:[{cidr, gateway}], dns, mtu, enabled, persist}` → `{change_id, requires_confirm, revert_at}` · D | §47. |
| `POST /network/changes/{change_id}/confirm` · `POST /network/changes/{change_id}/revert` · `GET /network/changes/{change_id}` | | Auto-revert after `confirm_within` (default 120 s). |
| `GET/POST /network/vlans`, `PATCH/DELETE /network/vlans/{id}` | `{parent_id, vlan_id, role, addressing, addresses, enabled, persist}` | |
| `GET/POST /network/routes`, `DELETE /network/routes/{id}` | `{destination, gateway, interface_id, metric, persist}` | §51. |
| `GET/POST /network/nat-rules`, `PATCH/DELETE /network/nat-rules/{id}` | `{name, ingress_interface_id, source_cidr, egress_interface_id, masquerade, enabled, persist}` · D | §51, never implicit. |
| `GET/POST /network/dhcp-dns`, `GET/PATCH/DELETE /network/dhcp-dns/{id}` | dnsmasq instance fields (05 §5.9) | §49, §50. |
| `POST /network/dhcp-dns/{id}/start` · `/stop` · `GET /network/dhcp-dns/{id}/leases` | | |
| `GET/POST /network/dns-records`, `PATCH/DELETE /network/dns-records/{id}` | `{dnsmasq_instance_id, name, type, value, ttl}` | |
| `GET/POST /network/wifi-aps`, `PATCH/DELETE /network/wifi-aps/{id}`, `POST …/{id}/start` · `/stop` · `GET …/{id}/clients` | `{interface_id, ssid, security, passphrase_secret_id \| passphrase (write-only), country, channel, band, hidden, dnsmasq_instance_id, nat_rule_id, address_cidr, persist}` | §52. |
| `GET/PUT /network/ntp` · `GET /network/ntp/status` | `{upstreams, timezone, serve_enabled, serve_interface_ids, allow_cidrs}` → status: sync state, offset, stratum, sources | §53. |
| `POST /network/tools/ping` | `{target, interface, count:4, interval:"1s", size, timeout}` → J (stream lines via `/jobs/{id}/events`) | §48; all tools require explicit `interface` or `source_address` unless `interface:"auto"`. |
| `POST /network/tools/traceroute` | `{target, interface, max_hops:30, protocol:"udp"\|"icmp"\|"tcp"}` → J | |
| `POST /network/tools/dns` | `{name, type, server?, interface}` → result | |
| `GET /network/tools/neighbors?interface=` | → ARP/NDP table | |
| `POST /network/tools/tcp-test` | `{host, port, interface, timeout}` → `{open, latency_ms, error}` | |

### 5.12 Syslog (§54)

| Method & path | Body → Response | Notes |
|---|---|---|
| `GET/POST /syslog/listeners`, `PATCH/DELETE /syslog/listeners/{id}` | `{name, bind_address, port, protocol, certificate_id, interface_id, source_map, rate_limit_per_source, enabled, persist}` | ADR-008; `0.0.0.0` needs `allow_any:true`. |
| `GET /syslog/messages` | `?listener_id=&source=&device_id=&severity_max=&facility=&since=&until=&q=&regex=` → `Page<SyslogMessage>` `{ts, received_at, source_ip, device_id, facility, severity, hostname, app, msg}` | Read from day files ([`12-storage.md`](12-storage.md)). |
| `GET /syslog/messages/stream` | SSE | |
| `POST /syslog/messages/export` | `{filters, format:"text"\|"jsonl"}` → J | |

### 5.13 Storage, retention, backups, diagnostics (§67, §68, §70, §72)

| Method & path | Body → Response | Notes |
|---|---|---|
| `GET/POST /storage/targets`, `PATCH/DELETE /storage/targets/{id}` | `{name, kind, device_ref, options, credentials_secret_id, persist}` | §67. Mount/unmount via agent. |
| `POST /storage/targets/{id}/mount` · `/unmount` · `/test` | J | |
| `GET /storage/routing` · `PUT /storage/routing` | `{category: storage_target_id}` | `db` only local (05 §3). |
| `GET /storage/usage` | per category & target bytes, quotas | |
| `GET/PUT /retention-policies/{category}` · `GET /retention-policies` | `{max_age_days, max_bytes, rotate_bytes, purge_above_pct, min_keep, enabled}` | §68. `POST /retention-policies/run` → J (immediate purge, D for preview). |
| `GET /backups` · `POST /backups` `{include_bookmarks, sections?}` · `GET /backups/{id}/download` · `DELETE` | | §70. **Configuration only over REST:** `include_secrets`/`passphrase` are rejected (`400`, "secrets backup only via csdctl"); archives containing secrets are never downloadable or restorable through REST/MCP. |
| `POST /backups/restore` | multipart file or `{backup_id}`, `passphrase?`, `sections?` → J · D | Dry run lists what would change. |
| `POST /diagnostics-bundles` | `{from, to, sessions?, owner_keys?, events:true, bookmarks:true, pcap_ids?, syslog_listener_ids?, component_logs?:["app","broker"], redact:true}` → J (ZIP in `files/bundles/`) | §72. No broad system dump; `redact` cannot be disabled for console logs. |

### 5.14 Secrets (§71)

| Method & path | Body → Response | Notes |
|---|---|---|
| `GET /secrets` · `GET /secrets/{id}` | → metadata only `{id, name, kind, description, version, fingerprint, used_by, created_at, updated_at, last_used_at}` | **No endpoint ever returns secret values.** |
| `POST /secrets` | `{name, kind, value_b64 \| value, description}` → metadata | Value is encrypted immediately; request bodies to this path are excluded from request logging. |
| `PUT /secrets/{id}` | `{value}` → metadata (`version`+1) | replace. |
| `DELETE /secrets/{id}?force=` | | refused while referenced unless `force`. |
| `GET /secrets/vault` · `POST /secrets/vault/unseal` `{passphrase}` · `POST /secrets/vault/seal` · `POST /secrets/vault/rotate` | | ADR-010 sealed mode and rotation. |

### 5.15 Vendor profiles, CLI library, autocomplete, plugins (§22–§25, §73–§75)

| Method & path | Body → Response | Notes |
|---|---|---|
| `GET /vendor-profiles` · `GET /vendor-profiles/{profile_id}` · `PATCH {enabled}` | | |
| `POST /vendor-profiles` (upload data-only YAML) · `DELETE` (user origin only) | | |
| `GET /cli-library/search` | `?q=packet capture&vendor=&platform=&device_id=&limit=20` → `[{id, command, summary, vendor, platform, tags, syntax, risk}]` | §24, offline. |
| `GET /cli-library/entries/{id}` | | |
| `POST /autocomplete` | `{session_id\|device_id, line, cursor}` → `{suggestions:[{text, kind, help}]}` | §25; ≤ 20 ms budget. |
| `POST /palette/interpret` | `{text, context:{workspace_id?, focused_session_id?}}` → `{actions:[{action, params, confidence, explanation}], ambiguities:[...]}` | ADR-013; nothing executes. |
| `GET /plugins` · `GET /plugins/{id}` | | |
| `POST /plugins` | multipart `.csdplugin` or `{git_url, git_ref}` → `{plugin, requested_capabilities, signature_status}` in state `installed` (not enabled) · J | §73, §74. |
| `POST /plugins/{id}/enable` | `{grants:[{capability, params}]}` | Grants ⊆ requested; shown to the user before (§74). |
| `POST /plugins/{id}/disable` · `POST /plugins/{id}/update` `{git_ref?}\|multipart` (J) · `DELETE /plugins/{id}` | | |
| `GET /plugins/{id}/logs` | bounded plugin log ring | |

### 5.16 Updates (§77, §78)

| Method & path | Body → Response | Notes |
|---|---|---|
| `GET /updates` · `GET /updates/{id}` | | |
| `POST /updates/check` | → available online versions (Internet-dependent, §4) | |
| `POST /updates/upload` | multipart signed bundle → `Update` in `staged` → automatic `verifying` (J) | §78. |
| `POST /updates/{id}/apply` | `{targets?:["core","images","vendor_libs","plugins"], reboot_if_needed}` → J · D | §77: pre-update backup, health-gated commit ([`13-update-recovery.md`](13-update-recovery.md)). |
| `POST /updates/rollback` | → J | |
| `GET /updates/os-packages` · `POST /updates/os-packages/apply` | J | OS package updates via agent. |

## 6. Example exchanges

Open a serial session and send a command with a risk check:

```http
POST /api/v1/sessions HTTP/1.1
Host: 192.0.2.10
Content-Type: application/json
X-CSD-Client-Id: rest-ops-1
Idempotency-Key: 4b1c2a90-open-console-07

{"kind":"serial","target":"01JD2Y8V3C6B9N2M5K8J1H4G7F","title":"FGT-LAB-A"}
```

```http
HTTP/1.1 201 Created
Location: /api/v1/sessions/01JD3K6Q8Z5V7N2M4P6R8T0W2Y
ETag: "1"

{"id":"01JD3K6Q8Z5V7N2M4P6R8T0W2Y","kind":"serial","target":"01JD2Y8V3C6B9N2M5K8J1H4G7F",
 "title":"FGT-LAB-A","state":"active","tx_mode":"shared","logging":true,"clients":[],
 "created_at":"2026-11-28T09:15:02.123Z"}
```

```http
POST /api/v1/sessions/01JD3K6Q8Z5V7N2M4P6R8T0W2Y/input
Content-Type: application/json
X-CSD-Client-Id: rest-ops-1

{"text":"execute factory-reset","append_newline":true}
```

```http
HTTP/1.1 202 Accepted
Location: /api/v1/approvals/01JD3K7B2N4M6P8R0T2V4X6Z8A

{"error":{"code":"approval_required","message":"command matches risk rule 'Fortinet factory reset'",
 "details":{"approval_id":"01JD3K7B2N4M6P8R0T2V4X6Z8A","rule_id":"01JD0000000000000000000FR1",
            "expires_at":"2026-11-28T09:30:02Z"}}}
```

Read output with a cursor:

```http
GET /api/v1/sessions/01JD3K6Q8Z5V7N2M4P6R8T0W2Y/output?from_seq=1042&wait=5s&max_bytes=65536&strip_ansi=true
```

```json
{"frames":[{"seq":1043,"ts":1764321302123000000,"dir":"rx","data":"RkdULUxBQi1BICMg"}],
 "next_seq":1044}
```

Config lock conflict:

```json
{"error":{"code":"locked","message":"configuration lock held by another client",
 "details":{"holder":"web-7a1","source":"WEB","expires_at":"2026-11-28T09:15:40Z"}}}
```

## 7. Audit

Every mutating request emits an `events` row with `category=audit`, `type=<resource>.<verb>`
(e.g. `session.tx_mode_changed`, `config_lock.force_takeover`, `secret.replaced`, `approval.approved`),
`source`, principal client id, remote address, request id. Request bodies are never logged; secret-bearing
fields are excluded by schema tag.

## 8. Listeners and exposure (§33, §90)

- Services: `web` (UI + `/api/v1` + `/mcp`), optionally split into `api` and `mcp` listeners so that MCP can be
  bound to a different interface or disabled entirely.
- Each listener has an explicit `address`. A request for a service not enabled on the listener that received
  it → `404` (not `403`, to avoid advertising).
- HTTPS by default (`self-signed` generated at install). `tls_mode:none` is allowed only on loopback
  addresses.
- Security headers on all responses: `Strict-Transport-Security` (when TLS), `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `Content-Security-Policy` for UI responses
  ([`04-threat-model.md`](04-threat-model.md)). CORS is disabled (no `Access-Control-Allow-Origin`); state-changing
  requests from browsers must carry `X-CSD-Client` (a non-simple header, forcing a CORS preflight that fails
  cross-origin) — the v1 CSRF defense in the absence of sessions.

## 9. How authentication plugs in later

ADR-006 is the contract; this API is shaped so that adding auth changes only the resolver and policy:

1. **Principal resolver** (`internal/app/api` middleware) today returns `Principal{Name:"anonymous", Source}`.
   Future resolvers: session cookie (Web), bearer token / API key (REST), OAuth 2.1 bearer per the MCP
   authorization spec (MCP), mTLS client certs. The `Authorization` header is reserved now and ignored.
2. **`authz.Allow(principal, action, resource)`** is already called on every operation with stable action names
   (`<resource>.<verb>`, the same strings as audit event types) and resource ids. A future RBAC policy maps
   roles to these strings; no handler changes.
3. **Ownership fields already exist**: `created_by`, `decided_by`, `Principal.Name` in jobs/runs/approvals,
   lease holders. With auth they carry real identities.
4. **Approval separation of duty** (future): policy may require `decided_by != requester` — the data is present.
5. **New endpoints** reserved: `/api/v1/auth/*`, `/api/v1/users`, `/api/v1/tokens`. Not implemented in v1
   (§33 "do not invent an account system").
6. 401/403 semantics: v1 never returns 401. Future auth returns `401` with `WWW-Authenticate`; `forbidden`
   (403) is already in the error vocabulary.

## 10. Implemented surface (csd-app integration, 2026-11)

This section is the authoritative map of what `csd-app` serves today. Where it differs from §5 the
table below wins; §5 remains the design target for the remaining gaps (listed at the end). Every route
goes through the shared chain: Principal resolution → body limit (1 MiB, uploads exempt) → idempotency
(POST with `Idempotency-Key`; not on uploads) → `authz.Allow(principal, "<resource>.<verb>", id)`.
State-changing requests need `X-CSD-Client` (ADR-026). Lists return `Page<T>` with `?limit=&cursor=`.

| Group (package) | Routes (all under `/api/v1`) |
|---|---|
| core (`api`) | `GET /health` (`{status, version, components:[Health]}`), `GET /system/info`, `GET /openapi.yaml`, adapters (`GET`, `GET/PATCH {id}`, `POST {id}/identify`), `GET /usb/topology`, devices CRUD, groups CRUD, sessions (`GET/POST`, `GET/DELETE {id}`, `input`, `output`, `resize`, `tx-mode`, `config-lock` POST `{ttl?}`/PUT/DELETE + `force-release`/`force-takeover`, `settings`, `lines`, `break`, `logging`, `bookmarks` GET (`Page<Bookmark>`)/POST, `log` (`?client=web&client_id=` attributes browser downloads; audited as `session.log_downloaded`)), `WS /sessions/{id}/stream` |
| workspaces (`api`) | `GET /workspaces` (`Page<{id,name,layout,updated_at}>`), `GET/PUT/DELETE /workspaces/{id}` (client-chosen id `[A-Za-z0-9._:-]{1,128}`, `layout` opaque ≤ 256 KiB) |
| events (`events`, DB store `dbstore`) | `GET /events?since=&category=&min_severity=&...`, `GET /events/{id}`, `GET /events/stream` (SSE), `POST /events`. Event ids are `ev_<16 hex>` sequence ids. |
| timeline | `GET /timeline`, `GET /timeline/kinds` |
| triggers | `GET/POST /triggers`, `GET /triggers/actions`, `POST /triggers/test`, `GET/PUT/DELETE /triggers/{id}`, `POST /triggers/{id}/enable|disable|test` |
| notifications | `GET/POST /notifications/targets`, `GET/PUT/DELETE /notifications/targets/{id}`, `POST …/{id}/test`, `GET/POST /notifications/routes`, `PUT/DELETE /notifications/routes/{id}`, `GET /notifications/deliveries` |
| scripts | `GET/POST /scripts`, `GET /scripts/interpreters`, `GET /scripts/runs`, `GET /scripts/runs/{run}`, `POST /scripts/runs/{run}/cancel`, `GET/PUT/DELETE /scripts/{id}`, `POST /scripts/{id}/run` |
| files, diff | `GET /files/categories|list|stat|download|checksum|text|trash`, `PUT /files/text` (If-Match etag), `PUT|POST /files/upload`, `POST /files/mkdir|move|rename`, `DELETE /files`, `POST /files/trash/{id}/restore`, `DELETE /files/trash`; `POST /diff` |
| transfers | `GET/POST /transfers`, `GET/DELETE /transfers/{id}`; servers: `GET/POST /transfer/services`, `GET/DELETE /transfer/services/{name}`, `POST …/{name}/start|stop` |
| storage | `GET /storage/targets|routes|health|retention`, `PUT /storage/retention`, `POST /storage/retention/run` (+ target CRUD / `PUT /storage/routes` for the Operations UI) |
| config management | `GET /configs/captured[/{id}[/content]]`, `POST /configs/capture|preview|deploy`, `GET /configs/changes[/{id}]`, `GET /configs/jobs[/{id}]` |
| plugins | `GET/POST /plugins`, `POST /plugins/inspect|install-from-git`, `GET/DELETE /plugins/{id}`, `GET /plugins/{id}/permissions`, `POST /plugins/{id}/approve|enable|disable|update|rollback` |
| secrets (`adminapi`) | `GET /secrets` (metadata only), `POST /secrets` `{name, kind, value|value_b64, passphrase?}`, `GET/PUT/DELETE /secrets/{id}` (`?force=`), `GET /secrets/vault`, `POST /secrets/vault/rotate`; `seal`/`unseal` answer 503 (sealed mode not supported by the vault yet). **No route returns plaintext; MCP principals are refused.** |
| backup, diagnostics (`adminapi`) | `GET/POST /backups`, `GET /backups/{id}/download`, `DELETE /backups/{id}`, `POST /backups/restore` (multipart or `{backup_id}`; `X-CSD-Dry-Run`); `GET/POST /diagnostics-bundles`, `GET /diagnostics-bundles/{name}/download` |
| risk, approvals (`riskapi`) | Action rules are returned with an `action:` pattern prefix plus `builtin`/`vendor`; windows carry `pre_authorized_rule_ids|actions|sources`; `POST /redaction-rules/test {text, rules?}` → `{text, redacted, changed, count}`; approvals carry top-level `comment`, `decided_at`, `rule_name` and list newest first (`?order=asc`); broker-held approvals are mirrored into this queue. `GET/POST /risk-rules`, `GET/PUT/PATCH/DELETE /risk-rules/{id}`, `POST /risk-rules/evaluate`; `GET/POST /redaction-rules`, `GET/PUT/PATCH/DELETE /redaction-rules/{id}`, `POST /redaction-rules/test`; `GET/POST /maintenance-windows`, `GET /maintenance-windows/active`, `GET/PUT/PATCH/DELETE /maintenance-windows/{id}`; `GET /approvals`, `GET /approvals/{id}`, `POST /approvals/{id}/approve|deny` (refused for MCP), `GET /approvals/stream` (SSE), `GET /approvals/pending-count?wait=&since_count=`. Every rule/window/redaction change calls the broker policy reload; failures are reported as `warning`. |
| vendors (`vendorapi`) | `GET /vendors` (`Page<vendor.ProfileInfo>`), `GET /vendors/{id}`, `GET /vendors/{id}/highlight`, `GET /highlight/{id}`, `GET /cli/search?q=&vendor=&platform=&device_id=&limit=`, `POST /cli/complete` (alias `POST /autocomplete`), `POST /devices/{id}/fingerprint`; aliases `GET /vendor-profiles[/{id}]` |
| inventory | `GET /devices/{id}/inventory`, `POST /devices/{id}/inventory/identify`, `PUT /devices/{id}/inventory/{field}`, `GET/PUT /devices/{id}/inventory/settings`, `GET /sessions/{id}/vendor` (incl. `hostname`), `GET /adapters/{id}/identified`, `GET/PUT /inventory/settings` (`auto_create_devices`, default true; events `inventory.device_created`, `inventory.device_linked`; `GET /sessions/{id}/vendor` also returns `last_seen`). Identification is perpetual: after the full fingerprint settles the session stays attached for cheap prompt tracking. A hostname seen on 2 consecutive prompts updates `inventory.hostname` (never a locked/manual one; event `inventory.hostname_changed` with `from`/`to`); a boot banner, a `login:` prompt, `device_back` or 3 prompts of another vendor's shape re-run the full fingerprint (30 s cooldown). Devices carry `name_source` (`auto` = created from the fingerprint and follows the hostname, event `inventory.device_renamed`; `user` = set by a user, default; a `PATCH /devices/{id}` that changes `name` sets `user`, `name_source` may be patched explicitly). A different serial on an auto-linked adapter unlinks (keeps) the old device and creates/links a new one; for a user-linked adapter, a locked serial or `auto_create_devices=false` it only emits the warning `inventory.device_mismatch` |
| health dashboard | `GET /health/dashboard`, `GET /health/conditions`, `GET/PUT /health/thresholds` |
| workflows, macros, schedules (`workflowapi`) | `GET/POST /workflows`, `POST /workflows/validate`, `GET /workflows/schema`, `GET/PUT/PATCH/DELETE /workflows/{id}`, `POST /workflows/{id}/validate|dry-run|run` (202 `{run_id}`; `X-CSD-Dry-Run: 1`), `GET /workflow-nodes`; `GET /runs?workflow_id=&state=`, `GET /runs/{id}`, `POST /runs/{id}/cancel`; `GET/POST /macros`, `GET/PUT/PATCH/DELETE /macros/{id}`, `POST /macros/{id}/run`, `GET /macro-runs[/{id}]`, `POST /macro-runs/{id}/cancel`; `GET/POST /schedules`, `POST /schedules/preview`, `GET/PUT/PATCH/DELETE /schedules/{id}`, `POST /schedules/{id}/enable|disable`, `GET /schedules/{id}/next?count=` |
| network, services, captures (`netapi` → agent) | explicit 1:1 proxy of the agent netsvc API: `/network/interfaces[/{name}[/static|/dhcp|/link]]`, `/network/vlans`, `/network/transactions[/{id}[/confirm|/revert]]` (alias `/network/changes/...`; pending auto-revert responses pass through unchanged), `/network/tools/ping|traceroute|dns|tcp-test` (interface required; `?stream=1` NDJSON), `GET /network/tools/neighbors`, `/network/wifi/*`, `/services[...]` (ntp, nat, dnsmasq, wifiap, service-ap, syslog), `/pcap/limits|validate-filter|rings|files|captures` (alias `/captures`). The requester's address is forwarded as `X-CSD-Mgmt-Peers` (ADR-027). Console→PCAP: `GET /pcap/converters`, `POST /pcap/conversions` `{source:{text}|{session_id,from,to}|{file_path}, converter?, format?}` → file in `pcap/`. |
| settings (`settingsapi`) | `GET /settings/listeners` → `{listeners, pending?}`; `PUT /settings/listeners {listeners, confirm_within?}` (10 s..10 min, default 60 s; a change touching the serving listener → 202 `{listeners, pending:{id, revert_at}}`); `POST /settings/listeners/confirm {id}` (must arrive on a new address, ADR-026) and `POST /settings/listeners/revert {id}`; `GET /settings/listeners/pending`. Settings listeners are bound live on top of the start-up (csd.yaml) listeners, which always stay. `POST /settings/tls/upload` (multipart `cert`, `key`; key → vault), `GET/PUT /settings/acme`, `GET/PUT /settings/general` (`{timezone, display_ms, scrollback_default ≤ 200000}`), `GET/PUT /adapters/{id}/serial-over-ip`, `GET/POST /profiles/ssh|telnet`, `GET/PUT/PATCH/DELETE /profiles/ssh|telnet/{id}` (`password_secret_id`, `private_key_secret_id`, `key_passphrase_secret_id`; legacy `*_ref` and `vault:` prefix accepted) |
| operations (`opsapi`) | `GET /backup/sections` (`Page<{name,description?}>`), `POST /backup/export {sections}` (ZIP download, never secrets), `POST /backup/import?mode=merge|replace&dry_run=1|0&sections=&skip_secrets=1` (multipart `file` → `backup.ImportReport`; archives with secrets → 403), `GET /diagnostics/sources` (`{pcaps,logs,event_categories}`), `POST /diagnostics/bundles` (`diag.Request` → `{id,size,filename,manifest}`), `GET /diagnostics/bundles/{id}/download`, `GET /system/services` (`Page<ServiceState>`), `POST /system/services/{name}/restart {confirm:true}`, `POST /system/reboot|shutdown {reason, confirm:true}` (proxied to agent `/agent/v1/system/*`; MCP refused) |
| Wi-Fi (`netapi`) | `/network/wifi/interfaces|scan|status|roaming`, `/network/wifi/profiles[/{id}[/connect|/disconnect]]`, `PUT /network/wifi/profiles/order`, `POST /network/wifi/profiles/bulk` (≤ 64), `/services/wifiap[/{id}[/activate|/deactivate|/secret]]`. Bodies take `passphrase_ref` (bare vault id; legacy `vault:` prefix stripped) or a one-time `passphrase`, which is stored in the vault (kind `wifi_psk`) and only forwarded to the agent; responses expose `has_passphrase`/`passphrase_ref`, never the value. Roaming `serve_ui:true` (opt-in) makes csd-app also listen on the fallback AP address. |
| captures convert (`netapi`) | `POST /captures/convert` (multipart `file` + `format`, `name`, or JSON `{session_id, from?, to?, format, name?}`) → `{file:{path,name,size}, stats}`; aliases `/pcap/convert`, `/pcap/captures/convert` |
| log search, replay, baud (`logsapi`) | `POST /search`, `GET /search/presets` (alias `POST /logs/search` with the web body); `GET /replay/{session_id}[/meta|/frames|/export]` (aliases `GET /sessions/{id}/replay/meta|frames?from_ms&max_bytes`); `POST /adapters/{id}/baud-detect`. `GET /sessions/{id}/log` also takes `format=asciicast` and `bookmark_from`/`bookmark_to` (aliases `from_bookmark`/`to_bookmark`); open sessions are exported by the broker, closed ones from the stored segments. |
| updates (`update` via `updatewire`) | under `/system/updates`: `GET ""`, `GET /status`, `POST /inspect`, `POST/GET /uploads`, `GET/DELETE /uploads/{id}`, `POST /uploads/{id}/apply`, `GET /jobs/{id}`, `GET /history`, `POST /rollback`, `GET /os-packages`, `POST /os-packages/upgrade`, `POST /channel/check|download`; UI aliases `POST /upload`, `POST /{id}/inspect|apply`, `DELETE /{id}`. Bundle uploads are streamed (no 1 MiB limit, no idempotency buffering). ACME (`tls: acme` listeners) uses the `/settings/acme` values at start; http-01 challenges are answered before routing. |
| files alias | `GET /files/content?path=` = `GET /files/download?path=` |

Remaining gaps against §5: no generic `/jobs` resource (long operations return their own job/run
objects), no workflow versions endpoints, connection-profile `test`/`host-key/reset`, `POST /broadcasts`, `/logs/export`, `/listeners` + `/certificates` resources (replaced by
`/settings/*`), syslog message API (proxied via `/services/syslog/*`),
`If-Match` only on workflows and file text.
