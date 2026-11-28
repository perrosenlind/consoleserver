# trigger — console & syslog triggers (§40, §41)

## Engine

`New(ctx, Config)` then `Run(ctx)`. Config dependencies (all optional): `Broker SessionBroker`
(`ListSessions`+`Attach`; `contracts.Broker` satisfies it), `Resolver SessionResolver` (session →
adapter/device/groups/vendor), `Syslog SyslogSource`, `Hosts HostResolver` (syslog host → device),
`Vendors VendorPatternProvider`, `Actions []Action` (use `StandardActions(ActionDeps{...})`),
`Store Persister`, `Clock`. With an empty store the vendor-neutral `DefaultTriggers()` are installed
(kernel panic, HA failover, link down, crash, reboot; `create_event`, 60 s cooldown).

Console path: every `SyncInterval` (and on trigger change) the engine attaches **non-interactively**
(`Source=TRIGGER`, live tail) to active sessions while at least one console trigger is enabled
(max `MaxSessions`, default 64). Frames go through `LineAssembler`: stateful ANSI/VT stripping across
frame boundaries, CR/control removal, backspace, max line 4096. A `gap`/`device_gone` event discards
the partial line (no stitching across lost data). Only RX is inspected. Lines are matched when
complete (`\n`); prompt-style partial lines are not matched.

Syslog path: `SyslogSource.Messages(ctx)` (re-subscribed with backoff) or push via
`Engine.EvalSyslog`. Text is `msg` (fallback `raw`), ANSI-stripped.

Scope (`globs`): console uses `session_ids`, `adapter_ids`; syslog uses `syslog_hosts`,
`max_syslog_severity`; `device_ids`, `groups`, `vendors` apply to both (syslog needs `HostResolver`).

Limits per scope key (session or syslog host): `debounce` (match within d of previous *match* is
suppressed), `cooldown` (min time between firings), `rate_max` per `rate_per`. Fires go to a bounded
action queue (`ActionQueue` 64, `ActionWorkers` 2, `ActionTimeout` 30 s); a full queue drops the fire
(`DroppedFires()`); line processing never blocks.

Bounds: 256 triggers, pattern ≤ 1024 B, RE2 program ≤ 20000 insts, ≤ 8 actions, window ≤ 32 lines,
scope lists ≤ 64, 1024 limiter keys per trigger (LRU).

## Trigger JSON

```json
{"id":"trg_…","name":"FGT HA","enabled":true,"sources":["console","syslog"],
 "condition":{"type":"regex","pattern":"became (primary|master)","case_insensitive":true,
              "window_lines":0,"vendor_category":"ha_failover"},
 "scope":{"groups":["lab"],"vendors":["fortinet"],"syslog_hosts":["192.0.2.*"],"max_syslog_severity":4},
 "limits":{"debounce":"2s","cooldown":"1m","rate_max":10,"rate_per":"1h"},
 "severity":"warning",
 "actions":[{"type":"create_event"},{"type":"ntfy","params":{"target":"ntg_…"}}]}
```
`window_lines>1` matches the last N lines joined by `\n` (use `(?s)`); a match must touch the newest
line so it fires once. `vendor_category` also evaluates vendor patterns of that category for the
session's vendor. Responses add `builtin`, `created_at`, `updated_at`, and `stats`
`{matches,fired,suppressed,action_errors,last_fired}`.

## Actions (params)

Actions run in order with a shared `Fire`; `create_event` publishes `trigger.fired` and sets its ID
for later actions. `${var}` placeholders (`session_id`, `device_id`, `match`, `line`, `group1`…)
expand in string params.

| type | params | dependency |
|---|---|---|
| `create_event` | `message?`, `severity?` | `events.Publisher` |
| `create_bookmark` | `comment?` | `Bookmarker` |
| `webhook` / `ntfy` | `target` (notify target id) | `Notifier` (notify.Service) |
| `start_logging` | `duration` (default 5m, ≤24h); only disables logging it enabled; refires extend | `LoggingControl` |
| `start_pcap` | `interface`, `filter?`, `pre` (60s), `post` (5m), `max_bytes?` | `PcapStarter` |
| `run_macro` | `macro_id`, `session_id?`, `vars?` | `MacroRunner` |
| `run_workflow` | `workflow_id`, `inputs?` (fire context passed as `Trigger`) | `WorkflowRunner` |
| `capture_incident` | `pre` (60s), `post` (5m), `format` text\|raw\|csl, `export` (`false` or `"false"` disables) | Logging + Bookmarker + `LogExporter` + Publisher |

`capture_incident` keeps no console data in RAM: it enables logging until match+post, bookmarks the
match, publishes `trigger.incident` (`data.from/to/log_ref/pre_logged`), and after the post window
calls `LogExporter.ExportLog` → `trigger.incident.exported` (or `.export_failed`). The pre window has
content only if the session was already logging (`pre_logged`).

## REST (`engine.Register(mux)`)

| Method | Path | |
|---|---|---|
| GET | `/api/v1/triggers` | `Page<TriggerView>` |
| POST | `/api/v1/triggers` | create → 201 |
| GET/PUT/DELETE | `/api/v1/triggers/{id}` | |
| POST | `/api/v1/triggers/{id}/enable` \| `/disable` | |
| POST | `/api/v1/triggers/{id}/test` | `{"text":"…"}` → `{"matches":[{matched,line,match,groups}]}` (dry run, no actions) |
| POST | `/api/v1/triggers/test` | `{"text","trigger":{…}}` test an unsaved definition |
| GET | `/api/v1/triggers/actions` | available action types, `dropped_fires` |
