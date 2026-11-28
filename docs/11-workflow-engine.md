# 11 — Workflow Engine, Macros, Scripts, Schedules and Triggers

Status: design (v1). Requirements covered: §14, §36, §37, §38, §39, §40, §41, §42, §43, §44, §45, §61,
§62, §63, §64, §65, §66, §79, §80, §88 (9), §92.
Builds on [`01-architecture.md`](01-architecture.md) §11 (concurrency 4/2/4), [`10-session-broker.md`](10-session-broker.md),
and the proposed decisions [ADR-012](decisions/ADR-012-script-execution-host.md) (script runner),
[ADR-014](decisions/ADR-014-console-pretrigger-source.md) (pre-trigger), [ADR-017](decisions/ADR-017-pki-clock-and-expiry.md)
(clock gating of schedules), [ADR-018](decisions/ADR-018-tx-modes-automation-broadcast.md) (TX modes bind automation),
[ADR-019](decisions/ADR-019-interactive-input-risk-redaction.md) (line-oriented risk checks).

The engine lives in `csd-app` (`internal/app/workflow`, with `macro`, `script` and `schedule` beside it) and
is a client of the broker (`contracts.Broker`), the agent (via app services: network tools, PCAP, exec), the
file, config-management and notification services. **Every side effect goes through the same service
interfaces as REST and MCP**, so the risk pipeline, TX modes and audit apply identically (§43).

---

## 1. Concepts

| Term | Meaning |
|---|---|
| Workflow | Named, versioned definition: inputs + a DAG of steps (§37). Table `workflows`, versions in `workflow_versions` (immutable) |
| Run | One execution of a specific workflow version with concrete inputs. Table `workflow_runs`, one row per run, with `job_id` linking to `jobs` |
| Step run | Execution record of one step (or one iteration of it). Table `run_steps` |
| Macro | Lightweight linear send/expect sequence (§36). Stored in `macros`; executed by the same engine as an implicit single-path workflow (§12) |
| Script | Library shell/Python script (§39) with declared parameters, executed by the agent runner (ADR-012). Tables `scripts`, `script_runs` |
| Schedule | Time-based starter for a workflow, macro or script (§38). Table `schedules` |
| Trigger | Output/syslog matcher with actions (§40). Table `triggers` |

---

## 2. Definition format

Definitions are YAML or JSON (identical data model; YAML is canonical in the UI export). The graphical editor
(§37 drag-and-drop) edits the same document; node positions live in `ui.positions`, which the engine ignores.

### 2.1 Top-level schema

| Field | Type | Required | Notes |
|---|---|---|---|
| `schema` | string | yes | `csd.workflow/v1` |
| `name` | string | yes | Unique per install |
| `description` | string | no | |
| `vendor` | string | no | Vendor association (e.g. `fortinet`); used for filtering and default prompt regexes |
| `groups` | [string] | no | Device-group association (§14) |
| `inputs` | map name → InputSpec | no | §3 |
| `vars` | map name → expression | no | Evaluated once at start, after inputs |
| `defaults` | StepDefaults | no | `timeout`, `retry`, `on_error`, `session` defaults for all steps |
| `limits` | object | no | `max_duration` (default 1h, max 24h), `max_steps_executed` (default 1000) |
| `concurrency` | object | no | `key` (expression, e.g. `inputs.device.id`), `policy: queue\|reject\|cancel_previous` (default `queue`) |
| `steps` | [Step] | yes | Ordered list. Order defines default sequencing (§2.3) |
| `outputs` | map name → expression | no | Run result, visible in REST/MCP |
| `ui` | object | no | Editor-only |

### 2.2 Step schema

| Field | Type | Notes |
|---|---|---|
| `id` | string `[a-z][a-z0-9_]{0,63}` | Unique within the workflow; referenced as `steps.<id>` |
| `type` | step type identifier (§5) | |
| `name` | string | Display |
| `needs` | [step id] | Explicit dependencies. If absent, the step depends on the previous step in list order (sequential default) |
| `if` | expression → bool | Skip (`skipped`) when false. A skipped step satisfies `needs` |
| `with` | map | Step-type parameters. String values are templates (§4.6) |
| `timeout` | duration | Per attempt. Default from `defaults.timeout` or 5m |
| `retry` | `{max: int ≤ 10, backoff: duration, factor: number ≤ 4, max_backoff: duration, on: [error codes]}` | Default `max: 0` |
| `on_error` | `fail` \| `continue` \| `goto:<step id>` | Failure path (§7.4). Default `fail` |
| `outputs` | map name → expression | Evaluated after success with `result` bound to the step's raw result |
| `for_each` | expression → list (≤ 256 items) | Fan-out: one iteration per item, bound to `item`/`index`. Runs sequentially unless `parallel: true` |
| `parallel` | bool | With `for_each`: iterations run concurrently, bounded by `max_parallel` (default 4) |
| `session` | string expression | Default session id for send/expect style steps |
| `acquire_tx` | `exclusive` \| omitted | Shorthand for wrapping the step in `acquire_tx` (ADR-018) |
| `on_tx_denied` | `fail` \| `wait:<duration>` | Default `fail` |
| `idempotent` | bool | Declares the step safe to re-execute on resume (§7.2). Default depends on type (§5) |

### 2.3 Graph rules

- The steps and their `needs` edges form a **DAG**. Cycles are rejected at save time (`invalid_argument`,
  `details.cycle`). Loops are expressed only by `for_each` (bounded) and `retry`; there is no back-edge.
  `goto` failure targets must be steps that are **not ancestors** of the failing step, so `goto` cannot
  create a cycle.
- `parallel` steps start their `branches` concurrently. A `join` step waits on the listed branches (§5).
  Equivalently, any two steps whose `needs` are satisfied run concurrently, up to the per-run parallelism
  limit (default 4).
- Validation at save time:
  - every referenced step id exists;
  - every expression parses and type-checks against the known input/step-output types (§4.4);
  - every `type` is known (including `plugin:` steps whose plugin is installed and enabled).

### 2.4 Full example

```yaml
schema: csd.workflow/v1
name: fortigate-recover-and-verify
description: Reboot a FortiGate over console, wait for login, read the mgmt IP, ping it, then SSH in.
vendor: fortinet
inputs:
  device:      { type: device, required: true }
  admin_pass:  { type: secret, required: true }
  mgmt_iface:  { type: interface, default: eth0 }
  boot_timeout:{ type: timeout, default: 6m }
  verify_ping: { type: boolean, default: true }
defaults:
  timeout: 2m
  on_error: fail
concurrency: { key: "inputs.device.id", policy: reject }
steps:
  - id: console
    type: open_session
    with: { kind: serial, device: "{{ inputs.device.id }}" }
    outputs: { sid: "result.session_id" }

  - id: lock
    type: acquire_tx
    with: { session: "{{ steps.console.sid }}", mode: exclusive }

  - id: reboot
    type: send_expect
    with:
      session: "{{ steps.console.sid }}"
      send: "execute reboot"
      expect: '\(y/n\)'
    # matches a vendor risk rule "reboot" -> may become waiting(approval)

  - id: confirm
    type: send_expect
    with:
      session: "{{ steps.console.sid }}"
      send: "y"
      expect: 'login:'
    timeout: "{{ inputs.boot_timeout }}"
    retry: { max: 0 }
    on_error: goto:notify_fail

  - id: login
    type: macro
    with:
      macro: fortinet-login
      session: "{{ steps.console.sid }}"
      args: { user: admin, password: "{{ inputs.admin_pass }}" }

  - id: read_ip
    type: send_expect
    with:
      session: "{{ steps.console.sid }}"
      send: "show system interface mgmt | grep ip"
      expect: 'set ip (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)'
    outputs:
      mgmt_ip: "result.groups[1]"

  - id: ping
    type: network_tool
    if: "inputs.verify_ping"
    with: { tool: ping, target: "{{ steps.read_ip.mgmt_ip }}", interface: "{{ inputs.mgmt_iface }}", count: 4 }
    retry: { max: 3, backoff: 10s, factor: 2 }
    outputs: { ok: "result.received > 0" }

  - id: ssh
    type: open_session
    needs: [ping]
    if: "steps.ping.status == 'skipped' || steps.ping.ok"
    with:
      kind: ssh
      host: "{{ steps.read_ip.mgmt_ip }}"
      username: admin
      password: "{{ inputs.admin_pass }}"
      bind_interface: "{{ inputs.mgmt_iface }}"

  - id: notify_ok
    type: notify
    needs: [ssh]
    with: { target: lab-ntfy, message: "{{ inputs.device.name }} recovered at {{ steps.read_ip.mgmt_ip }}" }

  - id: notify_fail
    type: notify
    needs: []            # only reachable through goto
    if: "false"          # never on the normal path; goto bypasses `if` (§7.4)
    with: { target: lab-ntfy, message: "{{ inputs.device.name }} did not return to login prompt", priority: high }
outputs:
  mgmt_ip: "steps.read_ip.mgmt_ip"
```

---

## 3. Typed inputs (§37)

| Type | JSON value | Validation | Expression type | UI control |
|---|---|---|---|---|
| `text` | string | `min_len`, `max_len` (≤ 64 KiB), `pattern` (regex) | string | text field |
| `integer` | number (int64) | `min`, `max` | int | number |
| `boolean` | bool | — | bool | toggle |
| `ip` | string | IPv4/IPv6 literal (`netip.ParseAddr`); `family: 4\|6` | ip | text with check |
| `subnet` | string | CIDR (`netip.ParsePrefix`), host bits must be zero unless `allow_host: true` | subnet | text |
| `interface` | string | must exist in `net_interfaces` or `net_vlans` at run start | string | dropdown |
| `file` | string (file manager path) | must exist under `/var/lib/csd/files`; `category` filter (firmware, configs …) | file (object `{path, size, sha256}`) | file picker |
| `device` | string (device id) | must exist | device (object `{id, name, vendor, platform, hostname, model, serial, adapter_id}`) | device picker |
| `device_group` | string (group id) | must exist; expands to members at run start (snapshot) | list of device | group picker |
| `timeout` | duration string | Go duration, `min`, `max` (≤ 24h) | duration | duration field |
| `secret` | string: secret reference (`secret:<id>`) or a literal (stored into the vault as an ephemeral secret, deleted at run end) | must resolve | secret (opaque) | secret picker / password field |

Common fields: `required` (default false), `default`, `description`, `label`, `enum` (text/integer only).

**Secret values are opaque.** They are never stored in `workflow_runs.inputs_json`: only the reference is
persisted. They may be passed to step parameters that declare a secret slot (`password`, `env`,
`credentials`, `send` with `secret: true`). Converting a secret to string (`string()`, template
interpolation into a non-secret slot, comparison) is a type error. On `send` steps the resolved secret value
is marked for redaction (§21) before entering the broker log copy.

---

## 4. Expression language (CEL-like subset, "csx")

### 4.1 Design goals

- Pure: no side effects, no I/O, no time-dependent functions except `now()`, which is frozen per evaluation.
- Total: every evaluation terminates (no loops, no recursion, no user functions), and limits are enforced.
- Typed: checked at save time where types are known, and checked again at runtime.
- Small: implemented in Go in about 1500 lines; no reflection over arbitrary Go values.

### 4.2 Grammar (EBNF)

```ebnf
expr        = ternary ;
ternary     = or_expr [ "?" expr ":" expr ] ;
or_expr     = and_expr { "||" and_expr } ;
and_expr    = eq_expr { "&&" eq_expr } ;
eq_expr     = rel_expr { ( "==" | "!=" ) rel_expr } ;
rel_expr    = add_expr { ( "<" | "<=" | ">" | ">=" | "in" | "=~" | "!~" ) add_expr } ;
add_expr    = mul_expr { ( "+" | "-" ) mul_expr } ;
mul_expr    = unary { ( "*" | "/" | "%" ) unary } ;
unary       = [ "!" | "-" ] postfix ;
postfix     = primary { "." ident | "[" expr "]" | "(" [ args ] ")" } ;
args        = expr { "," expr } ;
primary     = literal | ident | "(" expr ")" | list | map ;
list        = "[" [ expr { "," expr } ] "]" ;
map         = "{" [ string ":" expr { "," string ":" expr } ] "}" ;
literal     = int | float | string | duration | "true" | "false" | "null" ;
int         = digit { digit } ;
float       = digit { digit } "." digit { digit } ;
duration    = int ( "ms" | "s" | "m" | "h" ) { int ( "ms" | "s" | "m" | "h" ) } ;  (* e.g. 1m30s *)
string      = "'" { char | escape } "'" | '"' { char | escape } '"' ;
escape      = "\\" ( "n" | "t" | "r" | "\\" | "'" | '"' | "u" hex hex hex hex ) ;
ident       = letter { letter | digit | "_" } ;
```

Function calls are allowed only on built-in identifiers (§4.5) and as methods on values
(`x.contains('a')`). Calling a variable is a type error.

### 4.3 Name scope

| Root | Contents |
|---|---|
| `inputs` | Validated typed inputs |
| `vars` | Workflow `vars` |
| `steps.<id>` | `status` (step state), `outputs...` flattened (`steps.read_ip.mgmt_ip`), `result` (raw result), `error` (`{code, message}` when failed), `attempts` |
| `item`, `index` | Inside `for_each` |
| `result` | Inside a step's `outputs` and `if`-after (only in `outputs`) |
| `run` | `{id, workflow, version, started_at, trigger: {kind, event...}, source}` |
| `trigger` | For trigger-started runs: `{match, groups, line, session_id, device_id, ts}` |

Referencing a step that is not an ancestor (through `needs`) is a save-time error. This guarantees the value
exists when read, unless the step was skipped, in which case its outputs are `null`.

### 4.4 Types and operators

Types: `null`, `bool`, `int` (int64, overflow is an error), `float` (float64), `string` (UTF-8), `duration`,
`timestamp`, `ip`, `subnet`, `list`, `map`, `secret` (opaque), plus object types for `device` and `file`,
which behave as maps.

| Operator | Operand types | Result |
|---|---|---|
| `+` | int+int, float+float, string+string, list+list, duration+duration, timestamp+duration | same / timestamp |
| `-` `*` `/` `%` | numeric (no implicit int↔float; use `float()`), duration±duration, duration*int | numeric/duration |
| `==` `!=` | any same type; `null` compares with anything | bool |
| `<` `<=` `>` `>=` | int, float, string (bytewise), duration, timestamp | bool |
| `in` | elem in list, key in map, substring in string, ip in subnet | bool |
| `=~` `!~` | string =~ string(regex, RE2) | bool |
| `&&` `\|\|` `!` | bool only (no truthiness), short-circuit | bool |
| `?:` | bool ? T : T | T |
| `a.b`, `a['b']` | map/object field; a missing key is an **error** unless `has(a.b)` or `a.?b` | |
| `a[i]` | list index (int, negative from end); out of range → error | |

Division by zero, int overflow, a type mismatch or a missing key make the expression **fail**. The step then
fails with `invalid_argument` and `details.expr`. A failed `if` expression is a step failure, not `false`.

### 4.5 Built-in functions

| Function | Signature | Notes |
|---|---|---|
| `len(x)` | string\|list\|map → int | runes for strings |
| `has(path)` | macro → bool | true if field exists and is not null |
| `string(x)`, `int(x)`, `float(x)`, `bool(x)` | conversions | `int('12')`; errors on bad input; `string(secret)` forbidden |
| `duration(s)`, `timestamp(s)` | string → duration/timestamp | RFC3339 for timestamp |
| `ip(s)`, `subnet(s)` | string → ip/subnet | |
| `lower`, `upper`, `trim`, `split(s, sep)`, `join(list, sep)`, `replace(s, old, new)` | strings | |
| `s.contains(x)`, `s.startsWith(x)`, `s.endsWith(x)` | strings | |
| `match(s, re)` | → list of groups or null | RE2, first match; `groups[0]` = whole match |
| `match_all(s, re)` | → list of lists | ≤ 1000 matches |
| `lines(s)` | → list of string | strips CR |
| `strip_ansi(s)` | → string | removes CSI/OSC sequences |
| `default(x, d)` | any | `x` if not null, else `d` |
| `min`, `max`, `sum`, `any(list)`, `all(list)` | list | |
| `filter(list, 'expr')`, `map(list, 'expr')` | the second argument is a sub-expression with `item` bound | Bounded by the list length; nesting depth ≤ 2 |
| `json(s)` | string → value | ≤ 64 KiB input |
| `to_json(x)` | value → string | secrets render as `"[secret]"` |
| `cidr_host(subnet, n)` | subnet, int → ip | n-th host |
| `now()` | → timestamp | frozen at evaluation start |
| `format(fmt, args...)` | printf subset `%s %d %f %v` | |

### 4.6 Templates

String parameters in `with` may contain `{{ expr }}` interpolations. A value consisting of exactly one
`{{ expr }}` keeps the expression's type (so `timeout: "{{ inputs.boot_timeout }}"` yields a duration). Mixed
strings call `string()` on each expression. `{{` is escaped as `{{'{{'}}`.

### 4.7 Limits

| Limit | Value |
|---|---|
| Expression source length | 4 KiB |
| AST nodes | 512 |
| Evaluation steps (node visits, counted, including `filter`/`map` iterations) | 100 000 |
| Intermediate string / list size | 1 MiB / 10 000 elements |
| Regex: RE2 only (linear time), pattern length | 1 KiB, compiled-regex cache 256 entries |
| Wall time per evaluation | 50 ms (guard; normally µs) |

---

## 5. Step types

Identifiers are fixed; `plugin:<plugin-id>/<step-name>` adds plugin steps (doc 08, extension point
`workflow_step`).

| Type | `with` parameters | Result | Default idempotent | Side effects for dry-run |
|---|---|---|---|---|
| `open_session` | `kind`, `device` \| `adapter` \| `profile` \| (`host`, `port`, `username`, `password`, `key`, `bind_interface`), `title` | `{session_id, kind}` | yes (serial returns existing session) | terminal |
| `close_session` | `session` | `{}` | yes | terminal |
| `send` | `session`, `text` \| `data_b64`, `append_newline` (default true), `secret` (bool), `delay_between_lines` | `{bytes, lines}` | **no** | command |
| `expect` | `session`, `pattern` (regex) \| `literal`, `timeout`, `from` (`now` \| `step:<id>`), `strip_ansi` (default true), `fail_on` (regex list) | `{match, groups, before, seq}` | yes | read |
| `send_expect` | send + expect fields (`send`, `expect`) | send ∪ expect result | **no** | command |
| `macro` | `macro` (name/id), `session`, `args` | macro outputs | as macro | commands of macro |
| `script` | `script` (name/id), `args`, `env` (secret refs allowed), `stdin`, `network` (bool) | `{exit_code, stdout, stderr, truncated, duration, files}` | per script flag `idempotent` | script, files |
| `network_tool` | `tool` (`ping`,`traceroute`,`dns`,`neighbors`,`tcp-test`), `target`, `interface`, tool options | tool-specific (e.g. `{sent, received, rtt_avg_ms}`) | yes | interface |
| `file_transfer` | `direction` (`get`\|`put`), `protocol` (`tftp`,`ftp`,`sftp`,`scp`), `host`, `port`, `remote_path`, `local_path`, `credentials`, `interface` | `{bytes, sha256, path}` | `get` yes / `put` no | files, interface |
| `config_capture` | `device`, `session` (optional), `procedure` (vendor default) | `{snapshot_id, path, sha256, lines}` | yes | commands (read-only), files |
| `config_deploy` | `device`, `snapshot_id` \| `file`, `path` (`serial`\|`ssh`), `verify` (list), `rollback` (`auto`\|`never`) | `{deployment_id, backup_snapshot_id, verified, rolled_back}` | **no** | commands, destructive |
| `wait` | `duration` \| `until` (timestamp) \| `event` (`{category, type, match}` with `timeout`) | `{waited, event}` | yes | — |
| `condition` | `branches: [{if: expr, then: [step ids]}]`, `else: [step ids]` | `{taken}` | yes | — |
| `parallel` | `branches: {name: [step ids]}`, `max_parallel` | `{}` | yes | — |
| `join` | `wait_for: [step ids]`, `mode` (`all`\|`any`\|`n:<k>`), `fail_if_any_failed` (default true) | `{completed, failed}` | yes | — |
| `notify` | `target` (notification target name), `message`, `title`, `priority`, `attach` | `{delivered}` | **no** (at most once, §7.2) | notification |
| `approval` | `message`, `context`, `timeout` (default 1h), `on_timeout` (`fail`\|`continue`) | `{approved, decided_at}` | yes | — |
| `set` | `values: {name: expr}` | the values (accessible as `steps.<id>.<name>`) | yes | — |
| `acquire_tx` | `session`, `mode: exclusive`, `scope` (`run`\|`steps:[ids]`) | `{previous_mode, previous_owner}` | yes | terminal mode change |

Notes:
- **`condition`.** Steps listed in a branch that is not taken become `skipped`, and so do steps that depend
  only on skipped steps, unless they set `if` to handle the skip explicitly (`steps.x.status == 'skipped'`).
- **`expect` semantics.**
  - The engine attaches to the session (non-interactive attachment, source `WORKFLOW`) and matches over a
    sliding window of **RX only** (default 64 KiB), which starts at the `from` point. The default `from` is
    "the TX echo seq of the immediately preceding send in this run on this session", so the match cannot
    hit output that predates the command.
  - A `gap` inside the window is surfaced as `details.gap=true`. Matching continues, and the gap is not
    treated as a failure.
  - `fail_on` patterns end the step as failed early (for example `Unknown action`).
- **`send` safety.** Input goes through `contracts.Broker.Send` with `Principal{source: WORKFLOW, client_id:
  run:<run-id>}` as whole lines, so the risk check is authoritative (ADR-019). Outcomes:
  - `approval_required` puts the step into `waiting (approval)`, and the run resumes on the approval
    decision;
  - `risk_blocked` fails the step with that code;
  - `tx_denied` follows `on_tx_denied`.
- **`config_deploy`** implements §63–§66 as an internal sub-procedure. Its phases are recorded as sub-steps
  in `run_steps`:
  1. mandatory pre-change backup (`config_capture`; failure aborts unless the vendor profile declares
     capture impossible *and* the user set `allow_no_backup: true`, surfaced in the preview);
  2. preview / diff;
  3. apply;
  4. verify;
  5. rollback via the most reliable path (serial preferred) on verification failure.

---

## 6. Run state machine

```mermaid
stateDiagram-v2
  [*] --> pending : start (manual, trigger, schedule, REST, MCP)
  pending --> running : concurrency slot acquired
  pending --> canceled : cancel / concurrency policy reject
  running --> waiting : approval / wait / input / tx
  waiting --> running : decision / timer / event / tx free
  running --> succeeded : all reachable steps done, no unhandled failure
  running --> failed : unhandled step failure / limits exceeded
  running --> canceled : cancel
  waiting --> canceled : cancel
  waiting --> failed : wait timeout with on_timeout fail
  running --> interrupted : process stopped (crash, restart)
  waiting --> interrupted : process stopped
  interrupted --> running : resume on startup
  interrupted --> failed : resume not possible
  succeeded --> [*]
  failed --> [*]
  canceled --> [*]
```

Step states: `pending`, `running`, `waiting`, `succeeded`, `failed`, `skipped`, `canceled`.
`waiting` carries `waiting_reason ∈ {approval, input, wait, tx}`. Job state mapping (doc 06):
- `pending` → `queued`;
- `running` and `waiting(wait|tx|input)` → `running`;
- `waiting(approval)` → `waiting_approval`;
- `interrupted` → `running` (resume pending).

---

## 7. Execution model

### 7.1 Persistence

Every state transition of a run or step is a **single DB transaction** (`workflow_runs` + `run_steps`
update, append to `events` category `workflow`). Persisted per step:
- `state`, `attempt`, `started_at`, `finished_at`;
- `inputs_json`: the step's resolved `with`, with secrets as references;
- `result_json` (≤ 256 KiB; larger results are stored as a file under `files/exports/runs/<run-id>/` with a
  pointer);
- `outputs_json`, `error_json`;
- `cursor_json`: resume data, for example `{session_id, after_seq}` for expect, `{approval_id}`,
  `{wake_at}`, `{exec_run_id}`.

The run row stores `workflow_version_id`, `inputs_json`, `vars_json`, `state`, `waiting_reason`,
`concurrency_key`, `source`, `principal`, `parent_run_id` (for macros invoked as steps), and
`deadline_at`.

The scheduler loop keeps **no authoritative state in memory**: on start it reconstructs ready sets from
the DB.

### 7.2 Resume after restart (§79, §80)

On `csd-app` start, every run in `running` or `waiting` is marked `interrupted`, then evaluated step by step:

| Step state at crash | Resume action |
|---|---|
| `pending` | normal scheduling |
| `waiting(approval)` | re-register the approval watch (the approval lives in DB) |
| `waiting(wait)` | re-arm the timer with the remaining time (`wake_at`), or the event subscription |
| `running`, type idempotent (`expect`, `network_tool`, `wait`, `file_transfer get`, `config_capture` …) | re-execute the attempt. `expect` re-attaches with `from_seq = cursor.after_seq`, so output that arrived during the downtime is still matched if it is in the broker ring; a gap is surfaced |
| `running`, `script` | query the agent `GET /agent/v1/exec/runs/{exec_run_id}`. If finished, collect the result; if still running, re-attach; if unknown, the step fails `unavailable` and `on_error` applies |
| `running`, non-idempotent (`send`, `send_expect`, `notify`, `config_deploy`, `file_transfer put`) | **not re-executed automatically.** The step is marked `failed` with `code=unavailable, details.reason=interrupted`. `on_error` decides (a `retry` with `on: [unavailable]` re-sends, which is the author's explicit choice). `config_deploy` resumes at its last persisted phase: if apply had started, it goes straight to verify, then rollback on failure |

Delivery semantics:
- Idempotent steps are at-least-once.
- Non-idempotent steps are at-most-once, unless the author opts into retry on `unavailable`.
- `notify` carries an idempotency key `run_id:step_id:attempt` for targets that support it (ntfy
  `X-Message-Id` is not deduplicated by ntfy; the duplicate risk is documented).

A run that was `interrupted` for longer than its `limits.max_duration` fails with `details.reason=deadline`.
`acquire_tx` scopes are re-established on resume. If another client became exclusive owner in the meantime,
`on_tx_denied` applies.

### 7.3 Timeouts and retries

- `timeout` applies per attempt. The run-level `limits.max_duration` is enforced by a deadline context.
- Retry backoff: `delay_n = min(max_backoff, backoff × factor^(n−1))` with ±10 % jitter. The retried error
  codes default to `unavailable, resource_limit, internal, timeout`.
- `risk_blocked`, `invalid_argument`, `tx_denied` (unless `on_tx_denied: wait`) and `forbidden` are **never
  retried by default**, because retrying a blocked destructive command is not meaningful.
- A step timeout cancels the step context. For `send_expect` the bytes already sent stay sent; the step
  fails `timeout`.

### 7.4 Failure paths

| `on_error` | Effect |
|---|---|
| `fail` (default) | Step `failed`; run proceeds to finish already-running parallel siblings (with cancel signal), then `failed`. `outputs` evaluated best-effort |
| `continue` | Step `failed` but dependants are scheduled; they can inspect `steps.<id>.status` / `.error` |
| `goto:<step>` | Step `failed`; all not-yet-started steps not reachable from `<step>` become `skipped`; `<step>` is scheduled immediately, **ignoring its own `needs` and `if`**. Run ends `failed` with the original error preserved, unless the goto path completes successfully **and** the workflow's `outputs.recovered` evaluates to `true`, in which case it ends `succeeded` with `details.recovered_from` |

### 7.5 Cancellation

`POST /api/v1/runs/{id}/cancel` (or the job cancel):
1. Sets `cancel_requested` in DB.
2. Cancels all step contexts. Running sends finish their current upstream write (writes are atomic per
   request) and are not continued.
3. Pending approvals are withdrawn (`approval.expired` reason `canceled`).
4. Agent exec runs get SIGTERM, then SIGKILL after 5 s.
5. `acquire_tx` scopes are restored.
6. Steps end as `canceled`, and the run becomes `canceled`.

A `config_deploy` that is cancelled during apply **still runs verify and, if needed, rollback**, because a
half-applied config is worse than finishing safely. The UI warns before cancel when a deploy is in its apply
phase.

### 7.6 Concurrency and admission control (Pi 3)

| Resource | Default (Pi 3 profile) | Semaphore | Over limit |
|---|---|---|---|
| Concurrently `running` workflow runs | 4 (01 §11) | global | run stays `pending` (queue ≤ 64; beyond → `resource_limit` 429) |
| Concurrent scripts (agent exec) | 2 (01 §11) | global, enforced in app and agent | step waits (`waiting(wait)`, reason `slot`) up to its timeout |
| Plugin step instances | 4 (01 §11) | shared with plugin manager | step waits |
| Parallel branches per run | 4 | per run | queued |
| `for_each` iterations | ≤ 256 items, `max_parallel` ≤ 4 | per step | validation error / queued |
| `expect` windows | 64 KiB each; ≤ 32 concurrent expects | global | `resource_limit` |
| Runs retained | completed runs pruned after 90 days or 10 000 runs (retention policy, doc 12) | — | — |

Waiting runs (approval, long `wait`) **do not hold a running slot**. A run in `waiting` releases its slot, and
re-acquires one on wake-up. This prevents four approval-blocked runs from starving the engine. The
`concurrency.key` policy is applied before slot acquisition.

---

## 8. Starting runs

| Start source | `run.source` | Principal source |
|---|---|---|
| Web UI manual | manual | WEB |
| REST `POST /api/v1/workflows/{id}/runs` | rest | REST |
| MCP `run_workflow` | mcp | MCP |
| Schedule | schedule | WORKFLOW (principal name `schedule:<id>`) |
| Trigger | trigger | TRIGGER |
| Workflow step invoking a macro | (parent run) | WORKFLOW |

All starts:
1. validate inputs;
2. freeze the workflow version;
3. expand `device_group` inputs into a snapshot;
4. create the run in a single transaction.

Starting with `Idempotency-Key` (REST) returns the existing run.

---

## 9. Dry run / impact preview (§37, §65)

`POST /api/v1/workflows/{id}/preview` with inputs returns an **impact report** without side effects. The same
algorithm drives `POST /api/v1/macros/{id}/preview` and the config-deploy preview (§65).

The algorithm:
1. **Validate** inputs and compile the workflow (as on save).
2. **Symbolic walk.** Traverse the DAG in topological order, keeping a symbolic environment:
   - known values: inputs, `vars`, constants;
   - **unknown** markers: step outputs, which only exist at runtime.

   Expressions over unknowns evaluate to `unknown`. An `if` or `condition` that evaluates to `unknown` marks
   both branches as *possible* (`may_run`). `for_each` over a known list expands; over `unknown` it is
   reported once with multiplicity `n?`.
3. For each reachable step, ask the step type's **`Preview(params)`** method (each type and each plugin step
   implements it; plugin steps declare their effects in the manifest, doc 08). It returns a list of
   **effects**:

   | Effect kind | Fields |
   |---|---|
   | `terminal` | session / device / adapter, open/close/mode change |
   | `command` | target device, rendered command text (secrets as `[secret]`), source, **risk evaluation** result (via broker `check_only`, doc 10 §10) incl. rule id and whether an approval or block would occur now |
   | `interface` | interface name, tool, addresses touched |
   | `file` | path, read/write/delete, size estimate |
   | `service` | DHCP/DNS/AP/NAT/transfer service start/stop/change |
   | `notification` | target, message |
   | `destructive` | flag set when a command matches a risk rule with action `block`/`approval`, a vendor `destructive` pattern, a `config_deploy` apply, or a file delete/overwrite |
   | `script` | script name, interpreter, network on/off, env secrets referenced (names only) |

4. **TX feasibility.** For every targeted session, report the current TX mode and owner, and whether this
   run would be `tx_denied` at that moment (ADR-018).
5. **Resource feasibility.** Report whether running slots and script slots are currently available
   (informational).
6. **Output.** `{steps: [{id, type, may_run, certainty: definite|conditional|unknown, effects[]}],
   summary: {devices[], terminals[], interfaces[], files[], services[], commands_count, destructive: bool,
   approvals_expected: n, blocked: n}}`. The Web UI renders it before "Run". MCP `run_workflow` with
   `dry_run: true` returns it.

The preview is an over-approximation for branches and an under-approximation for runtime-derived values.
Commands whose text depends on unknown outputs are shown as templates (`show route {{steps.read_ip.mgmt_ip}}`)
with `certainty: unknown`. **The runtime risk pipeline is still authoritative.** The preview never replaces
it.

---

## 10. Schedules (§38, ADR-017)

```yaml
id: 01JD3K6Q8Z5V7N2M4P6R8T0W2Y
target: { kind: workflow, id: fortigate-nightly-backup, inputs: { device_group: lab-rack-1 } }
spec: { kind: cron, expr: "30 2 * * 1-5", timezone: Europe/Stockholm }
enabled: true
catch_up: skip            # skip | run_once
allow_unsynced: false
jitter: 0s
```

| `spec.kind` | Fields | Semantics |
|---|---|---|
| `once` | `at` (RFC3339) | Fires once; afterwards `enabled=false` automatically (kept, not deleted) |
| `interval` | `every` (duration ≥ 1m), `start_at` optional | Fires at `start_at + k·every`. If a run is still active, the overlap policy applies (the workflow's `concurrency` policy, default `queue`; schedules default to `reject`, i.e. skip, with an event) |
| `cron` | `expr`, `timezone` (IANA, default the configured display timezone) | See grammar below |

**Cron grammar.** Five fields, `minute hour day-of-month month day-of-week`.

```ebnf
cron     = field " " field " " field " " field " " field | macro ;
field    = "*" [ "/" step ] | list ;
list     = range { "," range } ;
range    = value [ "-" value ] [ "/" step ] ;
value    = int | name ;            (* names: JAN..DEC for month, SUN..SAT for dow *)
step     = int ;
macro    = "@yearly" | "@monthly" | "@weekly" | "@daily" | "@hourly" ;
```

Ranges: minute 0–59, hour 0–23, dom 1–31, month 1–12, dow 0–7 (0 and 7 = Sunday).

- Day matching: when both dom and dow are restricted (neither is `*`), a day matches if **either** matches
  (Vixie semantics).
- Seconds and `@reboot` are not supported. Restart behaviour is governed by §79 persistence, not cron.
- DST: times that do not exist (spring forward) fire at the next valid minute. Times that repeat (fall back)
  fire **once**, at the first occurrence.

**Clock gating** (ADR-017). The scheduler fires only while the agent reports `time_synced=true`, unless
`allow_unsynced: true` is set. While unsynced, due fire times are recorded as `missed`. After sync, or after
downtime:
- `catch_up: skip` (default) records a `schedule.missed` event per schedule (one event, with the count), and
  waits for the next fire time.
- `catch_up: run_once` fires **one** run (never one per missed slot).

There is never a burst. Each schedule fires at most once per minute.

Disabling (`enabled=false`) keeps the definition (§38). Schedule state (`last_fire_at`, `next_fire_at`,
`missed_count`) is persisted. `next_fire_at` is recomputed on start.

---

## 11. Triggers (§40, §41, §42)

```yaml
name: fgt-ha-failover
enabled: true
persist: true                  # restored after reboot (§79); temporary triggers have persist=false
sources:
  - { kind: console, scope: { group: ha-pair-01 } }      # adapter | device | group | session
  - { kind: syslog, listener: lab-syslog, filter: { host: "198.51.100.0/24", severity_max: warning } }
match:
  kind: regex                  # literal | regex
  pattern: '(?i)HA (state|role) (changed|switch)'
  strip_ansi: true
  multiline: false             # line-based matching (default)
rate_limit: { max: 5, per: 1m }   # actions suppressed beyond this, counted
cooldown: 30s
pre_buffer: 60s                # ADR-014
pre_buffer_mode: best_effort   # best_effort | guaranteed (shadow log)
post_buffer: 5m
actions:
  - { type: event, severity: warning }
  - { type: bookmark, comment: "HA failover: {{ trigger.line }}" }
  - { type: start_logging, duration: 30m }
  - { type: start_pcap, interface: eth1, duration: 5m, pre_trigger: true }
  - { type: notify, target: lab-ntfy }
  - { type: webhook, target: ops-webhook }
  - { type: run_macro, macro: fortinet-ha-status, session: "{{ trigger.session_id }}" }
  - { type: run_workflow, workflow: ha-evidence, inputs: { device: "{{ trigger.device_id }}" } }
```

- **Evaluation.** The trigger service attaches one non-interactive cursor per watched session (source
  `TRIGGER`), runs a line splitter (max line 8 KiB, longer lines split), and evaluates all enabled triggers
  for that session over a **combined RE2 set**: one pass per line using `regexp` alternation pre-filtered
  by literal prefixes (Aho-Corasick). Syslog messages enter the same matcher from the syslog receiver
  (ADR-008).
- **Bounds.** At most 256 enabled triggers, and a per-session match queue of 1024 lines. A full queue drops
  lines with a counted `trigger.overflow` event; it never back-pressures the broker (§92).
- **Pre-trigger console buffer** (§41). Sourced per ADR-014: log segments, else the agent ring, else
  truncated with a marker. With `guaranteed`, the shadow log is used.
- **Pre-trigger PCAP.** The agent's disk ring is started when the trigger is enabled
  (`pcap/rings`, doc 09, admission-controlled). On a match the ring plus `post_buffer` is saved as a capture.
- **Action ordering.** Actions run in listed order, asynchronously from matching. Each action is a job with
  source `TRIGGER`. `run_macro` and `run_workflow` respect the run concurrency limits (§7.6) and the
  ADR-018 TX rules. A trigger firing on a port that a human holds exclusively will **not** type into it: the
  macro fails `tx_denied` unless the session is configured otherwise.
- **Loop guard.** TX frames caused by trigger-started runs are tagged with the run id. Triggers ignore RX
  within 2 s following a TX from a run that the same trigger started, if `ignore_self: true` (default true).
  `rate_limit` and `cooldown` cap any remaining loops.

---

## 12. Macros (§36) as a lightweight subset

A macro is a linear list of steps restricted to `send`, `expect`, `send_expect`, `wait`, with `on_fail` per
item and simple `args`. The engine executes it as a workflow with:
- a single implicit `session` input;
- sequential `needs`;
- no parallel or condition steps;
- no scripts, deploys or file transfers.

```yaml
schema: csd.macro/v1
name: fortinet-login
vendor: fortinet
groups: [FortiGate]
args:
  user:     { type: text, default: admin }
  password: { type: secret }
timeout: 60s                   # whole macro
steps:
  - send: ""                   # wake the console
  - expect: 'login:'
    timeout: 10s
    on_fail: { retry: 2, then: fail }
  - send: "{{ args.user }}"
  - expect: 'Password:'
  - send: "{{ args.password }}"
    secret: true
  - expect: '[#$] $'
    fail_on: ['Login incorrect']
```

| Macro feature | Mapping |
|---|---|
| `send` / `expect` / `wait` / `delay` | identical step types; `delay: 2s` = `wait` |
| `args` | typed inputs (§3), restricted to `text`, `integer`, `boolean`, `secret`, `timeout` |
| `on_fail: {retry: n, then: fail\|continue\|abort_macro}` | `retry.max` + `on_error` |
| `vendor`, `groups` | association for palette, UI filtering, autocomplete of macro names (§36) |
| Execution target | one session, or a device group/broadcast list: the macro runs **once per target session in parallel** (bounded by 4), each as its own child run, results aggregated |

Macros run with `Source=MACRO` and are subject to the same risk gate, TX modes (ADR-018) and approvals. A
macro started from the Web UI terminal toolbar runs with the web client's TX permissions only if the client
is the exclusive owner. Otherwise it is an ordinary MACRO writer.

---

## 13. Scripts (§39)

| Field | Notes |
|---|---|
| `name`, `description`, `interpreter` (`sh`\|`bash`\|`python3`) | |
| `body` or `file` | Library body stored in DB (≤ 256 KiB) and mirrored to `files/scripts/` for editing (§58) |
| `params` | typed inputs (§3). Passed as args (`--name value`) and as env `CSD_PARAM_<NAME>`; secrets only as env and only when mapped |
| `timeout` | default 60 s, max 1 h |
| `network` | bool, default true (ADR-012) |
| `outputs` | `stdout` / `stderr` (≤ 1 MiB each), `exit_code`, plus JSON on fd 3 or the last stdout line prefixed `::csd-output::` parsed into `result.json` for later workflow steps |
| `idempotent` | author-declared, used on resume (§7.2) |

Run paths: manual (Web UI), workflow `script` step, REST `POST /api/v1/scripts/{id}/runs`, MCP `run_script`.
All are recorded in `script_runs` and executed through `POST /agent/v1/exec/runs` as user `csd-script` in a
resource-limited scope (ADR-012), bounded by the global script semaphore (2).

---

## 14. Observability

- Every run and step transition emits an `events` row (category `workflow`, types `workflow.run_started`,
  `workflow.step_failed`, …) and a WebSocket notification on `/api/v1/runs/{id}/stream` (doc 06) for live
  progress in the graphical editor.
- Metrics: running and pending runs, slot wait time, step duration histograms, expect timeouts, risk-held
  steps.
- Run logs: each run has a structured log (`run_logs` in `result_json` per step, plus slog with `run_id`).
  Console I/O is already in session logs with `source=WORKFLOW` and `client=run:<id>` for correlation.
