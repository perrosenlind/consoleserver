# 08 — Plugin ABI (WebAssembly / wazero)

Status: design baseline for M5. Requirements: §22, §23, §24, §25, §36, §37, §40, §43, §56, §62, §63, §73, §74,
§75, §78. Architecture: plugin isolation via WebAssembly on `wazero` ([`01-architecture.md`](01-architecture.md)
§1); arm/v7 interpreter mode ([ADR-007](decisions/ADR-007-reference-userland-arm64.md)).

This document defines:
1. the two plugin kinds (data-only vendor profiles and code plugins);
2. the package and manifest format;
3. the capability model and how capabilities map to host functions;
4. the binary ABI between the host (`csd-app` plugin manager) and a guest module;
5. the extension points and their operation schemas;
6. limits, lifecycle, installation, update, signing and removal.

## 1. Goals and non-goals

| Goal | Requirement | How |
|---|---|---|
| Extend vendors, fingerprinting, highlighting, CLI library, config capture/deploy, console→PCAP, event parsing, macros/workflow steps, risk rules | §73 | Typed extension points (§6 below) |
| Show requested permissions before install | §74 | Manifest `capabilities` block, rendered as a permission review; install blocked until accepted |
| Least privilege; a serial-parsing plugin gets no secrets/filesystem/host networking/shell | §75 | Capability-based host imports. A module that imports a function it was not granted **fails to instantiate** |
| Lightweight isolation on a Pi 3, with CPU/RAM/duration limits | §75, §88 (7) | In-process wazero sandbox: linear-memory cap, per-call deadline, global instance semaphore. No containers, no extra processes |
| Offline operation | §4 | Plugins are self-contained `.wasm` + data. Git install is the only network-dependent path, and it is optional |
| Signed distribution | §78 | ed25519 (minisign-compatible) signature over the package digest |

Non-goals in v1:
- native (non-WASM) plugins;
- plugins that run inside the host agent or the broker hot path;
- plugins that render arbitrary UI (plugins contribute data such as highlight rules, CLI entries and forms
  described by JSON Schema, never HTML/JS);
- AI analysis plugins (§26 applies to plugins too: plugins must not produce troubleshooting
  recommendations from console output; the review UI flags manifests declaring such purposes).

## 2. Plugin kinds

| Kind | Contents | Executes code | Capabilities | Typical use |
|---|---|---|---|---|
| `data` (vendor profile) | YAML only: fingerprint patterns, prompts, highlight rules, CLI library, risk patterns, capture/deploy procedures expressed as macro-style steps, event patterns, macros | No | None may be requested (a manifest declaring any is rejected) | The 10 built-in vendor families (§22) ship as data plugins in `vendor-profiles/` |
| `code` | `module.wasm` + optional data files | Yes, in wazero | Declared in the manifest, granted at install | FortiGate sniffer→PCAP (§56), complex fingerprinters, config deploy logic, custom workflow steps |

A code plugin may also carry a vendor profile (`profile.yaml`). The data portion loads exactly as for a
`data` plugin.

**Prefer data.** The built-in vendor families must be expressible as data plugins. Code is for logic that
patterns cannot express: stateful parsers, binary encoders, diff-aware deploy planning.

## 3. Package format

A plugin package is a **`.csdpkg`**: a POSIX tar archive (uncompressed or gzip) with this layout:

```
plugin.yaml            # manifest (required)
module.wasm            # code plugins only
profile.yaml           # optional vendor profile (data part)
data/...               # optional static data (CLI library JSON, grammar tables, test fixtures)
README.md              # shown in the UI (rendered as plain text/markdown, never HTML)
LICENSE
plugin.yaml.minisig    # detached signature (see §10); may also be supplied out-of-band
```

Constraints, checked before anything is extracted:
- Package size ≤ 16 MiB, at most 512 entries, and no entry larger than 8 MiB.
- No absolute paths, no `..` components, no symlinks or hardlinks, no device files.
- Extraction goes to a fresh temporary dir under `/var/lib/csd/plugins/.staging/<ulid>/`.

The digest that gets signed is:

```
package_digest = SHA-256( canonical_tar )
```

`canonical_tar` is the entries sorted by path, with mtime=0, uid/gid=0, mode normalized (0644 for files,
0755 for dirs) and no compression. The signature therefore survives re-compression. The manifest also records
per-file SHA-256 (`files:`), and the plugin manager verifies every file against it.

## 4. Manifest (`plugin.yaml`)

```yaml
schema: csd.plugin/v1
id: org.example.fortigate-sniffer          # reverse-DNS, [a-z0-9.-], ≤ 64 chars, globally unique
name: FortiGate sniffer to PCAP
version: 1.2.0                              # semver 2.0
kind: code                                  # code | data
abi: 1                                      # host ABI major version (§5)
min_core_version: 1.0.0
description: Converts 'diagnose sniffer packet' verbosity 3/6 output to pcap.
authors: ["Example Networks Lab <plugins@example.invalid>"]
license: Apache-2.0
homepage: https://example.invalid/fgt-sniffer

module:
  file: module.wasm
  sha256: 9f2c...e1                         # must match
  wasi: minimal                             # none | minimal  (see §5.4)

limits:                                     # requests; clamped to host maxima (§8)
  memory: 16MiB
  call_timeout: 2s
  max_instances: 1

extension_points:
  - type: console_pcap
    name: fortigate-sniffer
    match:
      vendor: fortinet                      # matched against DeviceInventory.vendor
      start_regex: '^interfaces=\[.*\]\s*$|^filters=\[.*\]\s*$'
    linktype: 1                             # LINKTYPE_ETHERNET for verbose 6; 101 RAW for verbose 3

capabilities:                               # exact strings; omitted = not granted
  serial.read:
    scope: matched_sessions                 # matched_sessions | any_session
  # serial.write, shell, network, filesystem, secrets, mcp.expose, http — see §6

files:                                      # per-file digests of every packaged file except signatures
  module.wasm: 9f2c...e1
  data/linktypes.json: 4ab1...07
```

### 4.1 Manifest validation

| Rule | Error |
|---|---|
| `schema` must be `csd.plugin/v1` | `invalid_argument: unsupported manifest schema` |
| `id` must be unique; reinstalling the same `id` is an update (§9.3) | `conflict` if a *different* signer key owns the existing id |
| `abi` major must equal the host ABI major; `min_core_version` ≤ running version | `invalid_argument: incompatible abi` |
| `kind: data` must have no `module` and no `capabilities` | `invalid_argument` |
| Each extension point `type` must be known, and its required fields present | `invalid_argument: unknown extension point` |
| Each capability key must be one of the eight strings in §6; unknown keys are rejected, not ignored | `invalid_argument: unknown capability` |
| `limits` above the host maxima are clamped, and the review screen shows the clamping | — |

### 4.2 Data-only vendor profile (`profile.yaml`)

The schema is shared with the built-in profiles in `vendor-profiles/` (see [`05-data-model.md`](05-data-model.md),
`vendor_profiles`). The sections and the requirements they serve:

```yaml
schema: csd.vendor-profile/v1
id: fortinet.fortios
vendor: fortinet
families: [fortigate, fortiswitch]
fingerprint:                               # §22, evaluated in order; first match per field wins
  - field: platform
    regex: '^Version: (FortiGate-[0-9A-Z]+) v'
    group: 1
  - field: serial
    regex: '^Serial-Number: (FGT[0-9A-Z]{13})'   # e.g. FGT60F0000000001 (fake)
    group: 1
  - field: version
    regex: '^Version: \S+ v([0-9.]+),build'
  - field: ha_role
    regex: '^HA Health Status: .*\b(primary|secondary)\b'
prompts:
  - '(?m)^[A-Za-z0-9._-]+( \([^)]+\))? [#$] $'
line_kill: "\x15"                          # Ctrl-U (ADR-019)
secret_prompts: ['(?i)password:\s*$']      # ADR-019 §3
highlight:                                 # §11, §23 — compiled once, shipped to the browser
  - { regex: '\b(down|fail(ed)?|error)\b', style: error }
  - { regex: '\b(up|ok)\b', style: ok }
cli_library: data/cli.json                 # §24 entries (see §6.3 schema)
autocomplete: data/tree.json               # §25 command tree
risk:                                      # §43, imported as RiskRule with scope vendor:<id>
  - { name: factory-reset, pattern: '^\s*execute\s+factoryreset', action: approval }
  - { name: format-disk,  pattern: '^\s*execute\s+formatlogdisk', action: block }
capture:                                   # §62 config capture procedure, macro-step syntax (doc 11)
  steps:
    - { send: "config system console\nset output standard\nend\n", expect: '# $' }
    - { send: "show full-configuration\n", expect: '# $', capture: config, timeout: 120s }
  clean: [strip_ansi, strip_more_prompts, trim_prompt_lines]
deploy: { ... }                            # §63, see doc 11 config_deploy step
events:                                    # §40
  - { name: ha-failover, regex: 'HA (state|role) changed', severity: warning }
macros: [ ... ]                            # §36
recovery: [ ... ]                          # §23 recovery routines (macros tagged recovery)
```

Data profiles cannot do anything the user could not configure by hand, so they need no capabilities. They
still go through signature verification and the review screen, because risk-rule changes are
security-relevant. The review shows every `risk` rule the profile adds and whether any is `allow`.

## 5. Host ↔ guest ABI (version 1)

### 5.1 Module requirements

- WebAssembly MVP plus these finalized proposals: bulk memory + sign extension + multi-value + non-trapping float-to-int.
  The threads, SIMD, GC and exception-handling proposals are rejected at compile time.
- 32-bit linear memory, exported as `memory`. Maximum pages are set by the host, regardless of the module's
  declared maximum.
- Toolchains known to work: TinyGo ≥ 0.33 (`-target=wasip1`), Rust (`wasm32-wasip1` or
  `wasm32-unknown-unknown`), Zig, AssemblyScript. Standard Go `GOOS=wasip1` works but produces large modules
  (≥ 2 MiB) and high instantiation memory; it is allowed but discouraged on the Pi 3.

### 5.2 Required guest exports

| Export | Signature | Purpose |
|---|---|---|
| `csd_abi_version` | `() -> i32` | Must return `1` |
| `csd_alloc` | `(size i32) -> i32` | Allocate `size` bytes in guest memory for host-to-guest data; returns 0 on failure |
| `csd_free` | `(ptr i32, size i32)` | Release memory from `csd_alloc` or from a result buffer |
| `csd_init` | `(cfg_ptr i32, cfg_len i32) -> i64` | Called once per instance with JSON `InitRequest`; returns packed result (§5.3) |
| `csd_call` | `(op_ptr i32, op_len i32, in_ptr i32, in_len i32) -> i64` | Invoke an operation; `op` is the UTF-8 name, e.g. `console_pcap.feed` |

Optional: `csd_shutdown() -> ()`, called before an instance is discarded (best effort, 100 ms deadline).

### 5.3 Data encoding and results

- Requests and responses are **UTF-8 JSON** objects. Binary fields are base64 strings.
- Exception for bulk input: the `*.feed` operations accept a binary envelope. The first byte `0x01` marks
  raw bytes, followed by the payload. This avoids base64 inflation on console streams.
- Return value `i64` packs `(ptr << 32) | len` of a guest-allocated result buffer. The host copies the
  buffer out and then calls `csd_free(ptr, len)`.
- A result buffer is JSON, either `{"ok": <value>}` or `{"error": {"code": "...", "message": "..."}}`.
  The `code` values are the `contracts.ErrorCode` strings.
- A return value of `0` (no buffer) means `ok: null`.
- Result size limit: 4 MiB per call. Above that the call fails with `resource_limit`.
- A trap (unreachable, out-of-bounds, stack overflow) or a deadline overrun discards the instance. The call
  fails with `internal: plugin trapped` or `resource_limit: plugin timeout`, and the instance is re-created
  lazily on the next call.

```go
// Host-side view (internal/app/plugin), illustrative.
type InitRequest struct {
    PluginID   string            `json:"plugin_id"`
    Version    string            `json:"version"`
    HostABI    int               `json:"host_abi"`
    Config     map[string]any    `json:"config"`      // user config validated against manifest config_schema
    Granted    []string          `json:"granted"`     // capability strings actually granted
    Extension  string            `json:"extension"`   // extension point name this instance serves
}
```

### 5.4 WASI

`module.wasi`:
- **`none`:** no WASI imports are provided. A module that imports `wasi_snapshot_preview1` fails to
  instantiate.
- **`minimal`** (TinyGo and Rust need it): a WASI preview1 shim limited to:
  - `args_get` and `environ_get`, which return empty;
  - `clock_time_get` (realtime and monotonic);
  - `random_get`;
  - `fd_write` on fd 1 and 2, mapped to the bounded plugin log (§5.6);
  - `proc_exit`, which ends the call with an error.

  Every other WASI function returns `ENOSYS`.
- **Preopens:** the minimal shim adds filesystem preopens **only** for granted `filesystem` paths (§6),
  mounted read-only or read-write as granted. They are backed by an `fs.FS` rooted at the granted
  directory, which rules out escape via `..` or symlinks. WASI sockets are never provided. Network access
  goes only through the `network` and `http` host functions.

### 5.5 Host function modules

The host functions are grouped into import modules. **A module is linked only if its capability is
granted.** Importing a function from an unlinked module causes an instantiation failure
(`forbidden: capability not granted: <cap>`), so a plugin cannot reach an ungranted function at runtime.

| Import module | Always linked | Capability |
|---|---|---|
| `csd_core` | yes | — |
| `csd_serial` (read functions) | no | `serial.read` |
| `csd_serial` (write functions) | no | `serial.write` (implies `serial.read`) |
| `csd_shell` | no | `shell` |
| `csd_net` | no | `network` |
| `csd_http` | no | `http` |
| `csd_secrets` | no | `secrets` |
| `csd_fs` | no (WASI preopens are the primary mechanism) | `filesystem` |
| — | — | `mcp.expose` has no imports; it affects routing only (§6.4) |

Host function calling convention: every function takes `(req_ptr i32, req_len i32) -> i64`. The request is
JSON and the response is a host-allocated buffer written into guest memory via `csd_alloc`, packed as in
§5.3. Host calls are **synchronous from the guest's view**, and their time counts against the per-call deadline.

#### `csd_core` (always)

| Function | Request | Response | Notes |
|---|---|---|---|
| `log` | `{level, msg, attrs}` | — | Bounded: 64 lines/s and 256 KiB per instance per minute; excess is dropped with a counter |
| `now` | `{}` | `{unix_ns, mono_ns}` | |
| `kv_get` / `kv_put` / `kv_delete` / `kv_list` | `{key, value_b64?}` | | Per-plugin KV store in the DB (`plugin_kv`), 1 MiB total and 64 KiB per value |
| `emit_event` | `{type, severity, message, data}` | `{id}` | Category forced to `plugin`; type prefixed `plugin.<id>.`; 10/s rate limit |
| `config` | `{}` | `{...}` | The plugin's validated user configuration |

#### `csd_serial` (`serial.read` / `serial.write`)

| Function | Cap | Request | Response |
|---|---|---|---|
| `list_sessions` | read | `{}` | sessions within `scope` (see §6.1) |
| `read` | read | `{session_id, from_seq, max_bytes≤65536, wait_ms≤1000}` | `{frames:[Frame], next_seq}` — same semantics as REST `GET /sessions/{id}/output` |
| `send` | write | `{session_id, data_b64 \| text}` | `{}` or error `tx_denied`/`risk_blocked`/`approval_required` |
| `send_expect` | write | `{session_id, text, expect_regex, timeout_ms≤60000}` | `{matched, groups, output}` |

All writes go through the broker's complete TX pipeline (TX mode → risk → redaction; see
[`10-session-broker.md`](10-session-broker.md)) with:
- `Principal{name: "plugin:<id>", source: <invoking source>}`;
- the invoking source being `WORKFLOW` when called from a workflow step, `MCP` when called via an exposed MCP
  tool, and so on. See §11 for the open question of a dedicated `PLUGIN` source.

#### `csd_shell` (`shell`)

| Function | Request | Response |
|---|---|---|
| `open` | `{cols, rows}` | `{session_id}`: a broker `shell` session (pty as `csd-shell`); counts against session limits |
| `close` | `{session_id}` | — |

After `open`, the plugin uses `csd_serial`-style `read`/`send` on that session id only. A plugin holding
`shell` but not `serial.*` can access only shell sessions it opened itself.

#### `csd_net` (`network`)

| Function | Request | Response | Mediation |
|---|---|---|---|
| `tool` | `{tool: ping\|traceroute\|dns\|neighbors\|tcp-test, args, interface}` | tool result JSON | Calls agent `network/tools/*` ([`09`](09-host-agent-api.md)); `interface` must be in the grant's `interfaces` |
| `tcp_connect` | `{host, port, interface?, timeout_ms}` | `{conn}` | Destination must match grant `cidrs` and `ports`; opened by the plugin manager in `csd-app` |
| `tcp_read` / `tcp_write` / `tcp_close` | `{conn, ...}` | | Max 4 open conns per instance; 1 MiB/s per conn |
| `udp_send` / `udp_recv` | `{host, port, data_b64}` | | Same CIDR rules |

`network` never allows listening sockets, raw sockets or interface configuration.

#### `csd_http` (`http`)

| Function | Request | Response |
|---|---|---|
| `request` | `{method, url, headers, body_b64, timeout_ms≤30000}` | `{status, headers, body_b64}` (body ≤ 4 MiB) |

- The URL host must match the grant's `hosts` (exact name or `*.suffix`). The scheme must be `https`, unless
  the grant sets `allow_http: true`.
- Redirects are followed only to allowed hosts.
- Header values may contain `{{secret:<name>}}` placeholders, substituted by the host when the plugin also
  holds `secrets` for that name (§6.5).

#### `csd_secrets` (`secrets`)

The vault is write-only (§71), and the same applies to plugins: **plugins never receive plaintext**.

| Function | Request | Response |
|---|---|---|
| `has` | `{name}` | `{exists}` |
| `ref` | `{name}` | `{placeholder: "{{secret:name}}"}` |

Placeholders are expanded by the host at the last moment:
- in `csd_http.request` headers and body;
- in `csd_serial.send` text, where the broker marks the substituted bytes as secret, so the log copy is
  redacted (ADR-019 §3);
- in `csd_net.tcp_write`.

A placeholder for a secret that was not granted is sent literally and raises a `plugin.secret_denied` audit
event.

#### `csd_fs` (`filesystem`)

| Function | Request | Response |
|---|---|---|
| `read_file` | `{path, offset, max_bytes≤4MiB}` | `{data_b64, eof}` |
| `write_file` | `{path, data_b64, append}` | `{}` (rw grants only; counts against file-category quota) |
| `list` | `{path}` | `{entries:[{name,size,dir,mtime}]}` |
| `stat` / `mkdir` / `remove` | | (rw only for mutations) |

Paths are relative to a granted root (`files/configs`, `files/pcap`, …). Only the roots under
`/var/lib/csd/files/` and the plugin's own data dir `/var/lib/csd/plugins/<id>/data/` can be granted. The
DB, vault, PKI, logs and `/etc` can never be granted, and a manifest requesting them is rejected at
validation.

### 5.6 Plugin logs

Guest `fd 1/2` output and `csd_core.log` are written through `slog` with `component=plugin plugin_id=<id>`.
A bounded ring of the last 1000 lines per plugin is also kept and shown in the UI
(`GET /api/v1/plugins/{id}/logs`).

## 6. Capabilities

Capability strings are exact (§74). Each one has a grant object; the review screen shows the grant in plain
language.

| Capability | Grant fields | Plain-language review text | Default when requested |
|---|---|---|---|
| `serial.read` | `scope: matched_sessions \| any_session` | "Read console output of sessions matching <vendor>" / "of all sessions" | granted as requested |
| `serial.write` | `scope` as above | "**Type into** consoles; all input passes risk rules and approvals" | granted as requested; highlighted |
| `shell` | — | "**Open local Linux shells** as user csd-shell" | highlighted red |
| `network` | `interfaces: [..]`, `cidrs: [..]`, `ports: [..]` | "Connect to 198.51.100.0/24 ports 22,443 via eth1; run ping/traceroute" | user may narrow |
| `filesystem` | `paths: [{path: files/configs, mode: ro\|rw}]` | "Read files in configs/; write files in pcap/" | user may narrow / downgrade rw→ro |
| `secrets` | `names: [..]` | "Use (never read) secrets: tacacs-key" | user maps each name to a vault secret |
| `mcp.expose` | `tools: [..]` | "Adds MCP tools: plugin_fortigate_sniffer_parse_sniffer_to_pcap" | granted as requested |
| `http` | `hosts: [..]`, `allow_http: false` | "Make HTTPS requests to api.example.invalid" | user may narrow |

The user can *narrow* a grant at install (fewer interfaces, ro instead of rw, a subset of secret names) but
never widen it beyond the request. The granted set is stored in `plugin_grants` and passed in
`InitRequest.granted`.

### 6.1 Scope `matched_sessions`

A plugin with `scope: matched_sessions` sees a session only if:
- the session's device inventory matches one of the plugin's extension point `match` blocks (vendor /
  platform / group), or
- the session was passed to it explicitly by the invoking workflow step or MCP tool.

This is what keeps "a serial-parsing plugin" narrow (§75).

### 6.2 Least-privilege examples

| Plugin | Requested | Gets no |
|---|---|---|
| FortiGate sniffer→PCAP (§56) | `serial.read` (matched) | write, shell, network, http, secrets, filesystem |
| Cisco config deploy | `serial.read`, `serial.write` (matched) | shell, secrets, network |
| TACACS-backed device login step | `serial.write`, `secrets{names:[tacacs-key]}` | plaintext of the secret |
| NetBox inventory sync | `http{hosts:[netbox.lab.example.invalid]}`, `secrets{names:[netbox-token]}` | serial, shell |

### 6.3 Extension points and operations

Each extension point declares its operations. The host calls `csd_call(op, input)`. Input and output
schemas are given as JSON shapes. Invocation context: which service calls the op, and when.

| Type (`extension_points[].type`) | Called by | Operations | Required caps |
|---|---|---|---|
| `fingerprinter` | vendor service, on new session output (first 8 KiB after attach, then on prompt changes, max 1 call/5 s/session) | `fingerprint.match` | none (text is passed in) |
| `highlighter` | vendor service at load time only | `highlight.rules` | none |
| `cli_library` | vendor service at load/update time and on search | `cli.entries`, optional `cli.search` | none |
| `config_capture` | configmgmt (doc 11 `config_capture` step) | `capture.plan`, `capture.clean` | none (the host runs the plan) |
| `config_deploy` | configmgmt (`config_deploy` step) | `deploy.plan`, `deploy.verify_plan`, `deploy.rollback_plan` | none |
| `console_pcap` | vendor service for `pcap/conversions` | `console_pcap.start`, `console_pcap.feed`, `console_pcap.finish` | none |
| `event_parser` | trigger service, per console line or syslog message of matched sessions/listeners | `events.parse` | none |
| `workflow_step` | workflow engine (`plugin:<id>/<step>`) | `step.describe`, `step.dry_run`, `step.execute` | as declared |
| `risk_rules` | risk service at load time; optional per-line classify | `risk.rules`, optional `risk.classify` | none |

Design rule: **parsers and planners are pure functions.** Extension points that only transform data
(fingerprint, highlight, CLI, capture/deploy planning, console→PCAP, event parsing, risk) receive their
input as arguments and return a result. They never need I/O capabilities. The host (configmgmt, the
workflow engine) executes the plans through the normal broker pipeline. This keeps risk checks, approvals,
the mandatory pre-change backup (§64) and logging uniformly enforced, whatever the plugin does.

Operation schemas (abridged; full JSON Schemas ship in `plugins/sdk/schemas/`):

```jsonc
// fingerprint.match
{ "text": "...", "vendor_hint": "fortinet", "current": { /* contracts.DeviceInventory */ } }
→ { "fields": { "platform": {"value":"FortiGate-60F","confidence":0.95}, "serial": {"value":"FGT60F0000000001","confidence":1.0} } }
// Host applies fields only where InventoryField.Locked == false (§22) and confidence ≥ 0.6.

// highlight.rules
{} → { "rules": [ { "regex": "\\bdown\\b", "style": "error", "scope": "line|token" } ] }
// Styles: error, warn, ok, info, muted, accent, prompt. Compiled to the browser; no per-chunk plugin calls.

// cli.entries
{ "vendor": "cisco", "platform": "ios-xe" }
→ { "entries": [ { "id":"show-int-errors", "title":"Show interface errors", "tasks":["interface errors"],
                   "command":"show interfaces {interface} counters errors", "params":[{"name":"interface","type":"interface"}],
                   "platforms":["ios-xe"], "help":"..." } ] }

// capture.plan
{ "device": {...}, "session_kind": "serial" }
→ { "steps": [ { "send": "terminal length 0\n", "expect": "#\\s*$", "timeout": "10s" },
               { "send": "show running-config\n", "expect": "#\\s*$", "capture": "config", "timeout": "120s" } ] }
// capture.clean: { "raw": "<captured text>" } → { "config": "<cleaned>" }

// deploy.plan
{ "device": {...}, "current_config": "...", "target_config": "...", "diff": "<unified diff>" }
→ { "commands": ["configure terminal", "interface Gi1/0/1", " description uplink", "end", "write memory"],
    "expect_prompt": "#\\s*$", "destructive": false, "requires_reboot": false, "notes": "..." }
// deploy.verify_plan → { "checks":[ {"type":"cli","send":"show run | i hostname","expect":"hostname LAB-SW1"} ] }
// deploy.rollback_plan → same shape as deploy.plan, from the pre-change backup (§64, §66).

// console_pcap.start  { "linktype_hint": 1, "options": {} } → { "linktype": 1, "snaplen": 65535 }
// console_pcap.feed   binary envelope: 0x01 + console text chunk (≤ 64 KiB)
//                     → { "packets": [ { "ts_ns": 1764331200123456000, "data_b64": "..." } ], "warnings": [] }
// console_pcap.finish {} → { "packets": [...], "stats": {"parsed": 1203, "skipped_lines": 4} }
// The host writes the pcap file (libpcap format, nanosecond magic 0xa1b23c4d) into files/pcap/; the plugin never touches files.

// events.parse
{ "origin": "console|syslog", "line": "...", "ts_ns": 0, "device": {...} }
→ { "events": [ { "type": "ha_failover", "severity": "warning", "message": "...", "data": {} } ] }

// step.describe → { "inputs": <JSON Schema>, "outputs": <JSON Schema>, "effects": ["session.write","network"] }
// step.dry_run  { "inputs": {...} } → { "effects": [ {"kind":"command","target":"<session>","detail":"..."} ] }
// step.execute  { "inputs": {...}, "run_id": "...", "step_id": "..." } → { "outputs": {...} }

// risk.rules    {} → { "rules": [ /* contracts.RiskRule without id; scope forced to vendor:<plugin vendor> or plugin:<id> */ ] }
// risk.classify { "line": "...", "device": {...}, "source": "MCP" } → { "action": "block|approval|allow|none", "reason": "..." }
```

**`risk.classify` constraints.** It runs on the TX path, so it gets a hard **5 ms** deadline. On timeout or
trap the result is treated as `approval`: fail safe, with an audit event. It is opt-in per plugin in the
risk settings. Plugins may only *tighten* the policy: a plugin that returns `allow` cannot override a
user-defined rule that returns `block` or `approval`.

**Macro steps (§36).** Macros use the same step vocabulary as workflows (doc 11). A `workflow_step`
extension is therefore usable in macros, unless `step.describe` reports effects that macros forbid
(`parallel`, `approval`).

### 6.4 `mcp.expose`

A plugin with `mcp.expose` lists tools in the manifest:

```yaml
capabilities:
  mcp.expose:
    tools:
      - name: parse_sniffer_to_pcap
        description: Convert sniffer text in a session range to a pcap file
        input_schema: { type: object, properties: { session_id: {type: string}, from_seq: {type: integer} }, required: [session_id] }
        extension: workflow_step/convert          # which op handles it
```

How the MCP server handles exposed tools ([`07-mcp.md`](07-mcp.md)):
- It registers them as `plugin_<slug>_<name>` (slug = last component of the plugin id normalized to `[a-z0-9_]`, ≤ 20 chars, as defined in doc 07; some MCP clients reject dots; an install whose slug collides with an installed plugin is refused with `conflict`), and the description is prefixed `[plugin <id> v<version>]`.
- Calls run `step.execute` with `source=MCP`, so every write is still tagged `MCP` and still passes the
  risk pipeline.
- Tool output is bounded to 64 KiB of text and has ANSI stripped.

## 7. Lifecycle

```mermaid
stateDiagram-v2
    [*] --> staged: upload or git fetch
    staged --> rejected: verify failed
    staged --> review: digest and signature ok
    review --> installed: user accepts permissions
    review --> rejected: user declines
    installed --> enabled: enable
    enabled --> disabled: disable
    disabled --> enabled: enable
    enabled --> faulted: repeated traps or timeouts
    faulted --> enabled: user re-enables
    faulted --> disabled: user disables
    installed --> removed: remove
    disabled --> removed: remove
    enabled --> updating: new version staged
    updating --> review: capabilities widened
    updating --> enabled: same or narrower capabilities
    rejected --> [*]
    removed --> [*]
```

| State | Meaning | Persisted in `plugins.state` |
|---|---|---|
| `staged` | Package extracted to `.staging/`, not yet verified | no (temp only; GC after 1 h) |
| `review` | Verified; waiting for permission acceptance in UI | yes |
| `installed` | Files moved to `/var/lib/csd/plugins/<id>/<version>/`; grants stored; not running | yes |
| `enabled` | Module compiled (cached); extension points registered; instances created lazily | yes |
| `disabled` | Registered nothing; files retained | yes |
| `faulted` | Auto-disabled after **5 traps or timeouts within 10 minutes**; `plugin.faulted` event (category `plugin`, severity `error`) | yes |
| `updating` | New version staged next to the current one; the current one keeps serving | transient |
| `removed` | Files deleted; grants deleted; KV store deleted unless "keep data" chosen | row deleted (audit event kept) |

**Restart behaviour (§79).** `enabled` plugins are re-enabled at app start. Module compilation is cached
on disk (wazero `CompilationCache` at `/var/lib/csd/plugins/.cache/<arch>/`), so the Pi 3 does not recompile
on every boot. The cache is keyed by module SHA-256 and the wazero version, and is invalidated on core
update.

### 7.1 Instances

- An **instance** is one instantiated module with its own linear memory.
- Instances are created lazily per (plugin, extension point) and reused across calls. Each instance serves
  at most **one call at a time**; there is no reentrancy.
- A global semaphore limits concurrently *executing* instances to **4** (01 §11). A waiting call times out
  after 100 ms on hot paths, or after `call_timeout` otherwise, and fails with `resource_limit: plugin instances busy`.
- Idle instances are closed after 5 minutes, freeing their memory.
- Stateful streaming ops (`console_pcap.start → feed* → finish`) pin one instance for the duration of the
  conversion. Pinned instances count against the semaphore only while a call is executing, but against the
  memory budget all the time (§8).

## 8. Limits

| Limit | Default | Host maximum | Enforcement |
|---|---|---|---|
| Linear memory per instance | 16 MiB | 64 MiB (Pi 3), 256 MiB (amd64) | `wazero.RuntimeConfig.WithMemoryLimitPages`; growth beyond fails `memory.grow` (guest sees -1) |
| Total plugin memory (all instances) | 72 MiB (4 × 18 MiB, doc 15 §3) | configurable | Admission: instance creation refused with `resource_limit` if it would exceed |
| Per-call wall time, hot-path ops (`fingerprint.match`, `events.parse`, `console_pcap.feed`) | 250 ms | 250 ms | `context.WithTimeout` + `WithCloseOnContextDone(true)`: the instance is terminated at the deadline. The hot path skips the plugin and logs `plugin.skipped` (doc 15) |
| Per-call wall time, other ops | 2 s | 30 s (`workflow_step.execute`: 300 s) | as above |
| Wait for a free instance | 100 ms (hot path), `call_timeout` (others) | — | then `resource_limit: plugin instances busy` |
| `risk.classify` | 5 ms | 5 ms | as above; timeout ⇒ `approval` |
| Concurrent executing instances | 4 | configurable | semaphore |
| Host-function call rate | 1000/s per instance | — | token bucket; exceeding ⇒ `resource_limit` |
| Result size | 4 MiB | 4 MiB | copy check |
| Package size | 16 MiB | 16 MiB | upload check |
| Module compile time | 20 s | — | compile under deadline; failure ⇒ `rejected` |

**CPU.** wazero has no instruction-level fuel metering. CPU is bounded by the per-call wall-time deadline
together with the concurrency semaphore: at most 4 instances executing, on a 4-core Pi 3. To keep one core
free for the serial path (§88 (1)), the effective concurrency is `min(configured, cores − 1)`, which is
**3** on a Pi 3. The configured default of 4 (01 §11) is therefore a ceiling.

**arm/v7** (ADR-007). wazero uses its interpreter there. The same wall-time limits apply, so heavy plugins
may time out. `plugin.slow` events (calls above 50 % of the deadline) help authors tune for this.
[`15-pi3-constraints.md`](15-pi3-constraints.md) gives the measured budget per arch.

## 9. Installation, update, removal

### 9.1 From upload

`POST /api/v1/plugins` (multipart `package`, optional `signature`). The response is `202` with a job
([`06-rest-api.md`](06-rest-api.md) jobs). Steps:
1. size and archive checks (§3);
2. canonical digest;
3. signature verification (§10);
4. manifest validation (§4.1);
5. compile under a deadline;
6. state `review`.

The UI then shows the review screen:
- requested capabilities as plain-language lines (§6);
- extension points;
- the vendor risk rules added;
- signer identity and key fingerprint, or "UNSIGNED" in red;
- limits after clamping.

Accept with `POST /api/v1/plugins/{id}/install {grants}`, where `grants` may narrow the request.

### 9.2 From Git

`POST /api/v1/plugins/git {url, ref}`:
- `ref` must be a tag or a full commit SHA. Branch names are refused, because builds must be reproducible.
- The clone is shallow, uses pure-Go `go-git`, and is limited to 32 MiB and 60 s.
- Only `https://` URLs are accepted, plus `ssh://` with a vault-referenced deploy key.
- The repo root must contain `plugin.yaml` (or `csdpkg/` holding it).
- **Nothing is built.** The repo must contain the prebuilt `module.wasm`. The host packs the files listed in
  `files:` into a canonical tar and continues as for an upload. Signature: `plugin.yaml.minisig` in the repo,
  or supplied in the request.

Git install is the only Internet-dependent plugin path (§4). It fails cleanly offline with
`unavailable: network`.

### 9.3 Update

Re-installing the same `id` with a higher `version` is an update. A lower version is a downgrade and
requires `force: true`.

| Case | Behaviour |
|---|---|
| Same signer key, capabilities ⊆ current grants | Auto-proceeds after verification (if the user enabled auto-accept for this plugin) or one-click accept; new version enabled atomically, old instances drained (in-flight calls finish), old version kept for rollback |
| Capabilities widened or new extension points with caps | Back to `review`; old version keeps running until accepted |
| Different signer key | Refused with `conflict` unless the user explicitly re-trusts (removes and reinstalls) |

Each plugin retains the previous version's files, so `POST /api/v1/plugins/{id}/rollback` can return to it.
Offline signed update bundles may contain plugins (§78; see [`13-update-recovery.md`](13-update-recovery.md));
they follow the same rules.

### 9.4 Disable / remove

Disable unregisters the extension points immediately:
- in-flight calls run until done or until their deadline;
- MCP tools disappear from `tools/list`, and the server sends `notifications/tools/list_changed`;
- workflows that reference a disabled `plugin:` step fail validation, with a clear error, when they next run.

Remove additionally deletes files and grants. Workflow definitions that reference the plugin are kept,
but are marked invalid.

## 10. Signing

- Algorithm: **ed25519**, minisign-compatible format. A signature file contains:
  - untrusted comment;
  - base64(`Ed` ‖ key_id[8] ‖ sig[64]) over BLAKE2b-512 (pre-hashed mode `ED`) of the **canonical tar
    digest file** (`package_digest` as 32 raw bytes followed by `id` and `version`);
  - trusted comment `plugin:<id> version:<version> ts:<unix>`;
  - global signature over sig ‖ trusted comment.

  The standard `minisign -V` tool can verify a package against the digest file that `csd-plugin pack` writes next to it (`<pkg>.digest`). Plain `minisign -V` on the `.csdpkg` itself does not work, because the signature covers the canonical digest, not the compressed archive.
- **Trust store:** `/var/lib/csd/plugins/trust/`.
  - It ships with the project's plugin-signing public key (the same key family as update bundles, see doc 13).
  - Users may add keys via `POST /api/v1/plugins/trusted-keys`, and adding a key is an audited event.
  - Built-in vendor profiles are signed with the project key and verified on load.
- **Unsigned packages** are allowed only when the setting `plugins.allow_unsigned=true` is set (default
  `false`). The review screen then shows "UNSIGNED — not verified" in red. An unsigned plugin can never be
  auto-updated, and widening its capabilities always requires review.
- The signature binds `id` and `version`. This prevents re-labelling a signed old version as a new one.

## 11. Open questions (reported for ADR)

1. **Dedicated `PLUGIN` source.** `contracts.Source` has no `PLUGIN` value. In this design, plugin writes
   inherit the invoking source (`WORKFLOW`, `MCP`) and are distinguished by `Principal.Name =
   "plugin:<id>"`. §16 lists TX sources and does not mention plugins, so inheriting the source satisfies it.
   A dedicated source would make risk rules scoped to plugins simpler. Proposal: keep the inherited source in
   v1; risk rules may match `principal` prefix `plugin:` via a `principals` filter (requires a small
   `RiskRule` extension).
2. **Fuel metering.** wazero has no fuel metering. §75 asks for "CPU ... limits", which we satisfy with wall
   time plus concurrency caps (§8). Instruction-level fuel would require a different runtime or module
   instrumentation at install time. Proposal: accept wall time for v1.

## 12. SDK

`plugins/sdk/` provides:
- **TinyGo and Rust guest helpers** covering the export boilerplate, JSON codec, packed returns, typed
  wrappers for each host module, and an extension-point trait/interface.
- **`csd-plugin` CLI:**
  - `pack` builds the canonical tar;
  - `sign` and `verify` wrap minisign;
  - `test` runs a module against fixture files using the same host as production, with fake broker and agent.
- **Example plugins:** `fortigate-sniffer` (console_pcap), `hello-step` (workflow_step), `cisco-ios` (data
  profile).

Fixtures use example addresses only (192.0.2.x, 198.51.100.x) and fake serials (`FT000001`,
`FGT60F0000000001`).
