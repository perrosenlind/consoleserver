# Plugin ABI and runtime: implementation reference

This is the authoritative reference for what `internal/app/plugin` implements (requirements
§23, §56, §73–75, §78, §88; ADR "Plugin isolation: WebAssembly via wazero"). The design-level
document is `docs/08-plugin-abi.md`. Where the two disagree, this file describes the code, and
the code wins.

ABI version: **1** (`api_version: 1` in `plugin.yaml`; `plugin.APIVersion`).

---

## 1. Package layout

A plugin package is a directory, a `.tar.gz` or a `.zip` file containing:

```
plugin.yaml        manifest (required, at the root or inside one top-level directory)
<entry>.wasm       the module named by `entry`
<data files>       files listed under `data:` (optional)
plugin.sig         detached ed25519 signature (optional, see §7)
```

Extraction rejects absolute paths, `..`, symlinks, hardlinks and devices, as well as duplicate
entries. It also enforces these limits (`ArchiveLimits`):

| Limit | Default |
|---|---|
| Compressed archive size | 64 MiB |
| Total extracted size | 64 MiB |
| Single file size | 32 MiB |
| Entries | 512 |

Git checkouts get the same checks, and their `.git` directory is removed.

## 2. Manifest (`plugin.yaml`)

```yaml
id: com.example.my-plugin      # [a-z0-9.-], 1-64 chars, starts/ends alnum
name: My plugin
version: 1.2.3                 # semver (pre-release/build allowed)
api_version: 1
author: Example
description: What it does
entry: plugin.wasm             # relative, clean, *.wasm
extension_points: [fingerprinter, event_parser]
capabilities:                  # least privilege; omit = nothing
  serial.read: true            # read buffers of sessions bound to the call
  serial.write: true           # send to sessions bound to the call (risk pipeline)
  shell: true                  # declared/displayed; no host import in ABI v1
  network.tools: true          # declared/displayed; no host import in ABI v1
  network.raw: true            # declared/displayed; no host import in ABI v1
  filesystem:                  # relative to the host file root (<state>/files)
    - {path: configs, mode: ro}
    - {path: exports, mode: rw}
  secrets: {names: [tacacs], read: false}   # read: true = plaintext allowed
  mcp.expose: true             # required by (and only with) mcp_tools
  http.outbound: {hosts: [example.com, "*.lab.example", "192.0.2.10:8443"]}
limits:                        # defaults / ceilings
  memory_pages: 512            # 64 KiB pages; default 512 (32 MiB), max 2048
  call_timeout: 2s             # default 2s, max 60s
  max_instances: 1             # default 1, max 4
  host_call_budget: 256        # csd.* calls per invocation; max 10000
  kv_quota_bytes: 65536        # default 64 KiB, max 4 MiB
data: [rules.yaml]             # plugin-private read-only files
```

Unknown keys are rejected, so a typo cannot silently drop a restriction. `ParseManifest`
validates every field and fills in the default limits. If validation fails, it returns a
`*ValidationError` that lists every problem.

Extension points are `fingerprinter`, `highlighter`, `cli_library`, `config_capture`,
`config_deploy`, `console_to_pcap`, `event_parser`, `macro_step`, `workflow_step`,
`risk_rules` and `mcp_tools`.

### Permission summary (§74)

`Manifest.Summary()` returns a `PermissionSummary` containing:
- one `{capability, risk: low|medium|high, text}` line per grant;
- the limits rendered as text;
- the overall `max_risk`;
- a ready-to-print `text`.

The API attaches signature warnings (`unsigned`, `signed by untrusted key …`) to it.
`Escalates(prev, next)` lists the capabilities in `next` that `prev` does not cover. The
update flow uses it.

## 3. Runtime (wazero)

- **Engine** (one per process) holds the shared compilation cache and the global
  concurrent-call semaphore (default 4, §11). It also runs the idle-instance reaper (default
  TTL 2 min). The cache is on disk at `<plugins dir>/.cache`, so a Pi 3 restart does not
  recompile. Measured on Apple M-series with a 4.6 MiB Go guest: 1.1 s cold, 50–120 ms warm.
- **Loaded** (one per enabled plugin) has its **own `wazero.Runtime`**, because
  `WithMemoryLimitPages(limits.memory_pages)` and `WithCloseOnContextDone(true)` are
  per-runtime settings. The compiler is used on amd64/arm64. Elsewhere (linux/arm/v7), or
  with `EngineConfig.Interpreter`, the interpreter is used.
- Before instantiation, `checkModule` requires:
  - the exports `memory`, `csd_alloc`, `csd_free` and `csd_call`;
  - imports only from `wasi_snapshot_preview1` and known `csd.*` names;
  - a memory minimum no larger than `memory_pages`.
- **Instance pool**: a bounded channel holds `max_instances` tokens. Instances are created
  lazily and reused, and each instance serves one call at a time. An instance is **discarded**
  after a trap, an exit, a timeout or an ABI violation. A guest-reported error (`GuestError`)
  keeps the instance.
- **Order of acquisition**: a call first takes the plugin's instance token and only then a
  global slot. Callers queued on one busy plugin therefore never hold global slots, and
  cannot starve other plugins.
- **Enable** warms one instance, which runs `_initialize`. Start-up traps therefore show up
  at enable or update time and trigger a rollback (§6).
- **Per-call timeout**: `context.WithTimeout(limits.call_timeout)` together with
  `WithCloseOnContextDone`. Infinite loops are interrupted on both the compiler and the
  interpreter, and the call returns `ErrTimeout`.
- **Memory**: `memory.grow` beyond the limit fails. A Go guest then aborts, which returns
  `ErrTrap` with the tail of stderr.
- **Isolation**:
  - WASI is instantiated with no args, no env and empty stdin.
  - The clocks are real and `rand` is `crypto/rand`.
  - Granted filesystem paths are the only preopens. Each `/<path>` is mounted **read-only,
    whatever the grant mode**, as an `os.Root`-confined `fs.FS`, so `..` and symlinks cannot
    escape it. wazero's own `WithDirMount` is not used, because it does not jail either. Writes
    are possible only through `csd.fs_write`, which is confined and size-bounded. Nothing
    else is visible.
  - The guest has no sockets.
  - stdout and stderr are captured in bounded buffers (8 KiB each) and flushed to `slog`
    after every call.
- **Reactor modules**: if the module exports `_initialize`, it runs as the start function
  (Go `-buildmode=c-shared`, TinyGo or Rust `cdylib`). `_start` is never run.

## 4. Guest exports

| Export | Signature | Semantics |
|---|---|---|
| `memory` | memory | linear memory |
| `csd_alloc` | `(size i32) -> i32` | returns a pointer to `size` bytes that the guest keeps alive until `csd_free`; `0` = failure |
| `csd_free` | `(ptr i32, size i32)` | releases a buffer from `csd_alloc` or a `csd_call` result |
| `csd_call` | `(fn_ptr, fn_len, in_ptr, in_len i32) -> i64` | invokes function `fn` (UTF-8 name) with a JSON input; returns `ptr<<32 \| len` of a JSON **envelope** |
| `csd_abi_version` | `() -> i32` | optional; the SDK returns 1 |
| `_initialize` | `()` | optional reactor initialiser |

A call works as follows:
1. The host `csd_alloc`s and writes the function name and the input.
2. The host calls `csd_call` and reads the result. The result is at most 4 MiB, and the input
   is also at most 4 MiB.
3. The host `csd_free`s all three buffers.

The envelope is:

```json
{"result": <any JSON>}                              success
{"error": {"code": "bad_input", "message": "..."}}  guest error -> plugin.GuestError
```

If the result is out of bounds, is not JSON or is too large, the call fails with `ErrABI`.

## 5. Host imports (module `csd`)

Every data function has the signature `(req_ptr i32, req_len i32) -> i64`, where the request
is JSON of at most 1 MiB. The host **never calls back into the guest** during an import, so
there is no re-entrancy. Results are pulled in two steps:

- **return ≥ 0**: success. The value is the byte length of a pending JSON result. `0` means
  there is no result.
- **return < 0**: a status code (table below). The pending result then holds
  `{"code","message"}`.
- `result_len() -> i32` returns the pending result's length.
- `result_read(ptr i32, len i32) -> i32` copies up to `len` bytes into guest memory, clears
  the pending result and returns the number of bytes copied (or `-11`).

| Status | Name |
|---|---|
| -1 | `capability_denied` |
| -2 | `invalid_argument` |
| -3 | `budget_exceeded` |
| -4 | `not_found` |
| -5 | `quota_exceeded` |
| -6 | `too_large` |
| -7 | `risk_blocked` |
| -8 | `approval_required` |
| -9 | `unavailable` |
| -10 | `internal` |
| -11 | `no_result` |

**All imports are always provided**, so a module instantiates regardless of its grants. Each
import is gated at call time. Every refusal is logged and published as an **audit event**:
`Category "audit"`, type `plugin.capability_denied`, `plugin.session_denied` or
`plugin.host_call_budget_exceeded`, `Source PLUGIN`. Audit events are de-duplicated per call
and function. Every import counts against `host_call_budget`. Bytes fields (`[]byte`) are
base64 in JSON.

| Import | Gate | Request → Result |
|---|---|---|
| `log` | always | `{level: debug\|info\|warn\|error, msg, attrs}` → none. msg ≤ 1 KiB, ≤ 16 attrs |
| `serial_read_buffer` | `serial.read` + session bound to the call | `{session_id, from_seq, max_bytes≤64KiB}` → `{data, next_seq}` |
| `serial_send` | `serial.write` + session bound | `{session_id, text≤4KiB}` → none. Sent as `Principal{name:"plugin:<id>", source: PLUGIN}` through `SerialService.Send` (broker TX pipeline: TX mode, risk rules, approvals). Broker codes map to -7/-8/-1/... `{{secret:<handle>}}` in `text` is replaced by the plaintext host-side |
| `http_fetch` | `http.outbound`; URL host[:port] must match the allowlist (redirects re-checked, max 5) | `{method, url, headers, body, timeout_ms}` → `{status, headers, body≤1MiB, truncated}`. http/https only, no userinfo. Header values may contain secret handles |
| `secret_use` | name in `secrets.names` | `{name}` → `{handle}`: an opaque 24-hex handle valid **only for the current call** (≤ 16 per call). Plaintext stays on the host |
| `secret_read` | name in `secrets.names` **and** `secrets.read: true` | `{name}` → `{value}`. Audited (`plugin.secret_read`) |
| `fs_read` | path under a `filesystem` grant | `{path}` → `{data≤4MiB}`. Resolved with `os.Root`: no `..` or symlink escape |
| `fs_write` | path under an `rw` grant | `{path, data≤4MiB}` → none. Atomic temp file + rename; parent directories are created. This is the **only** write path: WASI mounts are read-only |
| `data_read` | the file is listed in manifest `data` | `{name}` → `{data}` |
| `emit_event` | always (budgeted); `session_id` (if set) must be bound | `{type:[a-z0-9_.-]{1,64}, severity, message, session_id, data≤32 keys}` → none. Published as `Category "plugin"`, `Type "plugin.<id>.<type>"`, `Source PLUGIN` |
| `kv_get` | always (private namespace) | `{key}` → `{value, found}` |
| `kv_set` | always; `kv_quota_bytes` counts keys plus values | `{key≤128B, value}` or `{key, delete:true}` → none. Persisted at `<plugins>/<id>/kv.json` |

**Session binding**: a plugin can only touch the sessions that the core passes in
`CallOptions.Sessions` for that invocation. The adapters bind the `session_id` of the request
they serve. A serial-parsing plugin with no grants gets no secrets, no filesystem, no network
and no shell (§75).

## 6. Lifecycle (`Manager`)

State lives at `<Dir>/<id>/state.json`, which is written atomically (temp file + rename, which
is also the swap). Fields: `current`, `previous`, `pending`, `enabled`, `granted`
(approved capabilities), and per-version `signatures` and `sources`. Versions live at
`<Dir>/<id>/versions/<version>-<digest12>/`. Only the current version, the previous version
and a pending version are kept.

| Operation | Behaviour |
|---|---|
| Inspect | Extract, verify the signature, validate and compile-check, then return the manifest, permission summary and signature status. Nothing is installed (§74) |
| Install (archive / Git) | As Inspect, then commit. The plugin starts **disabled**. Without capabilities it is auto-approved; otherwise its status is `pending_approval` |
| Approve | Grants exactly the capabilities of the current version, or approves and **activates** a pending update. An optional `version` must match what the UI displayed |
| Enable | Requires approved grants. Loads the plugin and warms one instance. Load failure gives status `error` |
| Disable | Unloads; the plugin stays installed and its grants are kept |
| Update | Rejected (`conflict`) if the content is identical; rejected (`invalid_argument`) if the id differs. **Capability escalation** (`Escalates(granted, new)` non-empty) gives status `update_pending_approval`: the old version keeps running until Approve. Otherwise the new version is swapped in atomically (`previous = current`) and reloaded. If it fails to load or warm, an **automatic rollback** restores the state and the old instance |
| Rollback | Switches to `previous`. If the previous version needs capabilities that are not currently granted, the result is `approval_required` |
| Remove | Unloads, renames the plugin directory into staging, then deletes it (crash-safe). The KV store is deleted too |
| Start | On boot, reloads every plugin whose state says enabled. Failures are recorded per plugin |

Statuses: `pending_approval`, `disabled`, `enabled`, `error`, `update_pending_approval`.

**Git** (`ExecGit`) runs the system git binary; there is no go-git dependency. The command is:

```
git -c core.hooksPath=/dev/null -c protocol.allow=never -c protocol.https.allow=always \
    -c protocol.file.allow=never -c core.symlinks=false -c submodule.recurse=false \
    -c http.followRedirects=false clone --depth 1 --single-branch --no-tags --quiet \
    [--branch <ref>] -- <url> <dest>
```

- The environment is `HOME=<tmp>`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`,
  `GIT_TERMINAL_PROMPT=0` and `GIT_ASKPASS=/bin/false`. The timeout is 2 min.
- Only `https://` URLs without credentials are accepted. Local `file://` and absolute paths
  are accepted only with `AllowFile` (air-gapped mirrors and tests).
- Refs must match `^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$` and must not contain `..`.
- `GitRunner` is an interface, so tests use a fake.

## 7. Signatures (§78)

- **Digest**: SHA-256 over the sorted lines `"<sha256hex>  <slash-path>\n"` for every
  regular file except `plugin.sig`. Non-regular files are rejected. The digest is identical
  for archive and Git installs.
- **Signed message**: `"csd-plugin-signature-v1\n" + digest + "\n"`.
- **`plugin.sig`**: `{"algorithm":"ed25519","key_id":"<first 16 hex of sha256(pub)>","signature":"<base64>"}`.
- **Trusted keys**: `TrustStore` (`LoadTrustStore(dir)` reads `*.pub` files of the form
  `ed25519:<base64>`).

Policy:

| Situation | Result |
|---|---|
| Valid signature by a trusted key | `signed: true` |
| Missing signature, or signed by an unknown key | Rejected unless `Config.AllowUnsigned`. If allowed, flagged with `signature.warning` and shown in the permission summary |
| Malformed signature, or a trusted key whose signature does not verify | Always rejected (`forbidden`) |

`SignDir(dir, priv)` creates `plugin.sig` (use it in packaging tooling).

## 8. Extension points (adapters)

Each adapter wraps a `Caller` (`*Loaded` or `*Pinned`) and validates whatever the plugin
returns.

| Adapter | Guest functions | Notes |
|---|---|---|
| `Fingerprinter` | `fingerprint {text, session_id}` → `{matched, confidence 0..1, vendor, platform, hostname, model, serial, version, ha_role}` | Text is capped to the last 256 KiB. `Result.Inventory()` gives `contracts.DeviceInventory` with `source:"fingerprint"` |
| `ConsoleToPCAP` | `pcap_begin {}` → `{link_type}`, then `pcap_chunk {text}` → `{packets:[{ts_ns, data, orig_len}]}` (repeated), then `pcap_end {}` → `{packets}` | Input is streamed in **line-aligned chunks** (64 KiB, very long lines are split) to bound memory. Max 1e6 packets. The plugin keeps state between calls, so `Manager.PCAPConverter` pins one instance (`Loaded.Pin`) |
| `EventParser` | `parse_events {lines≤1000, session_id}` → `{events:[{type, severity, message, line, data}]}` | Turned into `contracts.Event` (`plugin.<id>.<type>`, `Source PLUGIN`). Event floods (> lines+16) and bad types are rejected |
| `WorkflowStep` (also `macro_step`) | `workflow_steps {}` → `{steps:[{name, description, params_schema}]}`; `workflow_run {step, session_id, params}` → `{output}` | Names are exposed as `plugin:<id>:<name>`. The run binds `session_id`, so a step can `serial_send` with `serial.write` |
| `RiskRulesProvider` | `risk_rules {}` → `{rules:[contracts.RiskRule]}` | Plugins can **only tighten** policy: `allow` actions are rejected, regexes are compiled, `maintenance_window` is stripped, IDs are prefixed `plugin:<id>:` and scope is validated |
| `MCPToolsProvider` | `mcp_tools {}` → `{tools:[{name, description, input_schema}]}`; `mcp_call {name, arguments, session_id}` → `{text, is_error}` | Requires the `mcp.expose` grant. Tool names are `plugin_<id_sanitised>__<name>`, and a call must use that namespaced name |

`highlighter`, `cli_library`, `config_capture` and `config_deploy` are data or function
points that the vendor service consumes. Data files are read with `Manager.DataFile(id, name)`,
and functions are called with `Loaded.Call`.

## 9. REST API (`Manager.Register(mux)`)

Base path `/api/v1/plugins`. Errors use `{"error": contracts.Error}` with the status mapping
from `docs/02-interfaces.md`. The exception is `approval_required`, which returns **409**
here, because nothing is queued.

| Method & path | Body | Response |
|---|---|---|
| `GET /api/v1/plugins` | – | `Page<Info>` |
| `POST /api/v1/plugins` | archive: raw body (`application/gzip`, `application/zip`, octet-stream) or multipart field `file` | 201 `Info` (disabled, maybe `pending_approval`) |
| `POST /api/v1/plugins/inspect` | archive | 200 `{manifest, permissions, signature}`; nothing is installed |
| `POST /api/v1/plugins/install-from-git` | `{"url":"https://…","ref":"v1.0.0"}` | 201 `Info` |
| `GET /api/v1/plugins/{id}` | – | `Info` |
| `GET /api/v1/plugins/{id}/permissions` | – | `{plugin_id, version, approved, permissions, granted, signature, pending_update}` |
| `POST /api/v1/plugins/{id}/approve` | `{"version":"1.2.3"}` (optional) | `Info` |
| `POST /api/v1/plugins/{id}/enable` | – | `Info` (409 `approval_required` if not approved) |
| `POST /api/v1/plugins/{id}/disable` | – | `Info` |
| `POST /api/v1/plugins/{id}/update` | archive, or JSON `{"url","ref"}` for Git | `Info` (maybe `update_pending_approval`) |
| `POST /api/v1/plugins/{id}/rollback` | – | `Info` |
| `DELETE /api/v1/plugins/{id}` | – | 204 |

`Info` contains:
- identity: `id`, `name`, `version`, `author`, `description`, `extension_points`;
- state: `status`, `enabled`, `approved`, `error`;
- trust and permissions: `signature`, `source`, `permissions` (summary), `granted`, `limits`;
- versions: `previous_version`, `pending_update` (`{version, escalations, permissions, signature}`);
- timestamps: `installed_at`, `updated_at`;
- `stats` (`instantiations`, `calls`, `failures`, `last_init_ns`, `idle_instances`).

The upload size is bounded by `Limits.MaxArchiveBytes` (413 when it is exceeded), and JSON
bodies are bounded to 64 KiB.

## 10. Go guest SDK

The SDK lives in `plugins/sdk/go` (package `csdplugin`). Build a plugin with:

```
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o plugin.wasm .
```

```go
func init() { csdplugin.HandleJSON("fingerprint", fp) }  // main() is never called
func main() {}
```

- The SDK implements the exports with `go:wasmexport`. It keeps pinned buffers in a map until
  `csd_free`, and it converts handler panics into `internal` errors.
- It provides typed wrappers for every import (`SerialSend`, `HTTPFetch`, `SecretUse`, ...).
  Negative statuses come back as `*csdplugin.Error{Code, Name, Message}`.
- Example: `plugins/examples/hello-fingerprinter`.
- The test guest `testdata/kitchensink` exercises every import, every extension point and
  every limit.

## 11. Contracts changes

`contracts.SourcePlugin = "PLUGIN"` was added in `internal/contracts/core.go`. It is the source
of every plugin-originated input, event and audit record.
