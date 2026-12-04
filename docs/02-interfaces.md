# Shared interfaces (wire, config, paths)

These are binding for all components. Types referenced are in `internal/contracts`.

## 1. Filesystem layout (native install)

Source of truth: `installer/install.sh` (`ensure_dirs`, `ensure_pki`, `install_version_dir`) and
[`deploy/README.md`](../deploy/README.md). The state root is **root-owned** so that the unprivileged `csd`
user cannot replace the root-trusted `pki/` tree.

| Path | Purpose | Owner / mode |
|---|---|---|
| `/etc/csd/` | Config directory | root:csd 0750 |
| `/etc/csd/csd.yaml` | Main config (all components read their section). Created once, never overwritten | root:csd 0640 |
| `/etc/csd/trusted-keys/` | Update-bundle signing keys: `*.pub` (minisign) and `revoked` (doc 13 §3.1). Created by the installer, which installs `--trust-key FILE` keys and, on a device without keys, the bundle's `deploy/keys/*.pub` | root:root 0755, files 0644 |
| `/etc/csd/escalate.env` | Optional watchdog tunables (doc 13 §6) | root |
| `/usr/lib/csd/<version>/` | Immutable release: `bin/`, `libexec/` (`install.sh`, `csd-escalate.sh`), `systemd/`, `VERSION`, `MANIFEST` | root:root 0755 |
| `/usr/lib/csd/current`, `previous` | Symlinks to the active and the rollback release | root |
| `/usr/lib/csd/recovery/` | Last known-good `csd-recovery` and `csd-escalate.sh` (+ `VERSION`), promoted only after a healthy upgrade | root:root 0755 |
| `/usr/local/bin/{csd-agent,csd-broker,csd-app,csd-recovery,csdctl}`, `/usr/local/sbin/{csd-install,csd-escalate}` | Symlinks into `current` / `recovery` | root |
| `/var/lib/csd/` | State root (`CSD_STATE_DIR` overrides) | root:csd 0750 |
| `/var/lib/csd/db/` | `csd.db` (SQLite, with `-wal`/`-shm`) and the broker's SSH `known_hosts` | csd:csd 0750 |
| `/var/lib/csd/logs/` | Session logs `<log-key>/<YYYY-MM-DD>/<session-id>.csl` + `.idx` (doc 12 §4) | csd:csd 0750 |
| `/var/lib/csd/files/` | File manager root: `firmware/ configs/ pcap/ exports/ scripts/ bundles/ misc/` (each 0750) | csd:csd 0750 |
| `/var/lib/csd/vault/` | Secrets vault (`master.key`, `keyring.json`, `records/`) | csd:csd 0700 |
| `/var/lib/csd/updates/` | Update service state: uploads, tmp, images, backups, `jobs.json` (`internal/app/update`) | csd:csd 0750 |
| `/var/lib/csd/vendor-profiles/` | Vendor profile releases `releases/<v>/` and the `current` symlink | csd:csd 0750 |
| `/var/lib/csd/acme/` | ACME account key and certificate (`internal/app/acme`) | csd:csd 0700 |
| `/var/lib/csd/pki/` | PKI root | root:csd 0750 |
| `/var/lib/csd/pki/ca/` | Internal CA (keys 0600, CRL) | root:root 0700 |
| `/var/lib/csd/pki/agent/`, `pki/recovery/`, `pki/csdctl/` | `cert.pem`, `key.pem`, `ca.pem` | root:root 0700 |
| `/var/lib/csd/pki/broker/`, `pki/app/` | `cert.pem`, `key.pem` (0600), `ca.pem` | csd:csd 0700 |
| `/var/lib/csd/watchdog/` | Escalation state: `history.jsonl`, `reboots`, `reboot-streak`, `recovery-mode`, `recovery.env`, `maintenance` (doc 13 §6) | root:root 0755 |
| `/var/lib/csd/backups/` | Installer backups `pre-upgrade-*`, `pre-rollback-*`, `pre-restore-*` (`.tar.gz`) and `last-upgrade` | root:root 0700 |
| `/var/lib/csd/system/` | Agent-only: `jobs.json`, `update-state.json` (commit window, anti-rollback `release_seq` floor), `mounts.json`, `staged/<ver>/` (verified core release), `bundles/` (private bundle copies), `releases/<ver>.json` (verified bundle headers) | root:root 0700 |
| `/var/lib/csd/app/` | csd-app state: `tls/` (self-signed cert), `backups/` (configuration ZIPs), `restore/pending.zip` (archive staged by recovery; after the import on start `applied-<ts>.zip`/`failed-<ts>.zip` + `.json` and `last-restore.json`) | csd:csd 0750 |
| `/var/lib/csd/installer/` | Installer records (`masked-units`) | root:root 0755 |
| `/var/lib/csd/recovery/` | Recovery UI `audit.log` and `tls/` (created by `csd-recovery` on first use) | root (created at runtime) |
| `/var/lib/csd-shell/` | Home of local shell sessions | csd-shell:csd-shell 0750 |
| `/run/csd/agent/`, `/run/csd/broker/`, `/run/csd/app/` | `RuntimeDirectory=` of each unit (tmpfs). The agent keeps `dnsmasq/`, `hostapd/` and `mnt/` (SMB credential files) below `/run/csd/agent` | root / csd, 0750 |

Directories created at runtime by the agent (root, under `/var/lib/csd`; not by the installer):

| Path | Content |
|---|---|
| `netsvc/` | `services.json` (persistent network service specs), `iface-pending.json` (unconfirmed management change), `nat-state.json` |
| `dnsmasq/` | DHCP lease files `<id>.leases` |
| `files/pcap/` | One-shot captures `<id>.pcap` (the `files/pcap` directory is csd-owned, the files are written by the agent) |
| `pcap-ring/<id>/` | Pre-trigger ring files |
| `system/` | `jobs.json`, `mounts.json`, `update-state.json` |
| `system/staged/<version>/` | Verified release extracted from a signed bundle (root 0700, one kept); `system/bundles/`, `system/releases/` |
| `mnt/<target-id>/` | Mount points of storage targets (marker `.csd-target`) |
| `run/last-reboot.json` | Reason of the last manual reboot |

Also written at runtime by the app: `/var/lib/csd/app/tls/` (self-signed HTTPS certificate; the installer creates `app/`).

Container profile: the same paths are bind-mounted (`/etc/csd` read-only, `/var/lib/csd` read-write), see
[`14-deployment.md`](14-deployment.md) §3.

**Known gaps.**
- The installer creates `system/` (root 0700) but none of the other agent runtime directories above. The agent creates them on demand
  (`mnt/<id>`, `system/staged`, `run/`, `netsvc/`, ...).
- There is no `plugins/`, `syslog/`, `pcap/` (rings use `pcap-ring/`), `spool/` or `clock.last` in the implemented layout.

## 2. Config file (`csd.yaml`)

```yaml
state_dir: /var/lib/csd
timezone: UTC                    # display only; storage is UTC
database:
  driver: sqlite                  # sqlite | postgres
  dsn: ""                         # postgres DSN; sqlite uses <state_dir>/db/csd.db
agent:
  listen: 127.0.0.1:7443          # internal mTLS; container profile: host bridge IP
  ring_size: 1MiB                 # per serial port
  shell_user: csd-shell
  # optional (defaults shown):
  # allow_root_shell: false
  # sysfs_root: /sys   dev_root: /dev   proc_root: /proc   run_dir: /run/csd/agent
  # include_platform: []            # platform UARTs to expose, e.g. [ttyAMA0]
  # storage_paths: [/, <state_dir>]  # storage health
  # rescan: 10s   health_interval: 10s   max_streams: 32
  # network_services: true          # netsvc (interfaces, DHCP/DNS, NAT, Wi-Fi, NTP, syslog, pcap)
  # management_interfaces: []       # always treated as management (plus app listener IPs + default route)
  # tls: {cert: "", key: "", client_ca: ""}   # manual override of <state>/pki/agent (compat)
broker:
  listen: 127.0.0.1:7444          # internal mTLS
  agent_url: https://127.0.0.1:7443
  session_ring: 256KiB
  lock_ttl: 30s
  # log_sync_interval: 5s          # fsync of session logs while written ("off" = only on close), doc 12 §4.2
  # optional:
  # known_hosts: <state_dir>/db/known_hosts   # SSH TOFU store (broker-writable)
  # max_sessions: 64
  # serial_over_ip:                 # also DB setting "broker.serial_over_ip" (same JSON shape; app-owned)
  #   - {adapter: CONSOLE-01, protocol: rfc2217, address: "192.0.2.10:7001", max_clients: 4, enabled: true}
  #     # adapter = id, identity key or name; wildcard address needs allow_any: true
  # tls: {cert: "", key: "", ca: ""}          # manual override of <state>/pki/broker (compat)
app:
  broker_url: https://127.0.0.1:7444
  agent_url: https://127.0.0.1:7443
  listeners:                      # PUBLIC; explicit only. Never 0.0.0.0 unless configured.
    - { service: web, address: "192.0.2.10:443", tls: self-signed }
    # tls: self-signed (persisted in <state_dir>/app/tls) | uploaded (+ cert_file, key_file)
    #      | plain (loopback only) | acme (M6). Wildcard hosts need allow_any: true on the listener
    #      (or --allow-wildcard).
    # Wildcard option (roaming hosts, installer --listen-any): one dual-stack listener answering on
    # every address of the host. Login is required (ADR-028), but prefer a specific address on the
    # management network anyway.
    # - { service: web, address: "[::]:443", tls: self-signed, allow_any: true }
    # Do not also list "0.0.0.0:443": [::] is dual-stack and already serves IPv4 (the redundant
    # IPv4 wildcard on the same port/service is skipped with a warning, in either order).
  auth:                           # login (ADR-028); users live in the DB (`csd-app user ...`)
    session_idle_timeout: 8h      # 1m..720h; web session ends after this much inactivity
    session_max_lifetime: 168h    # 1m..8760h, >= idle timeout; absolute session lifetime
    # disabled: false             # EMERGENCY/LAB ONLY: no login, every request is admin; loud warning
                                  # at every start, UI banner. Passkey RP ID and second-factor policy
                                  # live in the DB (settings auth.webauthn / auth.policy, admin UI).
log:
  level: info
```

Listener runtime behaviour: a specific listener address that is not assigned to any local interface
(checked at start and every 30 s) is logged at WARN and reported as a degraded `listener_address_missing`
check (naming the address) on the `app` component of the health view; the listener stays bound
(`IP_FREEBIND`) and answers again when the address returns. For self-signed wildcard listeners the
certificate SANs contain the host name, `localhost` and all current interface addresses, and the certificate
is regenerated when an address is missing from it (e.g. after roaming to another network).

Env overrides: `CSD_CONFIG` (path), `CSD_STATE_DIR`, `CSD_LOG_LEVEL`. Every binary accepts `--config`;
command-line flags (e.g. `--listen`, `--state-dir`) override the file only when given explicitly.
`csd-agent` and `csd-broker` also accept `--version` (prints `<name> <version>`) and `--healthcheck`
(queries the running process with its own certificate; exit 0 = ok/degraded, 1 = failing/unreachable),
notify systemd (`READY=1` once listening, `WATCHDOG=1` every `WATCHDOG_USEC/2` while health is not
failing, `STOPPING=1`) and bind with `IP_FREEBIND` (Linux) / retry so a not-yet-configured address does
not fail the start. The build version is `internal/obs.Version` (`-ldflags -X`) for every binary.
Sizes accept `KiB/MiB/GiB`; durations Go syntax.

## 3. Ports

| Port | Bind | Service |
|---|---|---|
| 7443 | loopback / private net | csd-agent internal API (mTLS) |
| 7444 | loopback / private net | csd-broker internal API (mTLS) |
| 443 (or configured) | management interface only | csd-app Web UI + `/api/v1` + `/mcp` |
| 8080 | loopback only | csd-recovery (activated by watchdog/recovery path; may bind mgmt iface in recovery mode) |

## 4. Broker internal API (mTLS, identity `app` only), base `/broker/v1`

Mirrors `contracts.Broker` 1:1:

```
GET    /broker/v1/sessions
POST   /broker/v1/sessions                         OpenSessionRequest -> Session
GET    /broker/v1/sessions/{id}
DELETE /broker/v1/sessions/{id}
POST   /broker/v1/sessions/{id}/input              TXRequest
POST   /broker/v1/sessions/{id}/resize             {"cols","rows"}
PUT    /broker/v1/sessions/{id}/tx-mode            {"mode","owner","principal"}
POST   /broker/v1/sessions/{id}/config-lock        {"principal","ttl"}            -> Lease   (acquire)
PUT    /broker/v1/sessions/{id}/config-lock        {"principal"}                  -> Lease   (heartbeat)
DELETE /broker/v1/sessions/{id}/config-lock        {"principal"}                             (release)
POST   /broker/v1/sessions/{id}/config-lock/force-release  {"principal"}
POST   /broker/v1/sessions/{id}/config-lock/force-takeover {"principal","ttl"}  -> Lease
PUT    /broker/v1/sessions/{id}/settings           {"settings","principal"}
PUT    /broker/v1/sessions/{id}/lines              {"lines","principal"}
POST   /broker/v1/sessions/{id}/break              {"duration","principal"}
PUT    /broker/v1/sessions/{id}/logging            {"mode":"auto|on|off","principal"} (legacy {"enabled":bool} = on/off)
POST   /broker/v1/sessions/{id}/bookmarks          {"comment","principal"}        -> Bookmark
GET    /broker/v1/sessions/{id}/log?from=RFC3339&to=RFC3339&format=text|raw|csl   (streamed download;
                                                   from/to optional = whole session; Content-Type per format)
GET    /broker/v1/sessions/{id}/stream?from_seq=N&tail=1&client_id=..&source=..&interactive=1   (WebSocket)
GET    /broker/v1/sessions/{id}/bookmarks                                     -> Page<Bookmark>
GET    /broker/v1/sessions/{id}/port-state                                    -> {"settings","lines"}
POST   /broker/v1/sessions/{id}/baud-detect        bauddetect.Request (lock required; 409 locked) -> Response
POST   /broker/v1/policy/reload                    -> policy Summary {version, risk_rules, redaction_rules, windows, dropped}
GET    /broker/v1/policy                           -> policy Summary
GET    /broker/v1/approvals?state=&session_id=&source=&limit=                 -> Page<Approval>
GET    /broker/v1/approvals/{approval_id}          -> Approval
POST   /broker/v1/sessions/{id}/approvals/{approval_id}  {"decision":"approve|deny","decided_by"} -> Approval
POST   /broker/v1/sol/reload                       -> SOLReload {listeners, started, stopped, unchanged, failed}
GET    /broker/v1/sol/listeners                    -> {"listeners":[SOLListener]}
GET    /broker/v1/health
```

`DELETE /sessions/{id}` and `DELETE .../config-lock` carry a JSON body `{"principal":Principal}`.
`ttl`/`duration` fields are Go duration strings (`contracts.Duration`); an omitted `ttl` means the
broker default. Errors use the same `{"error": contracts.Error}` envelope as the public API.
`Session.head_seq` is the newest seq in the session ring. `Session.lines` (optional, `contracts.ModemLines`)
is the current DTR/RTS state and `Session.settings` (optional, `contracts.SerialSettings`) the live port
settings of a serial session; the app fills both from
`GET /broker/v1/sessions/{id}/port-state` when the broker omits it. The app also calls
`POST /broker/v1/policy/reload` after every risk/redaction/maintenance-window change (the broker re-reads
the `risk_rules`, `redaction_rules` and `maintenance_windows` tables) and delivers approval decisions for
held TX with `POST /broker/v1/sessions/{id}/approvals/{approval_id} {"decision"}` (404 tolerated).
**Logging state.** `Session.logging` (bool, a log writer is active), `Session.logging_mode`
(`auto` default | `on` | `off`, set via `PUT .../logging`) and `Session.logging_reason`
(`explicit` | `interactive` | `background` | `off`) explaining the effective state, for the UI. Rules:
adapter `background_logging` forces logging on (`background`); otherwise `on` → `explicit`, `off` → `off`
(explicit off overrides the interactive rule until set to `on`/`auto` or the session closes); `auto` logs
while an interactive client is attached (`interactive`). Each change of the effective reason emits a
`logging_changed` session event (`contracts.EvLoggingChanged`, `data: {logging, reason, mode}`).

Stream: server→client **binary** messages, each one `contracts.Frame` encoded **big endian** as:
`u8 dir(1 rx,2 tx,3 event) | u64 seq | i64 ts_ns | u8 len(source) | source | u16 len(client) | client | u32 len | payload`
where payload for events is JSON `SessionEvent`. Client→server: binary = TX bytes.
**TX frames** (dir 2) carry the broker's redacted, line-level view of input (doc 10 §7): one frame per
completed line (secrets as `«redacted»`), nothing while a line is being typed; never raw keystrokes.
`from_seq` is exclusive (frames with seq > from_seq; 0 = live tail); when from_seq is older than the
ring tail the stream starts with an `EvGap` event frame. Query `principal`/`remote` may also be sent.
**Tail replay:** `tail=1` (or `from_seq=18446744073709551615`, `contracts.SeqFromTail` in-process)
delivers every frame still retained in the session ring (tail inclusive), then live. An **interactive
WEB** attach with `from_seq=0` gets tail replay automatically, so a reloaded page is not blank; other
sources keep `0` = live.
**Gap events** (`EvGap`) that report stream loss carry `count` > 0, `data.from_seq`/`data.to_seq` (the
lost seq range, inclusive) and `seq` = `to_seq` (ring, app broker client and web bridge alike). The one
count-less gap is the sequenced `data.reason="agent_restarted"` marker (agent ring reset; number of lost
frames unknown); agent ring overruns (`reason="agent_gap"`) carry `count` but no session seq range.
Clients must not present a gap without a positive count or valid range as lost frames.
**Clean broker restart:** a session suspended by broker shutdown ends its subscriptions *without* an
`EvClosed` frame (clients reconnect with their last seq) and its retained ring is saved to
`<state>/run/broker/rings/<id>.ring` (0600; already TX-redacted). `Restore` seeds the new ring with it,
seqs unchanged, so replay and resume work across the restart. After a crash nothing is seeded.

`OpenSessionRequest` gains `connection` (`contracts.ConnectionTarget`: host, port, bind_address,
host_keys (pinned), options.term) and `credentials` (`contracts.SessionCredentials`: username, password,
private_key, passphrase) for SSH/Telnet (ADR-011). Credentials are held in broker memory only, zeroed on
close, never persisted, logged (`slog.LogValuer` redacts them) or echoed. Without `connection`, the
target is an `ssh_profiles`/`telnet_profiles` id or name (body: `host, port, username, bind_address,
term, connect_timeout, host_keys`; telnet also `login_prompt, password_prompt, login_failure_prompt,
login_timeout`), else `[user@]host[:port]`. Telnet sessions with credentials run a scripted login
(doc 10 §12); `connection.options` may carry the same `login_*`/`password_prompt` keys. Progress is
reported as session event `login` (`contracts.EvLogin`, `data.stage`), never with credential values.

For serial sessions `Session.target` is always the adapter id (a request may name the adapter id,
identity key or adapter name). `Session.head_seq` is the newest ring seq; `Session.log_key` is the log
owner directory (ADR-015: adapter id, `shell-local`, `<kind>-<profile-id>`,
`adhoc-<kind>-<sha256(host:port)[:12]>`). After a broker restart, serial sessions that were open are
restored **with the same id** and a continuing seq, resuming the agent stream from the persisted cursor.

Serial-over-IP listeners come from the config file (`broker.serial_over_ip`) plus the DB setting
`broker.serial_over_ip` (`[]{adapter, protocol raw|rfc2217, address host:port, max_clients, enabled,
allow_any}`; a DB entry replaces a config entry with the same address). The app calls
`POST /broker/v1/sol/reload` after `PUT /api/v1/adapters/{id}/serial-over-ip` (i.e. after writing that
setting). The broker re-reads both sources and reconciles by address: listeners whose spec is unchanged
keep running with their connected clients; removed ones are stopped (their clients disconnected);
changed ones (adapter, protocol, max_clients, allow_any) are stopped and rebound; new ones are bound
synchronously. Addresses that cannot be bound are reported in `failed` (and as `state: "failed"`,
`error` in `listeners`) and retried on the next reload and by the broker's periodic reconcile.
`SOLListener = {adapter, protocol, address, max_clients, state: listening|failed, error, clients}`.

Policy (broker TX filter + log redaction) is loaded from the DB document tables `risk_rules` (body
`contracts.RiskRule` + riskapi fields `kind`, `origin`, `overridden`, `action_override`; user rows are keyed
by the row id; rows with `origin` vendor/plugin mirror a built-in rule and are keyed by the body `id`, e.g.
`vendor.cisco.reload`, so they replace the default with the user's enabled/action override; `kind: 1`
action rows are not TX rules and are ignored by the broker),
`redaction_rules` (body `contracts.RedactionRule`) and `maintenance_windows` (body `risk.Window`), plus
the built-in defaults: vendor profile rules (`vendor.<vendor>.<id>`, scope `vendor:<vendor>`) and global
rules from `vendor-profiles/common.yaml` (`global.<id>`, scope `global`). The app calls
`POST /broker/v1/policy/reload` after changing them.
Until a policy loaded once, automation sources get `unavailable: policy not loaded`; WEB/TCP/RFC2217 pass.

Risk actions (`contracts.RiskAction`): `allow`, `approval`, `confirm`, `block` (severity in that order
within one scope). `confirm`: an interactive source (WEB/RFC2217/TCP) holds the line as an approval with
`context.mode = "confirm"` that the typing user decides in the terminal pane; automation sources
(MCP/REST/MACRO/WORKFLOW/TRIGGER/SYSTEM) get an ordinary approval (`mode = "approval"`). Rules may carry
`consequence` (shown in prompts) and `critical` (approving requires what the global setting
`critical_confirmation` of `/settings/general` says: `click` = nothing, `phrase_run` (default) = type `RUN`,
`phrase_device` = type the device name, `RUN` when it has none; `context.confirm_phrase` / `confirm_mode` carry
the phrase/mode at hold time, `confirm_phrase` is absent for `click`). The server enforces the live setting on
approve; comparison is case-insensitive, trimmed and Unicode (NFKC) normalized, and in `phrase_device` either the
current device name or the name shown in the prompt is accepted. A refusal (400, `details.field = "confirm"`)
carries the `confirm_phrase` and `confirm_mode` the server wants.

Risk scope target of a serial session: device = adapter's linked device; vendor = that device's inventory
vendor, else the app's persisted passive identification (settings key `inventory.identified.<adapterId>`,
JSON `{"vendor": ...}`), normalized to a vendor profile id (id, name or alias; unknown names count as
unknown). While the vendor is unknown, the vendor-scoped `approval`/`confirm`/`block` rules of **all**
vendors apply (never their `allow` rules or vendor-scoped pre-authorizations), so destructive-command
protection does not depend on identification. SSH/Telnet sessions (target = profile) are vendor-unknown by
design; local shell sessions use vendor `linux` (no union, global rules only). The broker caches targets
per session (30 s; 5 s while the vendor is unknown) and drops the cache on every policy reload. Broker
events older than 2 min when imported are stored without live fan-out (no stale notifications).

Interactive refusal details (WS `{"t":"error"}` / HTTP error envelope): `risk_blocked` and
`approval_required` carry `details` `{rule_id, rule_name, scope, consequence?, critical?, command (redacted),
vendor?, device_id?, device_name?, vendor_unknown?}`; `approval_required` adds `approval_id`,
`mode` (`confirm`|`approval`), `confirm_phrase` and `confirm_mode` (critical only); a `risk_blocked` with
`pending_approval_id` means the session is held by that earlier approval. Both also carry `line_erase`
(how to erase the device input line: `del` | `bs` | `ctrl-u` | `del+ctrl-u` | `bs+ctrl-u`, from the target
vendor profile's `line_erase`, default `del+ctrl-u`) and `line_length` (characters the device line may
hold); held approvals store both in `context`. A frame from the holding client that contains `^U`/`^C` or
consists only of erase bytes (BS/DEL/^U/^W/^C) withdraws a held line (approval denied, `decided_by:
withdrawn:<client>`); the web Cancel sends the `line_erase` bytes (one DEL/BS per character, then ^U where
the mode says so) and then `POST /approvals/{id}/deny` with comment `cancelled by user`. An erase is not
trusted until RX echo confirms it: until the device's line (RX display model) no longer shows the old text
(edited in place, or — after a newline — a fresh prompt ending in a prompt marker; a console message alone
does not confirm), the next Enter is also checked against old text + text typed since. No timeout. Every Enter is additionally checked
against the device's echoed current line with the prompt stripped (`#`, `>`, `$`, `%`, `]`, `:` markers,
e.g. `FGT-LAB-A login: execute factoryreset`), even when nothing was typed in this broker process (restart);
the most severe verdict wins. On a clean-suspend restore the broker replays the last 4 KiB of the ring's RX
to the risk filter. The app's broker-approval mirror settles mirrors whose broker approval is no longer
pending (withdrawn → denied with comment `cancelled by user`; expired → denied; approved → approved;
vanished → denied by `system:broker`).
Risk events (category `risk`): `risk.blocked`, `risk.approval_requested`, `risk.preauthorized` with
`session_id`, `adapter_id`, `device_id`, `source` and `data {rule_id, rule_name, scope, client_id, command
(redacted), approval_id?, mode?, vendor?, vendor_unknown?}`; plus the approval store's `approval.*` events.

Persistence used by the broker: `approvals` (document table, written only by the broker: row name =
approval id, body `{"approval": Approval, "hold": {...}}`; reloaded on start, doc 10 §7), `sessions_meta` (record incl. `log_key`, `head_seq`, `tx_mode`; state
`suspended` = open at a clean broker stop), `bookmarks`, `events` (broker ids: ULIDs or
`<type>:<session>:<ts>`; the app's event store re-publishes such rows into its own `ev_<seq>` sequence
within ~1 s and deletes the originals, so they appear in `GET /api/v1/events` and SSE), settings
`broker.agent_cursor/<port key>` (agent stream cursor, JSON `{"epoch":"<X-CSD-Ring-Epoch>","seq":N}`; a bare
number written by older brokers is read as a cursor with unknown epoch) and `broker.serial_over_ip`.
A cursor seq is only valid within its ring epoch: when the agent stream reports a different
`X-CSD-Ring-Epoch` (agent restarted), the broker resumes from the new ring's tail and records one
`EvGap` with `data.reason = "agent_restarted"` and an unknown count (`data.count = "unknown"`).

The broker also hosts adapters' runtime state: it consumes agent hotplug events and keeps the
`adapters` table in sync (via the shared DB). **Only the broker writes adapter presence fields;
the app writes user-configured fields.**

## 5. Public REST API (`csd-app`), base `/api/v1`

State-changing requests (not GET/HEAD/OPTIONS) under `/api/v1/` must carry `X-CSD-Client` (`web`, `rest`
or `mcp`), and requests whose `Origin` does not match `Host` are refused with 403 (ADR-026; `/mcp` only
gets the Origin check). Conventions: JSON; errors `{"error": contracts.Error}` with HTTP status mapped from code
(`not_found`→404, `invalid_argument`→400, `conflict`/`locked`/`tx_denied`→409, `risk_blocked`→403,
`approval_required`→202, `resource_limit`→429, `unavailable`→503); list responses `contracts.Page`;
`Idempotency-Key` honoured on POST. Every request gets a `Principal{name:"anonymous", source:"REST"|"WEB"}`
(header `X-CSD-Client: web` marks the web UI; `X-CSD-Client-Id` carries the client id).

M1 resources:

```
GET    /api/v1/health                              {status:"ok"|"degraded", version, components:[contracts.Health]}
                                                   (app first, then broker, agent, database, vault ... sorted)
GET    /api/v1/system/info                         {version, hostname, platform, arch, go_version, started_at,
                                                    uptime (Go duration), uptime_seconds, timezone}

GET    /api/v1/adapters                            Page<Adapter>   (?configured=false for new ones)
GET    /api/v1/adapters/{id}
PATCH  /api/v1/adapters/{id}                       {name, settings, background_logging, device_id, configured}
                                                   + optional apply_live (default true). With `settings`, the open serial
                                                   session (if any) is updated live under a short config lock taken as the
                                                   caller; response = Adapter + `live:{applied,reason?,session_id?}`.
                                                   A lock held by another client is never forced (applied=false, reason).
POST   /api/v1/adapters/{id}/identify              {"duration":"10s"}
GET    /api/v1/usb/topology                        USBNode

GET    /api/v1/devices          POST /api/v1/devices
GET    /api/v1/devices/{id}     PATCH /api/v1/devices/{id}     DELETE /api/v1/devices/{id}
GET    /api/v1/groups           POST /api/v1/groups   ...      (device groups, §14)

GET    /api/v1/sessions
POST   /api/v1/sessions                            {kind, target, title}   -> Session
GET    /api/v1/sessions/{id}
DELETE /api/v1/sessions/{id}
POST   /api/v1/sessions/{id}/input                 {"text": "..."} | {"data_b64": "..."}
GET    /api/v1/sessions/{id}/output?from_seq=N&wait=5s&max_bytes=65536
                                                   -> {"frames":[Frame], "next_seq":N}
PUT    /api/v1/sessions/{id}/tx-mode               {"mode","owner"}
POST|PUT|DELETE /api/v1/sessions/{id}/config-lock  acquire | heartbeat | release
POST   /api/v1/sessions/{id}/config-lock/force-release | force-takeover
PUT    /api/v1/sessions/{id}/settings              SerialSettings
PUT    /api/v1/sessions/{id}/lines                 {"dtr","rts"}
POST   /api/v1/sessions/{id}/break                 {"duration":"250ms"}
PUT    /api/v1/sessions/{id}/logging               {"enabled":true}
GET    /api/v1/sessions/{id}/bookmarks   POST /api/v1/sessions/{id}/bookmarks {"comment"}
GET    /api/v1/sessions/{id}/log?from=RFC3339&to=RFC3339&format=text|raw|csl   (download)

GET    /api/v1/events?since=<id>&category=..&limit=..
WS     /api/v1/sessions/{id}/stream?client_id=..&from_seq=N

POST   /api/v1/sessions/{id}/resize                {"cols","rows"}
GET    /api/v1/openapi.yaml                        OpenAPI 3.1 description of all of the above
GET    /healthz                                    liveness (outside /api/v1)
```

Output cursor (`/output`, MCP `read_output`, WS `from_seq`): `from_seq` is **exclusive** — frames with
seq > from_seq are returned, 0 = live tail. `next_seq` is the seq of the last returned frame (or the
session `head_seq` if none); pass it back as `from_seq`. Lost frames appear as `ev` frames of type `gap`.
List pagination: `?limit=` (1..1000, default 100) and opaque `?cursor=` from `next_cursor`
(`/events` pages with `?since=<next_cursor>`). Mutating requests reject unknown JSON fields.

Web UI WebSocket protocol (`/api/v1/sessions/{id}/stream`), JSON text messages:
- server→client: `{"t":"rx"|"tx"|"ev","seq":N,"ts":<ns>,"src":"WEB","cid":"..","d":"<base64>","ev":{SessionEvent}}`;
  first message is `{"t":"hello","session":Session,"head_seq":N}`. Errors for a client message (e.g.
  `tx_denied`, invalid input) arrive as `{"t":"error","error":contracts.Error}` without closing the socket.
  A slow browser loses frames, reported as one `ev` of type `gap` (message "websocket client too slow",
  `count`, `data.from_seq`/`to_seq`, `seq` = last lost seq). A pane's first connect sends no `from_seq`
  (ring replay); reconnects send the last seq that pane received.
  Close codes: 1000 after an `ev` of type `closed` (session closed); 1013 (try again later) when the
  stream ended otherwise (e.g. broker restart) — reconnect with `from_seq` = last seen seq.
- client→server: `{"t":"in","d":"<base64>","bid":"<broadcast id, optional>"}` (`bid` becomes
  `TXRequest.broadcast_id`, ≤ 128 chars), `{"t":"resize","cols":N,"rows":N}`,
  `{"t":"ping"}` (server replies `{"t":"pong"}`; also keeps config-lock heartbeats alive for this client).
- Browsers cannot set headers on the upgrade, so the stream principal has source `WEB` and its client id
  from `?client_id=` (send the same id as `X-CSD-Client-Id` on REST calls, e.g. to acquire the lock).
  Cross-origin upgrades are refused.

## 6. MCP (`/mcp`, Streamable HTTP, protocol 2025-06-18+)

Tools (M1): `list_adapters`, `list_devices`, `list_sessions`, `open_session{kind,target}`,
`read_output{session_id, from_seq?, wait_ms?, max_bytes?, strip_ansi?}` → text + `next_seq`,
`send_input{session_id, text, append_newline?}`, `send_and_expect{session_id, text, expect_regex, timeout_ms}`,
`close_session`, `send_break`, `set_tx_mode`, `add_bookmark`, `get_usb_topology`.
Resources: `csd://adapters`, `csd://sessions/{id}/buffer`. All input via MCP is tagged `Source=MCP`
and passes the same risk/redaction pipeline as REST.
Transport: POST JSON-RPC (single or batch) → `application/json` responses; notifications → 202; no SSE
stream (GET → 405); `Mcp-Session-Id` issued on `initialize`, `DELETE /mcp` ends it; versions 2025-06-18
and 2025-03-26; browser `Origin` must match `Host`. Argument errors → JSON-RPC -32602; tool failures →
`isError:true` results carrying the `contracts.Error` JSON. Other packages add tools via
`mcp.ToolProvider` (`Server.Register`).

## 7. mTLS identities

Component identities (cert CN and URI SAN `spiffe://csd/<name>`): `agent`, `broker`, `app`, `recovery`,
`csdctl`. Authorization matrix:

| Caller → Server | Allowed |
|---|---|
| broker → agent | serial/*, pty/*, usb/*, events, health |
| app → agent | usb/topology, usb/identify, network/*, services/*, pcap/*, system/*, storage/*, health, events |
| app → broker | everything under /broker/v1 |
| recovery → agent | system/* (read, rollback, power), health |
| csdctl → agent | pki/* (`issue`, `revoke`, `certs`, `ca`: csdctl only), system/* (read, write, update, rollback; not power/packages) |
| any identity → agent | `pki/renew` (own identity only), `pki/crl` |
| agent → agent, broker → broker | own `health` (for `--healthcheck`) |

The agent hosts the CA (`<state>/pki/ca`) and renews its own certificate locally; the broker (and other
components) renew at 2/3 lifetime through `POST /agent/v1/pki/renew` and load the CRL from
`GET /agent/v1/pki/crl`. PTY resize is `POST /agent/v1/pty/{key}/resize` (`PUT .../size` is a
deprecated alias). Port keys are one path segment and may be path-escaped.

## 8. Cross-links

Full agent API: [09-host-agent-api](09-host-agent-api.md). Full REST: [06-rest-api](06-rest-api.md).
Full MCP: [07-mcp](07-mcp.md). Proposed additions to this contract, not yet accepted:
- `OpenSessionRequest.credentials` / `connection` ([ADR-011](decisions/ADR-011-credential-delivery-to-broker.md));
- authz rows `* → pki/renew (self)`, `app → exec/*, vault/*, storage/*` ([ADR-010](decisions/ADR-010-vault-key-protection.md), [ADR-012](decisions/ADR-012-script-execution-host.md), [ADR-017](decisions/ADR-017-pki-clock-and-expiry.md));
- broker endpoints added by [10-session-broker](10-session-broker.md) §14: `PUT /broker/v1/policy/risk`, `PUT /broker/v1/policy/redaction`, `POST /broker/v1/sessions/{id}/approvals/{approval_id}`, `input?check_only=1`, `tx-acquire`, `sol/listeners`, `baud-detect`, `readonly_allow_sources` ([ADR-022](decisions/ADR-022-risk-policy-ownership-and-tx-queues.md));
- `X-CSD-Mgmt-Peers` / `MgmtContext` ([ADR-027](decisions/ADR-027-container-internal-reachability-and-mgmt-peers.md));
- `X-CSD-Client` required on state-changing requests ([ADR-026](decisions/ADR-026-no-auth-web-hardening-and-listener-safety.md));
- recovery activation, and port 8443 in recovery mode ([ADR-016](decisions/ADR-016-recovery-independence.md)).

## 9. Terminal highlight rules (`GET /vendors/{id}/highlight`)

`{vendor, rules:[{class, pattern, flags?, group?}]}`: vendor rules first, then the shared `common.yaml` rules
(the same list is the web `GENERIC_RULES` fallback). `pattern` is valid in RE2 and JavaScript (no inline flags,
named groups, lookaround or backreferences; `flags` is `i` or empty). `group` (added; optional, 1-9) colours only
that capture group, the rest of the match is context. Overlaps: earliest start, then earlier rule, then longer.
Text the device already coloured is never recoloured.

| class | palette slot (theme maps Light/Dark) | meaning |
|---|---|---|
| prompt | 2 green bold | device prompt |
| keyword | 4 blue bold | config verbs (`config edit set unset next end show get diagnose`, `no shutdown`, ...) |
| section | 6 cyan bold | config path after `config`, first Junos path word, block headers |
| key | 6 cyan | attribute after `set`/`unset`, `Key: value` labels |
| string | 10 bright green | `"quoted"` |
| number | 11 bright yellow | plain numbers |
| range | 11 bright yellow bold | `1,200-201,4088-4094`, `10-20` |
| ip / cidr / ipv6 | 5 magenta (cidr bold) | addresses |
| mac | 4 blue | MAC addresses |
| interface | 6 cyan | `port19`, `Gi0/1`, `ge-0/0/0` |
| enabled / disabled | 2 green bold / 1 red | `enable up active` / `disable down err-disabled` |
| success | 2 green | explicit OK messages |
| warning | 3 yellow bold | warnings |
| error | 9 bright red bold | `Login incorrect`, `Command fail`, `% Invalid input` |
| comment | 8 bright black | `#` / `!` comment lines |
