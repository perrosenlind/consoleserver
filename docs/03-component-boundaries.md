# 03 — Component Boundaries

Status: design (v1). Binding inputs: [`00-requirements.md`](00-requirements.md) (§-numbers),
[`01-architecture.md`](01-architecture.md) (ADR-001…006), [`02-interfaces.md`](02-interfaces.md),
`internal/contracts`, and the proposed ADRs in [`decisions/`](decisions/) (ADR-007…019).

This document fixes, for every logical service:
- what it is responsible for;
- which data it **owns**, meaning it is the only writer;
- which interfaces it provides and consumes;
- what privileges it may hold;
- what happens when it fails.

The process packaging (which logical services share an OS process) is set by 01 §2 and
[`14-deployment.md`](14-deployment.md). Boundaries here are **logical**: they hold whether a service runs
in-process or as a separate container.

## 1. Overview

```mermaid
flowchart TB
  subgraph Public["Public listeners (explicit bind only, §33/§90)"]
    B[Browser / REST client / MCP client]
    LAB[Lab equipment: syslog, TFTP/FTP/SFTP/HTTP clients, Serial-over-IP clients]
  end
  subgraph APP["csd-app (user csd)"]
    API[api gateway]
    WEB[webui]
    MCP[mcp]
    WF[workflow + macro + script + schedule]
    TRG[trigger + syslog + notify]
    FILES[files + transfer]
    SEC[secrets]
    VEN[vendor]
    PLG[plugin manager]
    CFG[configmgmt]
    STO[storage / retention]
    UPD[update]
    BAK[backup]
    RISK[risk]
    PAL[palette]
    NET[netcfg]
  end
  subgraph BRK["csd-broker (user csd)"]
    SESS[sessions, TX modes, locks, logging, SoIP, SSH/Telnet]
  end
  subgraph AGT["csd-agent (root)"]
    HW[serial FDs, PTYs, USB, netlink, nftables, dnsmasq, hostapd, chrony, tcpdump, mounts, exec runner, vault KEK, PKI CA, system]
  end
  REC["csd-recovery (root, idle)"]
  DB[(SQLite / PostgreSQL)]
  FS[(state dir files)]

  B --> API
  B --> WEB
  B --> MCP
  LAB -->|syslog, file transfer| TRG
  LAB --> FILES
  LAB -->|raw TCP / RFC2217| SESS
  API & MCP & WF & TRG & CFG --> SESS
  API & NET & FILES & STO & UPD & WF --> HW
  SEC -->|vault/unwrap| HW
  SESS -->|serial/*, pty/*| HW
  REC -->|system/*, or direct per ADR-016| HW
  APP --> DB
  SESS --> DB
  SESS --> FS
  APP --> FS
```

Process ↔ logical service mapping (from 01 §2):

| Process | Unix user | Logical services |
|---|---|---|
| `csd-agent` | root | host agent |
| `csd-broker` | csd | session broker (includes Serial-over-IP, SSH/Telnet clients, logging writer) |
| `csd-app` | csd (+`CAP_NET_BIND_SERVICE`, ADR-008) | api, webui, mcp, workflow (macro, script, schedule), trigger (events, syslog receiver, notify), files (transfer servers/clients), secrets, vendor, plugin, configmgmt, storage, update, backup, risk, palette, netcfg |
| `csd-app --services=edge` (container profile, ADR-009) | csd | trigger/syslog receiver, files/transfer servers |
| `csd-recovery` | root (restricted caps, ADR-016) | recovery |
| `csdctl` | invoking admin (root for PKI) | admin CLI |

Sub-processes spawned by the agent: `csd-shell` PTY shells (§30), `csd-script` runner scopes (ADR-012),
`dnsmasq`, `hostapd`, `tcpdump`, `chronyd` (as a distro service, configured by the agent).

## 2. Cross-cutting rules

1. **Single owner per datum.** A table or file tree has exactly one writing service (§7 below). Other
   services read it through the owner's Go interface, or read-only through the DB. Two writers are never
   reconciled after the fact.
2. **Privilege is concentrated.** Only `csd-agent` (and `csd-recovery`, ADR-016) runs as root. No app
   service shells out to privileged tools. Network-changing code runs behind a command-runner interface
   with a fake for tests (`CLAUDE.md`).
3. **All app → broker and app/broker → agent calls cross an interface defined in `internal/contracts`**,
   for example `contracts.Broker`. In-process implementations and mTLS clients are interchangeable (01 §2).
4. **The `Principal` is carried end to end.** Every mutating call carries a `contracts.Principal` with
   `Source`. The broker and agent record it in audit events. In v1 the name is `anonymous` (ADR-006).
5. **Every queue is bounded** (§92). Each service section names its queues and their overflow behaviour.

## 3. Host Agent (`csd-agent`)

| Aspect | Definition |
|---|---|
| Requirements | §2, §5, §6, §7, §30, §46–§53, §55, §67, §76, §77, §79, §81 |
| Responsibilities | **Serial I/O pump** (ADR-001): opens `/dev/ttyUSB*`/`/dev/ttyACM*`, applies termios, reads continuously into a per-port ring (1 MiB default), single TX writer (the broker), BREAK, DTR/RTS. **PTY host** for local shells as `csd-shell`. **USB**: topology, persistent `AdapterIdentity.Key` derivation, hotplug, instability detection (`usb.unstable`), Identify (§6). **Network**: interfaces, VLANs, addresses, routes, nftables table `inet csd` (NAT/forwarding §51), network tools (ping, traceroute, DNS lookup, neighbours, TCP test; these need `CAP_NET_RAW` for interface binding). **Services**: dnsmasq instances (DHCP §49 / DNS §50), hostapd (§52), chrony client/server (§53). **PCAP**: tcpdump captures and disk rings (§41, §55). **Storage**: mount/unmount of USB, SSD, SMB and NFS targets (§67). **Exec runner**: scripts as `csd-script` (ADR-012). **Vault KEK** holder (ADR-010). **Internal CA** (ADR-005, ADR-017). **System**: health (CPU, RAM, temperature, undervoltage/throttling §76), time and `time_synced`, packages and OS update, reboot, shutdown, watchdog feeding (§81). |
| Owned data | `/var/lib/csd/pki/` (CA, KEK, component certs), per-port RX rings (RAM), `/var/lib/csd/pcap/` rings, `/var/lib/csd/run/scripts/`, generated config files under `/run/csd/` (dnsmasq, hostapd, nft), host event sequence. **No DB tables**: the agent is stateless with respect to the DB, and desired state arrives from the app. |
| Provides | `/agent/v1/*` over mTLS on port 7443 (see [`09-host-agent-api.md`](09-host-agent-api.md)). Serial streams use the AgentFrame encoding (`contracts` agent.go). Long-poll `HostEvent`s at `events`. |
| Consumes | Linux kernel interfaces (sysfs, netlink, termios, inotify), distro binaries listed above, systemd D-Bus (units, scopes, reboot), hardware watchdog `/dev/watchdog`. |
| Privilege | root (native systemd) or a privileged container with `network_mode: host` (01 §2). It is the **only** component that may hold `CAP_NET_ADMIN`, `CAP_NET_RAW` or `CAP_SYS_ADMIN` (mounts), or open `/dev/tty*` (§2, §92). |
| Authorization | It serves callers per the matrix in 02 §7 plus the additions in ADR-010, ADR-012 and ADR-017 (02 §8): `broker` → serial, pty, usb, events, health; `app` → usb topology/identify, network, services, pcap, storage, exec, vault, system, health, events; every identity → `pki/renew` for itself; `recovery` → system, health; `csdctl` → pki, system. |
| Bounded resources | per-port ring (1 MiB), per-stream TX queue (64 KiB, back-pressures the broker's mTLS stream, never the RX path), host event ring (4096 events), exec concurrency 2, pcap quota (doc 15). |
| Desired-state model | The agent applies *desired state documents* (network, services) **transactionally**. A change touching the management path uses confirm-with-auto-revert (doc 09). The agent persists only "last applied" snapshots under `/var/lib/csd/run/agent/`, so it can reapply at boot before the app is up (§79). |

## 4. Session Broker (`csd-broker`)

| Aspect | Definition |
|---|---|
| Requirements | §8–§10, §15, §16–§21 (logging, bookmarks, replay data, redaction stage), §29, §35, §43 (risk stage), §92 |
| Responsibilities | Owns **logical sessions** (ADR-001/002): serial (via agent stream), SSH and Telnet (in-process, credentials per ADR-011), local shell (via agent PTY). Client attachments and cursors; TX modes (§9, ADR-003, ADR-018); config-lock leases (§10); TX FIFO and policy pipeline (mode check → risk → redaction for the log copy; ADR-002, ADR-019); fan-out to consumers; **log writer** (`.csl` segments + `.idx`, ADR-004, ADR-015); shadow pre-trigger logs (ADR-014); Serial-over-IP listeners, raw TCP and RFC 2217 (§35); broadcast dispatch (§15, ADR-018); adapter presence sync from agent hotplug events (02 §4). |
| Owned data | DB: **presence columns** of `adapters` (state, dev_node, first_seen, last_seen, reconnect_count), `session_history`, `log_segments`, `bookmarks` (broker-created; the app can edit comments through the broker). Files: `/var/lib/csd/logs/**`. RAM: session rings (256 KiB default), lock leases, attachments. |
| Provides | `contracts.Broker` (in-process) / `/broker/v1/*` over mTLS on 7444 (02 §4). Stream frames in the binary `contracts.Frame` encoding. Public sockets: Serial-over-IP listeners only. |
| Consumes | Agent serial, pty, usb and events endpoints; risk-rule and redaction-rule sets **pushed by the app** (the broker caches the compiled rules and refuses to start TX for a session without a rule set version, failing closed for automation sources); approval decisions pushed by the app; `SessionCredentials` inside `OpenSessionRequest` (ADR-011). |
| Privilege | Unprivileged user `csd`. No `/dev` access. In the container profile: host network, `NET_BIND_SERVICE` only (ADR-009). |
| Bounded resources | session ring 256 KiB; per-session TX queue (256 entries / 64 KiB); per-consumer cursor (never buffers beyond the ring; slow consumers get `EvGap`); log-writer channel (1 MiB per session; overflow → `EvLogOverflow`); approval-held TX (1 held line per session per client). |
| Not responsible for | Risk-rule *storage* and approval UI (risk service), credentials storage (secrets), fingerprinting (vendor; the broker only exposes RX as a consumer feed). |

The broker evaluates risk inside the TX pipeline because it is the single point every byte passes through
(§43 "regardless of source"). Rules and approvals are authored and persisted by the app's risk service.

## 5. App sub-services (`csd-app`)

All run as user `csd` in one process (Pi profile) and talk only through `internal/contracts` interfaces.

### 5.1 API gateway (`api`)

| Aspect | Definition |
|---|---|
| Requirements | §31, §33, §34, §90 |
| Responsibilities | HTTPS listeners per `listeners` config (explicit bind addresses, never `0.0.0.0` by default); TLS certificates (self-signed, uploaded, ACME §34); routing of `/api/v1`, `/mcp`, `/ws` and static web assets; `Principal` resolution middleware (ADR-006; anonymous in v1); `authz.Allow` hook; idempotency-key cache (bounded LRU, 24 h, 10 000 keys); error envelope; request-size limits; `jobs` resource registry. |
| Owned data | `listeners`, `certificates`, `jobs`, `settings` (global UI/API settings). |
| Provides | Public REST ([`06-rest-api.md`](06-rest-api.md)), WebSocket terminal streams. |
| Consumes | Every other app service interface; broker. |
| Privilege | csd; `CAP_NET_BIND_SERVICE` for 443. |

### 5.2 Web UI (`webui`)

Embedded static Preact/xterm.js bundle (`go:embed`), served by the gateway with a strict CSP
([`04-threat-model.md`](04-threat-model.md) §6.7). It owns no data server-side. Per-browser layout state
(pop-outs, §12) is persisted through the `workspaces` API. Covers §11, §12, §13, §28, §58, §59, §83.

### 5.3 MCP server (`mcp`)

| Aspect | Definition |
|---|---|
| Requirements | §32, §30, §43 |
| Responsibilities | MCP Streamable HTTP at `/mcp`. It maps tools, resources and prompts onto the same service interfaces as REST ([`07-mcp.md`](07-mcp.md)). It tags every input `Source=MCP`, strips ANSI and bounds output sizes, and applies redaction to returned text (ADR-019 §4). |
| Owned data | None persistent; MCP session state in RAM (bounded: 32 MCP sessions, 8 concurrent tool calls each). |
| Consumes | broker, workflow, files, network tools (via netcfg/agent), pcap, risk. |

### 5.4 Workflow engine (`workflow`, incl. macro, script, schedule)

| Aspect | Definition |
|---|---|
| Requirements | §36–§39, §14, §15 |
| Responsibilities | Macro execution (expect-like), workflow DAG execution with persisted run state (resumable after restart, run state `interrupted` → resume), typed inputs, expression evaluation, dry-run/impact preview, schedules (once, interval, cron; gated on `time_synced`, ADR-017), script library and runs (executed via agent `exec/runs`, ADR-012). Details: [`11-workflow-engine.md`](11-workflow-engine.md). |
| Owned data | `macros`, `workflows`, `workflow_versions`, `workflow_runs`, `run_steps`, `schedules`, `scripts`, `script_runs`. |
| Consumes | broker (sessions as `Source=WORKFLOW`/`MACRO`), agent exec and network tools, files, configmgmt, risk (approval steps), trigger/notify, secrets (resolve to env for scripts), plugin (plugin steps). |
| Limits | 4 concurrent workflow runs, 2 concurrent scripts (01 §11); per-run step parallelism ≤ 4. |

### 5.5 Events / triggers (`trigger`, incl. syslog receiver and notify)

| Aspect | Definition |
|---|---|
| Requirements | §40–§42, §54, §76, §16 (event stream) |
| Responsibilities | Event store and query (`events`); trigger matching on console RX (as a broker consumer per session, `Source=TRIGGER`) and on syslog; trigger actions (event, bookmark, webhook, ntfy, start logging, start PCAP, run macro, run workflow); pre-trigger capture assembly (ADR-014); **syslog listeners** (ADR-008) and syslog file storage; notification delivery with retry (bounded queue of 1024 deliveries, exponential backoff, max 24 h); health-event fan-in from agent `HostEvent`s. |
| Owned data | `events`, `triggers`, `notification_targets`, `syslog_listeners`; files `/var/lib/csd/syslog/**`. |
| Consumes | broker (Attach, non-interactive), agent events, pcap (via agent), workflow, secrets (webhook tokens). |
| Privilege | `CAP_NET_BIND_SERVICE` (syslog on 514). In the container profile it runs in the `edge` instance (ADR-009). |

### 5.6 Files and transfer (`files`)

| Aspect | Definition |
|---|---|
| Requirements | §57–§61, §72 (bundle file output) |
| Responsibilities | File manager over `/var/lib/csd/files/` (and storage-routed targets): directory operations, upload/download, rename, move, delete, SHA-256; text editor backend (read/write with optimistic concurrency via ETag); diff computation; **file-transfer servers** (TFTP, HTTP, HTTPS, FTP, SFTP, SCP — pure Go, bound to selected interface addresses); **file-transfer clients** (`transfer_jobs`). Path canonicalization and confinement (no symlink escape) are enforced here. |
| Owned data | `file_objects`, `file_transfer_services`, `transfer_jobs`; files under `files/`. |
| Consumes | storage (target resolution), secrets (SFTP/FTP credentials), agent (none for the servers; addresses come from netcfg). |
| Privilege | csd + `CAP_NET_BIND_SERVICE` (69, 21, 80). SFTP defaults to 2222 so it does not collide with the host sshd. |

### 5.7 Secrets (`secrets`)

| Aspect | Definition |
|---|---|
| Requirements | §71, §70 |
| Responsibilities | Encrypted vault with envelope encryption (ADR-010). **Write-only API**: create, replace, delete, list metadata, and *use* (internal only: `Resolve(ref)` returns plaintext to in-process callers, never via REST or MCP). Export and import for backups under an export passphrase (argon2id + XChaCha20-Poly1305, doc 12). Sealed mode. |
| Owned data | `secrets` (metadata + ciphertext), `/var/lib/csd/vault/` (`dek.wrapped`). |
| Consumes | agent `vault/unwrap`, `vault/rewrap`. |
| Callers of `Resolve` | broker session open path (via the app, ADR-011), workflow/script env mapping, files (transfer credentials), notify (tokens), netcfg (Wi-Fi PSK sent to the agent), api (TLS private key), plugin manager (secret refs granted to a plugin, through a host function only). Every resolve is audited (`audit.secret_used`, without value). |

### 5.8 Vendor / profile service (`vendor`)

| Aspect | Definition |
|---|---|
| Requirements | §22–§25, §56, §62–§63 (procedure definitions), §43 (vendor risk patterns), §21 (vendor redaction) |
| Responsibilities | Load data-only vendor profiles (`vendor-profiles/*.yaml` + installed vendor-library bundles); fingerprinting of RX (broker consumer; writes `DeviceInventory` fields whose `Locked=false`); highlighting rules (served to the web UI); offline CLI library search; autocomplete; console→PCAP conversion (§56; FortiGate `diagnose sniffer packet` built in, other parsers via plugin extension point `console_pcap`); prompt regexes and `line_kill` sequences for ADR-019. |
| Owned data | `vendor_profiles`; `devices.inventory` fingerprint-sourced fields (manual fields are written by api). |
| Consumes | broker (Attach), plugin manager (fingerprinter, highlighter, cli_library, console_pcap extension points). |

### 5.9 Plugin manager (`plugin`)

| Aspect | Definition |
|---|---|
| Requirements | §73–§75 |
| Responsibilities | Install from upload or Git, verify signature, show requested capabilities, record grants, update, disable, remove; host wazero runtimes with memory and wall-clock time limits (wazero has no fuel metering); dispatch extension-point calls; implement host functions as **brokered capabilities** that call other services (never raw OS access). See [`08-plugin-abi.md`](08-plugin-abi.md). |
| Owned data | `plugins`, `plugin_grants`; `/var/lib/csd/plugins/<id>/<ver>/`. |
| Limits | 4 concurrent plugin instances (01 §11). |

### 5.10 Configuration management (`configmgmt`)

| Aspect | Definition |
|---|---|
| Requirements | §62–§66 |
| Responsibilities | Config capture procedures (vendor-defined or plugin `config_capture`); noise stripping; snapshot storage; deployment with **mandatory pre-change backup** (§64): a deployment cannot reach `applying` without a fresh `config_snapshots` row for the target, unless `backup_impossible` was surfaced and acknowledged; preview (diff, commands, target, expected operation, §65); post-change verification and rollback via the most reliable path, preferring serial (§66). It runs as a job and uses the broker with `Source=WORKFLOW` when invoked from a workflow, or `REST`/`MCP`/`WEB` otherwise. It honours ADR-018 (acquires exclusive TX for the deployment). |
| Owned data | `config_snapshots`, `config_deployments`; files under `files/configs/`. |

### 5.11 Storage and retention (`storage`)

| Aspect | Definition |
|---|---|
| Requirements | §67, §68, §69 |
| Responsibilities | Storage target registry; per-category routing (logs, pcap, firmware, backups, exports, syslog); mount requests to the agent; quota accounting; retention sweeps (age, size, disk-utilization purge); **the DB is pinned to local disk** (never routed to SMB/NFS). See [`12-storage.md`](12-storage.md). |
| Owned data | `storage_targets`, `storage_routing`, `retention_policies`. |
| Consumes | agent `storage/*`; it deletes files owned by other services **only** through their deletion interface (broker for logs, trigger for syslog, files for user files), so that their indexes stay consistent. |

### 5.12 Updates (`update`)

Requirements §77, §78. Online and offline bundle verification, staging, pre-update backup (via backup),
install through agent `system/update`, health-gated commit, rollback. Owns `updates` and
`/var/lib/csd/updates/`. See [`13-update-recovery.md`](13-update-recovery.md).

### 5.13 Backup (`backup`)

Requirements §70, §72. Full-configuration export/import (DB rows of all configuration tables, plugin
metadata, vendor profile overrides, secrets re-encrypted under an export passphrase or excluded).
Diagnostics bundles (§72) with redaction before export. Owns `backups` and `files/bundles/`.

### 5.14 Risk (`risk`)

| Aspect | Definition |
|---|---|
| Requirements | §21, §43–§45 |
| Responsibilities | CRUD and compilation of `risk_rules` and `redaction_rules` (global, vendor, device, profile scope); maintenance windows; approval queue (create, decide, expire; grouped broadcast approvals, ADR-018). It pushes compiled rule sets (versioned) and approval decisions to the broker. It also evaluates non-terminal actions (for example `config.apply`, network changes, MCP file deletion) via `risk.Evaluate(action, target, principal)`. |
| Owned data | `risk_rules`, `redaction_rules`, `maintenance_windows`, `approvals`. |

### 5.15 Palette (`palette`)

Requirements §27, §28. A deterministic grammar and entity resolver (ADR-013); stateless; reads entity names
from other services. Its output is a list of proposed REST operations; it never executes anything itself.

### 5.16 Network configuration (`netcfg`)

| Aspect | Definition |
|---|---|
| Requirements | §46–§53, §79 |
| Responsibilities | Persistent **desired network state**: interfaces, VLANs, addresses, routes, NAT rules, dnsmasq instances, DNS records, Wi-Fi APs, NTP. It validates the state (address conflicts, overlap with the management subnet, interface existence), renders it into agent desired-state documents, and drives the confirm-with-auto-revert flow for changes affecting the management path. On startup it reconciles the agent with the DB, re-enabling only items with `persist=true` (§79). |
| Owned data | `net_interfaces`, `net_vlans`, `net_addresses`, `net_routes`, `nat_rules`, `dnsmasq_instances`, `dns_records`, `wifi_aps`, `ntp_config`. |
| Consumes | agent network, services, system/time; secrets (Wi-Fi PSK). |

## 6. Recovery (`csd-recovery`) and `csdctl`

| Aspect | `csd-recovery` | `csdctl` |
|---|---|---|
| Requirements | §81, §82 | §92 operational tooling |
| Responsibilities | Fixed action set per ADR-016: status, journal view, rollback, restore backup, basic mgmt network, restart units, reboot, shutdown, unseal vault | PKI init/issue/revoke, backup/restore offline, diagnostics bundle offline, DB migrate/check |
| Owned data | `/var/lib/csd/recovery/audit.log`, `/opt/csd/recovery/` | none |
| Privilege | root, reduced capability bounding set (ADR-016) | invoked as root for PKI |
| Independence | Installed outside `/opt/csd/releases/`; does not link plugins, vendor profiles or the DB driver for writes (read-only DB access for status, optional) | — |

## 7. Data ownership matrix

"W" means sole writer; "R" means reads directly from the DB or files. Every other access goes through the
owner's interface.

| Table / files | Owner (W) | Direct readers (R) |
|---|---|---|
| `adapters` (presence cols) | broker | api, vendor, palette |
| `adapters` (user cols: name, settings, background_logging, device_id, configured) | api | broker |
| `devices`, `groups`, `device_groups` | api (manual) / vendor (fingerprint fields, unlocked only) | all |
| `connection_profiles` | api | workflow, configmgmt |
| `sessions_persistent` | api | broker reconciler (via app) |
| `session_history`, `log_segments`, `bookmarks`, `logs/**` | broker | api (search/export), trigger, storage |
| `workspaces` | api | palette |
| `macros`, `workflows`, `workflow_versions`, `workflow_runs`, `run_steps`, `schedules`, `scripts`, `script_runs` | workflow | api, mcp |
| `events`, `triggers`, `notification_targets`, `syslog_listeners`, `syslog/**` | trigger | api, mcp, backup |
| `risk_rules`, `redaction_rules`, `maintenance_windows`, `approvals` | risk | api |
| `file_objects`, `file_transfer_services`, `transfer_jobs`, `files/**` | files | api, mcp |
| `pcap_captures` (metadata), `pcap/**` rings | trigger/api request; the agent writes the capture files; `pcap_captures` rows are written by **files** (the capture-metadata owner) | api |
| `config_snapshots`, `config_deployments` | configmgmt | api |
| `net_*`, `nat_rules`, `dnsmasq_instances`, `dns_records`, `wifi_aps`, `ntp_config` | netcfg | api |
| `storage_targets`, `storage_routing`, `retention_policies` | storage | all |
| `plugins`, `plugin_grants`, `plugins/**` | plugin | api |
| `vendor_profiles` | vendor | api |
| `secrets`, `vault/**` | secrets | — (nobody) |
| `listeners`, `certificates`, `jobs`, `settings` | api | all |
| `updates`, `/var/lib/csd/updates/**` | update | recovery (R) |
| `backups`, `files/bundles/**` | backup | recovery (R) |
| `pki/**` | agent | components read their own dir |
| `schema_migrations` | the process that runs migrations (app at startup; broker waits for schema version ≥ required) | all |

Migration ordering: `csd-app` runs migrations. `csd-broker` checks `schema_migrations` at start and waits
(with backoff, reporting `degraded`) until the schema is at least the version it was built for. Migrations
are additive-first (expand → migrate → contract across two releases) so that rollback to N−1 stays possible
(doc 13).

## 8. Interface summary

| Provider | Interface | Consumers | Transport |
|---|---|---|---|
| agent | `/agent/v1` control + serial/pty streams | broker, app, recovery, csdctl | mTLS HTTPS/WebSocket, 7443 |
| broker | `contracts.Broker` / `/broker/v1` | app (api, mcp, workflow, trigger, vendor, configmgmt) | in-process or mTLS 7444 |
| broker | Serial-over-IP (raw TCP, RFC 2217) | lab/mgmt TCP clients | public, explicit bind |
| app/api | `/api/v1`, `/ws`, static web | browser, REST clients | public HTTPS |
| app/mcp | `/mcp` | MCP clients | public HTTPS |
| app/trigger | syslog UDP/TCP | lab equipment | public, explicit bind |
| app/files | TFTP/FTP/HTTP(S)/SFTP/SCP servers | lab equipment | public, explicit bind |
| app/risk | rule-set push, approval decisions | broker | in-process call or mTLS (`/broker/v1/policy`, part of "everything under /broker/v1") |
| recovery | recovery UI | operator | loopback 8080; mgmt 8443 in recovery mode |

## 9. Failure domains and crash survival (§80)

Each process is a failure domain. systemd (native) or the container runtime restarts it (`Restart=always`,
`RestartSec=1s`, start-limit 5 per 60 s before watchdog escalation per doc 13).

### 9.1 What survives each crash

| Crash of → / Effect on ↓ | csd-app | csd-broker | csd-agent | csd-recovery | Host reboot / power loss |
|---|---|---|---|---|---|
| Physical serial FD open | yes | yes (the agent keeps the FD open and keeps reading into its ring) | **no**: FDs close; reopened on agent restart by broker reconcile | yes | reopened after boot for adapters with persistent sessions / background logging (§79) |
| Serial RX not lost | yes | yes, if the outage < agent ring coverage (1 MiB ≈ 91 s at 115 200 baud full rate); otherwise an explicit `gap` (ADR-001) | lost during the outage (no reader) → `EvDeviceGone`/`EvDeviceBack` and `gap` recorded | yes | lost while down |
| Logical sessions (serial) | yes | recreated from `sessions_persistent` + agent port state; same session id restored for persistent sessions; attachments must reconnect | sessions go `degraded`, then return to `active` when the port reappears | yes | recreated |
| SSH/Telnet sessions | yes | **lost** (TCP state in-process); the app reopens `persistent` ones (ADR-011) | yes (no agent dependency, except `bind_interface`) | yes | reopened if persistent |
| Local shell sessions | yes | the PTY stays open in the agent; the broker reattaches by `pty:<id>` key with resume-from-seq | **lost** (child processes die with the agent) | yes | not restored (temporary, §79) |
| Session logging | yes (the log writer is in the broker) | the logger resumes; output during the outage is backfilled from the agent ring when it fits, else `log_overflow`/`gap` | logs a gap | yes | resumes per `background_logging` |
| Web terminals | WebSocket drops; the UI reconnects with `from_seq` and receives the missed frames or a `gap` | WS drops; the UI reconnects | session events shown | yes | reconnect |
| Serial-over-IP clients | yes (listeners in the broker) | TCP connections dropped; listeners rebound on restart | stay connected; RX pauses | yes | listeners rebound if persistent |
| Config-lock leases | yes; the heartbeat source (web client) reconnects within TTL 30 s, otherwise the lease expires | **released** (lease state in RAM; §92 "disconnected clients cannot permanently retain locks") | unaffected | yes | released |
| Workflow runs | runs become `interrupted`; resumed from the last persisted step boundary on restart (doc 11); in-flight steps are retried only if declared `idempotent: true`, else marked `failed` with `interrupted` reason | running send/expect steps fail with `unavailable` → step retry policy | agent-dependent steps (script, network tool) fail → retry policy | yes | resumed or failed per policy |
| Triggers | console triggers stop matching while down (the broker keeps logging); syslog listeners down → datagrams lost | console triggers resume after re-attach | yes | yes | restored |
| DHCP/DNS/NAT/AP/NTP | **yes** (run by the agent) | yes | dnsmasq/hostapd are children of a systemd scope, not of the agent process, so they keep running; nftables rules stay in the kernel; the agent re-adopts them on restart | yes | restored from the agent's last-applied snapshot before the app starts (§79) |
| PCAP captures | yes (tcpdump runs in an agent-owned scope) | yes | tcpdump scopes survive; re-adopted by capture id | yes | background captures with `persist=true` restarted |
| Approvals pending | persisted; still pending after restart | held TX terminators are lost; the approval is marked `expired` with reason `broker_restart` | — | — | expired |
| Secrets availability | unavailable until the app restarts and unwraps the DEK | unaffected for open SSH sessions (in-memory creds) | the app cannot unwrap at its next start until the agent is back | — | unwrap at boot (unless sealed) |

### 9.2 Dependency on restart

```mermaid
flowchart LR
  AG[csd-agent] --> BR[csd-broker]
  AG --> AP[csd-app]
  BR --> AP
  AP -. reconcile sessions, netcfg desired state .-> BR
  AP -. desired state .-> AG
```

- The broker starts without the app: it serves existing sessions and logging, and refuses new automation
  TX until it has a rule set (fail closed). Interactive TX from Serial-over-IP is allowed with the last
  cached rule set, which is persisted by the broker as `run/broker/ruleset.json`.
- The app starts without the broker: the API answers, and session endpoints return `unavailable`.
- Everything depends on the agent being up for mTLS renewals and new serial opens. After the
  agent restarts, existing certs stay valid (30 days, ADR-017).

### 9.3 Health checks

Each process exposes `health` returning `contracts.Health` with per-check status. Examples:
- agent: `serial_ports`, `watchdog`, `time_synced`, `pki`;
- broker: `agent_link`, `db`, `log_writer`, `ruleset_version`;
- app: `db`, `broker_link`, `agent_link`, `vault`, `listeners`.

The watchdog supervisor (doc 13 §6) consumes these.

## 10. Explicitly absent components (§84–§87, §93)

No component, endpoint or table exists for:
- smart plug or PDU power control (§84);
- transparent serial-to-serial bridging (§85). The broker never connects two physical ports' data paths;
  Serial-over-IP clients are ordinary attachments;
- HA clustering or state replication between installs (§86). Every install is standalone, and
  backup/restore (doc 12) is the only way to move state;
- mDNS/Bonjour advertisement (§87).

A change proposing any of these needs a requirements change first. Together the components above make
up the product defined in §93: a console server, network-engineering toolbox, deterministic automation
platform and MCP endpoint, with the Raspberry Pi 3 as the reference constraint, not the limit.
