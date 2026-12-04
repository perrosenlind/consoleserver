# Architecture & Key Decisions

Status: accepted (v1 foundation). Requirements: [`00-requirements.md`](00-requirements.md).
Section numbers like §8 refer to the requirements document.

## 1. Technology choices (justified against Raspberry Pi 3)

| Concern | Choice | Why |
|---|---|---|
| All backend services | **Go**, single module, `CGO_ENABLED=0` | Static binaries, ~10–25 MB RSS each, trivial cross-compile to `linux/arm64`, `linux/arm/v7`, `linux/amd64`. One language keeps contracts shared without codegen. |
| Database | SQLite via `modernc.org/sqlite` (pure Go), WAL mode; PostgreSQL via `pgx` | No cgo; SQLite default per §69. A thin `store` interface plus portable SQL migrations. |
| Web frontend | TypeScript + **Preact** + Vite, **xterm.js** | Small bundle, no SSR runtime on the Pi. Built off-device and embedded into `csd-app` with `go:embed`. |
| Internal RPC | HTTPS/JSON (control) + WebSocket (streams) over **mTLS** | Standard library `net/http` + `crypto/tls`. No gRPC/protobuf toolchain; low memory. |
| Plugin isolation | **WebAssembly** via `wazero` (pure Go) | Capability-based host imports = least privilege (§75), memory and fuel/time limits, no extra processes or containers. Plugins needing native tools use declared, agent-mediated capabilities. |
| Firewall/NAT | nftables (own table `inet csd`) | Modern and atomic (`nft -f`), isolated from distro rules. |
| DHCP/DNS | dnsmasq, one instance per service config, run by the host agent | Mature, tiny. Distro unit masked. |
| NTP | chrony | Distro default on Debian. |
| Wi-Fi AP | hostapd | Standard. |
| PCAP | tcpdump (ring-buffer `-C/-W` for pre-trigger) | Disk-backed rings avoid RAM pressure (§41). |
| SSH client | `golang.org/x/crypto/ssh` | In-process, no fork per session. |
| SFTP/SCP/FTP/TFTP | `pkg/sftp`, `jlaffaye/ftp`, `pin/tftp` (pure Go) | No external dependencies. |
| Logging | `log/slog` JSON | Structured logging (§92). |

## 2. Process topology

The code is split into **logical services** with strict package boundaries. They are packaged into **deployable processes** that can be combined (Pi profile) or split (container profile).

```
                    ┌──────────── public bind (explicit interfaces only) ───────────┐
Browser / REST / MCP│  csd-app   :443 (Web UI, /api/v1, /mcp, /ws)                   │
                    └─────┬──────────────────────────────────────────────────────────┘
                          │ mTLS (identity: app)
                    ┌─────▼──────────┐       Serial-over-IP listeners (raw TCP / RFC2217)
                    │  csd-broker    │◄───── explicitly bound ports
                    │  sessions, TX  │       SSH/Telnet client sessions (in-process)
                    │  arbitration,  │
                    │  locks, logs   │
                    └─────┬──────────┘
                          │ mTLS (identity: broker)
                    ┌─────▼──────────┐
                    │  csd-agent     │  root (systemd) / privileged container
                    │  serial FDs,   │  USB topology, netlink, nftables, dnsmasq,
                    │  local pty,    │  hostapd, chrony, tcpdump, health, updates
                    └────────────────┘
csd-recovery  (independent tiny binary, §82)
```

**Pi profile (native install):** 4 systemd units: `csd-agent` (root), `csd-broker` (user `csd`), `csd-app` (user `csd`), `csd-recovery` (idle until needed). Target total RSS < 150 MB.

**Container profile:** `csd-agent` runs on the host (native systemd, or a privileged container with `network_mode: host`). `broker`, `app` (optionally split into `api`, `mcp`, `workflow` via `csd-app --services=...`) run unprivileged on a private network. Only `app` publishes ports.

`csd-app` contains these logical services: API gateway, Web UI, MCP, workflow engine, event/trigger service, file service, secrets service, vendor/profile service, plugin manager. Each lives in its own package under `internal/` and talks to the others only through Go interfaces defined in `internal/contracts`. Splitting them into processes later swaps the interface implementation for an mTLS client.

## 3. ADR-001: Serial descriptor ownership

**Decision:** the **Host Agent owns every physical serial FD** (and local-shell PTYs). It is a dumb, reliable I/O pump:

- It opens the device, applies termios, and reads continuously into a **per-port bounded ring** (default 1 MiB, configurable). Each chunk gets a monotonic `seq` and a UTC nanosecond timestamp.
- It accepts TX **only from the broker** (single writer means deterministic ordering, §92).
- It streams RX to the broker over an mTLS WebSocket. **Resume-from-seq** means a broker restart loses no output as long as the gap fits the ring. Gaps are reported explicitly (`gap` frame) and never silent.
- Control: termios settings, BREAK, DTR/RTS, close/reopen. These arrive from the broker, which has already checked the configuration lock.

**The Session Broker owns logical sessions:** client attachments, TX modes (§9), config locks (§10), fan-out, logging, redaction, risk checks, triggers feed, Serial-over-IP.

**Rationale:** this satisfies "Host Agent is the only component touching `/dev/tty*`" (§2) and "only one component owns the FD" (§92). The agent stays small, so it rarely restarts; the broker can restart without dropping the port. SSH/Telnet sessions don't need host privileges and run inside the broker.

## 4. ADR-002: Session data model & backpressure

- Every session has a **session ring** in the broker (bounded, default 256 KiB) of `Frame{seq, ts, dir: rx|tx|event, source, data}`.
- Each consumer (WebSocket, REST long-poll cursor, MCP reader, Serial-over-IP, trigger engine) holds a **cursor** into the ring. A consumer that falls behind the ring tail gets a `gap` marker and jumps forward. **Producers never block on consumers.**
- The **log writer** is a consumer with a larger bounded channel. When it falls behind it drops to a counted `log_overflow` event rather than blocking I/O. It writes append-only segment files (§19 timing preserved).
- TX path: `client → broker.tx queue (bounded, per session, FIFO) → policy pipeline (mode check → risk rules → redaction for log copy) → agent`. Ordering is the FIFO arrival order at the broker; each TX frame is echoed into the session ring with its `source`.

## 5. ADR-003: TX modes and configuration locks

- TX mode is per session: `shared | exclusive | readonly`. `exclusive` has an `owner` (client id). Changing the mode is an audited event.
- The config lock is a **lease** `{holder, acquired_at, expires_at, ttl}`. The holder must heartbeat (default TTL 30 s, idle timeout configurable). A clean detach releases it; when the lease expires, the lock is released automatically (crash recovery). `force_release` and `force_takeover` are audited. RFC2217 clients acquire the lock implicitly when they send SET-* commands. Without the lock the change is refused and the client is told the current values.

## 6. ADR-004: Logging format

Per session, per UTC day: `logs/<adapter-id>/<YYYY-MM-DD>/<session-id>.csl`, a length-prefixed binary record file (`ts_ns, dir, source, len, bytes`) plus a sparse `.idx` (offset every N seconds) for seek, replay and range export. Text export, asciicast-like replay and search are derived from it. **Background logging defaults to off** (§16); logging is active while a session has an interactive client, or always if the port's `background_logging=true`.

## 7. ADR-005: Internal PKI

`csd-agent` (as root) hosts the **internal CA** (`/var/lib/csd/pki`, key 0600). Bootstrap: the installer runs `csd-agent pki init`, then issues per-component certs (`CN=broker`, `CN=app`, …, SAN `spiffe://csd/<component>`). Certs are short lived (default 30 days) and auto-renewed by components at 2/3 lifetime over the mTLS channel itself. Revocation uses a CRL served by the agent and checked at handshake. Authorization maps identity to allowed endpoints (e.g. only `broker` may open serial streams; only `app` may call network-service endpoints).

## 8. ADR-006: API design and future auth

- REST under `/api/v1`, JSON, resources plural nouns, error envelope `{error:{code,message,details}}`, cursor pagination, idempotency keys on mutating POSTs.
- Every request passes through a `Principal` middleware. Originally it resolved to `anonymous` plus the source (`WEB`, `REST`, `MCP`), and `authz.Allow(principal, action, resource)` always allowed. **Extended by [ADR-028](decisions/ADR-028-authentication-and-roles.md):** the resolver authenticates a session cookie or bearer token; a central route-policy table enforces roles (fail closed); `Allow` applies the same role rules.
- WebSocket `/api/v1/sessions/{id}/stream` for terminals. MCP at `/mcp` (Streamable HTTP transport).
- Listeners are configured as `[{service, address, tls}]`. The default is a single management interface (chosen at install), never `0.0.0.0` unless configured.

## 9. Repository layout

```
cmd/
  csd-agent/       privileged host agent
  csd-broker/      session broker
  csd-app/         API, web, MCP, workflow, events, files, secrets, vendors, plugins
  csd-recovery/    independent recovery UI
  csdctl/          admin CLI (pki, backup, diagnostics)
internal/
  contracts/       shared types & service interfaces (no deps on other internal pkgs)
  pki/  db/  config/  obs/ (slog, health)  ringbuf/
  agent/           serial, usb, netcfg, services (dnsmasq/hostapd/chrony/nft), pcap, health, pty, system
  broker/          session, txmode, lock, logging, sol (raw tcp/rfc2217), ssh, telnet
  app/             api, ws, mcp, workflow, macro, script, trigger, notify, risk, files, transfer,
                   secrets, vendor, configmgmt, plugin, palette, backup, storage, update
web/               TypeScript/Preact frontend (built → internal/app/webui/dist, embedded)
vendor-profiles/   data-driven vendor definitions (YAML): fingerprint, highlight, CLI library, risk, capture
plugins/           plugin SDK (wasm ABI) and examples
deploy/            systemd units, compose (docker/podman), container files
installer/         install.sh (idempotent native installer)
docs/              this documentation
```

Why not one directory per service with separate modules (`services/api/` …)? Separate Go modules multiply version skew and duplicate contracts. One module with `cmd/*` plus `internal/*` keeps service boundaries enforced by package visibility and interfaces, and still builds separate binaries and containers.

## 10. Milestones

| M | Scope |
|---|---|
| **M0** | Docs, contracts, DB + migrations, PKI, ring buffer, build/CI |
| **M1** | Host agent serial + persistent identity + hotplug + USB topology; broker sessions/TX modes/locks/logging; REST + WS; web terminal; MCP core; native installer → **deployed to reference Pi** |
| **M2** | SSH/Telnet/local shell, Serial-over-IP (raw/RFC2217), bookmarks, replay, search, redaction, workspaces/layouts/groups/broadcast, secrets vault, baud detection |
| **M3** | Network: interface config, tools, DHCP, DNS, NAT, Wi-Fi AP, NTP, Syslog, PCAP + pre-trigger; files, editor, diff, transfer servers/clients |
| **M4** | Macros, workflow engine + graphical editor, scripts, scheduling, triggers, notifications, risk rules, approvals, maintenance windows, command palette + NL intents, shortcuts |
| **M5** | Vendor profiles (10 families), fingerprinting, CLI library + autocomplete, FortiGate sniffer→PCAP, config capture/deploy/verify/rollback, WASM plugin framework |
| **M6** | Storage targets/retention, backup/restore, diagnostics bundle, health dashboard, HTTPS/ACME, updates + signed offline bundles, watchdog, recovery mode, container deployment |

## 11. Raspberry Pi 3 resource budget

~905 MB RAM total; budget ≤ 150 MB RSS for all csd processes at idle with 8 ports.
- Serial: agent ring 1 MiB per port (configurable), broker ring 256 KiB per session.
- PCAP pre-trigger: always disk-backed (tcpdump ring files), global quota enforced by the agent, with admission control. Requests beyond the quota are rejected with a clear error.
- Console pre-trigger: derived from the log segments plus the session ring, so no extra RAM.
- Concurrency limits: max concurrent workflows, scripts and plugin instances (configurable defaults 4/2/4), all bounded via semaphores.
- Write coalescing for logs (flush every 1 s or 64 KiB) to limit SD wear; SQLite WAL with `synchronous=NORMAL`.

## 12. Cross-links (design documents and ADR proposals)

Detailed design: [docs index](README.md), documents 03–15. The ADRs in [`decisions/`](decisions/) that refine
the decisions above are proposals until their status changes:
- ADR-001: [ADR-021](decisions/ADR-021-broker-restart-and-owner-loss.md) (restart semantics, one agent stream per port).
- ADR-002: [ADR-022](decisions/ADR-022-risk-policy-ownership-and-tx-queues.md) (per-writer TX sub-queues, policy snapshot), [ADR-019](decisions/ADR-019-interactive-input-risk-redaction.md) (interactive line assembler).
- ADR-003: [ADR-018](decisions/ADR-018-tx-modes-automation-broadcast.md) (TX modes vs automation, broadcast).
- ADR-004: [ADR-015](decisions/ADR-015-log-path-non-serial-sessions.md) (log owner keys); record format detail in [12-storage](12-storage.md).
- ADR-005: [ADR-017](decisions/ADR-017-pki-clock-and-expiry.md) (no-RTC clock skew, expiry recovery, `pki/renew`).
- §1 plugin isolation: wazero has no fuel metering, so "fuel/time limits" is implemented as wall-time plus concurrency limits ([08-plugin-abi](08-plugin-abi.md) §8).
- §11 console pre-trigger: [ADR-014](decisions/ADR-014-console-pretrigger-source.md).
