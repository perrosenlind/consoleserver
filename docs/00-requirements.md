# Console Server Platform v1 — Requirements (handover specification)

> Source of truth for product requirements. These decisions are established
> unless there is a genuine technical impossibility or contradiction; such cases
> are recorded in `docs/decisions/`.

## 1. Product goal

Build a modern, self-hosted, offline-first console server and network engineering toolbox.

Initial reference platform: Raspberry Pi 3, Raspberry Pi OS / Debian, ARM32 initially.
The architecture must also support ARM64, Raspberry Pi 4/5, Debian, Ubuntu, x86-64, VMs, Docker, Podman.

This is not a simple web wrapper around `/dev/ttyUSB0`. The finished system combines:

- Serial console server
- Web terminal
- SSH/Telnet terminal manager
- Local Linux shell
- Serial-over-IP
- Logging and session recorder
- Network troubleshooting toolbox
- Packet capture system
- Syslog collector
- File-transfer appliance
- Configuration management
- Automation/workflow engine
- REST API
- MCP server
- Vendor-aware network CLI platform
- Extensible plugin architecture

The full functionality described below belongs to **v1**. Do not arbitrarily reduce the scope into a smaller MVP. Implementation may be broken into milestones.

## 2. Fundamental architecture

Multi-component architecture. Preferred deployment: multiple containers plus one privileged host agent.

```
Browser
↓
Web frontend / API gateway
↓
Application services
├── Session broker
├── Workflow engine
├── Logging/event service
├── File service
├── MCP server
├── Plugin manager
├── Secrets service
└── Vendor/profile service
↓
Internal API
↓
Privileged Host Agent
↓
Linux / hardware
```

The Host Agent is the only component that directly manipulates privileged host resources: `/dev/ttyUSB*`, `/dev/ttyACM*`, USB topology, network interfaces, VLAN interfaces, routing, NAT, packet capture, DHCP/DNS/NTP services where host access is required, Wi-Fi, system health, OS update/reboot. Application containers should not simply run privileged.

### Internal networking

Private Docker/Podman networks. Internal service traffic stays inside the container network wherever possible. Do not expose internal backend ports on the host for convenience. Only intentionally public services bind to host interfaces: Web UI, REST API, MCP, explicitly configured Serial-over-IP listeners, file-transfer services where enabled, Syslog/NTP/DHCP etc. where explicitly bound to service interfaces.

### Internal security

Component ↔ Host Agent communication uses mutual TLS: unique identity/certificate per component, internally managed CA, automatic issuance, automatic rotation, revocation support, service authorization tied to component identity. Private Docker networking is not sufficient trust by itself.

## 3. Installation

A. Native installer for Raspberry Pi OS, Debian, Ubuntu — installs dependencies and services and configures the host agent.
B. Container deployment: Docker and Podman, multiple components rather than one monolith.
A custom SD-card image is not a requirement.

## 4. Offline-first requirement

Once installed, the core product functions without Internet: serial console, SSH/Telnet, local shell, Web UI, REST API, MCP, vendor identification, CLI library, CLI autocomplete, workflows, scripts, macros, triggers, DHCP, DNS, NTP, Syslog, NAT/routing, PCAP, file transfer, config management, plugin operation. Internet-dependent features (ACME, Internet webhooks, online updates) may require connectivity. The system must not silently depend on cloud services.

## 5. Serial adapter management

Support large numbers of serial adapters; scale beyond 8/16/32 ports with no arbitrary application limit (Pi 3 imposes practical limits). Support USB-to-RS232, DB9, USB-to-RJ45 console adapters, native USB console devices, `/dev/ttyUSB*`, `/dev/ttyACM*`.

**Persistent adapter identity:** do NOT treat `/dev/ttyUSB0` as identity. Use serial number, VID/PID, physical USB path, manufacturer/device metadata. An adapter has a permanent adapter name, persistent identity and physical USB location. Separately, the user enters what device it is currently connected to (e.g. adapter `CONSOLE-07` → connected device `FGT-LAB-A`). Changing equipment must not change adapter identity.

**Hotplug:** detect new, removed and reconnected adapters. New adapters appear as unconfigured devices in the UI.

## 6. USB topology

Display physical USB topology (e.g. Raspberry Pi → USB Hub 1 → Port 4 → FTDI adapter CONSOLE-07 → FGT-LAB-A): buses, hubs, hub ports, adapter identity, connected-device metadata. Monitor repeated disconnect/reconnect; detect unstable adapters, hubs and hub ports; generate health events. Where hardware allows, provide an **Identify** function.

## 7. Serial settings

Per persistent adapter: baudrate, databits, parity, stopbits, flow control — stored persistently. Manual BREAK, DTR, RTS.

**Automatic baud detection:** optionally try 9600, 19200, 38400, 57600, 115200; score received data for readability; allow accepting and storing the result.

## 8. Session broker

A central session broker owns terminal sessions: Serial, SSH, Telnet, Local shell, Serial-over-IP clients. Streams are available simultaneously to Web clients, REST clients, MCP, Macros, Workflows, Logging, Trigger engine, Serial-over-IP. Ownership of the serial FD is not tied to a browser connection; if the browser disappears, logging/session operation continues.

## 9. Multi-client terminal semantics

Multiple clients may connect; all receive output; multiple may send input. Runtime TX modes, changeable from the Web UI:
- **Shared** — all connected clients may write.
- **Exclusive TX** — one client owns TX; others read-only.
- **Read-only** — no interactive client may write.

## 10. Configuration locks

Physical serial properties (baudrate, parity, flow control, DTR, RTS) require a separate configuration lock — especially important for RFC2217. Lease based, heartbeat, configurable idle timeout, release on clean disconnect, recovery after crashed client, force-release and force-takeover from Web UI. Lock events are timestamped and logged.

## 11. Web terminal

Full interactive browser terminal; desktop is the design target (no significant phone/tablet effort). Full keyboard, copy/paste, scrollback, configurable history length, search, fullscreen, BREAK, DTR/RTS controls, syntax highlighting, selectable timestamp display, export, bookmarks, command suggestions, vendor awareness. Recorded logs retain timestamps even when display is hidden.

## 12. Terminal layouts

Tabs, side-by-side split, configurable grids (e.g. 2x2 FortiGate/FortiSwitch). Multiple browser windows/monitors; pop out a terminal or workspace into another window. Persist terminals, sizes, split/grid arrangement, popped-out windows where feasible. Exact physical screen placement limitations are acceptable.

## 13. Workspaces

Persistent working environment (e.g. `FortiGate HA Lab`): serial consoles, SSH terminals, layout, relevant service interface, relevant network services. Opening it recreates the environment as closely as possible.

## 14. Device groups

Groups (FortiGate, Lab-Rack-1, Customer-A, HA-Pair-01) can target workspace population, broadcast, macros, workflows, REST, MCP.

## 15. Broadcast input

Send the same input to multiple selected terminals of appropriate types. Visual indication must make it extremely obvious when broadcast is enabled.

## 16. Logging

First-class. Interactive activity timestamped. Track RX (from equipment) and TX (to equipment) separately; TX records its source: WEB, MCP, REST, MACRO, WORKFLOW, RFC2217, TCP. Timestamps internally UTC; display in configured timezone; millisecond precision available.

**Background continuous logging is OFF by default per port and must be explicitly enabled.**

## 17. Log history and export

Configurable retention and scrollback. Download whole session, selected time range, or section between two bookmarks. Local and remote storage.

## 18. Bookmarks / annotations

Manual bookmarks with timestamp and optional comment (e.g. `HA failover observed here`); searchable; usable as export boundaries.

## 19. Session replay

Persist timing information to replay sessions: play, pause, seek, speeds (1x/2x/10x).

## 20. Search

Search live buffer and stored logs, plain text and regex (IP, MAC, interface, error, crash, serial number).

## 21. Secret redaction

Automatic redaction plus custom regex rules for input originating from WEB, MCP, REST, macros, workflows (passwords, API keys, tokens, PSKs, SNMP communities). Global and vendor/profile-specific rules.

## 22. Device fingerprinting

Identify equipment from console output for ~10 vendor families: Fortinet, Cisco, Juniper, Aruba/HPE, Palo Alto Networks, Arista, MikroTik, Extreme Networks, Huawei, Dell networking. Pluggable, data driven. Determine vendor, product/platform, hostname, model, serial number, OS/firmware version, HA role. Users may manually override or lock values. **No historical change tracking** of these fields in v1.

## 23. Vendor-specific terminal behavior

Vendor profiles/plugins provide fingerprinting, syntax highlighting, CLI autocomplete, CLI help, capture/config commands, packet-capture parsing, event patterns, command-risk patterns, macros, recovery routines. User may override detection.

## 24. Offline CLI library

Offline vendor CLI help, searchable by task (`packet capture`, `BGP neighbors`, `show interface errors`); results for detected vendor/platform; commands insertable/sendable into the terminal. No cloud dependency. Updated via signed product/vendor-library updates.

## 25. CLI autocomplete

Vendor-aware suggestions while typing, from the local library/profile.

## 26. No AI troubleshooting

Do NOT build automatic AI analysis of terminal output in v1. Natural-language control is allowed, but no "BGP neighbor is down, I recommend…".

## 27. Natural-language command palette

Global command palette: open terminal, switch workspace, run macro, run workflow, start logging, start PCAP, create bookmark, open file, open network tool. Lightweight **offline** natural-language interpretation (e.g. `open both FortiGates in grid and start logging`) translated into existing deterministic actions. No cloud AI; on Pi 3 a simple parser/intent engine.

## 28. Keyboard shortcuts

Configurable: next/previous terminal, command palette, BREAK, logging toggle, bookmark, broadcast toggle, macro execution, workflow execution.

## 29. SSH and Telnet

Terminal objects behaving like serial terminals (tabs, grid, logging, macros, workflows, broadcast). SSH profiles: hostname/IP, port, username, password secret, private key, preferred network/interface binding where supported.

## 30. Local Linux shell

Local shell terminal integrated into the common terminal UI. MCP can create and interact with local shell sessions.

## 31. REST API

Coherent versioned API covering essentially all meaningful operations (list ports, create session, read output, send data, execute macro/workflow, start/stop capture, file operations, network tools, locks, configuration, services) — not hardcoded around these examples.

## 32. MCP server

First-class MCP server: enumerate devices and terminals, create sessions, read output, send input, interact with Serial/SSH/Telnet/local shell, execute macros/workflows, use network tools, use files, manage captures where permitted. A first-class client of the same underlying services.

## 33. Authentication model

*Amended 2026-12-04 (originally: no user login in v1).* The Web UI, REST and MCP require authentication ([ADR-028](decisions/ADR-028-authentication-and-roles.md)):

- Local users with passwords now. Remote identity sources (LDAP, RADIUS, SAML, OIDC) must be addable later without redesign.
- Passkeys (WebAuthn) are supported now, both passwordless and as a second factor; an admin policy can require them.
- Roles: admin, operator, viewer.
- REST and MCP clients authenticate with per-user API tokens.

Services must still be bindable to specific interfaces/IP addresses (e.g. Web/API/MCP only on the management interface).

## 34. HTTPS

Generated self-signed certificate, uploaded certificate + key, ACME with automatic renewal. No mDNS/Bonjour.

## 35. Serial-over-IP

Expose selected serial ports over raw TCP and RFC 2217; configurable port and listening interface. Participates in the session-broker model. A TCP/RFC2217 client does not make the port exclusive; RX remains visible in WEB/MCP/logging; TX follows the sharing policy. RFC2217 physical-config changes require the configuration lock.

## 36. Macros

Single/multiple commands, delays, waits, output matching — expect-like (send `reboot`, wait for regex `login:`, continue). Timeout, failure handling, vendor association, groups.

## 37. Workflows

Proper workflow engine: manual, trigger, schedule, REST, MCP execution. Graphical drag-and-drop UI.
- **Typed inputs:** text, integer, boolean, IP address, subnet, interface, file, device, device group, timeout, secret.
- **Variables:** step outputs become variables for later steps (extract mgmt IP → ping → SSH).
- **Flow control:** sequential, conditions, branches, parallel branches, joins, waits, timeouts, retry/failure paths.
- **Dry run / impact preview:** terminals, interfaces, files, commands, services, potentially destructive effects.

## 38. Scheduling

Once, interval, cron-like. Enable/disable without deletion.

## 39. Script engine

Reusable shell and Python scripts: run manually, as workflow steps, via REST, via MCP. Input parameters, stdout, stderr, timeout, exit/return values; outputs feed later workflow steps. Stored in a script library.

## 40. Event/triggers

Inspect console output and Syslog; literal and regex (kernel panic, HA failover, link down, crash, custom). Actions: create event, create bookmark, webhook, ntfy, start console logging, start PCAP, run macro, run workflow.

## 41. Pre-trigger buffering

Optional rolling pre-trigger buffers for console and packet capture (e.g. 60 s before, 5 min after). Configurable durations/limits. Be extremely careful with RAM on Pi 3; bounded buffers; disk-backed ring buffers for larger captures.

## 42. Notifications

Generic webhook and ntfy, targets for triggers and system-health events.

## 43. Risk detection / destructive commands

Vendor profiles identify dangerous commands (factory-reset, erase, format, reboot, destructive config). User-defined regex risk rules: global, vendor-specific, device/profile-specific. Checked regardless of source (WEB, MCP, REST, macro, workflow). Configurable policies; a match can block, require manual approval, or explicitly allow automation.

## 44. Approval queue

Web UI shows pending approvals with source, device, command/action, risk rule, context; approve/deny. Policies may pre-authorize particular automations.

## 45. Maintenance windows

Risk policies may auto-allow pre-approved operations during a maintenance window and revert outside it.

## 46. Network interfaces

All relevant network features support explicit interface selection (eth0, wlan0, USB Ethernet, VLANs). Management and temporary service/lab interfaces.

## 47. Network interface configuration

From the Web UI: static address, DHCP client, VLAN interfaces, enable/disable where safe.

## 48. Network tools

Ping, traceroute, DNS lookup, ARP/neighbour table, TCP port test, packet capture — with interface choice. No Wireshark-like analyzer required.

## 49. DHCP server

Temporary DHCP server on a selected interface: subnet, pool, gateway, DNS, lease duration. Easy for staging/recovery networks.

## 50. DNS server

Local DNS for service/lab networks: custom local records (`fortimanager.lab -> 192.168.50.10`), selectable upstream resolver.

## 51. NAT/routing

Explicitly configured routing/NAT from service networks toward a selected interface (e.g. equipment on USB Ethernet uses Pi Wi-Fi for Internet). Never implicit.

## 52. Wi-Fi AP

Service Wi-Fi AP: SSID, security/passphrase, DHCP, DNS, NAT/upstream.

## 53. NTP

Configurable upstream servers, timezone, sync state. Store time in UTC. Optionally serve NTP on explicitly selected service interfaces.

## 54. Syslog server

Receive Syslog on selected interfaces; store timestamped; drive triggers. Optional combined chronological timeline of Syslog and terminal events — user-selectable, not cluttering the normal terminal.

## 55. Packet capture

Selected interface; start, stop, filters, time limit, size limit, background capture, downloadable `.pcap`; bounded pre-trigger capture. No browser PCAP analysis required.

## 56. Console-output to PCAP conversion

**Important.** Convert text packet-capture output from a device console into a real PCAP where the vendor format allows. FortiGate (`diagnose sniffer packet`) is the key initial use case. Implemented as a vendor-capability interface so more parsers can be added.

## 57. File manager

Firmware, configs, PCAP, exported logs, scripts, diagnostic bundles, misc. Create directories, upload, download, rename, move, delete, checksums (SHA-256).

## 58. Text editor

Browser editor for text, configs, scripts, JSON, YAML: syntax highlighting, search, replace.

## 59. Diff

Side-by-side textual diff showing added, removed, modified — typically config comparison.

## 60. File-transfer services

TFTP, HTTP, HTTPS, FTP, SFTP, SCP — temporary or persistent, bindable to selected interfaces.

## 61. File-transfer clients

TFTP, FTP, SFTP, SCP clients, to and from equipment, from Web UI, workflow, REST, MCP.

## 62. Configuration capture

Vendor-defined procedures: connect to serial/SSH terminal, run vendor commands, capture config, strip terminal noise, store as file.

## 63. Configuration deployment

Apply saved/edited configs over serial or SSH with vendor-specific deployment logic.

## 64. Mandatory pre-change backup

Before applying a configuration change, **capture and retain the current configuration first** — mandatory unless technically impossible and explicitly surfaced to the user.

## 65. Configuration preview

Before applying: diff, commands to be sent, target device, expected operation.

## 66. Post-change verification and rollback

Configurable verification (ping, SSH reachable, CLI prompt returned, expected output). On failure attempt rollback to the captured config via the most reliable path, especially serial console.

## 67. Storage

Local SD, USB storage, external SSD, network storage (SMB/CIFS, NFS). Different data categories (terminal logs, PCAP, firmware, backups, histories) may use different targets. Avoid unnecessary SD-card wear.

## 68. Retention

Per data type: logs kept N days, PCAP quota, rotate at size, purge oldest above disk utilization. Firmware/user uploads are not treated like disposable logs.

## 69. Database

SQLite by default (Pi 3); PostgreSQL for larger installs. Large binaries/time series (firmware, PCAP) stay in external files/object-like storage.

## 70. Backup/restore

Export/import full configuration: adapters, device metadata, serial parameters, SSH/Telnet profiles, macros, triggers, workflows, network config, DHCP/DNS/NAT, storage, notifications, workspaces, scripts, plugin metadata. Secrets excluded or included encrypted with an export passphrase. Never cleartext.

## 71. Secrets vault

Centralized encrypted vault: SSH passwords/keys, webhook tokens, Wi-Fi passphrases, certificate private keys, other credentials. Not scattered through config DBs or env files.
**Write-only semantics:** stored secrets can be used, replaced, deleted — never retrieved/displayed in cleartext via Web UI/API. Backups only encrypted. No TPM/USB key requirement; software protection on the host.

## 72. Diagnostics bundle

Support ZIP for a selected time range and content (console logs, events, bookmarks, selected PCAP, requested logs). Redact before export. **No** broad automatic dump of Pi system information.

## 73. Plugin architecture

Plugins extend vendors, fingerprinting, highlighting, command library, config capture/deployment, console-to-PCAP, event parsing, macros, workflows, risk rules, other capabilities. Upload, install from Git, update, disable, remove.

## 74. Plugin permissions

Manifest declares required capabilities (serial, shell, network, filesystem, secrets, MCP exposure). Show requested permissions before installation.

## 75. Plugin isolation

Plugins execute isolated from core services with least privilege (a serial-parsing plugin gets no secrets/filesystem/host networking/shell). Lightweight isolation suitable for Pi 3, with CPU/RAM/duration limits.

## 76. System health

Dashboard: CPU, RAM, temperature, storage, network interfaces, USB devices, service state. On Pi: undervoltage, throttling and other power flags. Health conditions can generate events and webhook/ntfy notifications.

## 77. Updates

Web UI updates for application, containers/components, OS packages. Application updates support rollback. Automatic pre-update backup.

## 78. Offline updates

Air-gapped updates via uploaded signed bundles (core, container images, vendor/CLI libraries, plugins). Cryptographically verified before install.

## 79. Restart persistence

After reboot/power loss restore persistent state (enabled background logging, triggers, DHCP/DNS, NAT, Wi-Fi AP, monitoring). Do not re-enable temporary things unless configured to persist.

## 80. Service resilience

Frontend/backend crashes must not destroy serial sessions or logging. Services self-restart. Health checks.

## 81. Watchdog

OS/hardware watchdog where available. Escalation: restart failed service → recover dependents → restart stack → reboot host as last resort. Avoid reboot loops. Record reasons.

## 82. Recovery / safe mode

Minimal recovery environment independent of the main stack: system status/errors, restore backup, rollback update, basic network config, service restart, reboot, shutdown. Small and dependable.

## 83. Themes / desktop UX

Light, Dark, Auto. Desktop-first; multi-monitor workflows important. No mobile UX requirement.

## 84–87. Explicit exclusions

- **No** smart plug/PDU power control in v1.
- **No** transparent serial-to-serial bridging in v1.
- **No** HA clustering between console servers; each install is standalone.
- **No** mDNS/Bonjour.

## 88. Implementation principles (priority order)

1. Reliability of console access
2. Avoiding lost serial output
3. Offline functionality
4. Recoverability
5. Explicit network-interface binding
6. Security boundaries between privileged host operations and ordinary services
7. Low resource usage on Raspberry Pi 3
8. Extensibility
9. Deterministic behavior
10. A polished desktop web experience

Degrade gracefully under resource pressure; bound resources and surface limits clearly.

## 89. Initial technical direction (suggestions)

Host Agent: Go. Backend/session services: Go and/or Rust. Web frontend: TypeScript. Terminal: xterm.js. Database: SQLite default, PostgreSQL optional. Compose-style deployment. nftables, tcpdump/libpcap, dnsmasq, chrony, OpenSSH tooling. Avoid runtime-heavy frameworks on Pi 3.

## 90. Security nuance

Authentication and roles (§33, ADR-028) are one layer, not the only one. Keep explicit listening interfaces, conservative default exposure, HTTPS, isolated internal services, internal mTLS, protected secrets, log redaction and risk policies.

## 92. Quality bar

Structured logging, migrations, explicit schemas, typed API contracts, tests, integration tests, health checks, bounded queues, resource limits, graceful shutdown, transactional config changes, idempotent installer/update.

Critical invariants:
- only one component owns the physical serial descriptor
- multiple logical clients may consume the session
- TX ordering is deterministic
- configuration changes require locks
- disconnected clients cannot permanently retain locks
- log writers must not block serial IO
- slow WebSocket clients must not block the session
- unbounded memory queues are forbidden

## 93. Definition

**A modern Opengear-style console server + portable network-engineering toolbox + deterministic automation platform + MCP endpoint, optimized for self-hosting and offline use.** The Raspberry Pi 3 is the reference constraint, not the limit of the architecture.
