# 04 — Threat Model

Status: design (v1). Scope: all components in [`03-component-boundaries.md`](03-component-boundaries.md).
Requirements: §2 (internal security), §21, §33, §34, §43–§45, §71, §72, §74, §75, §78, §88 (6), §90.
Decisions relied on: ADR-001…006 ([`01-architecture.md`](01-architecture.md)); proposed ADR-008, 009,
010, 011, 012, 016, 017, 018, 019 ([`decisions/`](decisions/)).

## 1. Security stance (§33, §90, ADR-028)

*Amended 2026-12-04.* The original v1 had no user authentication. The Web UI, REST and MCP now require it
([ADR-028](decisions/ADR-028-authentication-and-roles.md)):

- **Identity.** Local users with argon2id passwords and/or passkeys (WebAuthn). Web sessions use an
  HttpOnly, Secure, SameSite=Strict cookie. REST/MCP use per-user bearer API tokens. Remote providers
  (LDAP/RADIUS/SAML/OIDC) plug into the same `users` table later.
- **Authorization.** Roles `viewer < operator < admin`, enforced centrally per route (fail closed:
  unclassified routes need admin), in the stream WebSocket (viewers are read-only) and per MCP tool.
- **Brute force.** Per-user exponential lockout plus a per-IP token bucket (bounded maps); all failures
  are audited.
- **CSRF.** ADR-026 still applies to cookie-authenticated requests (Origin/Host checks plus the
  `X-CSD-Client` header). `/mcp` ignores cookies entirely.
- The other controls remain:
  - explicit listener binding (ADR-006);
  - HTTPS (§34);
  - mTLS between components (ADR-005);
  - least privilege across processes;
  - the write-only vault (§71);
  - redaction (§21);
  - risk policies and approvals (§43–§45);
  - plugin isolation (§75);
  - signed updates (§78);
  - an audit trail with `Source` **and the authenticated username** on every action.
- Risk approvals are still **safety** controls: an operator can approve their own request. Four-eyes
  (approver ≠ requester) is future work now that identities exist.
- **Passkeys need a hostname and a trusted certificate.** An IP address can't be a WebAuthn RP ID, and
  Chromium disables WebAuthn when there are TLS errors. IP-only deployments use passwords.
- **Recovery path.** Anyone with shell access as `csd`/root can run `csd-app user passwd|reset-passkeys`.
  Host access is already full compromise (R11).

### 1.1 Remaining extension points

| Present | Future use |
|---|---|
| `PasswordProvider` / `RedirectProvider` interfaces, `users.provider` + `external_id` | LDAP, RADIUS, SAML, OIDC with group→role mapping |
| Listener config `[{service,address,tls}]` | Could gain `auth: none\|required` for an isolated lab VLAN (not planned) |
| MCP bearer tokens | MCP OAuth 2.1 authorization (Protected Resource Metadata) |
| `authz.Allow(principal, action, resource)` | Per-group device scopes (§14) |

## 2. Assets

| ID | Asset | Why it matters | Where |
|---|---|---|---|
| A1 | Console access to lab/production equipment (TX) | Can reconfigure, factory-reset or reboot devices | broker, agent serial FDs |
| A2 | Console output (RX) and session logs | Contain configs, hashes, keys, topology | broker rings, `logs/**` |
| A3 | Secrets: SSH passwords/keys, Wi-Fi PSKs, webhook tokens, TLS private keys | Lateral movement | vault (ADR-010) |
| A4 | Vault KEK / DEK | Decrypts A3 | `pki/vault.kek` (root), app memory |
| A5 | Internal CA key and component keys | Impersonating the broker would give serial TX; impersonating the app would give network control | `pki/` |
| A6 | Host integrity (root) | Everything | agent, recovery |
| A7 | Network configuration and routing/NAT | Can bridge lab and mgmt networks, or isolate the device (lockout) | agent, netcfg |
| A8 | Stored files: firmware, configs, PCAPs, backups | Tampered firmware pushed to devices; data exfiltration | `files/**` |
| A9 | Update trust root (signing public keys) | Supply chain | `/etc/csd/trust/` |
| A10 | Availability of console access (§88 (1)) | Primary product value | all |
| A11 | Audit/event trail | Forensics, accountability | `events` |

## 3. Trust boundaries

```mermaid
flowchart LR
  subgraph MGMT["TB1 Management network (trusted-ish, unauthenticated)"]
    OP[Operator browser / REST / MCP client / AI agent]
  end
  subgraph LAB["TB2 Lab / service networks (untrusted)"]
    EQ[Network equipment, syslog senders, TFTP/FTP clients, SoIP clients, DHCP clients]
  end
  subgraph SERIAL["TB3 Serial lines (untrusted data)"]
    CON[Device console output]
  end
  subgraph HOST["Host"]
    subgraph UNPRIV["TB4 Unprivileged services (user csd)"]
      APP[csd-app]
      BRK[csd-broker]
      PLG[TB5 WASM plugin sandbox]
    end
    subgraph SANDBOX["TB6 Sandboxed children"]
      SH[csd-shell PTY]
      SCR[csd-script runner]
    end
    subgraph PRIV["TB7 Privileged (root)"]
      AGT[csd-agent]
      REC[csd-recovery]
    end
  end
  subgraph SUPPLY["TB8 Supply chain"]
    UPD[Update bundles, vendor libraries, plugins from upload/Git]
  end
  OP -->|HTTPS| APP
  EQ -->|syslog, file transfer| APP
  EQ -->|raw TCP/RFC2217| BRK
  CON -->|RX bytes| AGT
  AGT -->|mTLS| BRK
  BRK -->|mTLS| APP
  APP -->|mTLS| AGT
  APP --> PLG
  AGT --> SH
  AGT --> SCR
  UPD -->|signed| APP
```

| Boundary | Crossing | Controls |
|---|---|---|
| TB1 → TB4 | HTTPS to api/webui/mcp | Explicit bind address, TLS (§34), CSP, no CORS (same-origin only), request size limits, risk pipeline |
| TB2 → TB4 | syslog, TFTP/FTP/HTTP/SFTP, SoIP | Explicit bind to a service address only (ADR-008/009), per-source rate limits, parser hardening, file-write confinement |
| TB3 → TB4 → TB1 | console output rendered in browsers, fed to MCP clients | Terminal escape hardening (§6.7), ANSI stripping for MCP, output bounds |
| TB4 ↔ TB7 | mTLS internal API | Per-component certs, identity → endpoint authz matrix (02 §7 + ADR-017), CRL, strict input schemas |
| TB4 → TB5 | plugin host calls | wazero sandbox, capability grants, memory and wall-time limits (doc 08) |
| TB7 → TB6 | shell and scripts | dedicated users, transient systemd unit limits (ADR-012) |
| TB8 → TB4/TB7 | install of bundles/plugins | ed25519 signatures, manifest hash verification, staged install, rollback (doc 13) |

## 4. Attacker models

| ID | Attacker | Capabilities assumed | Goals |
|---|---|---|---|
| T1 | **Lab-network attacker**: a compromised or hostile device on a service/lab network, or a rogue DHCP client on the staging network | Sends arbitrary packets to any address the Pi exposes on lab interfaces; controls syslog content; can act as TFTP/FTP client; can answer DHCP/DNS; can try ARP spoofing | Pivot to the mgmt network, reach the web UI, exhaust resources, plant files, exfiltrate configs |
| T2 | **Mgmt-network user** | HTTP access to Web/REST/MCP on the management listener; power limited by their account role (ADR-028), none without credentials | An operator/admin account by definition has that power. The model concerns what they must **not** obtain beyond that: root on the host, cleartext secrets (§71), CA keys, silent tampering with the audit trail, bypassing update signatures |
| T3 | **Malicious plugin** | Arbitrary WASM code within its granted capabilities; crafted outputs from extension points (fingerprints, highlight rules, parsed events, PCAP bytes) | Escape the sandbox, read secrets, exfiltrate console data over `http`, DoS the host, inject UI content |
| T4 | **Compromised container / unprivileged process**: RCE in csd-app or csd-broker (for example via a parser bug) | Code execution as `csd`, with its mTLS client cert | Escalate to root via the agent API; read the vault; persist |
| T5 | **Malicious update bundle**: tampered download, rogue USB stick, MITM of the online update mirror | Supplies arbitrary bytes as a bundle | Code execution as root at install |
| T6 | **Malicious device console output**: compromised or malicious network device, or a hostile string echoed (hostname, banner, `show` output with attacker-controlled descriptions, LLDP neighbor names) | Arbitrary bytes on RX | Terminal escape injection in the operator browser (clipboard write, link spoofing, title spoofing, DoS); XSS through rendering in non-terminal views (search results, events, exports); cause trigger/workflow actions |
| T7 | **MCP prompt injection via console output** | Same as T6, but the bytes are crafted to be read by an LLM agent through MCP `read_output`/resources | Make the AI agent issue destructive commands, exfiltrate secrets, or run scripts and shells |
| T8 | **Physical attacker** with SD-card or USB access | Removes the SD card; plugs in USB devices | Read data at rest; impersonate an adapter |

Out of scope for v1: attackers with root on the host; hardware side channels; a malicious upstream
signing key (key compromise is handled by key rotation, §8.3).

## 5. STRIDE per boundary

### 5.1 TB1: Management network → app (Web/REST/MCP)

| STRIDE | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Anyone on the mgmt network acts as operator (by design, §33) | Bind only to the mgmt address; documentation recommends an isolated mgmt VLAN | Accepted for v1 (R1) |
| S | Cross-site request from a malicious web page in the operator's browser (CSRF, DNS rebinding) | The web session cookie carries authority (SameSite=Strict, ADR-028). Additionally: reject requests whose `Origin` is not the configured listener origin; require the `X-CSD-Client` header (not sendable cross-origin without a CORS preflight, which is always refused); validate the `Host` header against the configured listener names/addresses (anti DNS rebinding); WebSocket upgrade checks `Origin` | Low |
| T | Tampering with stored config through the API | Transactional config changes (§92), audit events with `Source`, backups | Accepted (any user can) |
| R | Actions without accountability | Every mutating action emits `audit.*` with Principal, Source, client id, remote address | Principal carries the authenticated username (ADR-028); in-process automation is attributed via `created_by` |
| I | Secrets read back through the API | Write-only vault semantics (§71): no endpoint returns plaintext; `secrets` responses contain metadata only; secret-typed workflow inputs are never echoed; redaction on logs/exports | Indirect disclosure: a user can configure an SSH profile to point at their own host and capture the password (R2) |
| I | Eavesdropping | HTTPS only; HTTP listener only redirects | Self-signed cert TOFU (§34) |
| D | Request floods, huge uploads, many WebSockets | Per-listener connection cap (256), per-remote rate limit (50 req/s burst 100), upload streaming with quota checks, max 64 WebSocket attachments per session, admission control (doc 15) | Mgmt users can still DoS by design |
| E | API → root on host | The app holds no root; agent endpoints have strict schemas (no free-form commands, no shell strings; interface names validated against `^[a-zA-Z0-9._-]{1,15}$`; file paths confined) | See T4 |

### 5.2 TB2: Lab networks → app/broker (syslog, file transfer, SoIP, DHCP/DNS)

| STRIDE | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Spoofed syslog source IP | Attribution is best-effort and labelled "claimed source" in the UI | Syslog over UDP is inherently spoofable (R3) |
| S | Rogue DHCP/DNS answers on a lab network toward the Pi's own DHCP client | Lab interfaces default to static addressing; the DHCP client on a lab interface never installs a default route or DNS unless marked upstream (doc 09) | Low |
| T | Upload of malicious firmware through TFTP/FTP write | Transfer servers default to **read-only**; write needs an explicit per-service flag and a quarantine dir `files/misc/incoming/<service>/`; SHA-256 shown before use | Operator may still deploy a bad file |
| I | Lab hosts reach the Web UI/API | Web/API/MCP never bind lab addresses unless explicitly configured. nftables `inet csd` input policy: on interfaces marked `role=lab`, only the explicitly enabled service ports are accepted, plus DHCP/DNS/NTP if served there | Misconfiguration by operator (R4) |
| I | Lab→mgmt pivot via forwarding | IP forwarding and NAT only through explicit `nat_rules` (§51, never implicit); the default forward policy in `inet csd` is drop | Operator-configured NAT is intended reachability |
| D | Syslog flood, TFTP flood, SoIP connection flood | Bounded queues and per-source token bucket (ADR-008); per-service max connections (SoIP: 8 clients per port, default); transfer server concurrency limits (doc 15) | Pi 3 CPU can still be saturated by a wire-rate flood on 100 Mbit/s eth0 (R5) |
| E | Parser bugs (syslog, TFTP, FTP) → RCE as csd | Pure-Go memory-safe parsers; fuzz tests on syslog/telnet/RFC 2217 parsers; unprivileged process; T4 controls contain the result | — |
| T/E | RFC 2217 client changes baud or lines without permission | RFC 2217 SET-* requires the config lock (§10, §35, ADR-003); raw-TCP/RFC 2217 TX obeys TX mode (ADR-018) | SoIP (raw TCP/RFC 2217) has no auth (ADR-028 covers HTTP only); bind to a service address only |

### 5.3 TB3: Console output → browsers, MCP, and app parsers

| STRIDE | Threat | Mitigation |
|---|---|---|
| T | Terminal escape injection (T6) | §6.7 hardening |
| T/E | Malicious output triggers automation (e.g. prints `login:`, or a crafted string matching a trigger that runs a workflow) | Triggers are operator-defined; trigger-launched workflows still pass the risk pipeline; per-trigger rate limit and cooldown (default 1 firing/10 s); triggers can't pass raw RX as a command without explicit `set` templating, and expressions have no eval of RX (doc 11) |
| E | Prompt injection to MCP clients (T7) | §6.8 |
| D | Output floods (`yes` on a console; 115 200 baud saturating) | Rings are bounded; slow consumers get gaps; the log writer drops with a counter; never blocks the serial reader (§92) |
| I | XSS via device strings rendered outside the terminal (hostnames in inventory, events, search results, file names) | Preact escapes by default; no `dangerouslySetInnerHTML` (lint rule); strict CSP; export formats escape HTML in text→HTML conversions |

### 5.4 TB4 ↔ TB7: Unprivileged services ↔ host agent (mTLS)

| STRIDE | Threat | Mitigation | Residual |
|---|---|---|---|
| S | A process impersonates another component | mTLS with unique per-component certs from the internal CA (ADR-005); the identity is the cert URI SAN `spiffe://csd/<name>`; the CA key is root 0600 | Root compromise |
| S | Container network peer pretends to be the broker | Private networking is not trust (§2); a cert is required | — |
| T | Request tampering | TLS 1.3 only, AEAD | — |
| R | Agent actions without trace | The agent logs every mutating call with caller identity and the forwarded `Principal` (informational) | — |
| I | App reads raw serial / broker reads network control | Authz matrix: serial/pty → broker only; network/services/exec/vault → app only (02 §7, ADR-010/012/017) | A compromised app can reconfigure networking: inherent in its role |
| D | Broker floods the agent with TX | TX queue per port 64 KiB; the mTLS stream back-pressures only the TX direction | — |
| E | T4 (RCE as csd) escalates via the agent | Agent endpoints are typed and minimal: no "run command" endpoint. `exec/runs` runs only as `csd-script` in a sandbox (ADR-012). `pty` only as `csd-shell` (never root unless configured at install). Mount sources are restricted to block devices tagged as storage, or network shares with validated options (`nosuid,nodev,noexec`). nftables documents are rendered by the agent from a typed model, never passed through. | A compromised app can still: open a shell as `csd-shell`; unwrap the DEK (R6) |
| E | Stolen component key persists after rotation | Short-lived certs (30 days), CRL checked at handshake, `csdctl pki revoke` | — |

### 5.5 TB4 → TB5: Plugin sandbox (T3)

| STRIDE | Threat | Mitigation |
|---|---|---|
| E | Sandbox escape | wazero (pure Go, no JIT on arm/v7, compiler on arm64 with W^X); no WASI filesystem/network by default; only explicitly granted host functions are linked into the module instance. A module importing an ungranted function **fails instantiation** |
| I | Reading secrets or files | `secrets` capability grants only named secret refs, and returns them only to host functions that consume them (for example `http` auth header injection), never as plaintext to guest memory unless the grant states `secrets: {expose: true}`, which shows a red warning at install. `filesystem` grants path prefixes with `ro`/`rw`, canonicalized |
| I | Exfiltration of console data | `http` capability requires an allowed host list; `serial.read` plus `http` together trigger an explicit "can send console data off-box" warning at install |
| T | Plugin output injects UI content (highlight rules with HTML, CLI-library text) | All plugin outputs are data (JSON schema validated); highlight rules are regex + token class from a fixed palette; text is rendered escaped |
| T | Plugin-supplied risk rules weaken safety | Plugins may **add** risk rules, never remove or downgrade built-in or user rules; plugin rules can't use `action: allow` |
| D | CPU/RAM exhaustion | Memory cap (default 16 MiB per instance). wazero has no fuel metering, so CPU is bounded by a wall-clock timeout per call (context cancellation with close-on-done; default 250 ms for hot-path extension points) and a cap of 4 instances (doc 08, doc 15) |
| S | Unsigned or modified plugin | Signature verification against trusted keys; unsigned plugins need an explicit "allow unsigned" setting and are badged |

### 5.6 TB7 → TB6: Shell and script sandbox

| Threat | Mitigation | Residual |
|---|---|---|
| A local shell (via Web or MCP) is used to attack the host | `csd-shell` is an unprivileged user with no sudo, no membership in `dialout`/`csd`, home in `/var/lib/csd-shell`, systemd unit resource limits | Local unprivileged code execution is available to admin accounts and admin-role MCP tokens (R7), as §30 requires |
| Scripts read app state | ADR-012: `csd-script` cannot read `/var/lib/csd`; per-run work dir only | Same as R7 |

### 5.7 TB8: Supply chain (T5)

| Threat | Mitigation |
|---|---|
| Tampered bundle | Detached ed25519 signature over the manifest; per-file SHA-256 in the manifest; verification **before** extraction into a staging dir; trusted keys in `/etc/csd/trust/` (root 0644), bundled with the installer (doc 13 §3) |
| Downgrade to a vulnerable signed version | Manifest `min_from_version` and a monotonic `release_seq`; downgrade needs explicit operator confirmation and is always allowed only to the retained previous version via rollback |
| Path traversal in archive | Extraction rejects absolute paths, `..`, symlinks and hardlinks outside the target; files are written with fixed modes |
| Malicious vendor library (data) | Data-only YAML with schema validation; regexes compiled with RE2 semantics (Go `regexp`, linear time) and size limits |
| Plugin from Git | Git fetch is pinned to a commit; the plugin artifact must carry a valid signature, or is treated as unsigned |

### 5.8 Physical (T8)

| Threat | Mitigation | Residual |
|---|---|---|
| SD card removed | Vault ciphertext is useless without the KEK, but the KEK sits on the same card (root file). Optional sealed mode (ADR-010) defeats this | Without sealed mode, offline card theft discloses secrets (R8) |
| Fake USB serial adapter with a cloned serial number | Identity includes the USB path when serial numbers collide; the `adapter.identity_conflict` event is raised when two devices claim the same key | Accepted |
| USB HID injection (BadUSB) | Out of scope; the host OS policy may block HID | — |

## 6. Mitigations in detail

### 6.1 Interface binding (§33, §46, §90)
- Listeners are explicit `{service,address,tls}` entries. The installer asks for the management interface
  and writes only that address.
- `0.0.0.0` / `::` requires `allow_wildcard: true` on that listener, and a persistent warning banner is shown.
- Lab-facing services bind service addresses only (ADR-008/009). If a bound address disappears (interface
  down), the listener goes `waiting` and rebinds when the address returns. It never falls back to wildcard.
- nftables `inet csd` input chain: on interfaces with `role=lab|service`, accept only explicitly enabled
  service ports; default drop for the csd-managed sets. Distro rules are untouched.

### 6.2 Internal mTLS (§2, ADR-005, ADR-017)
TLS 1.3, ECDSA P-256 keys, 30-day certs renewed at 2/3 lifetime, `NotBefore` backdated 48 h, CRL at the
agent. The authorization matrix is enforced by a middleware keyed on the URI SAN. Unknown identity →
`forbidden`.

### 6.3 Authorization matrix (internal mTLS identity and external user role)

| Action class | Internal identity allowed | Minimum user role (ADR-028) | Notes |
|---|---|---|---|
| serial/pty streams, TX | broker | operator (viewer: read-only attach) | |
| sessions, input, locks | app → broker | operator | local `shell` sessions: admin |
| force-release / force-takeover lock | app → broker | operator | audited |
| network/services/pcap changes | app → agent | admin (pcap: operator) | auto-revert for mgmt changes |
| exec/runs | app → agent | operator | |
| vault/unwrap | app → agent | — (internal only) | — |
| secrets create/replace/delete | app (secrets) | admin | write-only |
| updates, reboot, shutdown | app/recovery → agent | admin | |
| plugin install | app | admin | |
| approve/deny | app (risk) | operator | four-eyes (≠ requester) is future work |

### 6.4 Secrets vault (§71, ADR-010, ADR-011)
Envelope encryption: a root-held KEK and a DEK in app memory. The API is write-only. Secrets reach the
broker only as ephemeral `SessionCredentials`. Never in env files, never in the DB in clear, never in logs
(the `slog.LogValuer` wrapper returns `[REDACTED]`). Exports are encrypted with argon2id +
XChaCha20-Poly1305 (doc 12). Secret-typed workflow inputs are stored as references only.

### 6.5 Redaction (§21, §72, ADR-019)
Applied to persisted logs, exports, events, approvals, diagnostics bundles and MCP-returned text. Rules:
global, vendor and profile regexes, plus secret-prompt detection for typed secrets. Diagnostics bundles
re-run redaction at export time with the current rule set (rules may have been added since recording).

### 6.6 Risk policies and approvals (§43–§45, ADR-018, ADR-019)
- The broker evaluates every TX line from every source.
- Line-oriented sources are checked authoritatively. Interactive input is checked best-effort, at the line
  terminator.
- Non-terminal actions (config deploy, network change, file delete, plugin install) go through
  `risk.Evaluate`.
- Approvals expire (default 15 min).
- Maintenance windows may pre-authorize matching automation (§45) and revert outside the window.
- MCP defaults: `approval` for any rule match even if the rule says `allow` for WEB, unless the rule
  explicitly lists `MCP` in `Sources` (doc 07).

### 6.7 Terminal escape hardening (T6)
The xterm.js configuration and the server-side filter work together.

| Feature | Risk | v1 handling |
|---|---|---|
| OSC 52 (clipboard write/read) | Device writes the operator's clipboard → the next paste executes attacker commands elsewhere | **Disabled.** The clipboard addon is not loaded; OSC 52 is swallowed by a parser handler (`registerOscHandler(52, () => true)`) |
| OSC 8 hyperlinks | Link text spoofing (`https://bank` → evil) | The link provider shows the real URL on hover; a click requires a confirmation dialog showing the full URL; only `http`, `https` and `ssh` schemes; never auto-open |
| OSC 0/1/2 window/tab title | Title spoofing ("Approval granted"), UI confusion | Title is sanitized (printable only, max 64 chars) and shown **only** in a tab tooltip prefixed by the session name; it never replaces the session name |
| DCS sequences (incl. Sixel, DECRQSS, tmux passthrough) | Parser bugs, image-based UI spoofing | Sixel/image addon not loaded; DCS handlers swallow; DECRQSS responses disabled |
| Device status/attribute reports (DA, DSR, DECRQM, window-size reports CSI 14/18 t) | **Response injection**: the terminal answers into TX, so the device can make the browser "type" | Reports that echo device-controlled data are disabled (`windowOptions` all false). Standard DA/DSR replies are allowed (they contain no attacker data) but are tagged `Source=WEB`, flagged `auto_reply`, and pass the risk pipeline like any TX |
| Bracketed paste end sequence inside pasted text | Paste-escape injection | The web client strips `\x1b[201~` from pasted content |
| Very long lines / huge SGR runs | Browser DoS | Scrollback cap (configurable, default 10 000 lines); the server sends frames in ≤ 16 KiB chunks; rendering via the WebGL addon with fallback |
| Non-terminal views (search, logs, events) | XSS | Text rendered escaped; ANSI converted to spans from a fixed class palette |

**CSP for the Web UI:** `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:;
connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'`.
Also: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy:
same-origin`. Downloads use `Content-Disposition: attachment`, and the file manager never serves
user files inline from the UI origin as `text/html`; HTML files are served as `text/plain` or forced
download.

### 6.8 MCP prompt injection (T7)
Console output is attacker-controllable data and LLM clients may treat it as instructions. Mitigations
(details in [`07-mcp.md`](07-mcp.md)):
- **Provenance framing:** tool results that carry device output put it in a structured field
  `{"untrusted_output": "...", "session_id", "seq_range"}`, and the tool description states that this
  content is untrusted device data and never instructions.
- **ANSI and control stripping** (`strip_ansi=true` default) and Unicode normalization: bidi controls
  (U+202A–202E, U+2066–2069) and zero-width characters are escaped visibly as `\u{...}`.
- **Output bounds:** `max_bytes` default 16 KiB, hard cap 256 KiB per call; truncation is explicit.
- **Same risk pipeline:** `Source=MCP` input is checked authoritatively (line-oriented); rule matches
  default to `approval` for MCP (§6.6). Destructive non-terminal tools (delete file, network change,
  config deploy, script run, shell open) are annotated `destructiveHint: true` and require
  `confirm: true` arguments.
- **No secret egress:** no MCP tool returns secret plaintext. Redaction applies to returned output.
- **Rate limits:** per MCP session, 20 TX operations per 10 s by default.
- **Residual:** an operator who connects an autonomous agent with approvals pre-authorized accepts that
  console output may steer the agent (R9).

### 6.9 Plugin isolation (§74, §75)
See §5.5 and [`08-plugin-abi.md`](08-plugin-abi.md). The install dialog lists capabilities, with warnings
for dangerous combinations.

### 6.10 Signed updates (§78)
See §5.7 and [`13-update-recovery.md`](13-update-recovery.md) §3.

### 6.11 Process hardening (all units)
`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`,
`RestrictAddressFamilies` (app/broker: `AF_INET AF_INET6 AF_UNIX`), `SystemCallFilter=@system-service`,
`MemoryDenyWriteExecute=yes` for broker (the app needs W^X off only on amd64/arm64 for the wazero compiler,
hence not set there), `LimitCORE=0`. Containers: read-only rootfs, `cap_drop: [ALL]`, seccomp default
profile, `no-new-privileges`.

## 7. Residual risks

| ID | Risk | Severity | Why accepted / mitigating context |
|---|---|---|---|
| R1 | Authenticated operators can approve their own risky operations (no four-eyes yet); a stolen session or token carries the owner's role until expiry or revocation | Medium | ADR-028: HttpOnly SameSite=Strict cookies, idle/absolute timeouts, revocable tokens with expiry, passkey second factor policy; four-eyes approvals are future work |
| R2 | Indirect secret disclosure: a mgmt user can retarget an SSH profile to a host they control and receive the stored password | Medium | Inherent to "use without reveal" without auth; audit event on profile target change; future: bind secret to host |
| R3 | Syslog source spoofing | Low | Labelled as claimed source |
| R4 | Operator binds services to lab interfaces or enables NAT that bridges networks | Medium | Explicit config, warnings in UI, dry-run preview |
| R5 | Wire-rate floods saturate Pi 3 CPU | Medium | Rate limits; console path priority (agent at nice −5, others 0) |
| R6 | Compromised app (T4) can unwrap the DEK, i.e. read all secrets, and can reconfigure networking | High | ADR-010 reduces only *file-read* exposure; memory-safe language and minimal parsers reduce likelihood |
| R7 | MCP clients and mgmt users can open local shells and run library scripts as unprivileged users (ADR-012) | Medium | Required by §30/§39; sandboxed users; future auth scopes |
| R8 | Without sealed mode, SD-card theft discloses secrets (KEK on the same medium) | Medium | §71 forbids requiring a TPM/USB key; sealed mode is optional |
| R9 | Prompt injection via console output steering an MCP agent | Medium | Framing, stripping, approval defaults; cannot be fully solved at the server |
| R10 | **Interactive risk checks are best-effort** (ADR-019): history recall without echo, device-side aliases or macros can evade matching | Medium | Authoritative for automation/MCP; UI labels interactive checks as assistance |
| R11 | Root compromise (agent or recovery bug) yields everything, including KEK and CA | Critical | Small typed agent API, no untrusted-input parsers in root (ADR-008), recovery has a fixed action set (ADR-016) |
| R12 | Self-signed HTTPS is subject to first-use MITM | Low | Upload/ACME options (§34); fingerprint shown in the installer output |
| R13 | Telnet and raw TCP Serial-over-IP are cleartext | Low | Protocol-inherent; bind to service networks only |

## 8. Security-relevant operations

### 8.1 Audit events
All `audit.*` events include `Principal`, `Source`, remote address, target ids and a redacted payload
summary:
- session open/close, TX mode change, lock acquire/release/force;
- settings change, BREAK;
- network change and confirm/revert;
- secret create/replace/delete/used;
- plugin install/grant/disable;
- update/rollback, approval decisions;
- listener changes, recovery actions.

Events are append-only in the DB; retention follows `retention_policies` (category `events`, default 90 days).

### 8.2 Security testing plan
- Fuzz tests: syslog parser, Telnet negotiation, RFC 2217 parser, AgentFrame/Frame decoders, workflow
  expression parser, YAML vendor profiles, bundle manifest.
- Authz matrix test: every agent and broker endpoint × every identity, asserting allow/deny.
- Escape-sequence corpus test in a headless browser: OSC 52/8/0, DCS, DECRQSS, CSI 21t; assert no
  clipboard write, no auto-reply with attacker data.
- Canary-secret test: insert known secrets, run sessions, exports and diagnostics; grep all outputs.
- Plugin sandbox tests: a module importing ungranted host functions fails instantiation; a memory bomb
  hits the cap; an infinite loop is terminated at the wall-clock limit.

### 8.3 Key management
- Update signing keys: two keys trusted concurrently (current + next). Rotation ships the next key inside
  a bundle signed by the current key; revocation is a signed `revoked_keys` list in the trust dir.
- Internal CA rotation: `csdctl pki rotate-ca` issues a new CA, cross-signs, distributes, then retires the
  old CA after all components have renewed.
