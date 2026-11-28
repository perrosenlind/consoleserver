# 14 — Deployment

Status: design, v1. Covers §1–§3, §33, §34, §46, §80, §89 and §90.

Binding references:
- process topology and ADR-005 (PKI) in [`01-architecture.md`](01-architecture.md) §2;
- ports and paths in [`02-interfaces.md`](02-interfaces.md);
- [ADR-007](decisions/ADR-007-reference-userland-arm64.md) (arm64 reference);
- [ADR-008](decisions/ADR-008-syslog-receiver-placement.md) (syslog in the app);
- [ADR-009](decisions/ADR-009-service-listeners-container-profile.md) (host-network unprivileged listeners);
- [ADR-012](decisions/ADR-012-script-execution-host.md) (script runner);
- [ADR-016](decisions/ADR-016-recovery-independence.md) (recovery);
- [ADR-017](decisions/ADR-017-pki-clock-and-expiry.md) (PKI clock and expiry).

## 1. Profiles at a glance

| | Native (Pi profile, default) | Container (Docker / Podman) |
|---|---|---|
| Target | Raspberry Pi OS / Debian 13 / Ubuntu 24.04+ on Pi 3/4/5, x86-64, VMs (§1, §3A) | Any Linux host with Docker ≥ 24 or Podman ≥ 4.9 (§3B) |
| Agent | `csd-agent` systemd unit, root | **Native systemd unit (recommended)**, or a privileged container with `network_mode: host`, `pid: host` |
| Broker | `csd-broker` unit, user `csd` | Container, host network (ADR-009), non-root, no caps |
| App | `csd-app` unit, user `csd`, `CAP_NET_BIND_SERVICE` | `app` container (API/Web/MCP/workflow; private net *or* host net) + `edge` container (`--services=edge`: syslog + file-transfer servers, host net) |
| Recovery | `csd-recovery` unit, root, idle (ADR-016) | **Always native** (it must survive a broken container engine) |
| Updates | versioned dirs + symlink (doc 13) | image tags + compose re-up; the agent and recovery update natively |
| RAM | ≤ 150 MB idle total (01 §11) | + container runtime overhead (Docker ≈ 40–60 MB, Podman without a daemon ≈ 0 at idle) |

The native profile is the reference for the Pi 3 because of its RAM budget (doc 15). The container profile
targets larger hosts and users who want image-based lifecycle management.

## 2. Native install (§3A)

### 2.1 Installer (`installer/install.sh`)

The installer is idempotent (§92): every step checks its state first, and re-running it repairs or
upgrades. Steps:

1. **Platform detection.** `dpkg --print-architecture` → `arm64 | armhf | amd64`, mapped to the release
   artifact `linux_arm64 | linux_armv7 | linux_amd64` (ADR-007). `armhf` on an ARMv6 CPU (Pi Zero/1) is
   refused.
2. **Dependencies.** `apt-get install --no-install-recommends` of `dnsmasq-base hostapd chrony tcpdump
   nftables iproute2 python3 ca-certificates fake-hwclock`. `dnsmasq-base` is used so that no distro
   dnsmasq unit exists. The installer masks the distro `hostapd.service`, plus `dnsmasq.service` if
   present (01 §1). It leaves the distro `chrony.service` in place, and the agent manages a drop-in
   (doc 09 §6.3).
3. **Users and groups.**

   | User | Purpose | Shell |
   |---|---|---|
   | `csd` (system) | broker, app | nologin |
   | `csd-shell` | local shell PTYs (§30) | `/bin/bash` |
   | `csd-script` | script runner (ADR-012) | nologin |

   `csd-shell` is not in `sudo` or any other privileged group. Neither `csd` nor `csd-shell` is in the
   `dialout` group; serial access is agent-only (§2).
4. **Files.**
   - `/opt/csd/releases/<ver>/` holds the binaries `csd-agent`, `csd-broker`, `csd-app` and `csdctl`, plus
     `vendor-profiles/`.
   - `/opt/csd/current` → that release.
   - `/opt/csd/recovery/csd-recovery` sits outside the versioned dirs (ADR-016).
5. **Config.** `/etc/csd/csd.yaml` (root:csd 0640) is created only if absent. The installer asks for (or
   takes `--mgmt-interface`) the **management interface** and writes the single default listener
   `{service: web, address: "<that iface's IP>:443", tls: self-signed}` (02 §2, ADR-006). It never writes
   `0.0.0.0`.
6. **State dirs.** It creates `/var/lib/csd/{db,pki,logs,files/*,vault,syslog,pcap,run,backups,updates,plugins,recovery,mnt}`
   with the owners from 02 §1.
7. **PKI bootstrap** (§5).
8. **DB.** `csdctl db migrate` runs the migrations (§92).
9. **Units.** It installs and enables the systemd units (§2.2) and the hardware watchdog (`dtparam=watchdog=on`
   on the Pi, `RuntimeWatchdogSec=15s` in `system.conf.d/csd.conf`; doc 13).
10. **Clock** (ADR-017). It enables `fake-hwclock` and writes `/var/lib/csd/clock.last`.
11. **Smoke test.** It prints the URL `https://192.0.2.10/` and the self-signed certificate fingerprint for
    out-of-band verification.

Uninstall (`install.sh --uninstall`) stops and removes the units and binaries. It keeps `/var/lib/csd`
unless `--purge` is given.

### 2.2 systemd units

| Unit | User | Key directives |
|---|---|---|
| `csd-agent.service` | root | `Type=notify`, `WatchdogSec=30s`, `Restart=always`, `RestartSec=1s`, `OOMScoreAdjust=-900`, `Nice=-5`, `ProtectHome=yes`, `ReadWritePaths=/var/lib/csd /run/csd /etc/chrony/conf.d /opt/csd`, `MemoryMax=96M` |
| `csd-broker.service` | csd | `After=csd-agent.service`, `Requires=` **not** used (the broker retries the agent), `Type=notify`, `WatchdogSec=30s`, `Restart=always`, `OOMScoreAdjust=-500`, `NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/csd/logs /var/lib/csd/db /var/lib/csd/spool /var/lib/csd/mnt /var/lib/csd/pki/broker`, `CapabilityBoundingSet=` (empty), `MemoryMax=128M` |
| `csd-app.service` | csd | `Type=notify`, `WatchdogSec=30s`, `Restart=always`, `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/csd`, `InaccessiblePaths=/var/lib/csd/pki/ca /var/lib/csd/pki/vault.kek`, `MemoryMax=256M` |
| `csd-recovery.service` | root | socket-activated by `csd-recovery.socket` on `127.0.0.1:8080` (not running at idle), minimal bounding set (ADR-016) |
| `csd.target` | — | groups the four units for `systemctl restart csd.target` |

`OOMScoreAdjust` ordering protects console access (§88 (1)). Under memory pressure the kernel kills the
app first, then the broker, and the agent last. Serial FDs and rings live in the agent, so an app OOM loses
nothing (§80).

### 2.3 Restart behaviour (§80)

| Crash | Effect | What survives |
|---|---|---|
| `csd-app` | Web/REST/MCP briefly unavailable; workflows marked `interrupted` and resumed (doc 11) | All sessions, logging, agent rings, Serial-over-IP |
| `csd-broker` | Clients disconnect; the broker restarts, resumes each port from the agent ring with `from_seq` (ADR-001) | Serial FDs, agent ring (gap reported only if exceeded), host network services |
| `csd-agent` | Serial FDs closed, and the in-RAM ring is lost. Output that arrives while the agent is down is lost, and the broker records an explicit `gap`/`device_gone` (doc 10). FDs reopen on restart. dnsmasq, hostapd and tcpdump children restart from the persisted desired state | Broker sessions (degraded → active), logs on disk |

See doc 03 for the full failure-domain analysis and doc 13 for watchdog escalation.

## 3. Container deployment (§3B)

### 3.1 Topology (ADR-009)

```mermaid
flowchart LR
    subgraph host[Host network namespace]
      agent[csd-agent native or privileged ctr<br/>127.0.0.1:7443 mTLS]
      broker[broker ctr host-net non-root<br/>127.0.0.1:7444 mTLS<br/>SoIP listeners on lab IPs]
      edge[app edge ctr host-net<br/>CAP NET_BIND_SERVICE<br/>syslog 514 TFTP FTP HTTP SFTP]
      recovery[csd-recovery native]
    end
    subgraph priv[private network csd-internal]
      app[app ctr API Web MCP workflow<br/>publishes 192.0.2.10:443 only]
    end
    browser((Browser REST MCP)) -->|HTTPS 192.0.2.10:443| app
    lab((Lab devices 198.51.100.0/24)) --> edge
    lab --> broker
    app -->|mTLS via host gateway| broker
    app -->|mTLS via host gateway| agent
    broker -->|mTLS loopback| agent
    edge -->|mTLS loopback| agent
```

When `app` stays on the private network, it reaches the loopback-bound agent and broker through a host
gateway address: `host.docker.internal` / `host.containers.internal`. For that, the agent and broker bind
an **additional** internal address, `agent.listen_extra: ["10.88.0.1:7443"]`, which is the bridge gateway
IP. That bridge is internal-only and firewalled to the container subnet by the agent's
`inet csd` input chain.

The simpler alternative, `app` with host networking as well (a single-netns layout), is supported. In
that case every internal listener stays on `127.0.0.1`.

### 3.2 Compose sketch (`deploy/compose/compose.yaml`)

```yaml
name: csd
networks:
  csd-internal:
    internal: true                 # no egress; app reaches agent/broker via host gateway only
    ipam: { config: [ { subnet: 10.88.0.0/24, gateway: 10.88.0.1 } ] }
volumes: {}                         # bind mounts used so native tools (agent, recovery) share paths
services:
  broker:
    image: ghcr.io/perrosenlind/csd:${CSD_VERSION}
    command: ["csd-broker", "--config", "/etc/csd/csd.yaml"]
    network_mode: host
    user: "${CSD_UID}:${CSD_GID}"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    volumes:
      - /etc/csd:/etc/csd:ro
      - /var/lib/csd/db:/var/lib/csd/db
      - /var/lib/csd/logs:/var/lib/csd/logs
      - /var/lib/csd/pki/broker:/var/lib/csd/pki/broker
    restart: always
    mem_limit: 128m
    healthcheck: { test: ["CMD", "csdctl", "health", "--component", "broker"], interval: 15s, timeout: 5s, retries: 3 }
  app:
    image: ghcr.io/perrosenlind/csd:${CSD_VERSION}
    command: ["csd-app", "--services=api,web,mcp,workflow,trigger,files,secrets,vendor,plugin,configmgmt,storage,update,backup,risk,palette"]
    networks: [csd-internal]
    ports: ["192.0.2.10:443:8443"]   # explicit host IP; never 0.0.0.0 (§33, §90)
    extra_hosts: ["host.docker.internal:host-gateway"]
    user: "${CSD_UID}:${CSD_GID}"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    volumes:
      - /etc/csd:/etc/csd:ro
      - /var/lib/csd:/var/lib/csd     # pki/ca and vault.kek are root-owned 0600, unreadable to CSD_UID
    restart: always
    mem_limit: 256m
  edge:
    image: ghcr.io/perrosenlind/csd:${CSD_VERSION}
    command: ["csd-app", "--services=edge"]
    network_mode: host
    user: "${CSD_UID}:${CSD_GID}"
    read_only: true
    cap_drop: [ALL]
    cap_add: [NET_BIND_SERVICE]
    security_opt: ["no-new-privileges:true"]
    volumes:
      - /etc/csd:/etc/csd:ro
      - /var/lib/csd/db:/var/lib/csd/db          # listener config, trigger rules
      - /var/lib/csd/files:/var/lib/csd/files
      - /var/lib/csd/syslog:/var/lib/csd/syslog
      - /var/lib/csd/pki/app:/var/lib/csd/pki/app:ro
    restart: always
```

Notes:
- **App inside the container.** It listens on `8443` and the host port is published on the management IP
  only. In host-net mode it binds `192.0.2.10:443` itself.
- **`--services=edge`.** It uses the `app` mTLS identity and mounts `/var/lib/csd/db`, because it reads
  the listener config and trigger rules from the DB. SQLite across containers on the same host and
  filesystem works with WAL. A bind mount on NFS is never allowed (doc 12 §1.1).
- **No container gets `/dev`.** Serial devices stay with the agent (§2).
- **A privileged agent container**, an option for hosts where native install is impossible:
  `privileged: true`, `network_mode: host`, `pid: host`, `/dev:/dev`, `/sys:/sys`, `/run/dbus` and
  `/run/systemd` mounts, so it can start transient units via the host systemd (ADR-012). The native agent is strongly
  preferred. The privileged container exists only because §3B asks for container deployment, and it is
  documented as "equivalent to root on the host" (doc 04).

### 3.3 Images and multi-arch (ADR-007)

- One distroless-style image (`gcr.io/distroless/static` base or `scratch` + CA bundle + tzdata) containing
  all csd binaries. The binaries are static (`CGO_ENABLED=0`). Size: about 35 MB compressed.
- Manifest list: `linux/arm64` (reference), `linux/arm/v7`, `linux/amd64`. Built with
  `docker buildx --platform` from cross-compiled binaries, so no emulated compilation is needed.
- Tags: `:<semver>`, `:<semver>-<arch>`. `:latest` is never used in shipped compose files.
- Images are signed (cosign-compatible ed25519 signature over the manifest digest). The signature is also
  included in offline bundles (§78, doc 13).
- **Offline install.** `csdctl images load csd-<ver>-images.tar` (from a signed bundle) loads the images
  into Docker or Podman without registry access (§4).

### 3.4 Podman specifics

| Topic | Rootful Podman | Rootless Podman |
|---|---|---|
| Host networking | `network_mode: host` works | Works (`--network=host`), but binding < 1024 needs `net.ipv4.ip_unprivileged_port_start` ≤ the port, or defaults move to ≥ 1024 (syslog 5514, TFTP 6969, FTP 2121, HTTPS 8443) (ADR-009) |
| Port publishing | netavark; source IPs preserved | `rootlessport`/`pasta` rewrites source IPs unless `pasta` is configured with `--map-gw`; hence edge/broker must be host-net (ADR-009) |
| `NET_BIND_SERVICE` | effective | applies only inside the user namespace; no effect for host ports < 1024 |
| UID mapping | host UIDs | bind-mounted `/var/lib/csd` must be owned by the mapped subuid of `csd` (`podman unshare chown`); the installer helper `csdctl podman-prepare` does this |
| Systemd integration | Quadlet (`.container` units in `/etc/containers/systemd/`), generated by `csdctl podman-quadlet` | user Quadlets in `~/.config/containers/systemd/` with `loginctl enable-linger csd` |
| Agent | native unit (rootless cannot host the agent) | native unit |
| Auto-update | disabled (`io.containers.autoupdate` not set); updates go through the csd update flow (doc 13) | same |
| Health | Quadlet `HealthCmd=` maps to the same `csdctl health` probes | same |

Docker specifics:
- the `"userland-proxy": false` daemon option is recommended (it preserves source IPs for the published
  management port);
- `live-restore: true` keeps containers running across `dockerd` restarts;
- with the default `json-file` log driver, logs are size-limited (`max-size: 10m`, `max-file: 3`) to
  protect the SD card.

## 4. Networks, ports and interface binding (§2, §33, §46, §90)

### 4.1 Ports

| Port | Process | Bind (default) | Exposure |
|---|---|---|---|
| 7443/tcp | agent | `127.0.0.1` (+ bridge gateway in the private-net container layout) | internal mTLS only |
| 7444/tcp | broker | `127.0.0.1` (+ bridge gateway) | internal mTLS only |
| 443/tcp | app (web, `/api/v1`, `/mcp`, `/ws`) | management interface IP chosen at install | public, explicit |
| 8080/tcp | recovery | `127.0.0.1`; recovery mode: mgmt IP port 8443 (ADR-016) | recovery only |
| user-chosen | broker Serial-over-IP raw TCP / RFC2217 (§35) | explicit lab or mgmt IP per port | public, explicit, off by default |
| 514/udp+tcp, 6514/tcp | edge/app syslog (§54, ADR-008) | explicit interface IP | off by default |
| 69/udp, 21/tcp (+ passive range), 80/443 alt, 2222/tcp SFTP/SCP | edge/app file-transfer servers (§60) | explicit interface IP | off by default, temporary or persistent |
| 67/udp, 53/udp+tcp | agent-run dnsmasq (§49, §50) | the selected service interface | off by default |
| 123/udp | chrony serve (§53) | the selected service interface | off by default |

The default SFTP port is 2222, because 22 belongs to the host's OpenSSH. Port 22 is allowed if the operator
moves sshd.

### 4.2 Listener model

Public listeners are the `listeners` table, mirrored in `csd.yaml` `app.listeners`
(`{service, address, tls}`, ADR-006).
- **Validation.** On every config change the app validates each address against the agent's
  `network/interfaces` (it must be assigned to an interface). `0.0.0.0` and `::` require
  `allow_wildcard: true` and produce a persistent warning banner in the UI (§90 "conservative default
  exposure").
- **Address changes.** When the address disappears (DHCP renumbering, VLAN deleted), the listener goes
  `unbound`. It retries every 10 s and raises `network.listener_unbound`. It never falls back to a wildcard.
- **No mDNS/Bonjour** (§87). Nothing advertises the service.

### 4.3 HTTPS (§34)

| Mode | Behaviour |
|---|---|
| `self-signed` (default) | ECDSA P-256 certificate generated at install, SAN = management IP + hostname, valid 825 days, stored in the vault (private key) + `certificates` table. Fingerprint shown in installer output and recovery UI. |
| `uploaded` | PEM cert + key via the UI/API; the key goes to the vault write-only (§71) |
| `acme` | HTTP-01 (needs reachability on port 80 of the listener IP) or DNS-01 via webhook; auto-renew at 30 days before expiry; skipped while `time_synced=false` (ADR-017). Internet-dependent by nature (§4). |

The public HTTPS certificate is entirely separate from the internal PKI.

## 5. Internal PKI bootstrap (ADR-005, ADR-017)

```mermaid
sequenceDiagram
    participant I as installer / csdctl
    participant A as csd-agent (root)
    participant B as broker
    participant P as app
    I->>A: csd-agent pki init (offline, no network)
    A->>A: create CA key P-256 0600 root, CA cert 10y, vault.kek 0600
    A->>A: issue certs agent broker app recovery csdctl (30d, NotBefore now-48h)
    A->>A: write /var/lib/csd/pki/<component>/{cert,key,ca}.pem with component owner
    Note over A,P: normal operation
    B->>A: POST pki/renew (CSR) at 2/3 lifetime over mTLS
    P->>A: POST pki/renew (CSR) at 2/3 lifetime over mTLS
    Note over A: on every agent start, re-issue any cert expired or expiring within 7 days (ADR-017)
    B->>B: inotify on pki dir, hot reload
```

- **Container profile.** `/var/lib/csd/pki/<component>/` is bind-mounted into the respective container, so
  the agent's local re-issue works there too. The `edge` container uses the `app` directory read-only.
- **Revocation.** `csdctl pki revoke --component app` revokes the certificate, and the agent immediately
  re-issues (if requested) and publishes the CRL. Peers fetch the CRL every 1 h and on any handshake with
  an unknown serial (ADR-005).
- **CA rotation.** `csdctl pki rotate-ca` creates a new CA, cross-signs it with the old one, and
  distributes a bundle containing both for one renewal cycle, then removes the old CA.
- **Re-install.** `pki init` refuses to overwrite an existing CA without `--force`. A forced reset re-issues
  every component certificate and rewraps the vault DEK under a new KEK only if the old KEK is readable.
  Otherwise the secrets are lost, and it says so before proceeding.

## 6. Configuration and environment

- Every binary takes `--config /etc/csd/csd.yaml` and the env overrides `CSD_CONFIG`, `CSD_STATE_DIR` and
  `CSD_LOG_LEVEL` (02 §2).
- `csd-app --services=<list>` selects the logical services hosted by that process. In the native profile
  the default is all except `edge`, and `edge` services (syslog, file-transfer servers) also run inside the
  single `csd-app`. Each logical service must run in exactly one process. Every process records its
  hosted services in a `settings` row with a lease (a heartbeat every 10 s, expiry after 30 s), and a
  second process that claims an already-leased service refuses to start it and logs a fatal configuration error.
- Logs: JSON `slog` to stderr → journald (native) or the container log driver.

## 7. Multi-arch and platform matrix (ADR-007)

| Platform | Arch | Status | Notes |
|---|---|---|---|
| Raspberry Pi 3, Debian 13 / RPi OS arm64 | arm64 | **reference** | budgets in doc 15 |
| Raspberry Pi 3, RPi OS armhf | arm/v7 | supported | wazero interpreter (plugins slower) |
| Raspberry Pi 4/5 | arm64 | supported | more headroom; same defaults |
| Debian/Ubuntu x86-64 bare metal or VM | amd64 | supported | USB passthrough needed for serial in VMs |
| Docker/Podman on any of the above | all three | supported | agent native recommended |

The platform-specific features differ:
- Pi power flags (§76) and the `bcm2835_wdt` watchdog are detected at runtime.
- Elsewhere the watchdog uses `/dev/watchdog` if present (for example `softdog` on VMs, with a warning).

## 8. Verification

- **Installer:** idempotency test in a Debian 13 arm64 VM. Run it twice, assert no diff in
  units/config/users, then run uninstall.
- **Compose smoke test (CI, amd64 + arm64 runners):** start the stack, create a pty session, open the web
  UI on the published IP, run the TFTP fetch and syslog attribution test from ADR-009.
- **Hardening assertions:** the integration test reads `/proc/<pid>/status` for each process (`CapEff`,
  `NoNewPrivs`) and fails if any non-agent/non-recovery process holds more than `cap_net_bind_service`.
