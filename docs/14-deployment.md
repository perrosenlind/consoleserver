# 14 — Deployment

Status: implemented for the native profile and the container files in `deploy/` (with the gaps in §9). Covers §1–§3,
§33, §34, §46, §80, §89 and §90.

Sources of truth: `installer/install.sh`, `deploy/README.md`, `deploy/systemd/*`, `deploy/compose/`,
`deploy/quadlet/`, `deploy/container/Dockerfile`, `scripts/csd-escalate.sh`. When this document and those files
disagree, the files win.

Binding references:
- process topology and ADR-005 (PKI) in [`01-architecture.md`](01-architecture.md) §2;
- ports and paths in [`02-interfaces.md`](02-interfaces.md);
- [ADR-007](decisions/ADR-007-reference-userland-arm64.md) (arm64 reference);
- [ADR-008](decisions/ADR-008-syslog-receiver-placement.md) (syslog placement; the receiver currently runs in the agent, see its implementation note);
- [ADR-009](decisions/ADR-009-service-listeners-container-profile.md) (host-network unprivileged listeners);
- [ADR-012](decisions/ADR-012-script-execution-host.md) (script runner, not built);
- [ADR-016](decisions/ADR-016-recovery-independence.md) (recovery);
- [ADR-017](decisions/ADR-017-pki-clock-and-expiry.md) (PKI clock and expiry).

## 1. Profiles at a glance

| | Native (Pi profile, default) | Container (Docker / Podman) |
|---|---|---|
| Target | Raspberry Pi OS / Debian 12–13 / Ubuntu 22.04+ on Pi 3/4/5, x86-64, VMs (§1, §3A) | Any Linux host with Docker or Podman (§3B); rootful Podman recommended |
| Agent | `csd-agent` systemd unit, root | **Native systemd unit (recommended)**, or an optional privileged container (`--profile host-agent`) |
| Broker | `csd-broker` unit, user `csd` | `csd-broker` container, non-root (uid 65532 by default), no capabilities |
| App | `csd-app` unit, user `csd`, `CAP_NET_BIND_SERVICE` | `csd-app` container (API, Web, MCP), published on the management IP only |
| Recovery | `csd-recovery` unit, root, always running (ADR-016) | **Always native** (it must survive a broken container engine) |
| Updates | versioned dirs + symlink (doc 13) | image tags and compose re-up; the agent and recovery update natively |
| RAM | ≤ 150 MB idle total (01 §11) | + container runtime overhead |

There is **no `edge` container and no `--services` flag**: syslog currently runs in the agent (doc 09 §6.4) and the
file-transfer servers are library code that `csd-app` does not start yet (§9). The native profile is the reference
for the Pi 3 because of its RAM budget (doc 15).

## 2. Native install (§3A)

### 2.1 Installer (`installer/install.sh`)

The installer is idempotent (§92): re-running with the same bundle changes nothing, and re-running with a new
version is an upgrade (doc 13 §4). Run it as root: `sudo installer/install.sh --from dist/linux-arm64 --mgmt-iface eth0`
or from a release tarball or URL (verified against a sibling `SHA256SUMS` or `--sha256`). `scripts/deploy-remote.sh`
builds and installs on a remote host over SSH.

Steps:

1. **Preflight.** OS and systemd, disk (≥ 200 MB for `/usr/lib/csd`, warning below 1 GB under `/var`), RAM (refuses
   below about 450 MB, warns on Pi 3 class), cgroup memory controller (needed for `MemoryMax=`). `--force` continues
   despite failures.
2. **Platform detection.** The *userland* architecture (`dpkg --print-architecture`) maps to `arm64 | armv7 | amd64`,
   so a 32-bit Pi OS on a 64-bit kernel gets armv7 binaries. ARMv6 (Pi Zero/1) is refused.
3. **Packages** (`apt-get --no-install-recommends`, only the missing ones; `--skip-deps` for offline hosts):
   `tcpdump dnsmasq-base hostapd nftables iw iproute2 util-linux ca-certificates openssh-client`, `chrony` (see
   `--ntp auto|chrony|keep`; `auto` keeps an existing `ntp`, `ntpsec` or `openntpd`), and `uhubctl` and `rfkill`
   when the distribution has them. `dnsmasq-base` is the binary only, so no distro dnsmasq unit exists. The packages
   `python3`, `fake-hwclock` and `traceroute` are **not** installed (see §9).
4. **Distro units masked:** `hostapd.service` and `dnsmasq.service` (the agent runs its own instances), recorded in
   `/var/lib/csd/installer/masked-units` and unmasked on uninstall. The distro `chrony.service` stays; the agent
   writes drop-ins into `/etc/chrony/conf.d` and `sources.d` (doc 09 §6.3).
5. **Users and groups.**

   | User | Purpose | Shell |
   |---|---|---|
   | `csd` (system, group `csd`) | broker, app | nologin |
   | `csd-shell` (system, home `/var/lib/csd-shell`, password locked) | local shell PTYs (§30) | `/bin/bash` |

   Neither may be in `dialout`, `plugdev`, `tty`, `uucp`, `sudo`, `adm`, `wheel` or `disk`; the installer removes them
   from those groups. Serial access is agent-only (§2). There is no `csd-script` user (script runner not built).
6. **Layout.** Release in `/usr/lib/csd/<version>/` (`bin/`, `libexec/`, `systemd/`), `current` and `previous`
   symlinks, `/usr/local/bin/<binary>` links, `/usr/local/sbin/csd-install` and `csd-escalate`. The known-good
   `csd-recovery` and `csd-escalate.sh` are kept in `/usr/lib/csd/recovery/`. Full table with owners and modes:
   [`02-interfaces.md`](02-interfaces.md) §1. There is no `/opt/csd`.
7. **Config.** `/etc/csd/csd.yaml` (root:csd 0640) is created only if absent and **never overwritten**. It contains
   the loopback internal listeners and one public listener `{service: web, address: "<ip>:<port>", tls: self-signed}`.
   The address is `--mgmt-address IP:PORT`, or the IPv4 address of `--mgmt-iface IFACE` plus `--mgmt-port` (default
   443), or by default the interface carrying the default route. `0.0.0.0` is never chosen automatically; an explicit
   wildcard is accepted with a warning (and written with `allow_any: true`). `--listen-any` (alias `--mgmt-any`)
   writes one dual-stack listener `{service: web, address: "[::]:<port>", tls: self-signed, allow_any: true}`
   instead (port from `--mgmt-port`), for hosts that roam between networks: the GUI answers on any address of the
   host. **Security trade-off: v1 has no authentication, so everyone who can reach any interface of the host gets
   full access;** the generated file carries a prominent comment saying so. It is mutually exclusive with
   `--mgmt-iface`/`--mgmt-address`. A DHCP-assigned management address that changes makes the UI unreachable:
   use a static address or a reservation. The recovery UI stays reachable at `http://127.0.0.1:8080/`.
8. **State dirs** with the owners in 02 §1: `db logs files/{firmware,configs,pcap,exports,scripts,bundles,misc}
   vault updates vendor-profiles acme pki/{ca,agent,broker,app,recovery} watchdog backups installer`. The state root is
   `root:csd 0750` so that `csd` cannot replace the root-trusted `pki/` tree.
9. **PKI bootstrap** (§5): `csdctl pki init` and `csdctl pki issue agent|broker|app|recovery`, then ownership and modes
   are normalised. `--reissue-certs` forces re-issue.
10. **Host integration.** `/etc/modules-load.d/csd.conf` (`usbserial`, `cdc_acm`, needed before the agent for
    `DeviceAllow=char-ttyUSB`), and the hardware watchdog (`/etc/systemd/system.conf.d/csd-watchdog.conf` with
    `RuntimeWatchdogSec=14s`, `RebootWatchdogSec=2min`) only if `/dev/watchdog` exists.
11. **Units** installed into `/etc/systemd/system`, enabled, started; then a health wait (default 120 s,
    `--health-timeout`): all four services active and not restarting for a stability window, and
    `GET https://<mgmt>/api/v1/health` returning 2xx when `curl` exists. The installer prints the URL.
    `--no-sd-notify` installs drop-ins turning units into `Type=exec` without `WatchdogSec` for binaries that do not
    implement `sd_notify` (see §9).

There is no `csdctl db migrate` step (the app applies migrations when it opens the DB), no clock bootstrap
(`fake-hwclock`, `clock.last`) and no smoke test beyond the health wait.

Logging: `/var/log/csd-install.log`. `--dry-run` prints every action; `--root DIR` installs into a staging root (used
by `scripts/test-installer.sh`). `--uninstall` removes binaries, units, links, modules-load and watchdog config and
unmasks what it masked; it keeps `/etc/csd`, `/var/lib/csd` and the users. `--uninstall --purge --yes` also deletes
data and users. apt packages stay.

### 2.2 systemd units

`csd.target` groups the stack (`Wants=` the four services, `WantedBy=multi-user.target`). `csd-agent`, `csd-broker`
and `csd-app` are `PartOf=csd.target` so `systemctl restart csd.target` restarts the stack. `csd-recovery` is **not**
`PartOf` (it survives stack restarts). Dependencies use only `Wants=` and `After=`: restarting the app never stops the
broker, and an agent restart does not stop the broker (the broker reconnects and resumes from `seq`).

| Unit | User | Key directives |
|---|---|---|
| `csd-agent.service` | root | `Type=notify`, `WatchdogSec=30s`, `Restart=always`, `RestartSec=1s`, `StartLimitBurst=10` per 300 s, `OnFailure=csd-escalate@%N.service`, `OOMScoreAdjust=-900`, `MemoryHigh=200M` (no `MemoryMax`: an OOM kill would drop every console), `GOMEMLIMIT=96MiB`, `RuntimeDirectory=csd/agent`, `KillMode=mixed`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/csd /etc/csd /var/lib/csd-shell` plus `-/etc/chrony/conf.d -/etc/chrony/sources.d`, `ProtectHome=read-only`, `PrivateTmp`, `DevicePolicy=closed` with `DeviceAllow` for ttyUSB/ttyACM/ttyAMA/ttyS/usb_device/ptmx/pts/tty/rfkill, a capability bounding set (NET_ADMIN, NET_RAW, NET_BIND_SERVICE, SETUID, SETGID, SETPCAP, DAC_OVERRIDE, DAC_READ_SEARCH, CHOWN, FOWNER, FSETID, KILL, SYS_TIME, SYS_NICE, IPC_LOCK, SYS_ADMIN, SYS_TTY_CONFIG, AUDIT_WRITE, SYS_BOOT) |
| `csd-broker.service` | csd | `Type=notify`, `WatchdogSec=30s`, `Restart=always`, `RestartSec=2s`, `StartLimitBurst=5`, `After=`/`Wants=csd-agent.service` (never `Requires=`), `OOMScoreAdjust=-500`, `MemoryHigh=105M`, `MemoryMax=120M`, `GOMEMLIMIT=96MiB`, `NoNewPrivileges`, empty capability set, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/csd`, `InaccessiblePaths` for the other components' keys, the vault and `backups`, `PrivateDevices`, syscall filter, `MemoryDenyWriteExecute=yes` |
| `csd-app.service` | csd | `Type=notify`, `WatchdogSec=30s`, `Restart=always`, `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `After=network-online.target`, `OOMScoreAdjust=-100`, `MemoryHigh=180M`, `MemoryMax=200M`, `GOMEMLIMIT=170MiB`, same sandbox as the broker with `InaccessiblePaths` for the CA, other components' keys and `backups` (the vault is readable by `csd`), `MemoryDenyWriteExecute=no` (wazero JIT) |
| `csd-recovery.service` | root | `Type=exec`, runs `/usr/lib/csd/recovery/csd-recovery`, `Restart=always`, **no start limit**, `MemoryMax=48M`, `OOMScoreAdjust=-800`, `NoNewPrivileges`, small capability set (NET_BIND_SERVICE, NET_ADMIN, SYS_BOOT, DAC_OVERRIDE, CHOWN, FOWNER, KILL), `ReadWritePaths=/usr/lib/csd /etc/csd /var/lib/csd /etc/systemd/system`, `EnvironmentFile=-/var/lib/csd/watchdog/recovery.env`. Not socket-activated. |
| `csd-escalate@.service` | root | `Type=oneshot`, runs `/usr/lib/csd/recovery/csd-escalate.sh %i`, `EnvironmentFile=-/etc/csd/escalate.env` (doc 13 §6) |
| `csd.target` | — | the stack |

`OOMScoreAdjust` ordering protects console access (§88 (1)): under memory pressure the kernel kills the app first,
then the broker, and the agent last. Serial FDs and rings live in the agent, so an app OOM loses nothing (§80).

Notable agent choices (documented in the unit file): `NoNewPrivileges` is **not** set because local shells run as
`csd-shell` as children of the agent and inherit its sandbox (set-uid tools like `ping` and `su` must work);
`ProtectKernelTunables` is not set (NAT writes `ip_forward`); `SystemCallFilter` and `MemoryDenyWriteExecute` are not
set (they would apply to arbitrary programs in local shells). Package updates, mounts and installer runs are started
as transient units outside the agent's sandbox (doc 09 §11). Local overrides go in drop-ins (`systemctl edit`); the
installer replaces only the unit files themselves.

**sd_notify contract.** The three long-running units are `Type=notify`: the binary must send `READY=1` once config,
certificates and listeners are ready, `WATCHDOG=1` every `WATCHDOG_USEC/2` while healthy, and `STOPPING=1` on SIGTERM.
`csd-agent` and `csd-broker` implement it (`internal/obs`). `csd-app` does not yet (see §9).

### 2.3 Restart behaviour (§80)

| Crash | Effect | What survives |
|---|---|---|
| `csd-app` | Web/REST/MCP briefly unavailable | All sessions, logging, agent rings, Serial-over-IP |
| `csd-broker` | Clients disconnect; the broker restarts, restores serial sessions with the same id and resumes each port from the agent ring with `from_seq` (ADR-001) | Serial FDs, agent ring (a gap is reported only if the ring was exceeded), host network services |
| `csd-agent` | Serial FDs closed and the in-RAM rings lost. Output that arrives while the agent is down is lost, and the broker records an explicit `gap`/`device_gone` (doc 10). FDs reopen on restart. dnsmasq, hostapd and tcpdump children are stopped with the agent (`KillMode=mixed`) and **persistent** specs are restored at start (doc 09 §14) | Broker sessions (degraded → active), logs on disk |

See doc 03 for the failure-domain analysis and doc 13 §6 for watchdog escalation.

## 3. Container deployment (§3B)

Authoritative description: [`deploy/compose/README.md`](../deploy/compose/README.md). Images are built from
`deploy/container/Dockerfile` with targets `broker` and `app` (distroless static, uid 65532) and `agent` (Debian slim
with tcpdump, dnsmasq, hostapd, nftables; the optional privileged variant).

### 3.1 Topology

The agent runs **natively** on the host and listens on the hostlink bridge gateway. The broker and app are
unprivileged containers.

```mermaid
flowchart LR
    subgraph host[Host]
      agent[csd-agent native<br/>172.29.250.1:7443 mTLS]
      recovery[csd-recovery native<br/>127.0.0.1:8080]
    end
    subgraph hostlink[bridge hostlink 172.29.250.0/24 and network backend internal]
      broker[broker container<br/>7444 mTLS]
      app[app container<br/>8443 inside]
    end
    browser((Browser REST MCP)) -->|HTTPS 192.0.2.10:443| app
    app -->|mTLS broker:7444| broker
    app -->|mTLS gateway 7443| agent
    broker -->|mTLS gateway 7443| agent
```

- `backend` is an `internal: true` network (no egress, cannot publish ports): app ↔ broker traffic stays there (still
  mTLS; a private network is not trusted by itself, §2).
- `hostlink` is a plain bridge whose gateway (`172.29.250.1` by default) is the address the host agent listens on
  (`agent.listen`). Internal ports 7443 and 7444 are never published on the host. The agent must tolerate that address
  not existing yet at boot (it listens with `IP_FREEBIND` and retries for up to 60 s).
- Only the `app` container publishes a port: `${CSD_MGMT_ADDRESS}:443 → 8443`. `CSD_MGMT_ADDRESS` is required
  (`${VAR:?}`), so compose fails instead of binding every interface (§33, §90).
- The broker certificate must carry the DNS SAN `broker`; the agent certificate must carry the hostlink gateway IP if
  verified by IP.
- Serial-over-IP, syslog and file-transfer listeners on lab interfaces would need host networking (ADR-009). The shipped
  compose file does not provide them: the broker and app containers have no host-network variant yet (§9).

### 3.2 Compose (`deploy/compose/compose.yaml`)

Shape of the shipped file (variables: `CSD_MGMT_ADDRESS` required, `CSD_MGMT_PORT` 443, `CSD_VERSION`,
`CSD_IMAGE_PREFIX`, `CSD_CONFIG_DIR`, `CSD_STATE_DIR`, `CSD_UID`/`CSD_GID` 65532, `CSD_HOSTLINK_SUBNET`/`GATEWAY`):

```yaml
name: csd
x-csd-common: &csd-common
  restart: unless-stopped
  read_only: true
  cap_drop: [ALL]
  security_opt: ["no-new-privileges:true"]
  user: "${CSD_UID:-65532}:${CSD_GID:-65532}"
  tmpfs: ["/tmp:size=16m,mode=1777"]
  volumes:
    - ${CSD_CONFIG_DIR:-/etc/csd}:/etc/csd:ro
    - ${CSD_STATE_DIR:-/var/lib/csd}:/var/lib/csd
  logging: { driver: json-file, options: { max-size: "10m", max-file: "3" } }
services:
  broker:
    <<: *csd-common
    image: ${CSD_IMAGE_PREFIX:-ghcr.io/perrosenlind/consoleserver}/csd-broker:${CSD_VERSION:-latest}
    networks: { backend: { aliases: [broker] }, hostlink: {} }
    mem_limit: 120m
    healthcheck: { test: ["CMD", "/usr/bin/csd-broker", "--config", "/etc/csd/csd.yaml", "--healthcheck"] }
  app:
    <<: *csd-common
    image: ${CSD_IMAGE_PREFIX:-ghcr.io/perrosenlind/consoleserver}/csd-app:${CSD_VERSION:-latest}
    networks: [backend, hostlink]
    ports: ["${CSD_MGMT_ADDRESS:?set CSD_MGMT_ADDRESS to the management IP}:${CSD_MGMT_PORT:-443}:8443"]
    depends_on: { broker: { condition: service_started } }
    mem_limit: 200m
    healthcheck: { test: ["CMD", "/usr/bin/csd-app", "--config", "/etc/csd/csd.yaml", "--healthcheck"] }
  agent:                       # optional, privileged: only with --profile host-agent
    profiles: ["host-agent"]
    image: ${CSD_IMAGE_PREFIX:-ghcr.io/perrosenlind/consoleserver}/csd-agent:${CSD_VERSION:-latest}
    privileged: true
    network_mode: host
    user: "0:0"
    volumes: [ /etc/csd, /var/lib/csd, "/dev:/dev", "/run/udev:/run/udev:ro", "/lib/modules:/lib/modules:ro" ]
networks:
  backend: { internal: true }
  hostlink: { driver: bridge, ipam: { config: [ { subnet: "${CSD_HOSTLINK_SUBNET:-172.29.250.0/24}", gateway: "${CSD_HOSTLINK_GATEWAY:-172.29.250.1}" } ] } }
```

Prerequisites (details in the compose README): install the agent natively (it creates users, PKI and state dirs),
disable the native broker/app units, start from `deploy/compose/csd.container.yaml` (`agent.listen: 172.29.250.1:7443`,
`broker.listen: 0.0.0.0:7444` inside its container, `app.listeners` `0.0.0.0:8443` inside its container,
`broker_url: https://broker:7444`), and set `CSD_UID`/`CSD_GID` to the host `csd` user so bind-mounted `/var/lib/csd`
keeps native ownership.

Notes:
- The containers bind-mount the whole `/var/lib/csd` read-write. The native `InaccessiblePaths` protection of the CA
  and other components' keys does not exist inside a container; because the state tree keeps its native ownership and
  modes (`pki/ca`, `pki/agent` root-only), the unprivileged uid still cannot read them, but the vault and `pki/app` and
  `pki/broker` of both components are visible to both containers. Use a narrower bind-mount list for hardening.
- SQLite across the two containers on the same host and filesystem works with WAL. A bind mount on NFS is never
  allowed (doc 12 §1.1).
- **No container gets `/dev`.** Serial devices stay with the agent (§2).
- **Privileged agent container**, for hosts where a native install is impossible: equivalent to root on the host
  (doc 04). The native agent is strongly preferred. It does not mount `/run/systemd`, so it cannot start the transient
  units the system service needs (doc 09 §11) and update/mount features do not work in that variant.

### 3.3 Images and multi-arch (ADR-007)

- Separate images per component (`csd-broker`, `csd-app`, optional `csd-agent`), built from cross-compiled static
  binaries (`CGO_ENABLED=0`) with `docker buildx --platform linux/arm64,linux/arm/v7,linux/amd64`. Distroless static
  base for broker and app.
- Tags are caller-provided (`CSD_VERSION`); the compose default is `latest`, which should be pinned in production.
- Image signing (cosign) and offline image loading (`csdctl images load`) are **not implemented**. Offline image
  delivery is via update bundles of kind `images` (doc 13 §2), which copy the archive to `updates/images/` and load it
  when an image loader is configured.
- Health checks run `<binary> --config /etc/csd/csd.yaml --healthcheck` (distroless images have no curl). The binary
  queries its own health endpoint and exits 0 or 1.

### 3.4 Podman specifics

Ready-made quadlet units live in `deploy/quadlet/` (`csd-backend.network`, `csd-hostlink.network`,
`csd-broker.container`, `csd-app.container`; copy to `/etc/containers/systemd/`). Quadlet does not expand variables in
`PublishPort=`, so write the management IP literally; a `PublishPort` without an address binds every interface. The
units have `Wants=csd-agent.service` (native agent first), `Restart=always` and `HealthOnFailure=kill`.

| Topic | Rootful Podman (recommended) | Rootless Podman |
|---|---|---|
| Bridge gateway | The hostlink gateway is on the host, so the native agent is reachable at `172.29.250.1` | The gateway lives in the rootless namespace and does not reach the host: use `host.containers.internal` and an agent address on the host, which widens the agent's exposure (still mTLS-only) |
| Port publishing | netavark, source IPs preserved | `rootlessport`/`pasta` rewrites source IPs unless configured |
| Binding < 1024 | effective | needs `net.ipv4.ip_unprivileged_port_start` or ports ≥ 1024 |
| UID mapping | host UIDs | bind-mounted `/var/lib/csd` must be owned by the mapped subuid |
| Agent | native unit | native unit |
| Auto-update | not set; updates go through the csd update flow | same |

There are no `csdctl podman-*` helpers. Docker specifics: `"userland-proxy": false` is recommended (preserves source
IPs for the published port), `live-restore: true` keeps containers running across `dockerd` restarts, and the compose
file already limits the `json-file` logs (10 MiB × 3) to protect the SD card.

## 4. Networks, ports and interface binding (§2, §33, §46, §90)

### 4.1 Ports

| Port | Process | Bind (default) | Exposure |
|---|---|---|---|
| 7443/tcp | agent | `127.0.0.1` (container profile: the hostlink gateway) | internal mTLS only |
| 7444/tcp | broker | `127.0.0.1` (container: `0.0.0.0` inside the broker container on private networks only) | internal mTLS only |
| 443/tcp (or the configured port) | app (web, `/api/v1`, `/mcp`, `/ws`) | management interface IP chosen at install | public, explicit |
| 8080/tcp | recovery | `127.0.0.1` plain HTTP; **recovery mode: management IP port 8080 over self-signed TLS** (ADR-016) | recovery only |
| user-chosen | broker Serial-over-IP raw TCP / RFC2217 (§35) | explicit lab or mgmt IP per adapter in `broker.serial_over_ip` | public, explicit, off by default |
| 514/udp+tcp (or a high port) | agent syslog receiver (§54, doc 09 §6.4) | the selected interface addresses | off by default, no TLS (6514) yet |
| 67/udp, 53/udp+tcp | agent-run dnsmasq (§49, §50) | the selected service interface | off by default |
| 123/udp | chrony serve (§53) | the selected service interfaces | off by default |

File-transfer servers (TFTP/FTP/HTTP/SFTP, §60) exist as code in `internal/app/transfer` but are not started by
`csd-app` yet, so no transfer port is opened by a default install.

### 4.2 Listener model

Public listeners are the `app.listeners` entries of `csd.yaml` (`{service, address, tls}`, ADR-006; the app reads them
at start, there is no `listeners` table yet). Validation (`internal/app/server`) at start:
- at least one listener is required (the app refuses to guess an interface);
- `host:port` syntax, no duplicates;
- `0.0.0.0` and `::` need `--allow-wildcard` (or `allow_wildcard`) and are refused otherwise;
- `tls: plain` is accepted for loopback addresses only; `tls: uploaded` needs `cert_file` and `key_file`;
  `tls: acme` is refused ("not implemented yet", the ACME client exists in `internal/app/acme` but is not selectable).

Binding uses `IP_FREEBIND` on Linux (retrying otherwise), so a not-yet-assigned address does not fail the start.
Because FREEBIND also binds addresses the host no longer has (e.g. after Wi-Fi roaming), `csd-app` checks every 30 s that
each specific listener address is on a local interface; a missing one is logged at WARN and shown as the degraded
`listener_address_missing` check of the `app` health component. A wildcard listener `[::]:443` with `allow_any: true`
avoids the problem (dual-stack, serves IPv4 and IPv6); an additional `0.0.0.0` listener on the same port and service is
skipped with a warning rather than failing with "address already in use" (the `[::]` socket already covers it, in
either config order). Self-signed certificates for wildcard listeners list all current non-link-local interface
addresses, the host name and `localhost`, and are regenerated within 30 s of a new address appearing. The
validation against the agent's `network/interfaces`, the `unbound` state with retry every 10 s, the
`network.listener_unbound` event and the persistent wildcard warning banner of the original design are not built.
The agent computes its own management-interface set from the configured addresses (doc 09 §5.1). There is no mDNS or
Bonjour (§87).

### 4.3 HTTPS (§34)

| Mode | Behaviour |
|---|---|
| `self-signed` (default) | ECDSA P-256 certificate generated by the app on first start, valid **825 days**, SAN = the listener hosts (wildcard listeners: all current interface addresses, host name, `localhost`), regenerated when it expires within 30 days or does not cover the hosts. Stored in `<state_dir>/app/tls/` (not in the vault). No fingerprint is printed by the installer; the recovery UI has its own separate certificate. |
| `uploaded` | `cert_file` and `key_file` paths in the listener entry (files on disk; no UI/API upload flow or vault storage yet) |
| `plain` | HTTP on loopback only |
| `acme` | designed (HTTP-01 or DNS-01, renewal 30 days before expiry, skipped while the clock is unsynced); the client package exists, the listener mode is not enabled |

The public HTTPS certificate is entirely separate from the internal PKI.

## 5. Internal PKI bootstrap (ADR-005, ADR-017)

```mermaid
sequenceDiagram
    participant I as installer
    participant C as csdctl (root)
    participant A as csd-agent (root)
    participant B as broker
    participant P as app
    I->>C: csdctl pki init (offline, no network)
    C->>C: CA key P-256 0600 root, CA cert 10 years
    I->>C: csdctl pki issue agent broker app recovery
    C->>C: write pki/component/cert key ca with the component owner (30 days)
    Note over A,P: normal operation
    B->>A: POST pki/renew (CSR) at 2/3 lifetime over mTLS
    P->>A: POST pki/renew (CSR) at 2/3 lifetime over mTLS
    A->>A: renews its own certificate locally, refreshes the CRL hourly
    B->>B: reloads cert files every minute
```

- Implemented by `csdctl pki init|issue|revoke|list` (`--state-dir`, default from config) and the installer. The agent
  does not run `pki init` (no `csd-agent pki init`), and no `vault.kek` file exists (the vault key is
  `/var/lib/csd/vault/master.key`, app-local, doc 09 §12).
- Certificates: 30 days, `NotBefore = now − 5 min`. On agent start only the **agent's own** certificate is re-issued
  locally if due. An expired broker or app certificate needs `csdctl pki issue <component>` (ADR-017's "re-issue every
  component certificate at agent start" is not built).
- **Container profile.** `/var/lib/csd` (including `pki/<component>/`) is bind-mounted as a whole, so the native
  tooling and the containers see the same files.
- **Revocation.** `csdctl pki revoke <component|serial>` revokes certificates of a component or one serial and
  updates the CRL. Components fetch the CRL from the agent at `GET /agent/v1/pki/crl` and reload it on their rotator
  cycle (about a minute); there is no fetch "on any handshake with an unknown serial".
- **CA rotation.** There is no `csdctl pki rotate-ca`. Replacing the CA means re-running `pki init` and re-issuing
  every component certificate.
- **Re-install.** `pki init` on an existing CA is skipped by the installer (`pki: CA present`). `--reissue-certs`
  re-issues component certificates under the same CA.

## 6. Configuration and environment

- Every binary takes `--config /etc/csd/csd.yaml` (`CSD_CONFIG`), with `CSD_STATE_DIR` and `CSD_LOG_LEVEL` overrides
  (02 §2). `--version` prints `<name> <version>` (the last word is used by the installer). `csd-agent` and `csd-broker`
  support `--healthcheck`; `csd-recovery --healthcheck` queries its own `/healthz`.
- There is no `csd-app --services=<list>` flag and no service-lease heartbeat in `settings`: the single `csd-app` hosts
  everything it wires, and a process split (`edge`) is not implemented.
- Logs: JSON `slog` to stderr → journald (native) or the container log driver.

## 7. Multi-arch and platform matrix (ADR-007)

| Platform | Arch | Status | Notes |
|---|---|---|---|
| Raspberry Pi 3, Debian 13 / RPi OS arm64 | arm64 | **reference** | budgets in doc 15 |
| Raspberry Pi 3, RPi OS armhf | arm/v7 | supported | wazero interpreter (plugins slower) |
| Raspberry Pi 4/5 | arm64 | supported | more headroom; same defaults |
| Debian/Ubuntu x86-64 bare metal or VM | amd64 | supported | USB passthrough needed for serial in VMs |
| Docker/Podman on any of the above | all three | supported | native agent recommended |

Pi power flags (§76) are read from the firmware where present. The hardware watchdog is enabled whenever
`/dev/watchdog` exists (on VMs this may be `softdog`); the installer does not distinguish.

## 8. Verification

- **Installer:** `scripts/test-installer.sh` runs without root, network or systemd, with fake system commands on
  `PATH`. It covers argument parsing, dry run, `--root` staging, idempotency (a second install changes no file), the
  real-install code paths, upgrade, automatic rollback with DB restore, manual rollback, prune, tarball and URL sources
  with checksums, uninstall and purge, the escalation ladder and reboot-loop protection (fake clock, uptime and boot
  id), and `deploy-remote.sh`. It fails if any shell function lacks a test.
- **Planned (not in CI):** idempotency run in a Debian arm64 VM, a compose smoke test on amd64 and arm64, and a
  hardening assertion reading `/proc/<pid>/status` (`CapEff`, `NoNewPrivs`) for each process.

## 9. Known gaps (design vs implementation)

- **`csd-app` does not implement `sd_notify` or `--healthcheck`.** `csd-app.service` is `Type=notify` with
  `WatchdogSec=30s`, so a native install with the current `csd-app` binary never reaches "started" and is killed after
  `TimeoutStartSec`. The installer's `--no-sd-notify` drop-in (`Type=exec`, no watchdog) is the workaround. The compose
  and quadlet health checks call `csd-app --healthcheck`, which the binary does not recognize. `cmd/csd-app` also wires
  only the API core, MCP, WebSocket stream and web UI (doc 12 §10).
- **No project release key is committed** in `deploy/keys/`; pass `--trust-key FILE` at install, or every update bundle is
  rejected.
- **Packages:** the installer installs `traceroute`, `python3` (`--no-python` skips it) and, without an RTC,
  `fake-hwclock`; there is no `clock.last` bootstrap (ADR-017) and no `csd-script` user (ADR-012).
- **Container profile:** no host-network broker/edge variant for lab-facing listeners (ADR-009), no image signing, no
  `csdctl images/podman-*` helpers, the privileged agent container cannot start transient units, and the compose
  file defaults to the `latest` tag.
- **Listener model:** no agent-side validation of listener addresses, no `unbound` retry state, no wildcard warning
  banner, `tls: acme` not selectable.
- **Hardening assertions** in CI (`CapEff`/`NoNewPrivs`) are not implemented.
