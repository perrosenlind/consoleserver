# Deploying csd

Two deployment models (requirements §3):

| Model | Agent | Broker / App | When |
|---|---|---|---|
| **Native** (preferred, Raspberry Pi) | systemd, root, sandboxed | systemd, user `csd` | Pi 3/4/5, small Debian/Ubuntu hosts |
| **Container** | native systemd (preferred) or privileged container | Docker/Podman, unprivileged | hosts that already run containers |

In both models `csd-agent` is the only component that touches serial devices, USB, network
configuration and host services.

## 1. Native install

```sh
make web            # if web/ exists
make cross          # dist/linux-{arm64,armv7,amd64}
sudo installer/install.sh --from dist/linux-arm64 --mgmt-iface eth0
```

Or from a release bundle:

```sh
sudo ./install.sh --from csd-v1.0.0-linux-arm64.tar.gz             # verified against SHA256SUMS next to it
sudo ./install.sh --from https://github.com/perrosenlind/consoleserver/releases/download/v1.0.0/csd-v1.0.0-linux-arm64.tar.gz
```

To deploy from a development machine: `scripts/deploy-remote.sh user@host -- --mgmt-iface eth0`.
It builds, detects the remote architecture (`dpkg --print-architecture`), copies a bundle and
runs the installer with `sudo -n`. It refuses and prints the sudoers fix if passwordless sudo is
not configured. No hosts are hard-coded.

Supported: Raspberry Pi OS / Debian 12–13, Ubuntu 22.04+; arm64, armhf (ARMv7, not ARMv6 Pi Zero/1), amd64.
The architecture is the **userland** one (`dpkg --print-architecture`), so a 32-bit Pi OS on a
64-bit kernel gets armv7 binaries.

### What the installer does (idempotent)

1. **Preflight**: OS/version, systemd, disk (≥200 MB for `/usr/lib/csd`, warns <1 GB under `/var`),
   RAM (refuses <~450 MB, warns on Pi 3 class), cgroup memory controller (needed for `MemoryMax=`).
2. **Packages** (`apt-get --no-install-recommends`, only missing ones): `tcpdump dnsmasq-base hostapd
   nftables iw iproute2 util-linux ca-certificates openssh-client traceroute`, `python3` (unless
   `--no-python`), `fake-hwclock` when the host has no RTC (`/sys/class/rtc/rtc*`, e.g. Raspberry Pi),
   `chrony` (see `--ntp`), and
   `uhubctl`/`rfkill` if the distribution has them. `dnsmasq-base` is the binary only; the
   `dnsmasq` service package is never installed. `--skip-deps` for offline hosts.
3. **Distro units masked**: `hostapd.service`, `dnsmasq.service` (the agent runs its own
   instances). Recorded in `/var/lib/csd/installer/masked-units` and unmasked on uninstall.
4. **Users**: `csd` (system, nologin; runs broker and app) and `csd-shell` (system, `/bin/bash`,
   home `/var/lib/csd-shell`, password locked, no sudo; local shell sessions). Neither may be in
   `dialout`, `plugdev`, `tty`, `uucp`, `sudo`, `adm`, `wheel` or `disk`; the installer removes them
   from those groups.
5. **Layout**: binaries in `/usr/lib/csd/<version>/bin`, `/usr/lib/csd/current` and `previous`
   symlinks, `/usr/local/bin/{csd-agent,csd-broker,csd-app,csd-recovery,csdctl}` →
   `current`, `/usr/local/sbin/csd-install` (installer of the current version), `csd-escalate`.
   State dirs include the root-only agent dir `/var/lib/csd/system` (0700) and csd-owned `app/`,
   `app/tls`, `app/backups`, `ssh/`.
   **Update signing keys**: `/etc/csd/trusted-keys` (root:root 0755); every `--trust-key FILE`
   (repeatable, a minisign `.pub`) is installed as 0644; while no key is trusted the bundle's
   `deploy/keys/*.pub` are installed (see `deploy/keys/README.md`). Without a key, signed updates
   are rejected.
6. **Config**: `/etc/csd/csd.yaml` (root:csd 0640) only if it does not exist. Never overwritten.
7. **PKI** (ADR-005), only if missing: `csdctl pki init --state-dir /var/lib/csd`, then
   `csdctl pki issue <agent|broker|app|recovery|csdctl> --state-dir /var/lib/csd`; ownership and modes
   are normalised afterwards (`--reissue-certs` forces re-issue).
8. **Host integration**: `/etc/modules-load.d/csd.conf` (`usbserial`, `cdc_acm`), hardware
   watchdog (`/etc/systemd/system.conf.d/csd-watchdog.conf`, only if `/dev/watchdog` exists).
9. **Units** installed into `/etc/systemd/system`, enabled, started; health wait; prints the URL.

Everything is logged to `/var/log/csd-install.log`. `--dry-run` prints every action without
changing anything; `--root DIR` installs into a staging directory (used by the tests).

### Filesystem layout and ownership

| Path | Owner / mode | Notes |
|---|---|---|
| `/etc/csd/`, `csd.yaml` | root:csd 0750 / 0640 | |
| `/var/lib/csd/` | root:csd 0750 | root-owned so `csd` cannot replace the root-trusted `pki/` tree |
| `db/ logs/ files/{firmware,configs,pcap,exports,scripts,bundles,misc}/` | csd:csd 0750 | |
| `vault/` | csd:csd 0700 | |
| `pki/` | root:csd 0750 | |
| `pki/ca/` | root:root 0700, keys 0600 | |
| `pki/agent/`, `pki/recovery/` | root:root 0700 | |
| `pki/broker/`, `pki/app/` | csd:csd 0700, `key.pem` 0600 | |
| `watchdog/` | root:root 0755 | escalation state, history, recovery-mode flag |
| `backups/` | root:root 0700 | pre-upgrade / pre-rollback backups |
| `/var/lib/csd-shell/` | csd-shell 0750 | home of local shell sessions |
| `/usr/lib/csd/recovery/` | root 0755 | last known-good `csd-recovery` + `csd-escalate.sh` |

### Interface binding

v1 has no login (§33), so exposure is controlled by binding:

* Web UI / REST / MCP (`app.listeners`) bind **only** the management address chosen at install:
  `--mgmt-address IP:PORT`, or the address of `--mgmt-iface IFACE`, or by default the interface
  carrying the default route. `0.0.0.0` is never chosen automatically (explicit
  `--mgmt-address 0.0.0.0:443` is accepted with a warning).
* `--listen-any` (alias `--mgmt-any`) writes one dual-stack wildcard listener
  `{ service: web, address: "[::]:PORT", tls: self-signed, allow_any: true }` (port from
  `--mgmt-port`, default 443) so the GUI answers on every address and interface the host has,
  which suits a host that roams between Wi-Fi networks or whose DHCP address changes. **Trade-off:
  v1 has no authentication, so anyone who can reach the host on any interface gets full access.**
  Use it only on networks you trust or behind a firewall. It conflicts with `--mgmt-iface` and
  `--mgmt-address`, and applies only when `/etc/csd/csd.yaml` is created. The self-signed
  certificate is regenerated automatically when the host's addresses change.
* If the management address comes from DHCP and changes, the UI becomes unreachable: use a static
  address or a DHCP reservation. The recovery UI is always reachable on the host at
  `http://127.0.0.1:8080/` (e.g. via `ssh -L 8080:127.0.0.1:8080`).
* Internal APIs stay on loopback with mTLS.

### Ports

| Port | Bind | Service |
|---|---|---|
| 7443 | loopback (container profile: hostlink bridge IP) | csd-agent internal API, mTLS |
| 7444 | loopback (container profile: private network) | csd-broker internal API, mTLS |
| 443 | management address only | csd-app: Web UI, `/api/v1`, `/mcp` |
| 8080 | loopback; management address in recovery mode | csd-recovery |

## 2. systemd units and hardening

`csd.target` groups the stack. `csd-agent`, `csd-broker` and `csd-app` are `PartOf=csd.target`
(`systemctl restart csd.target` restarts the stack); `csd-recovery` is not (it survives stack restarts).

Dependencies use only `Wants=`/`After=`: restarting the app never stops the broker, and an agent
restart does not stop the broker (the broker reconnects and resumes from `seq`).

| Unit | User | Limits | Notable hardening |
|---|---|---|---|
| `csd-agent` | root | `MemoryHigh=200M`, OOM -900, no `MemoryMax` | `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp`, capability bounding set, `DevicePolicy=closed` + `DeviceAllow` (ttyUSB/ttyACM/ttyAMA/ttyS/usb_device/ptmx/pts/tty/rfkill) |
| `csd-broker` | csd | `MemoryMax=120M`, `GOMEMLIMIT=96MiB` | no capabilities, `NoNewPrivileges`, `PrivateDevices`, syscall filter, other components' keys `InaccessiblePaths` |
| `csd-app` | csd | `MemoryMax=200M`, `GOMEMLIMIT=170MiB` | only `CAP_NET_BIND_SERVICE` (ambient), same sandbox as broker; waits for `network-online.target` |
| `csd-recovery` | root | `MemoryMax=48M` | `NoNewPrivileges`, small cap set, runs the known-good copy, never gives up restarting |

Design choices for the agent (documented in the unit file):

* **`NoNewPrivileges` is not set.** Local shell sessions run as `csd-shell` as children of the
  agent and inherit its sandbox. With NNP, setuid / file-capability tools (`ping`, `su`,
  `passwd`) would break inside those shells. The agent drops to `csd-shell` via setuid/setgid.
* Local shells also inherit `ProtectSystem=strict` (read-only `/usr`, `/etc`), `PrivateTmp`,
  `DevicePolicy` (no direct serial access: only the agent owns serial FDs) and the capability
  bounding set. That is intentional.
* `ProtectKernelTunables` is not set (NAT needs `/proc/sys/net/ipv4/ip_forward`);
  `SystemCallFilter`/`MemoryDenyWriteExecute` are not set (they would apply to arbitrary programs
  in local shells).
* OS package updates cannot run inside `ProtectSystem=strict`: the agent must start them as a
  transient unit (`systemd-run --unit=csd-os-update …`).
* `DeviceAllow=char-ttyUSB` is resolved through `/proc/devices` **when the unit starts**, so
  `usbserial`/`cdc_acm` are loaded by `systemd-modules-load` before the agent. If an adapter's
  driver registers a different major, add a drop-in (`DeviceAllow=char-<name> rw`) or
  `DevicePolicy=auto`.
* chrony integration: the agent may write `/etc/chrony/conf.d` and `/etc/chrony/sources.d`;
  hostapd/dnsmasq configs belong in `/run/csd/agent` (its `RuntimeDirectory`).

Add local overrides as drop-ins (`systemctl edit csd-agent`); the installer only replaces the
unit files themselves.

### sd_notify / watchdog protocol (binaries MUST implement)

`csd-agent`, `csd-broker` and `csd-app` are `Type=notify`, `NotifyAccess=main`, `WatchdogSec=30s`:

1. Send `READY=1` to `$NOTIFY_SOCKET` once the config is loaded, certificates are loaded and all
   listeners are bound. Until then the unit is "activating" (`TimeoutStartSec` 60–90 s).
2. While healthy, send `WATCHDOG=1` every `WATCHDOG_USEC/2` (read the env var; 15 s by default).
   Tie it to a real liveness check (event loop / ring pump progress), not a bare ticker goroutine.
   Missing pings → systemd kills with SIGABRT → `Restart=always`.
3. Optionally `STATUS=<text>`, and `STOPPING=1` on SIGTERM before graceful shutdown.
4. `CGO_ENABLED=0`: implement with a datagram write to the unix socket in `$NOTIFY_SOCKET`
   (leading `@` = abstract namespace), e.g. `github.com/coreos/go-systemd/v22/daemon` (pure Go).
   Do nothing if `$NOTIFY_SOCKET` is unset (containers, tests).

`csd-recovery` is `Type=exec` and needs no sd_notify. Until the binaries implement the protocol,
install with `--no-sd-notify` (drop-ins switch the units to `Type=exec` without `WatchdogSec`);
`--sd-notify` removes them again.

### Binary contract (what the deployment tooling relies on)

| Binary | Contract |
|---|---|
| all | `--config /etc/csd/csd.yaml`; `--version` prints `<name> <version>` (last word is used as the version); `--healthcheck` queries the local health endpoint and exits 0 (healthy) / 1 (container health checks); graceful SIGTERM |
| csd-agent, csd-broker, csd-app | sd_notify protocol above |
| csd-app | `GET /api/v1/health` → 2xx on the management listener (installer health check) |
| csd-recovery | listen on `$CSD_RECOVERY_LISTEN` (default `127.0.0.1:8080`); `CSD_RECOVERY_MODE=1` means recovery mode: show `/var/lib/csd/watchdog/recovery-mode` and `history.jsonl`; "clear" runs `csd-escalate --clear`; "rollback" runs `csd-install --rollback` |
| csdctl | `csdctl pki init --state-dir DIR` creates the CA in `DIR/pki/ca/`; `csdctl pki issue <agent\|broker\|app\|recovery> --state-dir DIR` writes `DIR/pki/<c>/{cert.pem,key.pem,ca.pem}`. Both run as root; the installer fixes ownership afterwards |

Binding a specific management IP at boot can race with DHCP: binaries should use `IP_FREEBIND`
(or retry), so a missing address does not fail the start.

## 3. Upgrade and rollback

```sh
sudo installer/install.sh --upgrade --from dist/linux-arm64     # or csd-install --upgrade --from <tarball>
sudo csd-install --rollback
```

Upgrade sequence:

1. Install the new version into `/usr/lib/csd/<version>/` (the running version is untouched).
2. Stop `csd-app` and `csd-broker` (the DB writers), then write
   `/var/lib/csd/backups/pre-upgrade-<ts>.tar.gz` (`/etc/csd` + `/var/lib/csd/db`, including
   `-wal`/`-shm`) and the record `backups/last-upgrade` (`from`, `to`, `backup`).
3. `previous` → old version, `current` → new version, install that version's units, restart the stack.
4. Health check (`--health-timeout`, default 120 s): all four services active and not restarting
   for a stability window, and `GET https://<mgmt>/api/v1/health` returns 2xx (if curl is installed).
5. **Healthy**: the new `csd-recovery`/`csd-escalate.sh` are promoted to `/usr/lib/csd/recovery/`,
   older versions are pruned (current + previous are kept), the last 5 backups are kept.
   **Unhealthy**: automatic rollback. `current` is switched back, the old units are reinstalled,
   `/etc/csd` and the DB are restored from the pre-upgrade backup (the new version may have
   migrated the schema), the stack is restarted, and the installer exits non-zero.

Manual `--rollback` swaps `current`/`previous` (so a second `--rollback` undoes it). It saves
the current state as `pre-rollback-<ts>.tar.gz`, and it restores the pre-upgrade backup when the
rollback target is the version that backup was taken from. Running a plain install with a
different version is treated as an upgrade. Re-installing the same version changes nothing.
If a dev build has the same label but different content, it gets a `+<hash>` suffix.

Uninstall: `--uninstall` removes binaries, units, links, modules-load and watchdog config, and
unmasks the units it masked. It keeps `/etc/csd`, `/var/lib/csd` and the users. `--uninstall
--purge --yes` also deletes the data and the users. apt packages are left installed.

## 4. Watchdog escalation (§81) and recovery mode (§82)

```
service crashes / misses WATCHDOG=1
  └─ systemd Restart=always (RestartSec 1–2 s)
       └─ StartLimitBurst hit (agent 10 / broker, app 5 within 300 s) → unit "failed"
            └─ OnFailure=csd-escalate@<unit>.service → /usr/lib/csd/recovery/csd-escalate.sh
                 1  reset-failed + restart the service
                 2  restart service + dependents (agent → broker, app; broker → app)
                 3  restart csd.target
                 4  reboot, at most 2 per hour; otherwise RECOVERY MODE
```

* A level counts as successful if all restarted units stay active with an unchanged `NRestarts`
  for 30 s. A success is remembered per unit for 15 min of uptime in the same boot, so the next
  failure starts one level higher.
* **Reboot-loop protection**: the Pi has no RTC, so reboots are counted twice. Wall-clock
  entries in `watchdog/reboots` count if they fall within the last hour, or lie in the future
  (clock went backwards). A consecutive-reboot streak (`watchdog/reboot-streak`) only resets after
  one hour of uptime. A reboot needs both counts below `CSD_ESCALATE_REBOOT_MAX` (2).
* **Recovery mode**: when a reboot is not allowed, the script writes `watchdog/recovery-mode`
  (JSON reason) and `watchdog/recovery.env` (`CSD_RECOVERY_MODE=1`,
  `CSD_RECOVERY_LISTEN=<mgmt-ip>:8080`), then restarts `csd-recovery`, which then also listens on
  the management address. Healthy units (normally the agent, so console access keeps working)
  keep running. The host stays in recovery mode, without escalating to a reboot, until
  `csd-escalate --clear` (or the recovery UI) clears it.
* Every decision is appended to `/var/lib/csd/watchdog/history.jsonl` (`ts`, `boot_id`,
  `uptime_s`, `unit`, `level`, `action`, `result`, `detail` incl. systemd `Result=` such as
  `watchdog`, `oom-kill`, `exit-code`). Trimmed to 2000 lines. `csd-escalate --status` shows a summary.
* Tunables: `/etc/csd/escalate.env` (`CSD_ESCALATE_REBOOT_MAX`, `CSD_ESCALATE_REBOOT_WINDOW_SECS`,
  `CSD_ESCALATE_STABLE_SECS`, `CSD_ESCALATE_LEVEL_WINDOW_SECS`).
* **Hardware watchdog**: if `/dev/watchdog` exists, systemd pets it (`RuntimeWatchdogSec=14s`,
  below the bcm2835 limit of ~15 s; `RebootWatchdogSec=2min`). A hung kernel or PID 1 resets the
  board. Those resets are not counted by the escalation script.
* Escalation is skipped while the system is shutting down, and while the installer runs. The
  installer writes `watchdog/maintenance` (`<pid> <boot_id>`) and removes it on exit, so a
  crash-looping new version is handled by the installer's health check and auto-rollback rather
  than by a reboot. The flag only counts while that pid is alive in the same boot.
* During development, while the binaries are stubs that exit immediately, put
  `CSD_ESCALATE_REBOOT_MAX=0` in `/etc/csd/escalate.env`. A crash-looping stack then goes to
  recovery mode instead of rebooting the device.

## 5. Container deployment

See [`compose/README.md`](compose/README.md) (Docker, podman-compose, Podman quadlets).
Images: `deploy/container/Dockerfile` with targets `broker`, `app` (distroless static, uid 65532)
and `agent` (optional privileged variant, Debian slim with tcpdump/dnsmasq/hostapd/nftables).

## 6. Tests

`scripts/test-installer.sh` runs without root, network or systemd. Fake system commands on PATH
record their calls. It covers argument parsing, dry-run, `--root` staging, idempotency (a second
install changes no file), the real-install code paths with fake systemctl/apt/useradd, upgrade,
automatic rollback with DB restore, manual rollback, prune, tarball/URL sources with checksums,
uninstall/purge, the escalation ladder and reboot-loop protection (fake clock, uptime and boot
id), and `deploy-remote.sh`. It fails if any shell function lacks a test.
