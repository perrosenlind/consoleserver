# 13 — Updates, Watchdog, Recovery and Restart Persistence

Status: design (v1). Requirements: §77 (updates), §78 (offline updates), §79 (restart persistence),
§80 (service resilience), §81 (watchdog), §82 (recovery/safe mode), §70 (backup), §24 (signed vendor
library updates), §73 (plugins), §92 (idempotent update, transactional changes).
Decisions: ADR-005 (PKI), proposed ADR-007 (artifacts per arch), ADR-010 (vault), ADR-016 (recovery
independence), ADR-017 (PKI expiry / clock).

## 1. Install layout

```
/opt/csd/
  releases/
    1.4.2/                       # immutable once committed (root:root, 0755, files 0644/0755)
      bin/csd-agent bin/csd-broker bin/csd-app bin/csdctl
      share/vendor-profiles/     # bundled data-only profiles
      share/migrations/
      MANIFEST.json  MANIFEST.json.sig
    1.5.0/
  current  -> releases/1.5.0     # atomic symlink switch (rename(2) of a temp symlink)
  previous -> releases/1.4.2     # the rollback target; exactly one retained
  recovery/csd-recovery          # NOT versioned with the core (ADR-016)
/etc/csd/trust/                  # update signing public keys (root 0644)
  update-keys.pub                # minisign-format public keys, one per line (current + next)
  revoked-keys                   # signed list of revoked key ids
/var/lib/csd/updates/
  staging/<bundle-id>/           # verified, extracted, not yet installed
  state.json                     # update state machine (owned by the agent)
  boot.json                      # boot counter + last-known-good (owned by the agent)
/var/lib/csd/vendor-libs/<lib-id>/<version>/   + current symlink per lib
/var/lib/csd/plugins/<plugin-id>/<version>/    (doc 08)
```

systemd units reference `/opt/csd/current/bin/...`, so switching the symlink plus a restart activates a
release. Retention: `current`, `previous`, and at most one staged bundle. Older releases are deleted after
a successful commit, which bounds the SD space to about 3 × release size (doc 15).

Container profile: the release is an image tag set. `current`/`previous` become image digests pinned in
`/var/lib/csd/updates/state.json`, and the compose file is rendered with digests (doc 14).

## 2. Update targets

| Target | Content | Installer | Activation | Rollback |
|---|---|---|---|---|
| `core` | csd binaries (agent, broker, app, csdctl), bundled profiles, migrations | agent | symlink switch + ordered restart | symlink back + restart |
| `images` | OCI image archives (`docker save` / `oci-archive`) per component and arch | agent (calls `docker load`/`podman load`) | compose re-render with new digests | previous digests |
| `vendor-lib` | data-only vendor profiles, CLI library, highlight/fingerprint data (§24) | app (vendor service) | per-lib symlink switch + hot reload | previous version symlink |
| `plugin` | signed WASM plugin packages (doc 08) | app (plugin manager) | plugin manager upgrade flow | previous version retained per plugin |
| `os` | Debian package upgrades (§77) | agent (`apt-get` with a defined package allowlist, online or via an offline `.deb` set inside the bundle) | apt | no automatic rollback (documented); the pre-update backup still applies |
| `recovery` | csd-recovery binary | agent | explicit operator action only (ADR-016) | keeps `csd-recovery.prev` |

## 3. Signed bundle format (§78)

A bundle is a single file `csd-bundle-<id>.tar` (uncompressed tar; members are individually compressed
where useful):

```
manifest.json
manifest.json.minisig            # detached signature over the exact bytes of manifest.json
payload/core/csd_1.5.0_linux_arm64.tar.zst
payload/images/csd-app_1.5.0_linux_arm64.oci.tar
payload/vendor-libs/fortinet-cli-2026.11.tar.zst
payload/plugins/example-highlighter-0.3.0.cspkg
payload/os/debs/*.deb            # optional, offline OS updates
```

### 3.1 Signature

- **Algorithm:** Ed25519, minisign-compatible format. The signature line holds a key id and is computed
  over `BLAKE2b-512(manifest.json)` (minisign "prehashed" mode `ED`). The trusted comment includes
  `bundle_id` and `release_seq` and is itself signed (global signature), as in minisign.
- Only the manifest is signed. Every payload file is bound by its SHA-256 in the manifest.
- **Verification is done in Go** (`crypto/ed25519`, `golang.org/x/crypto/blake2b`), so no external
  minisign binary is needed.
- **Trust:** keys in `/etc/csd/trust/update-keys.pub`. A bundle must be signed by a non-revoked trusted
  key id. Key rotation: see [`04-threat-model.md`](04-threat-model.md) §8.3.

### 3.2 Manifest

```json
{
  "schema": "csd.bundle/v1",
  "bundle_id": "01JDBUNDLE0000000000000001",
  "created_at": "2026-11-20T10:00:00Z",
  "release_seq": 42,
  "channel": "stable",
  "requires": {
    "min_from_version": "1.3.0",
    "arch": ["linux/arm64", "linux/arm/v7"],
    "min_free_bytes": 134217728,
    "db_schema_from": 37,
    "db_schema_to": 41
  },
  "targets": [
    {
      "type": "core",
      "version": "1.5.0",
      "arch": "linux/arm64",
      "path": "payload/core/csd_1.5.0_linux_arm64.tar.zst",
      "sha256": "9f2c…",
      "size": 31457280
    },
    {
      "type": "images",
      "component": "csd-app",
      "version": "1.5.0",
      "arch": "linux/arm64",
      "path": "payload/images/csd-app_1.5.0_linux_arm64.oci.tar",
      "sha256": "…",
      "size": 0,
      "digest": "sha256:…"
    },
    {
      "type": "vendor-lib",
      "id": "fortinet-cli",
      "version": "2026.11",
      "path": "payload/vendor-libs/fortinet-cli-2026.11.tar.zst",
      "sha256": "…",
      "size": 0
    },
    {
      "type": "plugin",
      "id": "example-highlighter",
      "version": "0.3.0",
      "path": "payload/plugins/example-highlighter-0.3.0.cspkg",
      "sha256": "…",
      "size": 0
    }
  ],
  "notes": "Release notes text",
  "health_gate": { "timeout": "180s", "required_checks": ["agent", "broker", "app", "db", "serial_ports"] }
}
```

Rules:
- `release_seq` is monotonic per channel. The installer refuses `release_seq` ≤ the installed one for the
  same target unless the operator performs an explicit rollback (§5), which uses only retained versions
  and needs no bundle.
- Arch-specific targets not matching the host are ignored. A bundle with **no** applicable target for
  `core` while declaring a core version is rejected (`invalid_argument: no target for linux/armv7`).
- `size: 0` above is placeholder notation in this document; real manifests carry exact sizes.

### 3.3 Verification pipeline (before anything is installed)

```mermaid
sequenceDiagram
  participant U as Operator (Web UI)
  participant APP as app/update
  participant AG as agent
  U->>APP: upload bundle (streamed to updates/staging/tmp)
  APP->>APP: size limit (2 GiB), free-space check
  APP->>AG: POST /agent/v1/system/update/verify {path}
  AG->>AG: parse tar index, reject unsafe paths
  AG->>AG: verify manifest.json.minisig with trusted, non-revoked key
  AG->>AG: check requires (from-version, arch, free space, schema range)
  AG->>AG: stream each target, SHA-256 compare, extract to staging (no symlinks or hardlinks, fixed modes)
  AG-->>APP: verified plan (targets, versions, impact)
  APP-->>U: impact preview (restart of which components, sessions affected, est. downtime)
```

The **agent** performs verification and extraction because it writes to root-owned paths. The app only
streams the upload into a `csd`-writable staging file. Verification failures emit `update.verify_failed`
with the reason, and the staging dir is removed.

## 4. Update flows

### 4.1 Online (§77)

1. The app polls the configured update URL (default off; Internet-dependent, §4). It fetches
   `channel/<name>/latest.json` (a signed pointer containing `bundle_id`, `release_seq`, `url`, `sha256`).
2. The operator clicks "Download". The bundle is fetched to staging (resumable HTTP range, bandwidth cap
   optional).
3. Identical to offline from verification onward (§4.2).

OS packages (`os` target online): `apt-get update` plus an upgrade of the allowlisted packages, run by the
agent as a job, with the stack staying up. Kernel upgrades flag `reboot_required`.

### 4.2 Offline / air-gapped (§78) and the common install path

```mermaid
stateDiagram-v2
  [*] --> Staged: verify ok
  Staged --> BackingUp: operator confirms
  BackingUp --> Installing: pre-update backup ok
  BackingUp --> Staged: backup failed (abort, nothing changed)
  Installing --> Activating: files in releases/ver, migrations prepared
  Activating --> HealthGate: symlink switched, units restarted
  HealthGate --> Committed: all required checks ok within timeout
  HealthGate --> RollingBack: check failed or timeout
  RollingBack --> RolledBack: previous restored and healthy
  RollingBack --> Recovery: previous also unhealthy
  Committed --> [*]
  RolledBack --> [*]
  Recovery --> [*]
```

Steps in detail:
1. **Pre-update backup (mandatory, §77).** The app's backup service creates a full configuration backup
   (doc 12 format, secrets included encrypted with the device's *update backup key*: a random key wrapped
   by the vault KEK, ADR-010, so no passphrase is needed for an automatic local rollback). It also takes a
   consistent copy of the SQLite DB (`VACUUM INTO /var/lib/csd/backups/pre-update-<bundle-id>.db`). If the
   backup fails, the update aborts.
2. **Install.** The agent moves `staging/<id>/core` → `releases/<ver>/` and applies image loads,
   vendor-lib and plugin installs (vendor libs and plugins are handed to the app services, which perform
   their own switch).
3. **DB migrations.** Migrations are *expand-only* within a minor release line: new tables and columns
   only, no destructive changes. Contract migrations (drops) run only in the release **after** the one that
   stopped using the column. This keeps `previous` binaries runnable against the migrated schema, which
   is the precondition for symlink rollback. A release whose manifest has `"breaking_schema": true` keeps
   the pre-update DB copy as its rollback path instead (rollback then restores the DB copy, losing changes
   made since the update; the UI states this).
4. **Activation.** The order minimizes console disruption (§80, §88 (1)):
   1. `csd-app` restarts first (UI blip; no console impact).
   2. `csd-broker` restarts (sessions are restored from the agent ring with resume-from-seq; gaps only if
      the restart exceeds ring coverage).
   3. `csd-agent` restarts **last, and only if the agent binary changed** (serial FDs close and reopen; this
      is the only step that can lose RX, so its duration is reported).
5. **Health gate.** The agent watches the `health` of each component and the manifest's `required_checks`
   for `health_gate.timeout` (default 180 s). All must report `ok` for 30 s continuously.
6. **Commit.** `previous` ← the old `current`; older releases are pruned; `boot.json.last_known_good` ←
   the new version; event `update.committed`.
7. **Rollback** on failure: switch `current` → `previous`, restart in the same order, restore the DB copy
   if `breaking_schema`, event `update.rolled_back` with the failing checks. If `previous` is also
   unhealthy, enter recovery mode (§7).

Manual rollback (§77): the operator can roll back a committed release to `previous` at any time from the
UI or the recovery UI. This is the same procedure as step 7.

### 4.3 Idempotency (§92)
- `state.json` records the current step. On agent restart mid-update, the agent resumes or rolls back
  deterministically: steps before `Activating` are re-run (they are idempotent and write to new paths);
  steps after `Activating` jump to `HealthGate`.
- Re-uploading an already installed bundle is a no-op (`conflict: already installed`).
- The native installer (`installer/install.sh`) is idempotent and uses the same release layout.

## 5. Vendor library and plugin updates

- Vendor libraries (§24) are data only, so updates hot-reload with no restart. A validation failure on load
  reverts the per-lib symlink.
- Plugins follow doc 08. An update that requests **new capabilities** is held for operator approval of the
  new permission set before activation (§74).

## 6. Watchdog and escalation (§81)

### 6.1 Layers

| Layer | Mechanism | Detects |
|---|---|---|
| L0 Hardware | BCM2835 watchdog `/dev/watchdog` (`bcm2835_wdt`), fed by **systemd** (`RuntimeWatchdogSec=15s`, `RebootWatchdogSec=2min`) | Kernel/PID 1 hang |
| L1 Process | systemd `WatchdogSec=30s` per csd unit; each process calls `sd_notify("WATCHDOG=1")` from its health loop, which checks its own internal liveness (event loop latency, ring writers progressing) | Hung process |
| L2 Supervisor | The agent's supervisor module consumes component `health` + unit state | Unhealthy-but-alive services, dependent breakage |
| L3 Stack | Escalation policy below | Repeated failure |

### 6.2 Escalation ladder

```mermaid
stateDiagram-v2
  [*] --> Healthy
  Healthy --> RestartService: unit failed or health failing 60s
  RestartService --> Healthy: ok within 60s
  RestartService --> RecoverDependents: service restarted 3 times in 10 min
  RecoverDependents --> Healthy: ok
  RecoverDependents --> RestartStack: still failing
  RestartStack --> Healthy: ok
  RestartStack --> RebootHost: stack failing after 2 restarts in 30 min and reboot budget left
  RestartStack --> RecoveryMode: reboot budget exhausted
  RebootHost --> Healthy: boot ok
  RebootHost --> RecoveryMode: boot counter exceeded
  RecoveryMode --> Healthy: operator action
```

| Step | Action | Notes |
|---|---|---|
| 1 Restart service | `systemctl restart csd-<x>` (or container restart) | systemd does this itself on crash (`Restart=always`) |
| 2 Recover dependents | Restart the services that depend on the failed one in dependency order (e.g. the broker restarted → the app reconciles sessions; the agent restarted → broker re-attach) | Dependents are restarted only if their own health fails afterwards |
| 3 Restart stack | Restart app → broker → agent | Agent restart is the last resort within the stack (serial FDs) |
| 4 Reboot host | `systemctl reboot` with reason recorded | Only when the **reboot budget** allows |
| 5 Recovery mode | Stop csd units, start `csd-recovery` on the mgmt interface (ADR-016) | Never reboots again automatically |

What never triggers reboot: degraded checks that are environmental. Examples: adapter unplugged, NTP
unsynced, storage target offline, undervoltage. These raise health events and notifications (§76) instead.

### 6.3 Reboot-loop avoidance

`/var/lib/csd/updates/boot.json` (agent-owned, fsync'd):

```json
{ "boot_count": 2, "window_start": "2026-11-28T08:00:00Z", "last_known_good": "1.5.0",
  "reboot_budget": { "max": 2, "window": "6h" },
  "history": [ { "at": "2026-11-28T08:10:00Z", "reason": "stack_unhealthy", "detail": "broker health=failing (db locked)" } ] }
```

- The counter is incremented **early in boot** (agent start, before stack start) and reset to 0 once the
  stack has been healthy for 10 min.
- If `boot_count > 3` within the window, the agent does not start the stack. It starts recovery mode and
  emits `system.boot_loop`.
- Watchdog-initiated reboots consume the reboot budget (max 2 per 6 h). Once the budget is exhausted the
  ladder stops at recovery mode.
- After an update, if a boot-loop is detected and `current ≠ last_known_good`, the agent **auto-switches
  `current` to `last_known_good`** before starting the stack. That is an automatic rollback.
- The hardware watchdog (L0) covers kernel hangs only. It is fed by systemd, not by csd, so a csd hang
  can never cause a hardware reset loop.
- Every escalation step records its reason in the events table (when the DB is available) **and** in
  `/var/lib/csd/recovery/escalation.log` (plain append-only file, readable by recovery).

## 7. Recovery / safe mode (§82, ADR-016)

### 7.1 Entry
- automatic: escalation step 5, boot-loop detection, or a failed rollback;
- manual: Web UI "Restart into recovery", `csdctl recovery enter`, or kernel cmdline `csd.recovery=1`
  (an operator can edit `cmdline.txt` on the SD card from another computer).

### 7.2 Behaviour
- `csd-recovery` binds the management interface on port 8443 (HTTPS with the same server certificate as
  the main UI, read-only from `certificates`, or its own self-signed cert if unavailable). In normal mode
  it listens on loopback 8080 only.
- It is a single static Go binary, < 10 MB, serving server-rendered HTML (no JS framework), ≤ 15 MB RSS.

### 7.3 Functions

| Function | Healthy agent | Agent down (direct mode) |
|---|---|---|
| System status and errors | agent health + `escalation.log` + journal (`journalctl -u csd-*`, last 500 lines) | journal + `escalation.log` |
| Roll back update | agent `system/update/rollback` | direct symlink switch `current` → `previous` |
| Restore backup | upload a backup bundle → passphrase → `csdctl restore` logic linked in | same |
| Basic network config | agent `network/*` with auto-revert | direct netlink on the mgmt interface (static/DHCP), same auto-revert timer (120 s default) |
| Restart services | agent `system/units` | `systemctl restart` |
| Reboot / shutdown | agent `system/reboot`, `system/shutdown` | direct `reboot(2)` via systemd |
| Unseal vault (sealed mode, ADR-010) | agent | — |
| Exit recovery | resets boot counter, starts the stack | same |

Audit: every action → `/var/lib/csd/recovery/audit.log`. No login (§33); mgmt-interface bind only.

## 8. Restart persistence (§79)

Rule: after a reboot or power loss the system restores **persistent** state exactly, and does **not**
re-enable **temporary** state unless the object is marked `persist: true` (UI: "Keep after restart").

| Item | Default | Persisted where | Restored by | Notes |
|---|---|---|---|---|
| Adapter identity, names, serial settings | persistent | `adapters` | broker at port reappearance | §5, §7 |
| Background logging per port | persistent (off by default, §16) | `adapters.background_logging` | broker | resumes logging immediately at port open |
| Serial sessions with background logging or `persist` | persistent | `sessions_persistent` | broker reconcile | session id stable |
| Interactive-only serial sessions | temporary | — | — | recreated on demand |
| SSH/Telnet sessions | temporary; `persist` optional | `sessions_persistent` | app → broker (ADR-011) | |
| Local shell sessions | temporary, always | — | — | processes cannot survive reboot |
| TX mode | persistent per session if the session persists | `sessions_persistent` | broker | |
| Config-lock leases | never persisted | — | — | §92 |
| Triggers (enabled) | persistent | `triggers` | trigger service | |
| Schedules (enabled) | persistent | `schedules` | workflow; first run gated on `time_synced` (ADR-017) | |
| Workflow runs in progress | persistent → `interrupted` → resume policy | `workflow_runs`, `run_steps` | workflow | doc 11 |
| Pending approvals | persistent until expiry | `approvals` | risk | held interactive terminators expire |
| DHCP/DNS instances | per instance: `persist` (default **false** for instances created by quick-start "temporary DHCP", true otherwise) | `dnsmasq_instances` | agent (last-applied snapshot) before app start; app reconciles | §49 "temporary" |
| NAT rules | `persist` default false | `nat_rules` | agent snapshot | never implicit (§51) |
| Wi-Fi AP | `persist` default false | `wifi_aps` | agent snapshot | |
| VLANs, static addresses | persistent | `net_vlans`, `net_addresses` | agent snapshot | |
| NTP client config | persistent | `ntp_config` | agent (chrony conf) | |
| NTP server on service interfaces | `persist` default false | `ntp_config` | agent | |
| Syslog listeners | persistent if enabled | `syslog_listeners` | trigger service | |
| File-transfer servers | `persist` default false ("temporary or persistent", §60) | `file_transfer_services` | files service | |
| Serial-over-IP listeners | persistent if enabled | per-adapter config | broker | |
| PCAP captures (one-shot) | temporary | `pcap_captures` (history) | — | |
| PCAP background/pre-trigger rings | `persist` default false | `pcap_captures` | agent via app | |
| Health monitoring, notifications | persistent | `notification_targets` | trigger | |
| Workspaces, layouts | persistent | `workspaces` | UI on open | |
| Network-change auto-revert in progress | the transaction is **reverted** at boot if unconfirmed | agent `run/agent/pending-change.json` | agent | safety first |

The agent applies its last-applied snapshot for network services at boot **before** the app starts, so
DHCP/NAT/AP availability does not depend on app health (§80). The app then reconciles: anything in the
snapshot not marked `persist` in the DB is removed at reconcile. Since the agent snapshot already excludes
non-persistent items (it writes `persist` items to the snapshot only), this is a no-op in normal operation.

## 9. PKI recovery after long power-off (ADR-017)

```mermaid
sequenceDiagram
  participant AG as csd-agent (root)
  participant FS as /var/lib/csd/pki
  participant BR as csd-broker
  participant AP as csd-app
  AG->>AG: start, read clock, compare with clock.last lower bound
  AG->>FS: scan component certs
  alt cert expired or expires within 7 days
    AG->>FS: re-issue (NotBefore = now minus 48h, 30 days)
  end
  AG->>AG: start mTLS listener
  BR->>FS: inotify detects new cert, reload
  AP->>FS: inotify detects new cert, reload
  BR->>AG: mTLS handshake ok
  Note over AG,AP: normal 2/3-lifetime renewal resumes over mTLS via pki/renew
```

- If the CA itself expired (10-year validity), `csdctl pki init --rotate` is required. Recovery offers it.
- Clock steps larger than 2 s after NTP sync trigger `clock_step` events (ADR-017). Certificates are
  re-checked and renewed if needed.

## 10. Events emitted

`update.available`, `update.verify_failed`, `update.staged`, `update.backup_failed`, `update.activated`,
`update.committed`, `update.rolled_back`, `update.recovery_entered`, `system.watchdog_restart`,
`system.stack_restart`, `system.reboot` (with reason), `system.boot_loop`, `system.recovery_entered`,
`system.recovery_exited`, `pki.reissued`, `pki.crl_stale`. All are category `update`, `system` or `pki`.
Notification targets (§42) can subscribe to them.
