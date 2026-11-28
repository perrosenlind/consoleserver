# 13 — Updates, Watchdog, Recovery and Restart Persistence

Status: implemented in pieces (installer, bundle format, update service package, agent system service, watchdog
script, recovery UI). The end-to-end online flow through the web UI is **not wired** (§11 Known gaps).
Requirements: §77 (updates), §78 (offline updates), §79 (restart persistence), §80 (service resilience), §81
(watchdog), §82 (recovery/safe mode), §70 (backup), §24 (signed vendor library updates), §73 (plugins), §92
(idempotent update, transactional changes).
Decisions: ADR-005 (PKI), proposed ADR-007 (artifacts per arch), ADR-010 (vault), ADR-016 (recovery independence),
ADR-017 (PKI expiry / clock), ADR-025 (migrations and update rollback).

Sources of truth: `installer/install.sh`, `deploy/README.md` §3–§4, `scripts/csd-escalate.sh`, `internal/bundle`,
`internal/app/update` ([`API.md`](../internal/app/update/API.md), [`AGENT_API.md`](../internal/app/update/AGENT_API.md)),
`internal/agent/system` ([`API.md`](../internal/agent/system/API.md)), `internal/recovery`, `cmd/csd-recovery`.

## 1. Install layout

```
/usr/lib/csd/
  <version>/                     # immutable release, root:root 0755; 1.4.2, 1.5.0, ...
    bin/csd-agent csd-broker csd-app csd-recovery csdctl
    libexec/install.sh csd-escalate.sh
    systemd/*.service *.target *.service(template)
    VERSION  MANIFEST            # MANIFEST = sha256 list of everything above
  current  -> <version>          # symlink, switched with a temp link + rename
  previous -> <version>          # the rollback target; exactly one retained
  recovery/                      # known-good csd-recovery + csd-escalate.sh + VERSION (not versioned with the core)
/usr/local/bin/{csd-agent,csd-broker,csd-app,csd-recovery,csdctl} -> /usr/lib/csd/current/bin/...
/usr/local/sbin/csd-install    -> /usr/lib/csd/current/libexec/install.sh
/usr/local/sbin/csd-escalate   -> /usr/lib/csd/recovery/csd-escalate.sh
/etc/csd/trusted-keys/         # update signing public keys (root 0755)
  *.pub                        # one minisign public key file per key
  revoked                      # key ids, one per line, '#' comments allowed
/var/lib/csd/updates/          # csd:csd 0750: uploads, tmp, images, backups, jobs.json (update service)
/var/lib/csd/system/           # root:root 0700, agent only: jobs.json, update-state.json (incl. release_seq floor)
  staged/<ver>/                #   core release extracted from a bundle the agent verified itself
  bundles/                     #   private bundle copies while staging (removed afterwards)
  releases/<ver>.json          #   verified bundle header (manifest + signature) for key rotation
/var/lib/csd/vendor-profiles/  # csd:csd 0750: releases/<v>/ and current symlink (vendor profile updates)
/var/lib/csd/backups/          # root:root 0700: pre-upgrade / pre-rollback / pre-restore tar.gz + last-upgrade
/var/lib/csd/app/backups/      # csd:csd 0750: app configuration archives (.zip)
/var/lib/csd/app/restore/      # pending.zip + pending.json: an app archive staged by recovery for import
```

The units run `/usr/lib/csd/current/bin/...`, except `csd-recovery` and `csd-escalate`, which run the known-good copy
in `/usr/lib/csd/recovery/` (so a bad upgrade cannot break recovery). Switching `current` plus a restart activates a
release. Retention: `current` and `previous`; the installer prunes the rest after a healthy upgrade, and keeps the
last 5 backups of each kind. There is no `/opt/csd`, no `releases/` subdirectory and no `MANIFEST.json.sig`.

Plugins and vendor libraries are not under `/usr/lib/csd`; vendor profiles live in `/var/lib/csd/vendor-profiles`
(§5). Plugin storage is described in doc 08.

Container profile: updates go through image tags and compose, see [`14-deployment.md`](14-deployment.md) §3. The
agent and recovery update natively.

## 2. Update targets

| Target (`kind` in the manifest) | Content | Installed by | Activation | Rollback |
|---|---|---|---|---|
| `core` | The release tarball of the installer layout (binaries, units, `escalate`, installer) | agent `stage` then the installer (`csd-install --upgrade --from`) | `current` symlink switch, installer restarts `csd.target` | `csd-install --rollback` (symlink back, pre-upgrade backup restored) |
| `images` | OCI image archive per component (`docker save` / `oci-archive`) | agent `images/load {bundle_path, target_id}` (verifies the uploaded bundle itself); without a container runtime (501) the app stages the verified archive in `updates/images/` for a manual `docker load` | operator or compose | previous tags |
| `vendor-profiles` | Data-only vendor profile set (tar or tar.gz) | app (`vendor.Store`) | extract, switch `current`, hot reload, revert on reload error | previous release directory |
| `plugins` | Signed plugin package (`.cspkg` / tar.gz) | app plugin manager (`Install` for new ids, `Update` otherwise) | plugin manager upgrade flow | per plugin |
| OS packages | Debian upgrades (§77) | agent, `apt-get` in `csd-os-update.service` | apt | none (pre-update backup applies) |
| `csd-recovery` | The recovery binary and `csd-escalate.sh` | installer: **promoted automatically** to `/usr/lib/csd/recovery/` after a healthy upgrade | — | previous copy is replaced |

OS packages are not a bundle target: `GET /api/v1/system/updates/os-packages` and `POST .../os-packages/upgrade`
call the agent (`system/packages/*`, doc 09 §11), with explicit `confirm`.

## 3. Signed bundle format (§78)

A bundle is a single uncompressed **tar** (`csd-bundle-<id>.csdb` in the examples). The first member is
`manifest.json` and the second `manifest.json.minisig`, then the payload members listed in the manifest:

```
manifest.json
manifest.json.minisig            # minisign signature over the exact bytes of manifest.json
payload/core/csd-1.5.0-linux-arm64.tar.gz
payload/images/<component>-1.5.0-linux-arm64.oci.tar
payload/vendor-profiles/<set>.tar.gz
payload/plugins/<id>-0.3.0.cspkg
```

Members must be regular files below `payload/`. Anything not listed in the manifest, duplicates, non-regular
members and missing targets make the bundle invalid. The bundle is built and checked with `csdctl bundle`:

```
csdctl bundle keygen [--out PREFIX] [--force]        PREFIX.key (0600, unencrypted) + PREFIX.pub
csdctl bundle sign --key K.key --manifest M.json --dir PAYLOAD_DIR --out BUNDLE
                                                     fills sha256/size from DIR/<target path>, signs, writes the tar
csdctl bundle verify [--trust-dir DIR] [--pub K.pub ...] BUNDLE
csdctl bundle inspect [--json] BUNDLE                shows the manifest WITHOUT verifying it
```

### 3.1 Signature

- **Algorithm:** Ed25519 in minisign-compatible encoding. The key id is 8 bytes (rendered as 16 upper-case hex
  digits). Signatures are the prehashed `ED` form over `BLAKE2b-512(manifest.json)`; legacy `Ed` signatures over the
  raw message are accepted on verification. The **trusted comment** is signed by a global signature
  (`sig || trusted_comment`), as in minisign. `csdctl bundle sign` writes the trusted comment
  `timestamp:<unix>\tfile:manifest.json\tproduct:csd\tversion:<v>\tbundle:<bundle_id>`.
- Only the manifest is signed. Every payload member is bound by its lowercase hex SHA-256 and its size in the
  manifest.
- **Verification is in Go** (`crypto/ed25519`, `golang.org/x/crypto/blake2b`), streaming with a 32 KiB buffer, so a
  bundle of any size verifies in constant memory. The manifest and signature are checked before any payload byte is
  read. `bundle.OpenTarget` re-authenticates the manifest and returns one payload member; the reader returns a digest
  error instead of EOF if the content does not match, so callers write to a temporary place and commit only on success.
- **Trust store:** `/etc/csd/trusted-keys/*.pub` (at most 64) plus `/etc/csd/trusted-keys/revoked`. A bundle must be
  signed by a trusted, non-revoked key. A missing directory is an empty store, so every bundle is rejected. The
  installer creates the directory (root:root 0755) and installs `--trust-key FILE` keys; on a device without any key
  it installs the bundle's `deploy/keys/*.pub` (see `deploy/keys/README.md`). Never later: keys change only by
  signed rotation.
- **Key rotation:** a verified manifest may carry `successor_keys` (public key lines that become trusted) and
  `revoked_keys` (key ids). After the commit the app calls the agent's `system/update/trust`; the agent re-verifies
  the header it stored when it staged that bundle against the current store, re-derives `TrustStore.Rotation` and
  applies only entries that manifest announces (keys 0644, dir 0755). See [`04-threat-model.md`](04-threat-model.md)
  §8.3. Bundles without a core target are not staged by the agent, so their rotation cannot be applied (§11).
- Secret keys must be unencrypted minisign keys (`minisign -G -W`); keep them offline.

### 3.2 Manifest

Parsed strictly (`DisallowUnknownFields`, at most 1 MiB, at most 256 targets):

```json
{
  "format_version": 1,
  "product": "csd",
  "version": "1.5.0",
  "bundle_id": "01JDBUNDLE0000000000000001",
  "channel": "stable",
  "release_seq": 42,
  "created_at": "2026-11-20T10:00:00Z",
  "min_from_version": "1.3.0",
  "min_free_bytes": 134217728,
  "breaking_schema": false,
  "health_gate": { "timeout": "180s", "stable_for": "30s" },
  "targets": [
    { "kind": "core", "version": "1.5.0", "arch": "linux/arm64",
      "path": "payload/core/csd-1.5.0-linux-arm64.tar.gz", "sha256": "9f2c…(64 hex)", "size": 31457280 },
    { "kind": "images", "id": "csd-app", "arch": "linux/arm64",
      "path": "payload/images/csd-app-1.5.0-linux-arm64.oci.tar", "sha256": "…", "size": 0, "digest": "sha256:…" },
    { "kind": "vendor-profiles", "id": "fortinet-cli", "version": "2026.11",
      "path": "payload/vendor-profiles/fortinet-cli-2026.11.tar.gz", "sha256": "…", "size": 0 },
    { "kind": "plugins", "id": "example-highlighter", "version": "0.3.0",
      "path": "payload/plugins/example-highlighter-0.3.0.cspkg", "sha256": "…", "size": 0 }
  ],
  "release_notes": "Release notes text",
  "successor_keys": [],
  "revoked_keys": []
}
```

(`size: 0` is placeholder notation here; `csdctl bundle sign` writes the real size and hash.)

Rules (`Manifest.Validate`):
- `format_version` must be 1 and `product` must be `csd`; `version` and `min_from_version` are semantic versions
  (`MAJOR.MINOR.PATCH[-pre][+build]`); `created_at` is required.
- Target `kind` is one of `core`, `images`, `vendor-profiles`, `plugins`. `images` and `plugins` targets need an
  `id` (`[a-z0-9][a-z0-9._-]{0,63}`). `core` target versions must be semantic; other kinds may use schemes such as
  `2026.11`. `arch` is one of `linux/arm64`, `linux/arm/v7`, `linux/amd64` (also `linux/arm/v6`, `linux/386`,
  `linux/riscv64`), or empty/`any`. Targets for another architecture are `skipped` in the plan.
- `path` must be a clean `payload/...` path without `..`, backslashes or NUL; each path appears once.
- `health_gate` durations are Go durations, > 0 and ≤ 1 h.
- `breaking_schema` (ADR-025): rollback restores the DB copy instead of relying on expand-only migrations.
- **`release_seq` is enforced by the agent** (anti-rollback): staging refuses a bundle whose `release_seq` is lower
  than that of the last activated bundle (floor persisted in the root-only `system/update-state.json`, never
  lowered; a bundle without `release_seq` is refused once the floor is > 0). `min_from_version` is checked by both the
  app and the agent against the running version, and the agent also refuses a core version older than the running
  one. `system/update/rollback` is the only way back. `channel` is carried but not enforced. `requires.*`
  from the original draft (`arch` list, `db_schema_from/to`) do not exist; the equivalents are `min_from_version`,
  `min_free_bytes` and per-target `arch`.

### 3.3 Verification pipeline (before anything is installed)

```mermaid
sequenceDiagram
  participant U as Operator (Web UI or API)
  participant APP as app/update
  participant AG as agent
  U->>APP: POST /api/v1/system/updates/uploads (stream the bundle)
  APP->>APP: size limit 2 GiB, at most 2 kept, free-space check
  APP->>APP: bundle.Verify: signature, manifest rules, every SHA-256 and size
  APP->>APP: min_from_version vs running version, plan per target (pending or skipped)
  APP-->>U: Upload with key id, manifest and plan
  U->>APP: POST .../uploads/{id}/apply with confirm true
  APP->>AG: system/update/stage and activate (see 4.2)
```

The **app** verifies the whole bundle as the unprivileged `csd` user and re-verifies it at apply time
(signature, manifest, every SHA-256). `POST .../inspect` verifies without keeping the file. The agent's `stage`
endpoint verifies again as root, independently: it copies the uploaded bundle into a root-only directory while
verifying it against `/etc/csd/trusted-keys`, applies the release policy (§3.2) and extracts the core target only
from that copy (§4.2 step 3). Nothing the app sends besides the bundle path and the target member path is trusted.

## 4. Update flows

### 4.1 Online (§77)

Offline-first: nothing is contacted unless the operator calls `POST .../channel/check` or `POST .../channel/download`
and a channel URL is configured (otherwise `503`). The channel serves, relative to its base URL, `latest.json`
(`{product, version, bundle_url, sha256, size, release_notes, created_at}`) and `latest.json.minisig`, a minisign
signature of the pointer by a trusted bundle key. The download becomes a normal verified upload and continues as in
§4.2. The designed `channel/<name>/latest.json` path and resumable ranges are not implemented.

### 4.2 Offline and the common install path (§78)

Two layers cooperate: the **update service** in the app (the operator-facing job) and the **installer** (the root
mechanism, run by the agent or by hand). The installer's own flow is self-contained and also protects manual SSH
upgrades.

App-side apply job (`internal/app/update`; steps `verify`, `backup`, `vendor-profiles:<path>`, `plugins:<path>`,
`images:<path>`, `stage`, `activate`, `health_gate`, `commit`):

```mermaid
stateDiagram-v2
  [*] --> Verifying: apply confirmed
  Verifying --> BackingUp: bundle verified again
  BackingUp --> DataTargets: backup ok
  BackingUp --> Failed: backup failed
  DataTargets --> Staging: vendor profiles, plugins, images done
  Staging --> Activating: agent stage ok, gate persisted
  Activating --> HealthGate: agent activate, stack restarts
  HealthGate --> Committed: healthy for stable_for within timeout, agent commit
  HealthGate --> RollingBack: failed or timeout, agent rollback
  RollingBack --> RolledBack: previous running again
  Committed --> [*]
  RolledBack --> [*]
  Failed --> [*]
```

Steps in detail:
1. **Pre-update backup (mandatory, §77).** The update service calls a `BackupCreator`. The reference helper is
   `update.ExportBackup(dir, "zip", fn)` over the backup service's export (`internal/app/backup`, a ZIP), writing
   `pre-update-<ver>-<ts>.zip` into the csd-writable `/var/lib/csd/updates/backups`, because `/var/lib/csd/backups` is
   root-only. **Naming rule:** app configuration archives are always `.zip` (`app/backups`, `updates/backups`);
   installer archives are always `.tar.gz` (`backups/`). Recovery detects the format from the content, not the name. If it fails, the job fails and nothing has changed. (The designed
   KEK-wrapped "update backup key" and `VACUUM INTO` copy are not built; the DB copy comes from the backup function
   that the caller supplies, ADR-025.) csd-app wires it in `updatewire.NewUpdate`: the backup service's export of all
   registered sections **without secrets**, the newest 5 kept. It runs before any data target and before `stage`;
   a failure ends the job in `failed` at step `backup` with the error, and the agent is never called.
2. **Data targets** are installed before the core: vendor profiles (extract, switch `current`, reload, revert on a
   reload error), plugins (plugin manager), images (`AgentInstaller.LoadImageFromBundle`: agent
   `POST system/images/load {"bundle_path","target_id"}`, a 202 job; the agent re-verifies the uploaded bundle and
   loads only the member it verified. The app never hands the agent an archive path it extracted itself. A `501`
   (no docker/podman on the host) is not an error: the verified archive is copied to `updates/images/` and the job
   note gives the `docker load` command).
3. **Stage (agent).** `POST /agent/v1/system/update/stage {"bundle_path","target_id","version","bundle_id"}` (202 job;
   csd-app's `update.AgentInstaller`, built in `updatewire.NewUpdate` from `app.agent_url` and the app's mTLS client,
   polls `GET system/jobs/{id}`). Uploads are stored as plain `<id>.csdb` directly in `/var/lib/csd/updates/uploads`. `bundle_path` must be a file directly in `/var/lib/csd/updates/uploads`. The
   agent copies it to `<state>/system/bundles/` (root 0700) while verifying signature, manifest and every digest,
   checks `release_seq`, `min_from_version` and no-downgrade, extracts the core tarball from the copy (regular files
   and directories only, bounded, fixed modes) into `<state>/system/staged/<version>` and checks the installer layout.
   It does not write `/usr/lib/csd` itself (its sandbox is read-only there). Details:
   `internal/agent/system/API.md`.
4. **Activate (agent → installer).** `POST system/update/activate {"version","health_timeout"}` runs, outside the
   agent's cgroup,
   `systemd-run --unit=csd-update-<id> -- /usr/local/sbin/csd-install --upgrade --from /var/lib/csd/system/staged/<v> --version-label <v> --health-timeout <s>`.
   The installer (§4.4):
   1. installs the new version into `/usr/lib/csd/<version>/` while the old one keeps running;
   2. writes `watchdog/maintenance` so escalation does not reboot during the upgrade;
   3. stops `csd-app` and `csd-broker`, writes `backups/pre-upgrade-<ts>.tar.gz` (`/etc/csd` + the DB with
      `-wal`/`-shm`) and `backups/last-upgrade`;
   4. points `previous` to the old and `current` to the new version, installs that version's units, restarts
      `csd.target` and `csd-recovery`;
   5. waits up to the health timeout (default 120 s; the agent passes the `health_timeout` of the activate request, default 180 s) for all four services to be
      active with unchanged `NRestarts` for a stability window (10 s) and for `GET https://<mgmt>/api/v1/health` to
      return 2xx (if `curl` exists);
   6. healthy: promotes `csd-recovery`/`csd-escalate.sh` to `/usr/lib/csd/recovery/`, prunes old versions and
      backups. Unhealthy: **automatic rollback**: switches `current` back, reinstalls the old units, restores
      `/etc/csd` and the DB from the pre-upgrade backup, restarts, and exits non-zero.
5. **Restart order.** The installer restarts the whole target at once (`systemctl restart csd.target`). The
   designed ordering (app first, then broker, then the agent only when its binary changed, to limit lost RX)
   is **not** implemented: every upgrade restarts the agent, closing serial FDs. The broker resumes from the
   persisted cursors but RX during the agent restart is lost and reported as a gap.
6. **App health gate.** After `activate` the new `csd-app` process resumes the persisted gate in `Start`: the stack
   health (app, broker, agent) must be OK continuously for `stable_for` (default 30 s) before `timeout` (default
   180 s), then the app calls agent `commit`. On failure the app calls agent `rollback` and the restarted old version
   records `rolled_back`.
7. **Commit (agent).** `commit {"version"}` is idempotent: `200` when the version was pending or is already current,
   `409` otherwise. It records `last_known_good` in `<state>/system/update-state.json`. With the optional
   `commit_timeout` on `activate` (0–1 h), the agent starts a timer after the installer succeeds and runs the
   rollback itself if no `commit` arrives (retry every 30 s up to 10 times on `409`); the window survives an agent
   restart. Without `commit_timeout` nothing auto-rolls back beyond the installer's own health gate.
8. **Rollback.** `POST system/update/rollback {"to"?,"force"?}` runs `csd-install --rollback` in
   `csd-rollback-<id>.service`: it saves `pre-rollback-<ts>.tar.gz`, swaps `current` and `previous` (so a second
   rollback undoes it), and restores the pre-upgrade backup only when the rollback target is the version that backup
   was taken from (`last-upgrade`). It refuses with `409` if there is no previous version, or if the installer
   maintenance flag is live (unless `force`). An explicit rollback clears a pending commit.

Agent job and state surface (`system/jobs`, `system/update/state`, `system/versions`) is in doc 09 §11. State:
`{current, previous, pending, state: idle|staged|activating|rolling_back|awaiting_commit, staged, last_known_good,
commit_deadline, last_error, job}`.

**Schema migrations** (ADR-025): the app owns migrations and applies them when it opens the DB (`db.Open` runs
`Migrate` unless `SkipMigrate`). There is no `csdctl db migrate`. Expand-only migrations keep `previous` runnable on a
migrated DB; `breaking_schema` (manifest flag, recorded in the activate job) means rollback relies on the
pre-upgrade DB backup, which the installer's `--rollback` already restores for the version it came from.

### 4.3 Idempotency (§92)

- The installer is idempotent: re-running with the same version re-applies and changes nothing; a dev build with the
  same label but different content gets a `+<hash>` suffix; installing a different version is an upgrade.
- Agent jobs are exclusive and journaled in `/var/lib/csd/system/jobs.json`. On start the agent re-polls a running
  installer unit job (the installer restarts `csd-agent` mid-upgrade) and re-arms a pending commit timer. A stage job
  interrupted by a restart is marked `failed`.
- Re-uploading an installed version is shown as `skipped` (already installed) in the plan.
- The app persists the gate before calling `activate`, and `Start` resumes it, so an app restart mid-update continues
  or rolls back deterministically.

### 4.4 Installer commands

```
install.sh --from DIR|TARBALL|URL     install (tarball verified against SHA256SUMS or --sha256)
install.sh --upgrade --from ...       upgrade with backup, health gate, auto-rollback
install.sh --rollback                 switch back to previous
install.sh --uninstall [--purge --yes]
```

See `deploy/README.md` §1 and §3 for options and the full step list.

## 5. Vendor library and plugin updates

- Vendor profiles (§24) are data only and update without a restart: the new release is extracted under
  `/var/lib/csd/vendor-profiles/releases/<v>/`, `current` is switched, and the app reloads. A reload error reverts
  the symlink (and the job reports it).
- Plugins follow doc 08. The apply job hands the package to the plugin manager (`Install` for a new id, `Update`
  otherwise). Holding an update that requests new capabilities for operator approval (§74) is the plugin manager's
  responsibility.

## 6. Watchdog and escalation (§81)

### 6.1 Layers

| Layer | Mechanism | Detects |
|---|---|---|
| L0 Hardware | `/dev/watchdog` (`bcm2835_wdt`), petted by **systemd** (`RuntimeWatchdogSec=14s`, `RebootWatchdogSec=2min`, written by the installer to `/etc/systemd/system.conf.d/csd-watchdog.conf` only if `/dev/watchdog` exists) | Kernel/PID 1 hang. Not counted by the escalation script. |
| L1 Process | `Type=notify`, `WatchdogSec=30s`; the process sends `WATCHDOG=1` every `WATCHDOG_USEC/2` while its health is not failing | Hung process |
| L2 Restart | `Restart=always`, `RestartSec` 1–2 s, `StartLimitBurst` (agent 10, broker and app 5 per 300 s) | Crash loops |
| L3 Escalation | `OnFailure=csd-escalate@<unit>.service` runs `/usr/lib/csd/recovery/csd-escalate.sh` once the start limit trips | Repeated failure |

The agent supervisor module of the original design (consuming component `health` to restart unhealthy-but-alive
services) was not built: escalation reacts to **unit failure** only.

### 6.2 Escalation ladder

```mermaid
stateDiagram-v2
  [*] --> Healthy
  Healthy --> L1_RestartService: unit failed after start limit
  L1_RestartService --> Healthy: stable 30 s
  L1_RestartService --> L2_RestartDependents: failed
  L2_RestartDependents --> Healthy: stable
  L2_RestartDependents --> L3_RestartStack: failed
  L3_RestartStack --> Healthy: stable
  L3_RestartStack --> L4_Reboot: failed and reboot allowed
  L3_RestartStack --> RecoveryMode: failed and reboot not allowed
  L4_Reboot --> Healthy: boot ok
  RecoveryMode --> Healthy: csd-escalate --clear
```

| Level | Action | Notes |
|---|---|---|
| 1 | `reset-failed` and restart the failed unit | |
| 2 | Restart the unit and its dependents (agent → broker, app; broker → app) | Skipped for the app (no dependents) |
| 3 | `systemctl restart csd.target` | Restarts the agent too |
| 4 | `systemctl reboot` if allowed, otherwise **recovery mode** | Reboot history is recorded first |

A level counts as successful if all restarted units stay active with an unchanged `NRestarts` for 30 s. A success is
remembered per unit for 15 min of uptime in the same boot (`level-<unit>`), so the next failure starts one level
higher.

What never escalates: environmental conditions such as an unplugged adapter, unsynced NTP, an offline storage
target or undervoltage. They raise health conditions and events (doc 09 §10) but do not restart anything.

Escalation is skipped while the system is shutting down and while the installer is running (the
`watchdog/maintenance` flag `<pid> <boot_id>` counts only while that pid is alive in the same boot).

### 6.3 Reboot-loop avoidance

The Pi has no RTC, so reboots are counted twice, in `/var/lib/csd/watchdog/`:
- `reboots`: one line per reboot (`<epoch> <uptime> <boot_id> <unit>`). Entries newer than the window (default
  1 h), or in the future (the clock went backwards), count as recent.
- `reboot-streak`: consecutive reboots; it resets only after a full window of uptime.

A reboot needs both counts below `CSD_ESCALATE_REBOOT_MAX` (default **2 per hour**) and no recovery flag. Otherwise
the script enters recovery mode and **never reboots again automatically** until cleared.

Every decision is appended to `history.jsonl` (`ts`, `boot_id`, `uptime_s`, `unit`, `level`, `action`, `result`,
`detail` including systemd `Result=` such as `watchdog`, `oom-kill`, `exit-code`), trimmed to 2000 lines.
`csd-escalate --status` prints a summary. Tunables are in `/etc/csd/escalate.env`
(`CSD_ESCALATE_REBOOT_MAX`, `CSD_ESCALATE_REBOOT_WINDOW_SECS`, `CSD_ESCALATE_STABLE_SECS`,
`CSD_ESCALATE_LEVEL_WINDOW_SECS`).

Not built from the original design: `boot.json` with a boot counter, the "boot count > 3 within a window" early check
at agent start, the `system.boot_loop` event, and the **automatic switch of `current` to `last_known_good`** after a
boot loop. After a bad upgrade the installer's own health gate performs the rollback; a loop that starts later ends
in recovery mode, where the operator rolls back.

## 7. Recovery / safe mode (§82, ADR-016)

### 7.1 Entry
- automatic: escalation level 4 when a reboot is not allowed. `csd-escalate.sh` writes `watchdog/recovery-mode`
  (JSON: `since`, `unit`, `reason`) and `watchdog/recovery.env`
  (`CSD_RECOVERY_MODE=1`, `CSD_RECOVERY_LISTEN=<mgmt-ip>:8080`), then restarts `csd-recovery`. Healthy units (normally
  the agent, so console access keeps working) keep running;
- there is no `csdctl recovery enter`, no "Restart into recovery" button and no `csd.recovery=1` kernel-command-line
  trigger. `csd-recovery` is also always running (not socket-activated).

### 7.2 Behaviour
- `csd-recovery` (user root, sandboxed, `MemoryMax=48M`, `Restart=always`, no start limit) runs from
  `/usr/lib/csd/recovery/`. It is a single static Go binary serving server-rendered HTML (no JavaScript framework,
  CSP `default-src 'none'`).
- **Listeners.** `CSD_RECOVERY_LISTEN` (default `127.0.0.1:8080`) is always served. In recovery mode
  (`CSD_RECOVERY_MODE=1`) it also binds the management address from `csd.yaml` (parsed leniently, first non-loopback,
  non-wildcard `app.listeners` address) on **port 8080** and `127.0.0.1:8080`. Loopback listeners are plain HTTP;
  **every non-loopback listener is TLS** (minimum TLS 1.2) with a self-signed ECDSA P-256 certificate generated into
  `/var/lib/csd/recovery/tls/{cert,key}.pem` (valid 2 years, regenerated when it expires within 30 days or lacks a
  listener host). It never depends on the main stack's certificates. Port 8443 from the original design is not used.
  Binding retries every 5 s until the address exists (DHCP).
- **Independence.** The recovery UI does not call the agent: it uses `systemctl`, `journalctl`, `ip`, `systemd-run`
  and the installer directly, so it works with a dead agent.

### 7.3 Functions (pages)

| Page | Function |
|---|---|
| `/` Status | Unit states and restarts, recent journal warnings, escalation history (last 50), recovery flag and maintenance flag, disk and memory, whether the agent port accepts connections, current/previous version |
| `/logs` | `journalctl` for `csd-agent`, `-broker`, `-app`, `-recovery` and the `csd-escalate@` units (last 200 lines), plus transient `csd-recovery-*` units |
| `/backups` | Lists `/var/lib/csd/backups` (installer `.tar.gz`), `/var/lib/csd/app/backups` and `/var/lib/csd/updates/backups` (app `.zip`). **Installer archive** (accepted only from the root-only `backups/`; a `.tar.gz` in a csd-writable directory is neither listed nor restored): validates every member (only `etc/csd/` and `var/lib/csd/db/`, at most 10 000 entries and 4 GiB), saves the current state as `pre-restore-<ts>.tar.gz`, stops `csd-app` and `csd-broker`, replaces `/etc/csd` and the DB, starts `csd.target`. **App archive**: copied to a root-only file, validated like `internal/app/backup` does (fixed layout, ≤ 256 entries/256 MiB, every SHA-256 against the manifest, sections match), the current state saved as `pre-restore-*.tar.gz`, then written **without the sealed secrets** to `<state>/app/restore/pending.zip` (+ `pending.json` `{source, staged_at, sections, secrets_skipped, mode:"replace"}`, owned like `app/`) and `csd-app` is restarted; csd-app imports it on start. The page says when secrets were skipped: import them in the web UI with the export passphrase. |
| `/update` | Roll back: runs `csd-install --rollback` as a transient `csd-recovery-rollback-*` unit (survives a recovery restart) |
| `/network` | IPv4 static or DHCP for one interface with `ip` at runtime, **not persisted**, and a mandatory auto-revert after 120 s unless confirmed from the new address |
| `/power` | Restart `csd-agent`, `csd-broker`, `csd-app` or `csd.target`; leave recovery mode (`csd-escalate --clear`); reboot; shut down |

Security of the UI: no login (§33), exposure is the bind address only. Every POST needs a CSRF token (a random value
generated at process start and embedded in each form), the `Host` header must be known (loopback, hostname, listener
hosts or `CSD_RECOVERY_ALLOWED_HOSTS`), a present `Origin` must match, `Sec-Fetch-Site: cross-site` is refused, and all
actions need an explicit confirm page. Responses carry a strict CSP, `X-Frame-Options: DENY` and `Cache-Control:
no-store`. Every action is appended to `/var/lib/csd/recovery/audit.log` (JSON lines, rotated at a size limit, 0600).

Not available: vault unseal (the vault is app-local, doc 09 §12), restoring sealed secrets (they need the export
passphrase and the app's vault), and rolling back through the agent. The status page reports the agent as running from
`systemctl` state; it does not open TCP connections to the agent's mTLS port (that produced TLS handshake log noise).

### 7.4 App archive import on start

Recovery stages an app archive as `<state>/app/restore/pending.zip` (+ `pending.json`) and restarts csd-app.
`wiring.Build` handles it before any other service reads its configuration from the database
(`backup.Service.ApplyPending`):

1. An `importing-*.zip` left by an earlier start (csd-app died during the import) is recorded as **failed** and not
   retried, so a bad archive cannot cause a restart loop.
2. `pending.zip` must be a regular file (no symlink, opened `O_NOFOLLOW`); `pending.json` `mode` must be `replace`
   (or absent). The archive is renamed to `importing-<ts>.zip` and imported with the normal import path
   (`backup.Service.Import`: every section validated before the first write, then applied in registration order):
   mode **replace**, **secrets skipped**, unknown sections skipped and reported, principal `recovery`/`system`.
   The import is bounded by 30 s (`csd-app.service` has `TimeoutStartSec=90s`); on timeout the restore is
   recorded as failed and the start continues.
3. The archive is moved to `applied-<ts>.zip` or `failed-<ts>.zip`, the result to `<same>.json` and
   `last-restore.json`; `pending.json` is removed. The newest 5 archives are kept.
4. Event `backup.restored` (notice) or `backup.restore_failed` (error), category `backup`.
5. Policy sections (`risk_rules`, `redaction_rules`, `maintenance_windows`): the risk engine is built afterwards
   from the restored tables, and the broker policy is reloaded once the broker is reachable (an extra
   `reloadWhenReachable` run when a policy section was restored).
6. `GET /api/v1/backup/last-restore` returns the last result
   (`{status: applied|failed, source, staged_at, started_at, finished_at, archive, mode, secrets_skipped, sections,
   policy_restored, error, manifest}`), `404 not_found` when no restore was ever recorded.

A failed restore never blocks the start: the app runs with the configuration it had.

## 8. Restart persistence (§79)

Rule: after a reboot or power loss the system restores **persistent** state and does **not** re-enable **temporary**
state unless the object is marked persistent. What is implemented today:

| Item | Default | Persisted where | Restored by |
|---|---|---|---|
| Adapter identity, names, serial settings, `background_logging` | persistent | DB `adapters` | broker (adapter sync) |
| Serial sessions open at a clean broker stop | restored with the same id | DB `sessions_meta` (state `suspended`), cursors in settings `broker.agent_cursor/<key>` | broker `Restore` |
| Local shell sessions | temporary, always | — | — |
| SSH/Telnet sessions | follow `sessions_meta` rules; credentials are never persisted | DB `sessions_meta` | broker |
| Config-lock leases | never persisted | — | — |
| Bookmarks, events | persistent | DB `bookmarks`, `events` | — |
| Triggers, schedules, workflows and runs, approvals, macros, workspaces, notification targets | persistent | DB tables of the same names | their services (**not yet wired in `csd-app`**) |
| NAT rules, DHCP/DNS instances, Wi-Fi AP, service AP, syslog receivers, NTP config | `persistent` default **false** | `<state>/netsvc/services.json` | agent at start (`Service.Start`), before the app. Wi-Fi AP waits for its passphrase (`needs_secret`) |
| Static addresses, DHCP client, VLANs | `persistent` flag on the request | `services.json` | agent |
| Unconfirmed management network change | **reverted** at agent start | `<state>/netsvc/iface-pending.json` | agent (safety first) |
| One-shot PCAP captures | temporary | — | — |
| Background captures and pre-trigger rings | `persistent` default false | `services.json` | agent |
| Storage mounts | `persist` flag | `<state>/system/mounts.json` | agent, in the background (SMB waits for credentials) |
| Update state | persistent | `<state>/system/{jobs.json,update-state.json}`, app gate in `updates/jobs.json` | agent and app at start |
| Serial-over-IP listeners | persistent if enabled | setting `broker.serial_over_ip` / `csd.yaml` | broker |

The agent restores its persisted services at start, **before** the app, so DHCP, NAT and AP availability does not
depend on app health (§80). Network persistence is per request (`persistent`), not a derived "snapshot minus
non-persistent". The reconciliation step in which the app re-PUTs its desired state, and the `reconcile/orphans`
report, are not implemented. `/var/lib/csd/run/serial-open.json` pre-open at boot is not implemented.

## 9. PKI recovery after long power-off (ADR-017)

What is implemented:
- Certificates (and the CA) are back-dated: `NotBefore = now − 48 h`; component certificates stay valid 30 days from
  issuance (`NotAfter = now + 30 d`), so a peer whose clock is up to 48 h behind accepts them.
- **Re-issue on agent start** (and hourly): the agent owns the CA and re-issues, from it, the certificate of every
  existing `<state>/pki/<component>/` directory whose certificate is missing, unparsable, without key, not signed by
  the current CA, expired, not yet valid or expiring within 7 days (`pki.CA.ReissueStale`), before loading its own.
  SANs are kept and files get the owner of the component directory; components reload them within a minute. Logged
  as `pki.reissued`.
- Each component's `pki.Rotator` reloads its files every minute (so a cert written by `csdctl pki issue` is picked up
  without a restart), renews at 2/3 of its lifetime over mTLS through `POST /agent/v1/pki/renew` (the agent renews its
  own certificate locally), and loads the CRL (`GET /agent/v1/pki/crl`: DER `application/pkix-crl`, `?format=pem`
  for PEM; the Rotator accepts both; the agent refreshes it hourly).
- The agent's `certificate` health check is **degraded, never failing**, when its certificate is expired or renewal is
  overdue, so the watchdog cannot restart-loop over a clock problem (ADR-017).
- `csdctl pki init | issue <component> | revoke <component|serial> | list` run locally as root on the CA files.
  `issue`, `revoke` and `list` also work remotely with `--agent https://HOST:7443` through the csdctl-only agent
  endpoints `pki/issue` (with a CSR: the key stays with the caller, `--out DIR`; without: written on the device),
  `pki/revoke`, `pki/certs` and `pki/ca`. The installer runs `pki init` and `pki issue` for
  `agent broker app recovery csdctl` when missing.
- If the CA itself expired (10-year validity), recreate the PKI with `csdctl pki init`; there is no `--rotate`.

Not built: `clock.last` (the installer installs `fake-hwclock` on hosts without an RTC, which restores the last
shutdown time), `clock_step` events on large NTP steps, a host event (`pki.reissued` is only logged) and
`pki.crl_stale`. A clock more than 48 h behind the CA's issuance makes the CA itself not yet valid; that is not
repairable by re-issuing.

## 10. Events emitted

Implemented by the update service (category `update`): `update.available`, `update.verify_failed`, `update.staged`,
`update.backup_failed`, `update.activated`, `update.committed`, `update.rolled_back`, `update.failed`,
`update.os_upgraded`. Implemented by csd-app at start (category `backup`): `backup.restored`,
`backup.restore_failed` (§7.4). Implemented by the storage service (category `storage`): `retention.purged`,
`retention.summary`, `storage.low_space`, `storage.unhealthy`, `storage.recovered`. The agent emits `HostEvent`s
(hotplug, `health.*`, `port.*`, doc 09 §4). The escalation script writes `history.jsonl`, not events.

Not implemented: `update.recovery_entered`, `system.watchdog_restart`, `system.stack_restart`, `system.reboot`,
`system.boot_loop`, `system.recovery_entered`, `system.recovery_exited`, `pki.reissued`, `pki.crl_stale`. Operators read
`history.jsonl` or the recovery status page.

## 11. Known gaps (design vs implementation)

- **Images.** There is no image-digest state, and nothing re-renders the compose file after a load.
- **Key rotation of core-less bundles.** The agent applies only rotations of bundles it staged and that were
  committed; a bundle with only data targets cannot rotate keys.
- **OS package upgrade over the app.** `updatewire.AgentPackages.Upgrade` still expects the older synchronous
  `packages/upgrade` reply; the agent now answers `202` with a job and requires `confirm`. OS upgrades from the app
  are therefore not usable against the current agent.
- **Restore transactionality.** The DB document repositories do not take a transaction from the context, so the
  backup `Transactor` in csd-app is best effort: all sections are validated before the first write, but a failure in
  a later section leaves the earlier ones applied (reported as `failed` with the error).
- **Restart ordering** (app → broker → agent-only-if-changed) and the agent-side supervisor, `boot.json`,
  boot-loop auto-rollback to `last_known_good`, and manual recovery entry (`csdctl recovery enter`, kernel cmdline)
  are not built.
- `channel` is not enforced; the free-space check uses `min_free_bytes + 3 × core size` as an estimate.
