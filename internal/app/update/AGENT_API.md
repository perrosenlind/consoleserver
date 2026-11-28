# Host agent API used by the update service

The app's update service (`internal/app/update`) never writes root-owned paths itself. Core
releases, rollbacks, image loads, trust-store changes and OS packages go through the host agent.
This file is the app-side view of the contract the agent implements in
`internal/agent/system/API.md` (the authoritative reference) and how it maps to the Go interfaces in
`types.go`. Background: `docs/13-update-recovery.md` §3–4.

All endpoints are under `https://127.0.0.1:7443/agent/v1/`, use mTLS (caller identity `app`;
`recovery` may also call `rollback` and `state`), take and return JSON and use the uniform error
envelope `{"error":{"code","message","details"}}`. The agent trusts nothing but the bundle it
verifies itself: the app passes the uploaded bundle path and a member path, never extracted files.

## Wiring (csd-app)

`internal/app/updatewire.NewUpdate`, called from `internal/app/wiring.Build`:

```go
inst, _ := update.NewAgentInstaller(cfg.App.AgentURL, appMTLSClient) // SystemInstaller + TrustUpdater + BundleImageLoader
svc, _ := update.New(update.Config{
    StateDir:  "/var/lib/csd/updates",          // uploads/<id>.csdb (plain files), images/, tmp/, backups/, jobs.json
    TrustDir:  bundle.DefaultTrustDir,          // /etc/csd/trusted-keys (read-only for csd)
    Installer: inst,
    Images:    inst,                            // agent loads images from the verified bundle
    // Mandatory pre-update backup: configuration ZIP without secrets, newest 5 kept.
    Backup:    PruneBackups(update.ExportBackup("/var/lib/csd/updates/backups", "zip", ConfigExport(backupSvc)), 5),
    Plugins:   PluginAdapter{M: pluginManager},
    OS:        AgentPackages{Agent: httpAgent},  // see "OS packages" below
    Health:    stackHealth,
    Events:    eventStore,
})
svc.Start(ctx)        // resumes a pending health gate after the activation restart
```

`AgentURL` empty or `none` disables core, image and OS updates (core targets are planned as
`skipped`).

## Jobs

`stage`, `activate`, `rollback`, `images/load` and `packages/upgrade` answer **202**
`{"operation_id":"<id>","job":Job}`; `GET system/jobs/{id}` returns the job
(`state: running|succeeded|failed|canceled`, `result`, `error`). Jobs are exclusive (`409` while
another runs). `AgentInstaller` polls every 2 s, up to 30 min per stage/image job, and keeps polling
through transient errors until that deadline.

## Endpoints

### `POST system/update/stage` (`SystemInstaller.Stage`)

```json
{"bundle_path":"/var/lib/csd/updates/uploads/01JD….csdb",
 "target_id":"payload/core/csd-1.5.0-linux-arm64.tar.gz",
 "version":"1.5.0","bundle_id":"01JDBUNDLE…"}
→ 202 job; result {"version":"1.5.0","path":"/var/lib/csd/system/staged/1.5.0",…}
```

- `bundle_path` must be a plain file directly in `/var/lib/csd/updates/uploads` (no symlinks). The
  agent copies it into a root-only directory and verifies the copy against its own trust store.
- `target_id` is the core target's member path; `version`/`bundle_id` must match the verified
  manifest. Anti-rollback (`release_seq` floor), `min_from_version` and no-downgrade are enforced by
  the agent (`409`).

### `POST system/update/activate` (`SystemInstaller.Activate`)

```json
{"version":"1.5.0","health_timeout":"180s","commit_timeout":"4m0s",
 "breaking_schema":false,"backup_ref":"/var/lib/csd/updates/backups/pre-update-1.5.0-….zip"}
→ 202 job (installer unit)
```

`health_timeout` is the bundle's health gate clamped to 30 s–30 min; `commit_timeout` is
`health_timeout + 60 s` (≤ 1 h): when the new app never commits, the agent rolls back on its own.
The app persists its gate before this call; the installer restarts the stack.

### `POST system/update/commit` (`SystemInstaller.Commit`)

`{"version":"1.5.0"} → 200 {"committed":"1.5.0"}`; idempotent, `409` when the version is neither
pending nor current.

### `POST system/update/rollback` (`SystemInstaller.Rollback`)

`{"to":"1.4.2","reason":"health gate failed"} → 202 job`. `to` empty = previous; `409` when `to` is
not the current previous version or the maintenance flag is live.

### `GET system/update/state` (`SystemInstaller.State`)

```json
{"current":"1.5.0","previous":"1.4.2","pending":"","state":"idle|staged|activating|rolling_back|awaiting_commit",
 "staged":[],"last_known_good":"1.5.0","commit_deadline":"…","last_error":"","job":"…"}
```

The app reads `current`, `previous`, `pending` and `state`. `GET system/versions` lists installed
and staged versions.

### `POST system/update/trust` (`TrustUpdater.UpdateTrust`)

`{"version":"1.5.0"?,"add_keys":["RWQ…"],"revoke_keys":["8A1B2C3D4E5F6071"]} → 200`. Called after a
bundle that announces a key rotation was committed. The agent re-derives the rotation from the
stored, re-verified header of that committed version and applies only entries it announces (`400`
otherwise, `409` before the commit, `404` for a version it did not stage).

### `POST system/images/load` (`BundleImageLoader.LoadImageFromBundle`)

```json
{"bundle_path":"/var/lib/csd/updates/uploads/01JD….csdb","target_id":"payload/images/csd-app-1.5.0.oci.tar"}
→ 202 job; result {"component","version","runtime","digest","output"}
→ 501 unavailable   (no docker/podman on this host)
```

The agent imports and verifies the bundle as for stage and loads only the `images` member it
verified; an image path supplied by the app is never loaded. `LoadImageFromBundle` maps `501` to an
error wrapping `update.ErrNoImageRuntime`; the update service then stages the verified archive in
`/var/lib/csd/updates/images/` and reports the `docker load` command instead of failing the job.

### OS packages (`update.OSPackages`)

`updatewire.AgentPackages`:

- `Upgradable` → `GET system/packages/upgradable` → `{"items":[{"name","suite","candidate","current",
  "arch","security"}],"refreshed","truncated"}` (a bare array, as from the `packages/updates` alias,
  is accepted too; at most 4096 kept). `RefreshUpgradable` (`update.OSPackagesRefresher`, the app's
  `GET os-packages?refresh=1`) adds `?refresh=1`: the agent runs `apt-get update` first, `409` while
  a dpkg/apt lock is held.
- `Upgrade` → `POST system/packages/upgrade {"packages":[…],"confirm":true}` (empty = all; the app
  allows at most 200 names, like the agent) → 202 job, polled at `GET system/jobs/{id}` every 2 s,
  bounded by 70 min (the agent stops apt jobs after 1 h). Transient poll errors are retried until the
  deadline; a vanished job (`404`) is final.
- Errors: a `409` at start (installer maintenance flag, dpkg/apt lock, another job) is returned as
  `conflict`; a `failed` job returns the job's error (apt's `Could not get lock` is `conflict` there);
  a `canceled` job is `unavailable`.
- Result: `reboot_required`, `reboot_packages` from the job result, `log` = last 16 KiB of the job
  output, `upgraded` = packages that left the upgradable list (listed before and after the job;
  falls back to the requested names when a list fails).

## Filesystem contract

| Path | Owner | Notes |
|---|---|---|
| `/var/lib/csd/updates/` | csd:csd 0750 | `uploads/<id>.csdb` + `<id>.json`, `tmp/`, `images/`, `backups/`, `jobs.json` |
| `/var/lib/csd/system/` | root 0700 | agent only: `bundles/`, `staged/<ver>/`, `releases/<ver>.json`, `jobs.json`, `update-state.json` |
| `/var/lib/csd/acme/` | csd:csd 0700 | ACME account key and certificate (internal/app/acme) |
| `/var/lib/csd/vendor-profiles/` | csd:csd 0750 | `releases/<v>/`, `current` symlink |
| `/etc/csd/trusted-keys/` | root:root 0755, keys 0644 | `*.pub` (minisign), `revoked` |
