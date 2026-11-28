# Host agent API required by the update service

The app's update service (`internal/app/update`) never writes root-owned paths itself. Core
releases, rollbacks, trust-store changes and OS packages go through the host agent. This file lists
the endpoints the agent must implement and how to wire them to the Go interfaces in `types.go`.
It refines `docs/09-host-agent-api.md` §11 and `docs/13-update-recovery.md` §3–4.

All endpoints are under `https://127.0.0.1:7443/agent/v1/`, use mTLS (caller identity `app`, and
`recovery` for `rollback` and `state`), take and return JSON (bodies ≤ 1 MiB) and use the uniform
error envelope `{"error":{"code","message","details"}}`. Every endpoint must be **idempotent**:
the app retries after timeouts and after its own restart.

## Wiring

```go
inst := agentUpdate{c: agentClient}   // adapter: implements update.SystemInstaller (+ update.TrustUpdater)
svc, _ := update.New(update.Config{
    StateDir:  "/var/lib/csd/updates",          // csd-writable; the agent must be able to read uploads/
    VendorDir: "/var/lib/csd/vendor-profiles",  // csd-writable; vendor.Options.Dir = VendorDir+"/current"
    TrustDir:  bundle.DefaultTrustDir,          // /etc/csd/trusted-keys (read-only for csd)
    Installer: inst,
    // Mandatory pre-update backup (config archive + `VACUUM INTO` DB copy, ADR-025). It must live in a
    // csd-writable dir: /var/lib/csd/backups is root:root 0700 (installer/recovery backups).
    Backup:    update.ExportBackup("/var/lib/csd/updates/backups", "tar.gz", exportConfigAndDB),
    Reload:    func() error { _, err := vendorStore.Reload(); return err },
    Plugins:   pluginAdapter{m: pluginManager},   // Install(r) for new ids, Update(id, r) otherwise
    OS:        agentPackages{c: agentClient},     // optional
    Health:    stackHealth,                       // app + broker + agent health, nil = ok
    Events:    eventStore,
    Logger:    log,
})
svc.Start(ctx)        // resumes a pending health gate after the activation restart
svc.Register(mux)     // behind the usual authz + ADR-026 middleware
```

## Endpoints

### `POST system/update/stage`

```json
{"bundle_path":"/var/lib/csd/updates/uploads/01JD....csdb",
 "target":{"kind":"core","arch":"linux/arm64","path":"payload/core/csd_1.5.0_linux_arm64.tar.gz",
           "sha256":"…","size":31457280},
 "version":"1.5.0","bundle_id":"01JDBUNDLE…"}
→ 200 {"path":"/usr/lib/csd/1.5.0","version":"1.5.0"}
```

- The agent **re-verifies** the bundle with `bundle.OpenTarget(f, trust, target.path)` against its
  own trust store (`/etc/csd/trusted-keys`). It must not trust the app's `target` fields: it looks the
  target up in the verified manifest and rejects a mismatch.
- `bundle_path` must be below `/var/lib/csd/updates/uploads/` (reject anything else, resolve
  symlinks first).
- The core payload is the regular release tarball (`csd-<ver>-linux-<arch>.tar.gz`, the same layout
  `installer/install.sh --from` accepts). Extract it to `/var/lib/csd/updates/staging/<ver>/` with
  no symlinks/hardlinks/devices, fixed modes, bounded sizes; then install into `/usr/lib/csd/<ver>/`
  (already-present identical version: success, no-op).
- Free-space check before extracting (`min_free_bytes` of the manifest + payload size).

### `POST system/update/activate`

```json
{"version":"1.5.0","health_timeout":"180s","breaking_schema":false,"backup_ref":"/var/lib/csd/backups/pre-update-….tar.gz"}
→ 202 {}
```

- Respond **before** restarting anything. The app persists its health-gate state before calling this.
- Recommended native implementation: run the installer outside the agent's sandbox as a transient unit
  `systemd-run --unit=csd-update --collect /usr/local/sbin/csd-install --upgrade --from /var/lib/csd/updates/staging/<ver> --health-timeout <s>`.
  The installer already switches `current`/`previous`, writes the pre-upgrade backup, restarts the stack
  in order, health-checks and rolls back automatically (deploy/README.md §3). It also writes the
  `watchdog/maintenance` flag so escalation does not reboot during the upgrade.
- Independently of the installer, the agent keeps an **auto-rollback timer** of `health_timeout`
  (+ 60 s grace): when `commit` has not arrived by then, it performs `rollback`. This covers a new app
  that never starts.
- `breaking_schema: true` (ADR-025): on rollback restore the DB from `backup_ref`.

### `POST system/update/commit`

```json
{"version":"1.5.0"} → 200 {}
```

Called by the app once the new version has been healthy for the stability window. Cancels the
rollback timer, records `last_known_good` (boot.json) and prunes releases other than current and
previous. Committing an already committed version returns 200.

### `POST system/update/rollback`

```json
{"to":"1.4.2","reason":"health gate failed"} → 202 {}
```

`to` empty = `previous`. Native: `systemd-run --unit=csd-rollback --collect /usr/local/sbin/csd-install --rollback`.
The agent must refuse (409) when `to` is given and is not the current `previous`. Respond before restarting.

### `GET system/update/state`

```json
→ 200 {"current":"1.5.0","previous":"1.4.2","pending":"","state":"idle|staged|activating|rolling_back"}
```

`current`/`previous` are the targets of `/usr/lib/csd/current` and `/usr/lib/csd/previous`.

### `POST system/update/trust` (optional, `update.TrustUpdater`)

```json
{"add_keys":["RWQ…base64 minisign public key…"],"revoke_keys":["8A1B2C3D4E5F6071"]} → 200 {}
```

Called after a bundle that announces a key rotation has been committed. Before writing, the agent
re-derives the rotation itself from the committed bundle (`TrustStore.Rotation(verified)`) and only
applies keys/revocations that are present there; then `TrustStore.Apply("/etc/csd/trusted-keys", r)`.

### `GET system/packages/updates` (`update.OSPackages.Upgradable`)

`→ 200 [{"name":"openssl","current":"3.0.15-1","candidate":"3.0.16-1","security":true}]`, parsed from
`apt-get -s -o Debug::NoLocking=1 upgrade` (dry run; needs network or a local mirror).

### `POST system/packages/upgrade` (`update.OSPackages.Upgrade`)

```json
{"packages":["openssl"]}   // empty = all upgradable
→ 200 {"upgraded":["openssl"],"reboot_required":false,"log":"<last 16 KiB of apt output>"}
```

Run as a transient unit (`systemd-run --unit=csd-os-update --wait --collect -E DEBIAN_FRONTEND=noninteractive
apt-get -y -o Dpkg::Options::=--force-confold install --only-upgrade <pkgs>` or `upgrade`), because the
agent's `ProtectSystem=strict` sandbox forbids writing `/usr`. Package names are validated by the app
(`^[a-z0-9][a-z0-9+.-]*$`) and must be re-validated by the agent. `reboot_required` = `/run/reboot-required`
exists. The adapter may also poll an op id if the agent prefers a 202 + `GET ops/{id}` model.

### Images (optional, `update.ImageLoader`)

Container profile only: `POST system/images/load {"component":"csd-app","path":"/var/lib/csd/updates/images/…oci.tar"}`
→ `docker load -i` / `podman load -i`. Without a loader the update job reports the command for the
operator and the archive stays in `/var/lib/csd/updates/images/`.

## Filesystem contract

| Path | Owner | Notes |
|---|---|---|
| `/var/lib/csd/updates/` | csd:csd 0750 | created by the installer (`ensure_dirs`); uploads, tmp, images, backups, `jobs.json` |
| `/var/lib/csd/acme/` | csd:csd 0700 | ACME account key and certificate (internal/app/acme) |
| `/var/lib/csd/updates/staging/` | root | agent only |
| `/var/lib/csd/vendor-profiles/` | csd:csd 0750 | `releases/<v>/`, `current` symlink |
| `/etc/csd/trusted-keys/` | root:root 0755, keys 0644 | `*.pub` (minisign), `revoked` |
