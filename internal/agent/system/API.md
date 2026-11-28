# Host agent system & storage API (`internal/agent/system`)

Mounted by `(*system.Service).Register(mux, authz)`. JSON everywhere; errors use the
`{"error": contracts.Error}` envelope with the status mapping of `docs/02-interfaces.md` §5
(`invalid_argument` 400, `forbidden` 403, `not_found` 404, `conflict` 409, `unavailable` 503,
`internal` 500). Request bodies are at most 1 MiB and unknown fields are rejected.

## Why everything goes through systemd

`csd-agent.service` runs with `ProtectSystem=strict`, `DevicePolicy=closed` and a private mount
namespace. So the agent cannot write `/usr/lib/csd`, `/var/lib/apt` or `/var/cache/apt`, and a mount
it made itself would be invisible to csd-app. The rules that follow:

| Operation | Executed by |
|---|---|
| installer `--upgrade` / `--rollback` | `systemd-run --unit=csd-update-<id>.service` / `csd-rollback-<id>.service` (outside the agent cgroup: the installer restarts csd-agent) |
| `apt-get upgrade` | `systemd-run --unit=csd-os-update.service` (one at a time; systemd refuses a duplicate) |
| `apt-get update`, `apt list` | `systemd-run --pipe --wait --collect` (synchronous) |
| mount / unmount | `systemd-mount` / `systemd-umount` (mount units in the host namespace); forced unmount `umount -l` via `systemd-run --pipe --wait` |
| `lsblk`, `findmnt`, `fstrim`, `chown`, `timedatectl`, `systemctl` | directly (read-only, D-Bus, or on mounts that propagate into the agent namespace) |

Unit jobs use `--property=RemainAfterExit=yes`, so their exit status can be read after they end. The
agent polls `systemctl show`, reads the last 400 journal lines (`journalctl -o cat -u <unit>`), then
runs `systemctl stop` + `reset-failed`.

## Authorization actions

Each route is wrapped with `httpx.Guard(authz, action)`. `system.IdentityActions` /
`system.IdentityAuthorizer(identityFn)` give the static table:

| Action | Routes | app | recovery |
|---|---|---|---|
| `system.read` | every `GET /agent/v1/system/*` | ✓ | ✓ |
| `system.write` | `PUT system/timezone`, `POST system/services/{name}/restart` | ✓ | — |
| `system.update` | `POST system/update/stage`, `activate`, `commit`, `trust`, `POST system/images/load` | ✓ | — |
| `system.rollback` | `POST system/update/rollback` | ✓ | ✓ |
| `system.packages` | `POST system/packages/upgrade`, `GET system/packages/upgradable?refresh=1` (checked in addition to `system.read`) | ✓ | — |
| `system.power` | `POST system/reboot`, `POST system/shutdown`, `DELETE system/power` | ✓ | ✓ |
| `storage.read` | `GET storage/*` | ✓ | — |
| `storage.write` | `PUT`/`DELETE storage/mounts/{id}`, `POST storage/mounts/{id}/trim` | ✓ | — |

The agent (`agentd.SystemActions`) also grants `csdctl` `system.read`, `system.write`, `system.update` and `system.rollback`. `csdctl` has no storage action: `/agent/v1/storage` is app-only in the path matrix.

## Jobs (async operations)

`stage`, `activate`, `rollback` and `packages/upgrade` return **202**
`{"operation_id": "<id>", "job": Job}`. Jobs are exclusive: while one is running, any other job
start returns `409 conflict` with `details.active`.

```jsonc
// GET /agent/v1/system/jobs        -> {"items":[Job]}   newest first, output omitted
// GET /agent/v1/system/jobs/{id}   -> Job               running unit jobs get a fresh journal tail
//     (alias: GET /agent/v1/system/update/jobs/{id})
{
  "id": "0001020304050607",
  "kind": "update.stage | update.activate | update.rollback | packages.upgrade",
  "state": "running | succeeded | failed | canceled",
  "progress": "copying 3/17: bin/csd-app",
  "result": { /* kind-specific, see below */ },
  "error": { "code": "conflict", "message": "..." },
  "unit": "csd-update-0a0b0c0d.service",
  "params": { "version": "1.5.0" },
  "output": "last ≤ 64 KiB of the unit's journal",
  "created_at": "RFC3339", "finished_at": "RFC3339",
  "deadline": "RFC3339", "kill_on_deadline": true
}
```

Bounds: 64 jobs are retained, finished jobs for 1 h, with 64 KiB of output per job (8 KiB persisted).
The job journal `/var/lib/csd/system/jobs.json` (0600) survives agent restarts. On start, the first
running **unit** job is polled again (the installer restarts csd-agent in the middle of an upgrade).
Running in-process jobs (stage) are marked `failed` with `unavailable: interrupted by agent restart`.
Deadlines: installer jobs get 2 × health timeout + 30 min and are never killed (the installer has its
own health gate and auto-rollback). Apt jobs get 1 h and are then stopped.

## Core updates

The agent installs only what it verified itself. A compromised `csd` user (the app identity) cannot
make it install anything that is not signed by a key in `/etc/csd/trusted-keys`, nor an older
signed release.

```jsonc
// POST /agent/v1/system/update/stage   (system.update) -> 202 job (kind update.stage)
{"bundle_path": "/var/lib/csd/updates/uploads/01JD….csdb",   // the uploaded signed bundle
 "target_id": "payload/core/csd-1.5.0-linux-arm64.tar.gz",     // optional: manifest member path
 "version": "1.5.0", "bundle_id": "01JDBUNDLE…"}               // optional: must match the manifest
// result (also staged/<ver>/STAGED.json):
{"version":"1.5.0","path":"/var/lib/csd/system/staged/1.5.0","files":{"bin/csd-agent":"<sha256>"},"bytes":31457280,
 "staged_at":"RFC3339","source":"<bundle_path>","bundle_id":"…","key_id":"8A1B2C3D4E5F6071","channel":"stable",
 "release_seq":42,"target":"payload/core/…","target_sha256":"…"}
```

1. **Path.** `bundle_path` must be a plain file name directly inside `Config.UploadDir` (default
   `/var/lib/csd/updates/uploads`, written by the app). Every directory component is `lstat`ed (no
   symlinks); the file is opened with `O_NOFOLLOW|O_NONBLOCK` and must be a regular file of at most 2 GiB.
2. **Copy first, verify the copy.** The bundle is copied into `<state>/system/bundles/.in-<rand>.csdb`
   (root 0600) while `bundle.Verify` reads the same stream: signature against `Config.TrustDir`
   (`/etc/csd/trusted-keys`, re-read per request; no keys = `403`), manifest rules, every payload
   SHA-256 and size. Only the copy is used afterwards (no TOCTOU on the csd-writable upload).
   Signature problems are `403`, malformed bundles `400`, too little free space `resource_limit`.
3. **Target.** `target_id` selects a `core` target by member path; without it the only core target for
   the host arch (`Config.Arch`, default `bundle.HostArch()`) is used. Nothing else the caller sends
   is trusted; `version`/`bundle_id` must match the verified manifest. The version must be a valid
   release name (installer `sanitize_version`).
4. **Release policy** (`409 conflict`):
   - `release_seq` must be ≥ the anti-rollback floor (the `release_seq` of the last activated bundle,
     `update-state.json`, never lowered; a bundle without `release_seq` is refused once the floor is > 0);
   - `min_from_version` must be ≤ the running `current` (a non-semver `current` such as `dev-*` fails it);
   - the core version must not be older than `current` (when both are semantic versions).
   `system/update/rollback` is the only way back to an older release.
5. **Extract.** The verified core member is copied to a root-only temp file (digest checked at EOF),
   then untarred (gzip): only regular files and directories, names `[A-Za-z0-9@._+-]` per component, no
   `..` or absolute paths, no duplicates, ≤ 512 entries, ≤ 1 GiB, depth ≤ 8, modes fixed (0755 for
   `bin/` and executables, 0644 otherwise). A single top-level directory is stripped. The tree must have
   the installer layout (`bin/{csd-agent,csd-broker,csd-app,csd-recovery,csdctl}`,
   `deploy/systemd/{csd.target,csd-agent.service,csd-broker.service,csd-app.service,csd-recovery.service,csd-escalate@.service}`,
   `scripts/csd-escalate.sh`; optional `installer/install.sh`, `VERSION` = version, `ARCH`).
6. **Stage.** The tree goes to `<state>/system/staged/.tmp-*` and is renamed to `staged/<ver>` with
   `STAGED.json`; one staged release is kept. The verified header (manifest + signature) is kept in
   `<state>/system/releases/<ver>.json` for `system/update/trust`. Everything lives below
   `<state>/system` (root 0700), never below the csd-owned `updates/`. Leftovers are removed at start.
- Staging does not write `/usr/lib/csd/<version>/` (`ProtectSystem=strict`); `csd-install --upgrade
  --from` does the atomic copy.

```jsonc
// POST /agent/v1/system/update/trust (system.update)
{"version": "1.5.0",                       // optional, default last_known_good; must be the committed version
 "add_keys": ["RWQ…"], "revoke_keys": ["8A1B2C3D4E5F6071"]}   // optional subset; empty = whole rotation
// -> 200 {"version":"1.5.0","added":["…"],"revoked":["…"],"trusted":["…"]}
```

Applies the key rotation announced by the committed bundle: the stored header is re-verified against
the current trust store, `TrustStore.Rotation` is re-derived, and only entries announced by that
manifest are accepted (`400` otherwise); applied entries are skipped (idempotent). Writes
`<id>.pub` (0644) and appends to `revoked` in `Config.TrustDir` (0755). `409` before the commit or when
the signing key is no longer trusted, `404` when the version was not staged by this agent.

```jsonc
// POST /agent/v1/system/images/load (system.update) -> 202 job (kind images.load) | 501
{"bundle_path": "/var/lib/csd/updates/uploads/….csdb", "target_id": "payload/images/csd-app-1.5.0.oci.tar"}
// result: {"component":"csd-app","version":"1.5.0","runtime":"podman","digest":"sha256:…","output":"Loaded image: …"}
```

Container profile: the bundle is imported and verified as for stage (release_seq floor and arch
checked), the `images` target is extracted to a root-only file and loaded with `docker load -i` (or
`podman load -i`; first found on `PATH`, 30 min timeout). Without a runtime: **501** with code
`unavailable`. An image path supplied by the app is never loaded (the app cannot prove it).


```jsonc
// POST /agent/v1/system/update/activate (system.update) -> 202 job (kind update.activate)
{"version": "1.5.0", "health_timeout": "180s", "force": false}
```

Requires `staged/<version>/STAGED.json` (otherwise `not_found`) and that its `release_seq` is still ≥ the anti-rollback floor (`409`). A successful activation raises the floor to that `release_seq`. `health_timeout` must be between
30 s and 30 min (default 180 s) and is passed in whole seconds. It runs:

```
systemd-run --unit=csd-update-<id>.service --description=csd upgrade to 1.5.0 --property=RemainAfterExit=yes \
  --no-ask-password --quiet -- /usr/local/sbin/csd-install --upgrade --from /var/lib/csd/system/staged/1.5.0 \
  --version-label 1.5.0 --health-timeout 180
```

The installer handles the rest: the pre-upgrade backup (`/var/lib/csd/backups/pre-upgrade-*.tar.gz`),
the maintenance flag, the `current`/`previous` switch, the restart, the health wait and the automatic
rollback. The job result is `{"current","previous"}`. The job succeeds only if `current` is the
requested version afterwards (the installer may append `+<hash>`). On success the staged copy is
deleted. A live installer maintenance flag (someone running `csd-install` over SSH) gives
`409 conflict` unless `force` is set.

```jsonc
// POST /agent/v1/system/update/rollback (system.rollback) -> 202 job (kind update.rollback)
{"to": "1.4.0", "force": false}     // "to" optional; must equal the current previous version
```

Runs `csd-install --rollback` in `csd-rollback-<id>.service`. Returns `409` when there is no previous
version or the maintenance flag is live.

Activate also accepts the following fields, for the app's update service
(`internal/app/update/AGENT_API.md`):

- `commit_timeout` (0–1 h). After the installer succeeds, the agent waits for
  `POST system/update/commit {"version"}` until the deadline. Without it, the agent runs the rollback
  itself. If that rollback gets `409`, for example because the installer is still running, it retries
  every 30 s, up to 10 times. The window is persisted in `/var/lib/csd/system/update-state.json` and
  re-armed after an agent restart. It is opt-in: without `commit_timeout`, nothing auto-rolls back
  beyond the installer's own health gate.
- `breaking_schema` and `backup_ref` are recorded in the job params. The installer's `--rollback`
  already restores the pre-upgrade backup recorded in `backups/last-upgrade` when it rolls back to the
  version it came from.

```jsonc
// POST /agent/v1/system/update/commit (system.update) {"version":"1.5.0"} -> {"committed":"1.5.0"}
//   200 when it was pending or already current (idempotent; records last_known_good); 409 otherwise
// GET  /agent/v1/system/update/state (system.read)
{"current":"1.5.0","previous":"1.4.0","pending":"","state":"idle|staged|activating|rolling_back|awaiting_commit",
 "staged":[],"last_known_good":"1.5.0","commit_deadline":"RFC3339","last_error":"","job":"<running update job>"}
```

An explicit `rollback` (body `{"to","reason","force"}`) clears a pending commit.

```jsonc
// GET /agent/v1/system/versions        (alias: GET /agent/v1/system/update/versions) (system.read)
{"current":"1.5.0","previous":"1.4.0","installed":["1.4.0","1.5.0"],"staged":["1.6.0"],"recovery":"1.5.0"}
```

`installed` lists the directories under `/usr/lib/csd`, excluding `current`, `previous`, `recovery`,
dot-entries and `*.tmp.*`. `recovery` is the known-good csd-recovery copy
(`/usr/lib/csd/recovery/VERSION`).

## OS packages

```jsonc
// GET /agent/v1/system/packages/upgradable[?refresh=1]  (system.read; refresh also needs system.packages)
{"items":[{"name":"openssl","suite":"stable-security","candidate":"3.0.15-1~deb12u1",
           "current":"3.0.14-1~deb12u2","arch":"arm64","security":true}],
 "refreshed": true, "truncated": false}
```

Alias: `GET /agent/v1/system/packages/updates` returns only the bare `items` array (no refresh), in
the shape of docs/09 §11.

`refresh=1` first runs `apt-get -q update` (timeout 5 min). It returns 409 if a dpkg/apt lock is held
or a package job is running. The list comes from `apt list --upgradable` (at most 2000 items).

```jsonc
// POST /agent/v1/system/packages/upgrade (system.packages) -> 202 job (kind packages.upgrade)
{"packages": ["openssl", "libssl3"], "confirm": true, "force": false}   // packages empty = all
// result: {"reboot_required": true, "reboot_packages": ["linux-image-arm64"]}
```

- `confirm` must be `true`. Package names must match `^[a-z0-9][a-z0-9+.-]*(:arch)?$`, with at most
  200 names.
- Refused with `409` when the installer maintenance flag is live (unless `force`), or when a lock is
  held on `/var/lib/dpkg/lock-frontend`, `/var/lib/dpkg/lock`, `/var/lib/apt/lists/lock` or
  `/var/cache/apt/archives/lock`. The lock check is an fcntl `F_GETLK` probe on Linux. A
  `Could not get lock` failure from apt itself also maps to `conflict`.
- The command is `apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold`
  followed by `--only-upgrade install <pkgs>` or by `upgrade` (no removals, no new packages). It runs
  in `csd-os-update.service` with `DEBIAN_FRONTEND=noninteractive`, `APT_LISTCHANGES_FRONTEND=none`,
  `NEEDRESTART_SUSPEND=1` and `LC_ALL=C.UTF-8`. The output streams to the journal and the job shows
  its tail.
- **Holds:** none. csd itself is not a Debian package, and the installer masks the distro
  `dnsmasq`/`hostapd` units, so a postinst cannot start them against csd's instances. Running
  instances keep the old binary until the agent restarts them. Use `packages` to limit an upgrade.

## Power

Power actions use two steps with a confirm token. The token is single use, bound to the action, and
valid for 60 s.

```jsonc
// POST /agent/v1/system/reboot | /shutdown  (system.power)
{"reason": "kernel update", "delay": "5s"}
// -> 200 {"state":"confirm_required","action":"reboot","confirm_token":"<32 hex>","expires_at":"...","reason":"..."}
{"reason": "kernel update", "delay": "5s", "confirm_token": "<token>", "force": false}
// -> 202 {"state":"scheduled","action":"reboot","at":"...","reason":"..."}
// GET    /agent/v1/system/power (system.read)  -> {"pending": {action,reason,at,error?} | null, "maintenance": bool, "busy": [..]}
// DELETE /agent/v1/system/power (system.power) -> {"canceled": bool}
```

- `reason`: 1–200 characters, no control characters. `delay`: 1 s – 1 h, default 5 s.
- Without `force` the request returns `409 conflict` (`details.active`) while the installer
  maintenance flag is live or a job is running (docs/09 §11.1). It always returns `409` while
  another power action is scheduled.
- When the timer fires, the agent:
  1. appends one line to `/var/lib/csd/watchdog/history.jsonl`, with O_APPEND and in the exact format
     of `scripts/csd-escalate.sh` (the script trims the file);
  2. writes `/var/lib/csd/run/last-reboot.json`;
  3. runs `systemctl reboot` or `systemctl poweroff`.

  The history line looks like this:

  ```
  {"ts":"2026-01-02T03:04:15Z","boot_id":"…","uptime_s":1234,"unit":"-","level":0,"action":"manual_reboot","result":"issued","detail":"kernel update"}
  ```

  A cancel appends `"result":"canceled"`. Manual reboots do not use the escalation reboot budget.
- A scheduled action lives in memory only. If the agent restarts before it fires, it is dropped.

**Maintenance flag:** `/var/lib/csd/watchdog/maintenance` contains `<pid> <boot_id>`. It counts as
active only while `/proc/<pid>` exists and `boot_id` equals the current one (same rule as
`csd-escalate.sh`).

## Time

```jsonc
// GET /agent/v1/system/time (system.read)   (timedatectl show)
{"now":"RFC3339 UTC","timezone":"Europe/Stockholm","local_rtc":false,"can_ntp":true,
 "ntp_enabled":true,"ntp_synchronized":true,"time_usec":"Sat 2026-11-28 10:00:00 CET","rtc_time_usec":""}
// GET /agent/v1/system/timezone[?list=0] (system.read) -> {"timezone":"UTC","timezones":["Africa/Abidjan",...]}
// PUT /agent/v1/system/timezone (system.write) {"timezone":"Europe/Stockholm"} -> {"timezone":"Europe/Stockholm"}
```

The timezone must appear in `timedatectl list-timezones` (at most 1000 names). Data is always stored
in UTC (§53). chrony and NTP serving stay in `/agent/v1/services/ntp` (netsvc/ntp).

## Units

```jsonc
// GET /agent/v1/system/services (system.read) -> {"items":[UnitStatus]}
{"name":"csd-broker.service","load_state":"loaded","active_state":"active","sub_state":"running",
 "unit_file_state":"enabled","result":"success","restarts":0,"main_pid":812,"since":"...","restartable":true,
 "note":"..."}
// POST /agent/v1/system/services/{name}/restart (system.write) -> {"restarted":"csd-broker.service"}
```

- Units reported:
  - always: `csd.target`, `csd-agent`, `csd-broker`, `csd-app`, `csd-recovery`, `chrony`, `dnsmasq`,
    `hostapd`;
  - also any unit matching `csd*`, `dnsmasq*`, `hostapd*` or `chrony*` from `systemctl list-units --all`
    (e.g. `csd-update-*`), up to 64.
- `dnsmasq`/`hostapd` show `masked` with a note. The csd instances are child processes of csd-agent,
  and their status is in `/agent/v1/services`.
- Restart allowlist: `csd-broker`, `csd-app`, `csd-recovery`, and `csd-agent` (the last runs
  `systemctl --no-block restart`, so the response is sent first). Names without a suffix get
  `.service`.

## Storage

Mount points are always `/var/lib/csd/mnt/<id>` (`id`: `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`). Nothing is
ever formatted.

```jsonc
// GET /agent/v1/storage/devices (storage.read) -> {"items":[BlockDevice]}  (lsblk -J -b, flattened)
{"name":"sda1","path":"/dev/sda1","type":"part","parent":"sda","size":256059465728,"fs_type":"ext4",
 "label":"CSD-DATA","uuid":"8c1e0000-0000-4000-8000-000000000001","partuuid":"0a0b0c0d-01","mount_points":[],
 "removable":false,"read_only":false,"rotational":false,"hotplug":true,"discard":false,"transport":"usb",
 "model":"Example SSD","serial":"FT000001","eligible":true,"reason":"",
 "hints":["TRIM not supported through this USB bridge"]}
```

A device is **eligible** when all of the following hold:

- it is a partition, or an unpartitioned disk carrying a filesystem;
- it is external (`tran=usb`, `rm` or `hotplug`; the SD card and the root disk never qualify);
- its filesystem is one of ext4/ext3/ext2/xfs/btrfs/f2fs/vfat/exfat;
- it has a UUID, PARTUUID or LABEL;
- it is not mounted outside `/var/lib/csd/mnt`.

The parser accepts both old and new lsblk JSON: booleans as `true` or `"1"`, sizes as numbers or
strings, and `mountpoints` or `mountpoint`. At most 128 devices are returned.

```jsonc
// PUT /agent/v1/storage/mounts/{id} (storage.write)
{"kind":"smb|nfs|usb|ssd",
 "source":"//198.51.100.30/csd | 198.51.100.30:/export/csd | UUID=… | LABEL=… | PARTUUID=… | /dev/…",
 "options":["vers=3.1.1"],            // allowlist below; same []string shape as storage.Target.Options
 "credentials":{"username":"csd","password":"…","domain":""},   // smb only, write-only, never stored
 "read_only":false, "persist":true,
 "mount_point":"/var/lib/csd/mnt/{id}", // optional; any other value is invalid_argument
 "timeout":"30s"}                      // 1s – 2m
// -> {"applied": MountSpec, "changed": bool, "status": MountStatus, "warnings": [..]}
// GET    /agent/v1/storage/mounts            -> {"items":[MountStatus]}
// GET    /agent/v1/storage/mounts/{id}       -> MountStatus   (404 when unknown and not mounted)
// DELETE /agent/v1/storage/mounts/{id}[?force=1] -> 204       (busy -> 409 unless force = lazy umount)
// POST   /agent/v1/storage/mounts/{id}/trim  -> {"trimmed_bytes":N,"output":"..."}   usb/ssd only
// MountStatus:
{"id":"nas","kind":"smb","source":"//198.51.100.30/csd","mount_point":"/var/lib/csd/mnt/nas",
 "state":"mounted|unmounted|error|needs_credentials","fs_type":"cifs","mount_options":"rw,nosuid,…",
 "total_bytes":N,"free_bytes":N,"used_bytes":N,"used_percent":42.1,"marker":"ok|missing|mismatch",
 "persist":true,"last_error":"","hints":["low free space"]}
```

**Options**

- Always set: `nodev,nosuid,noexec`, plus `ro` when `read_only` (or when `ro` is given, or the device
  is read-only).
- Allowed:
  - common: `noatime`, `relatime`, `nodev`, `nosuid`, `noexec`, `ro`;
  - smb: `vers=3|3.0|3.02|3.1.1`, `sec=ntlmssp|ntlmsspi|krb5|krb5i`, `seal`, `noserverino`, `nobrl`,
    `cache=strict|none|loose`, `actimeo=0-3600`, `echo_interval=1-600`;
  - nfs: `vers=3|4|4.0|4.1|4.2`, `sec=sys|krb5|krb5i|krb5p`, `timeo=1-600`, `retrans=0-10`, `nolock`,
    `proto=tcp`, `port=1-65535`;
  - usb/ssd: `errors=remount-ro`.
- Anything else is `invalid_argument`. That includes `user=`, `password=`, `credentials=`, `uid=`,
  `exec`, `suid`, `dev` and `rw`.
- Defaults:
  - smb: `vers=3.0`, `uid`/`gid` of `Config.OwnerUID`/`OwnerGID` with `forceuid,forcegid`,
    `file_mode=0640,dir_mode=0750`, and `guest` when no credentials are given;
  - nfs (`-t nfs4`, or `nfs` for `vers=3`): `soft,timeo=50,retrans=2`;
  - usb/ssd: `noatime` (unless `relatime`), plus `commit=60` on ext3/ext4. vfat/exfat get
    `uid,gid,fmask=0137,dmask=0027`.

**Mount**

```
systemd-mount --no-ask-password --fsck=no --collect --description=csd storage <id> -t <fstype> \
  -o <options> --property=TimeoutSec=<timeout> <what> /var/lib/csd/mnt/<id>
```

- For usb/ssd, `<what>` is `/dev/disk/by-uuid/<uuid>`, or by-partuuid or by-label. The source is
  resolved and checked against `lsblk`. An ineligible device is `invalid_argument`, a device mounted
  elsewhere is `conflict`, and an unknown one is `not_found`.
- SMB credentials go to `<CredDir>/<id>.cred`, mode 0600, as `username=/password=/domain=` lines. The
  mount gets `credentials=<file>`, and the file is removed after the attempt whether it succeeds or
  fails. The password is masked in errors.
- `CredDir` defaults to `/run/csd/agent/mnt` (**deviation from the brief**). `/run/csd/mnt` is
  read-only inside the agent sandbox. Only `RuntimeDirectory=csd/agent` is writable.
- After a read-write mount of a POSIX filesystem: `chown <Config.Owner> <mp>` and `chmod 0750 <mp>`.
  The marker `.csd-target` (the target id) is written if it is missing. A different id is reported as
  `"marker":"mismatch"` and as a warning.
- Idempotent: a PUT with the same kind, source, options and read_only on a mounted target returns
  `changed:false`. Different settings on a mounted target give `409` (unmount first).
- Specs (without credentials) live in `/var/lib/csd/system/mounts.json` (netsvc/persist store, kind
  `mount`). At agent start, in the background (`Start` returns at once, so a dead NAS cannot delay
  the agent past its systemd start timeout):
  - persistent specs are marked `restoring` and then mounted again (on failure they go to `error`
    with `last_error`);
  - SMB specs that need credentials go to `needs_credentials` until the app PUTs them again;
  - temporary specs are unmounted and dropped.

**App side:** `internal/agent/system/mountclient.Client` implements `internal/app/storage.Mounter`
over these endpoints. It requires `MountPoint == /var/lib/csd/mnt/<Target.ID>` and resolves
`CredentialRef` through an injected `CredentialFunc`.

## Wiring (cmd/csd-agent)

```go
sysSvc, err := system.New(system.Config{
    Owner: "csd:csd", OwnerUID: csdUID, OwnerGID: csdGID, // resolved from /etc/passwd
    Log: log,
}, system.Deps{}) // nil deps = real implementations
rep, err := sysSvc.Start(ctx)          // before the HTTP listener: resumes update jobs, re-arms the
                                        // commit timer; mounts are restored in the background
sysSvc.Register(mux, system.IdentityAuthorizer(server.PeerIdentity))
defer sysSvc.Close()                    // stops pollers; transient units keep running
```
