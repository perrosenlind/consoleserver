# Update REST API (`/api/v1/system/updates`)

Requirements §77/§78, `docs/13-update-recovery.md`. JSON everywhere, errors use the uniform envelope
`{"error":{"code","message"}}` (`invalid_argument` 400, `not_found` 404, `conflict` 409,
`resource_limit` 413, `unavailable` 503). State-changing requests need `X-CSD-Client` (ADR-026), which
the app's middleware enforces.

Only one job (apply, rollback, os-upgrade, download) runs at a time; a second one gets `409 conflict`.
Destructive operations require `"confirm": true`.

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `` or `/status` | | `Status`: running `version`, `arch`, `busy`, current/last `job`, agent `install` state, `channel_configured`, `os_packages` |
| POST | `/inspect` | bundle (raw `application/octet-stream` or multipart `file`) | 200 `Upload` (verified, **not kept**) |
| POST | `/uploads` | bundle (raw or multipart `file`) | 201 `Upload` (verified and kept; max 2 kept, 2 GiB each) |
| GET | `/uploads` | | `{"items":[Upload]}` newest first |
| GET | `/uploads/{id}` | | `Upload` with the current `plan` |
| DELETE | `/uploads/{id}` | | 204 (409 while a job uses it) |
| POST | `/uploads/{id}/apply` | `{"confirm":true}` | 202 `Job` |
| GET | `/jobs/{id}` | | `Job` |
| GET | `/history` | | `{"items":[Job]}` newest first (last 50) |
| POST | `/rollback` | `{"confirm":true,"to":"","reason":""}` | 202 `Job` (`to` empty = previous) |
| GET | `/os-packages[?refresh=1]` | | `{"items":[{"name","current","candidate","security","suite","arch"}]}` from the host's apt lists; `refresh=1` runs `apt-get update` first (network or local mirror; `409` while a dpkg/apt lock is held) |
| POST | `/os-packages/upgrade` | `{"confirm":true,"packages":["openssl"]}` (empty = all, ≤ 200) | 202 `Job`; the agent job's `409` (dpkg/apt lock, installer maintenance flag) fails the job with `conflict`. `os_result`: `{upgraded, reboot_required, reboot_packages, log}` |
| POST | `/channel/check` | | `ChannelInfo` (only if an online channel is configured, else 503) |
| POST | `/channel/download` | | 202 `Job`; result is a normal verified upload (`job.upload_id`) |

Nothing is contacted online unless `channel/check` or `channel/download` is called explicitly and a
channel URL is configured (offline-first).

## Objects

`Upload`:

```json
{"id":"01JD…","size":31461376,"source":"upload","uploaded_at":"…","key_id":"8A1B2C3D4E5F6071",
 "manifest":{"format_version":1,"product":"csd","version":"1.5.0","created_at":"…","min_from_version":"1.3.0",
             "targets":[{"kind":"core","arch":"linux/arm64","path":"payload/core/…","sha256":"…","size":31457280}],
             "release_notes":"…"},
 "plan":[{"kind":"core","version":"1.5.0","arch":"linux/arm64","status":"pending"}]}
```

`plan[].status` is `pending` (will be installed) or `skipped` with a `note` (other arch, already
installed, not supported by this deployment).

`Job`:

```json
{"id":"01JD…","kind":"apply","state":"health_gate","step":"health_gate","progress":85,
 "message":"waiting for health: broker failing","upload_id":"…","from_version":"1.4.2","to_version":"1.5.0",
 "backup_ref":"/var/lib/csd/updates/backups/pre-update-1.5.0-20261128T101500Z.zip",
 "targets":[{"kind":"core","version":"1.5.0","status":"activated"}],
 "started_at":"…","updated_at":"…","gate_deadline":"…"}
```

States: `running` → (`health_gate` → `succeeded` | `rolling_back` → `rolled_back`) | `failed`.
`kind`: `apply`, `rollback`, `os-upgrade`, `download`. Steps of an apply: `verify`, `backup`,
`vendor-profiles:<path>`, `plugins:<path>`, `images:<path>`, `stage`, `activate`, `health_gate`,
`commit`.

## Apply sequence

1. Re-verify the stored bundle (signature, manifest, every SHA-256), compute key rotation.
2. Mandatory pre-update backup (`BackupCreator`; csd-app: configuration ZIP without secrets in
   `/var/lib/csd/updates/backups`); failure aborts at step `backup` with nothing changed.
3. Data targets: vendor profiles (extract → switch `current` → reload, revert on reload error),
   plugins (plugin manager), images (agent `images/load` from the uploaded bundle; on a host without a
   container runtime the verified archive is staged in `updates/images/` for a manual load).
4. Core: agent `stage`, persist the gate, agent `activate` (the stack restarts), then the new process
   resumes the gate in `Start`: stack health must be OK continuously for `health_gate.stable_for`
   (default 30 s) before `health_gate.timeout` (default 180 s) → agent `commit`; otherwise agent
   `rollback`, and the restarted old version records `rolled_back`.
5. Key rotation announced by the bundle is handed to the agent after commit.

Events (category `update`): `update.staged`, `update.verify_failed`, `update.backup_failed`,
`update.activated`, `update.committed`, `update.rolled_back`, `update.failed`, `update.available`,
`update.os_upgraded`.

## Example

```sh
curl -k -H 'X-CSD-Client: rest' -H 'Content-Type: application/octet-stream' \
     --data-binary @csd-bundle-1.5.0.csdb https://192.0.2.10/api/v1/system/updates/uploads
curl -k -H 'X-CSD-Client: rest' -d '{"confirm":true}' https://192.0.2.10/api/v1/system/updates/uploads/01JD…/apply
```

Bundles are built with `csdctl bundle sign` (see `internal/bundle`).
