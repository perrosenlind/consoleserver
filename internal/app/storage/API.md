# Storage REST API (`internal/app/storage`)

Mounted by `(*storage.Manager).Register(mux)`. JSON everywhere; errors use the
uniform envelope `{"error": contracts.Error}` (`invalid_argument`→400,
`not_found`→404, `conflict`→409, `internal`→500). Lists are `contracts.Page`.

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/api/v1/storage/targets` | — | `Page<Target>` |
| POST | `/api/v1/storage/targets` | `Target` | 201 `Target` (409 id/mount point taken, 429 beyond 64 targets) |
| PUT | `/api/v1/storage/targets/{id}` | `Target` (id optional, must match) | `Target`; routed categories must stay allowed |
| DELETE | `/api/v1/storage/targets/{id}?migrate_to=<id>\|orphan=1` | — | 204; 409 `target_in_use` (details `routes`, `has_data`) without a choice |
| GET | `/api/v1/storage/routes` | — | `Page<Route>` |
| PUT | `/api/v1/storage/routes` | `{"items":[Route]}` | `Page<Route>`; replaces all routes |
| GET | `/api/v1/storage/health` | — | `Page<TargetHealth>` (read-only: mount check + statfs) |
| GET | `/api/v1/storage/retention` | — | `Page<Policy>` (effective; forced protection applied) |
| PUT | `/api/v1/storage/retention` | `{"items":[Policy]}` | `Page<Policy>`; only listed categories change |
| POST | `/api/v1/storage/retention/run?dry_run=1` | — | `Report` |

Changes are persisted through `Config.Persist` (`*dbstore.StorageStore`) before
they take effect; a save failure leaves the running config unchanged (500).
`pcap` may only be routed to `local`, `usb` or `ssd` targets. `migrate_to`
re-routes the removed target's categories (data is not copied); `orphan=1`
leaves data on the medium and falls back to the first local target (or leaves
the categories unrouted when there is none). The last local target cannot be
removed. Every handler runs `Config.Authz` (`storage_targets.*`,
`storage_routes.*`, `storage_health.read`, `storage_retention.*`).

`retention/run` defaults to a **dry run**; deletion requires `dry_run=0` (or
`false`). A second run while one is in progress returns 409 `conflict`.

## Types

```jsonc
// Target
{"id":"usb","name":"USB stick","kind":"usb","mount_point":"/mnt/usb",
 "source":"LABEL=CSDDATA","options":["noatime"],"read_only":false}
// smb: "source":"//192.0.2.20/share","credential_ref":"<vault id>"
// nfs: "source":"192.0.2.21:/export/csd"
// kinds: local | usb | ssd | smb | nfs. Credentials never appear in options.

// Route
{"category":"pcap","target_id":"usb","subdir":"captures"}   // subdir defaults to the category name

// TargetHealth
{"target_id":"usb","kind":"usb","mount_point":"/mnt/usb","mounted":true,
 "usage":{"total":0,"free":0,"avail":0},"used_percent":42.1,
 "status":"ok|degraded|failing","message":"...","checked_at":"RFC3339"}

// Policy (zero = rule disabled)
{"category":"logs","max_age":"2160h0m0s","quota_bytes":0,"rotate_size":67108864,
 "purge_above_disk_percent":90,"protected":false}

// Report
{"generated_at":"...","dry_run":true,
 "actions":[{"path":"...","category":"logs","target_id":"usb","size":123,
             "mtime":"...","reason":"max_age|quota|disk_pressure","done":false,"error":""}],
 "freed_bytes":123,"skipped_protected":4,"skipped_protected_bytes":999,
 "skipped_in_use":1,"truncated":["<dir>"],"errors":["..."]}
```

Categories: `logs, pcap, firmware, backups, histories, exports, uploads, configs`.
`firmware` and `uploads` are always protected; `configs` and `backups` are
protected by default. Protected categories are never purged.

## Retention algorithm (deterministic)

Per scope (category directory), files are ordered by `(mtime, path)`; files
reported in use by the `InUse` hook are skipped.

1. `max_age`: delete files with `mtime < now - max_age`.
2. `quota_bytes`: delete oldest remaining until the category total fits.
3. `purge_above_disk_percent`: per target, merge remaining candidates of all
   categories oldest first; delete a candidate while the projected usage
   (statfs used minus already-planned deletions) exceeds that candidate's
   category threshold.

## Events (`contracts.Event`, category `storage`)

`retention.purged` (per file, capped at 64 per run), `retention.summary`,
`storage.low_space` (warning when degraded, critical when failing),
`storage.unhealthy` (not mounted / statfs failure), `storage.recovered`.
Health events fire only on transitions.
