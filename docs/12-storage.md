# 12 — Storage, Retention, Log Format, Backup and Diagnostics

Status: implemented as libraries and the broker's log writer; several services are **not yet mounted** in
`csd-app` (see §10 Known gaps). Covers §16–§19, §41, §55, §57, §67–§72.

Sources of truth for this document: `internal/broker/logwriter` (log format), `internal/app/storage` and its
[`API.md`](../internal/app/storage/API.md), `internal/app/replay/API.md`, `internal/app/logsearch/API.md`,
`internal/app/files/API.md`, `internal/app/backup`, `internal/app/diag`, `internal/agent/system` (mounts).

Binding references:
- ADR-002 and ADR-004 in [`01-architecture.md`](01-architecture.md), and `contracts.Frame`;
- paths in [`02-interfaces.md`](02-interfaces.md) §1;
- [ADR-010](decisions/ADR-010-vault-key-protection.md) (vault);
- [ADR-014](decisions/ADR-014-console-pretrigger-source.md) (shadow logs, not built);
- [ADR-015](decisions/ADR-015-log-path-non-serial-sessions.md) (log owner keys).

The agent mount API is in [`09-host-agent-api.md`](09-host-agent-api.md) §8.

## 1. Storage targets (§67)

| Kind | Example source | Mounted by | Notes |
|---|---|---|---|
| `local` | the root filesystem (SD card) | — (always present) | The default target. Holds the DB, PKI, vault and run state. |
| `usb` | USB flash stick: `UUID=…`, `PARTUUID=…`, `LABEL=…` or `/dev/…` | agent | Removable. |
| `ssd` | USB-SATA SSD, same source forms | agent | Recommended for logs and pcap on a Pi 3. |
| `smb` | `//198.51.100.30/csd` | agent (`cifs`, default `vers=3.0`) | Credential is a vault reference (`credential_ref`), resolved by the app and passed write-only to the agent. |
| `nfs` | `198.51.100.30:/export/csd` | agent (`nfs4`, or `nfs` for `vers=3`) | Default `soft,timeo=50,retrans=2`, so a dead server never hangs writers indefinitely. |

The app's storage model (`internal/app/storage`) holds targets in configuration, not in DB tables. A `Target` is
`{id, name, kind, mount_point, source, options[], read_only, credential_ref?}`. Credentials never appear in
`options` (`user=`, `password=`, `credentials=` are refused). The app delegates mounting to a `Mounter`; the
implementation is `internal/agent/system/mountclient`, which requires `mount_point == /var/lib/csd/mnt/<target-id>`
and calls the agent's `storage/mounts` endpoints (doc 09 §8). Mount options the agent applies: `nodev,nosuid,noexec`
always, `noatime` (and `commit=60` on ext3/ext4) for usb/ssd, from an allowlist per kind.

Each mounted target gets a marker file `.csd-target` containing the target id, written by the agent after a
read-write mount of a POSIX filesystem. The agent reports a different content as `marker:"mismatch"` plus a warning.
**Writers do not check the marker yet** (§10).

Health (`GET /api/v1/storage/health`, `Manager.Health`) is read-only: a mount check plus `statfs`, never a probe
file. Status `ok | degraded | failing` by used percent (default thresholds in `manager.go`), with events
`storage.low_space`, `storage.unhealthy` and `storage.recovered` on transitions only.

### 1.1 Data categories and routing

The implemented categories are `logs`, `pcap`, `firmware`, `backups`, `histories`, `exports`, `uploads` and
`configs`. Each category is routed to one target plus a sub-directory: `Route{category, target_id, subdir}`
(`subdir` defaults to the category name). `Manager.Resolve(category)` returns `<target mount point>/<subdir>` or
`not_found` when no route exists. Routes live in the app's configuration (`GET /api/v1/storage/routes`); there is no
`storage_routing` table.

| Category | Content | Default policy (`DefaultPolicies`) |
|---|---|---|
| `logs` | Session `.csl`/`.idx` | max age 90 d, rotate 64 MiB, purge above 90 % disk |
| `pcap` | Capture outputs | max age 30 d, quota 2 GiB, purge above 85 % disk |
| `histories` | Command and event histories | max age 180 d, purge above 95 % disk |
| `exports` | Log exports, conversions, diagnostics bundles | max age 30 d, quota 1 GiB, purge above 90 % disk |
| `firmware` | Firmware images | **always protected** |
| `uploads` | Other user uploads | **always protected** |
| `configs` | Saved device configurations and snapshots | protected by default |
| `backups` | Configuration backup archives | protected by default |

`db`, `pki`, `vault` and `run` are **not categories** and are not routable at all: they always stay on the local
filesystem. Reasons the DB must stay local:
- SQLite's WAL and its locking (shared-memory `-shm` file, POSIX advisory locks) are not reliable on SMB/CIFS or NFS;
- the broker and the app open the same DB file;
- an NFS hiccup must not stall session state.

PostgreSQL (§69) is the supported way to put the DB elsewhere.

pcap rings are written by the agent to `/var/lib/csd/pcap-ring/<id>/` (always local, doc 09 §7.1), and one-shot
captures go to `/var/lib/csd/files/pcap/`. Neither is routed through the storage categories yet.

**Missing target behaviour.** The designed `buffer` (spool) and `refuse` fallbacks are not implemented. The broker
writes session logs under the fixed directory `<state_dir>/logs` regardless of routing. If the log writer cannot
open a file it logs an error and drops the record, and a full writer queue drops frames and writes a `log_overflow`
event record (§4.2). Serial I/O is never blocked (§92).

### 1.2 Path layout

As implemented on the local target (`/var/lib/csd/`):

```
<state_dir>/
  logs/<log-key>/<YYYY-MM-DD>/<session-id>.csl      (+ .idx)
  files/firmware/ configs/ pcap/ exports/ scripts/ bundles/ misc/
  files/pcap/<ring-or-capture-id>[-<ts>].pcap        (written by the agent)
  pcap-ring/<ring-id>/ring.pcap<N>                   (agent, tcpdump -C -W)
  mnt/<target-id>/                                   (agent mounts)
  backups/pre-upgrade-<ts>.tar.gz ...                (installer, root 0700; see §7.5)
  updates/ ...                                       (update service state, doc 13)
```

A non-local target holds the same relative layout below its routed sub-directories. The designed `syslog/`,
`logs/.shadow/`, `spool/` and dated `backups/<date>/` directories do not exist.

### 1.3 Target lifecycle

The agent reports mount state (`mounted | unmounted | error | needs_credentials`, doc 09 §8). The app does not yet
drive a full lifecycle (retry timers, drain on unmount, orphaning). The designed lifecycle was:

```mermaid
stateDiagram-v2
    [*] --> configured
    configured --> mounting : agent PUT storage/mounts
    mounting --> mounted : mount ok
    mounting --> error : mount failed
    mounted --> missing : device removed or server unreachable
    missing --> mounting : device back or retry
    mounted --> unmounting : user unmount or removal
    unmounting --> configured
    error --> mounting : retry with backoff
```

Implemented pieces: persistent mounts are re-mounted at agent start in the background (doc 09 §8);
`storage.MountAll` mounts every target that needs it; the agent unmount is `DELETE storage/mounts/{id}`
(`409` when busy, `?force=1` for a lazy unmount). Draining open log segments before an unmount, `?migrate_to=` and
`?orphan=1` removal are not built.

## 2. Retention and quotas (§17, §68)

Policies are per category (not per owner scope):

```jsonc
{"category":"logs","max_age":"2160h0m0s","quota_bytes":0,"rotate_size":67108864,
 "purge_above_disk_percent":90,"protected":false}     // zero = rule disabled
```

`GET|PUT /api/v1/storage/retention` reads and replaces policies (only the listed categories change; forced
protection is applied). `POST /api/v1/storage/retention/run?dry_run=1` returns a `Report`; **the default is a dry
run**, and deletion needs `dry_run=0`. A second run while one is in progress returns `409`.

Deterministic algorithm, per scope (category directory), files ordered by `(mtime, path)`:
1. `max_age`: delete files older than the limit;
2. `quota_bytes`: delete oldest remaining until the category fits;
3. `purge_above_disk_percent`: per target, merge the remaining candidates of all categories oldest first and delete
   a candidate while the projected usage exceeds that candidate's category threshold.

Rules:
- **Protected categories** (`firmware` and `uploads` always, `configs` and `backups` by default) are never purged;
  the report counts `skipped_protected` and `skipped_protected_bytes`.
- Files reported in use by the `InUse` hook are skipped (`skipped_in_use`).
- Retention is ordered by **file mtime**, not by segment end time as originally designed.
- Events (category `storage`): `retention.purged` (per file, at most 64 per run), `retention.summary`.
- There is no scheduler yet: the run is triggered through the API (or by a caller on a timer). The 10-minute job,
  the `health.disk_low` trigger, per-owner scopes, `archive_to`, bookmark-pinned segments and the global emergency
  floor of the original design are not built.

## 3. SD-card wear mitigation (§67, §88 (7))

| Measure | Detail |
|---|---|
| Log write coalescing | Flush every 1 s or 64 KiB, whichever comes first (01 §11). One `write(2)` per flush per segment. `fsync` at segment close and every `broker.log_sync_interval` (default 5 s) while unsynced data exists (§4.2). |
| Segment preallocation | None. Append-only, so there is no rewrite amplification. `.idx` entries are appended. |
| SQLite | `journal_mode=WAL` and `synchronous=NORMAL` (`internal/db`). The other designed pragmas (`wal_autocheckpoint`, `journal_size_limit`, `cache_size`) are not set. No per-frame or per-packet rows. |
| Mount options | `noatime` for usb/ssd mounts by the agent. For the local root filesystem the installer does nothing. |
| tmpfs | `/run/csd` (tmpfs) holds runtime files (rendered dnsmasq/hostapd configs, SMB credential files). Logs are never put on tmpfs (§88 (2)). |
| Health sampling | In-memory latest sample only (doc 09 §10). |
| Retention | Only lists and deletes, never rewrites files. |
| Recommendation | Route `logs` and `pcap` to `ssd` when present (a UI hint is planned). |
| Background logging | Off by default (§16), which bounds writes for idle ports. |

## 4. Session log format (`.csl` + `.idx`, ADR-004)

This section describes the bytes the broker writes today (`internal/broker/logwriter`). Earlier drafts of this
document described a richer format (file header, `seq`, CRC, size rotation); that format was **not** built.

### 4.1 File naming and rotation

`logs/<owner-key>/<YYYY-MM-DD>/<session-id>.csl` (+ `<session-id>.idx`), where:
- `<owner-key>` follows ADR-015: an adapter ULID, `ssh-<profile-id>`, `telnet-<profile-id>`, `shell-local`,
  or `adhoc-<kind>-<hash12>`;
- the date is the UTC date of the records in the file; a new file starts at UTC midnight.

A broker restart on the same UTC day reopens the day's file for the session **after repairing its tail**
(§4.2): it never appends after a torn record. (Size-based rotation `<session-id>.<n>.csl` is not
implemented in v1; readers list exactly one file per session and day.)

### 4.2 Segment layout (big endian)

Two versions exist; readers accept both, the writer creates **CSL2** files.

```
CSL2 (current)
File header:  magic [4]byte "CSL2"
Record (repeated):
  sync       u32      0xC5D1A7E2                       resynchronisation marker
  body_len   u32      length of body (24 .. 16 MiB)
  crc32c     u32      Castagnoli CRC-32 over body
  body:
    ts_ns    i64      contracts.Frame.TS (unix ns UTC)
    seq      u64      contracts.Frame.Seq (broker session seq; 0 when the frame has none)
    dir      u8       1 rx, 2 tx, 3 event   (same codes as the broker stream, 02 §4)
    src_len  u8   + source [src_len]byte   contracts.Source ("WEB","MCP",...; empty for rx)
    cid_len  u16  + client [cid_len]byte   client id (TX only)
    data_len u32  + data   [data_len]byte  raw bytes (rx; tx after redaction) or JSON SessionEvent (event)

CSL1 (legacy, written by brokers before 2026-11-28)
File header:  magic [4]byte "CSL1"
Record:       ts_ns i64 | dir u8 | src_len u8 + source | cid_len u16 + client | data_len u32 + data
```

ADR-004 states the record as `ts_ns, dir, source, len, bytes`. CSL2 is a strict superset that adds `seq`
(which `contracts.Frame` already carries) and the framing/integrity fields `sync`, `body_len`, `crc32c`.

Readers (`logwriter.Read`, `logwriter.DecodeCSL`, `cslseek`):
- **Truncated tail.** A torn write after power loss leaves a partial last record. Readers stop cleanly at the
  last complete record (no error, no gap).
- **Corruption inside a CSL2 file.** A record whose sync word, length or CRC does not check out is skipped:
  the reader scans forward byte by byte for the next sync word whose record verifies, and reports the
  skipped range as a synthetic `dir=3` record `SessionEvent{type:"gap", data:{reason:"log_corrupt", bytes:N}}`
  stamped with the next good record's time, so records after the damage are not lost and the loss is
  explicit (§88 (2), §92). CSL1 has no framing; a corrupt CSL1 record ends the file for readers.
- **Gaps** in the live stream appear as `dir=3` records with `SessionEvent{type:"gap", count}`, and writer
  overflow as `SessionEvent{type:"log_overflow", count}`.
- **Redaction** (§21, ADR-019) is applied before bytes reach the file. Unredacted TX is never on disk.

Writer (`internal/broker/logwriter`):
- **Reopen repair.** Before appending to an existing file it decodes the tail (from the last index entry
  that lies inside the file, falling back to the header) and truncates the file to the end of the last good
  record; index entries at or past that end, and a partial trailing index entry, are dropped. A file whose
  4-byte header is torn or unknown is renamed to `<file>.corrupt-<unix-ns>` and a fresh CSL2 file starts.
  An existing CSL1 file of the same day is appended to in CSL1 (one format per file); the next day's file is
  CSL2.
- **Durability.** Writes are coalesced (flush every 1 s or 64 KiB). The `.csl` is `fsync`ed every
  `broker.log_sync_interval` (default `5s`) while it holds unsynced data, and always on close (day rollover,
  logging stopped, session closed, broker shutdown). `off` syncs only on close. Trade-off: each sync is an
  SD-card flush, so a shorter interval loses less output on power failure but costs write amplification;
  5 s bounds the loss to the last few seconds while keeping at most one flush per active session per 5 s.
- **Exports** (`format=csl`) are always CSL2, whatever the source files were.

### 4.3 Index (`.idx`)

A sparse index for seek, replay (§19), range export (§17) and search pruning. No header; a sequence of
16-byte big-endian entries:

```
Entry: ts_ns i64 | offset u64   (byte offset of a record start in the .csl; in CSL2 the record's sync word)
```

An entry is written for the first record of each opened file and whenever the record time has advanced
`IndexInterval` (default 5 s) past the previous entry. The `.idx` is derived data: readers fall back to
scanning from the header when it is missing, and offsets are only used as seek hints (a CSL2 reader
resynchronises if an offset does not point at a record start). The writer trims entries past a repaired tail
(§4.2).

Writer behaviour:
- `Offer` is a non-blocking send into a bounded queue (default 4096 frames). When it is full the frame is dropped
  and counted, `OnOverflow` fires once per episode, and when the writer catches up it writes an event record
  `SessionEvent{type:"log_overflow", count}` (dir 3). A missing range is therefore explicit (§92).
- **Redaction** (§21, ADR-019): a `Redactor` masks TX data before it reaches the writer's buffer. A line-buffering
  redactor may hold a partial TX line, which is logged when it completes or when the writer closes. RX is not
  altered. Unredacted TX is never written.
- Gaps seen by a stream consumer (`gap`, `device_gone`, ...) are logged by whoever offers the event frame; the writer
  only generates `log_overflow` itself.

Readers (`logwriter.Read`, `ExportText|Raw|CSL`, `DecodeCSL`):
- Files are read in day order. A record is accepted only if the full record is present. **A truncated tail ends
  the file cleanly**: the reader returns the records before it. A payload length above 64 MiB is treated as
  truncation.
- Because there is no length-of-record prefix or checksum, the reader cannot resynchronize after a torn write that
  is followed by more appended data (for example a power cut mid-record, then a broker restart that appends to the
  same file). Everything after the torn record is unreadable or misparsed. This is a known gap (§10).
- A file that does not start with `CSL1` is skipped.
- With a `from` bound, the reader seeks to the last index entry with `ts ≤ from` and decodes forward.
- Records are assumed to be in time order within a file.

### 4.3 Seek, replay and search

Replay and search read the same files:
- `internal/app/replay` ([`API.md`](../internal/app/replay/API.md)): `GET /api/v1/replay/{id}` (asciicast v2),
  `/meta`, `/frames` (seekable JSON frames with a cursor, a binary search over `.idx`), `/export`. `end` is derived
  from the tail of the last file using the last `.idx` entry.
- `internal/app/logsearch` ([`API.md`](../internal/app/logsearch/API.md)): `POST /api/v1/search` over stored logs
  and live ring buffers with plain text or RE2, presets, bounded scan limits (512 MiB, 1000 sessions, 10 s default
  timeout), one search per client and two globally.

Both packages are libraries; mounting them in `csd-app` is pending (§10).

### 4.4 DB metadata

There is **no `log_segments` table**. The catalog is the directory tree: `logsearch.FSCatalog` and
`replay.FSResolver` walk `logs/`; a DB-backed catalog (`session_history` / `log_segments`) is an optional
extension point. The migration `0001_init.sql` defines `sessions_meta` (record incl. `log_key`) and `bookmarks`.
Bookmarks are DB rows and survive log purge; pinning a log range against retention is not built.

### 4.5 Derived formats

| Export | How | Where |
|---|---|---|
| `text` | RX bytes with ANSI/VT sequences stripped (replay export; `keep_ansi=1` keeps them), optional `[YYYY-MM-DD hh:mm:ss.mmm]` line prefixes (`timestamps=utc\|local\|<zone>`), optional TX lines `> [SOURCE] input` and event lines `*** type message` | replay export; `logwriter.ExportText` |
| `raw` | Concatenated RX bytes only | `logwriter.ExportRaw` |
| `csl` | A self-contained stream: magic plus the re-encoded records in the range | `logwriter.ExportCSL`, `application/vnd.csd.csl` |
| `asciicast` | asciicast v2 JSON lines (`[t, "o", text]`, `"i"` for TX, `"m"` markers) | replay |

Range export is by RFC 3339 `from`/`to` or by two bookmark ids (resolved to timestamps). The broker also serves
`GET /broker/v1/sessions/{id}/log?format=text|raw|csl` (doc 02 §4).

### 4.6 Syslog segments (`.slg`)

**Not implemented.** There is no `.slg` format and no syslog persistence. The syslog receiver (currently in the
agent, doc 09 §6.4) keeps a 512-entry in-memory ring only. Messages are not stored in the DB either.

## 5. PCAP storage (§41, §55, §56)

- Finished one-shot captures are `/var/lib/csd/files/pcap/<id>.pcap`, written by `tcpdump` under the agent. The agent
  reports capture state (`state`, `bytes`, `started_at`, `stop_reason`) in memory and in `services.json` for
  background captures. There is no `pcap_captures` table.
- Rings live in `/var/lib/csd/pcap-ring/<id>/` and are written by tcpdump through the agent. Admission control
  (doc 09 §7.1) bounds ring capacity (default 256 MB total, 2 concurrent tcpdump). Triggering merges the ring into
  `files/pcap/<id>-<ts>.pcap`.
- Console→PCAP conversions (§56) use `internal/app/pcapconv`. The designed `files/pcap/converted/` layout with
  `.json` sidecar is not enforced by the storage layer.
- Retention on `pcap` applies to files under the routed `pcap` directory (default policy in §1.1).

## 6. File manager layout (§57–§59)

The root is `/var/lib/csd/files/`. Package reference: [`internal/app/files/API.md`](../internal/app/files/API.md).
The top-level category directories are fixed: they cannot be created, moved or deleted through the API. Users may
create subdirectories.

| Dir | Content | Protected |
|---|---|---|
| `firmware/` | firmware images | yes |
| `configs/` | captured and edited configs (e.g. `configs/<device>/…`) | yes |
| `pcap/` | captures and conversions | no |
| `exports/` | log exports | no |
| `scripts/` | script library files | yes |
| `bundles/` | diagnostics bundles | no |
| `misc/` | anything else | yes |

Rules:
- **Path safety.** Paths are relative and slash-separated; absolute paths, `..`, backslashes, NUL, invalid UTF-8
  and paths over 1024 bytes are rejected. All I/O goes through Go's `os.Root`, so a symlink pointing outside the
  root fails. Symlinks inside the root are followed; uploads never overwrite a symlink. (The design's `openat2` /
  lstat walk is replaced by `os.Root`.) The internal names `.csd-tmp*` and `.csd-trash` cannot be addressed.
- **Metadata.** There is no `file_objects` table: the file system is the catalog. SHA-256 is computed during upload
  (primes a bounded LRU cache keyed by path, size and mtime); MD5 and SHA-1 are available on request.
- **Uploads** stream into `<category>/.csd-tmp/`, are fsynced and then renamed (with `overwrite`) or hard-linked
  into place (without, so there is no clobber race; a rename plus existence check on filesystems without hard links).
  Optional `X-Expected-SHA256`. Default size limit 4 GiB (`resource_limit`).
- **Text editor** (§58): UTF-8 files up to 5 MiB. The ETag is the first 128 bits of the content SHA-256.
  `If-Match`/`etag`: absent means create-only, `"*"` unconditional, otherwise the ETag must match or the answer is
  `409` with `details.current_etag`.
- **Trash:** deletes go to a per-category `.csd-trash` unless `permanent=1`; restore and empty endpoints exist.
- **Diff** (§59): `POST /api/v1/diff` (`internal/app/diff`), see its `API.md`.
- **Transfer services** (§60) serve a selected subdirectory of the root (`internal/app/transfer`).

## 7. Backup and restore (§64, §70, §71)

There are **two** backup mechanisms today. They are not interchangeable.

### 7.1 Configuration export / import (`internal/app/backup`)

A backup is a **configuration** export, not a data dump. The service registers sections (standard names:
`settings, adapters, devices, groups, serial_params, profiles, macros, triggers, workflows, schedules, scripts,
network, dhcp, dns, nat, ap, ntp, syslog, storage, retention, notifications, workspaces, plugins, risk_rules,
redaction_rules, maintenance_windows`) that each export and import their own JSON document. Excluded: session logs,
pcap, firmware, runtime state, PKI keys and the vault master key. Secrets are excluded by default and included only
when the caller supplies an export passphrase (§7.3). Which sections are registered depends on the owning services
being wired (§10).

### 7.2 Archive format

The archive is a **ZIP file** (the web UI's file name suffix `.csdbak` is a UI convention; the backend writes plain
ZIP):

```
manifest.json                     format_version, product_version, created_at, sections[], secrets_included,
                                  secrets_encryption ("argon2id+xchacha20poly1305"), checksums{path: "sha256:<hex>"}
sections/<name>.json              one JSON document per registered section
secrets/secrets.sealed.json       present only when secrets are included (see 7.3)
```

There is no `config.json.zst`, no `manifest.sig` and no included file groups (config snapshots, scripts) in the
archive. Import is treated as untrusted input: entry names, sizes and checksums are verified before any section
sees its data, with limits (archive 256 MiB, entry 64 MiB, total 256 MiB, 256 entries).

### 7.3 Secret encryption

Secrets never leave the vault in cleartext (§70). The vault's `ExportSealed` returns one blob (format
`csd-secrets-sealed-v1`):

- **KDF:** `argon2id`, random salt; defaults `t=3`, `m=64 MiB`, `p=4` (`DefaultKDFParams`), stored in the blob and
  bounded on import (`m` ≤ 256 MiB, `t` ≤ 16, `p` ≤ 16).
- **AEAD:** XChaCha20-Poly1305. The additional data is the format string plus the exact KDF bytes, so parameters
  cannot be swapped.
- **Plaintext:** the records `{id, name, kind, created_at, updated_at, value, passphrase?}`.
- Passphrase minimum: **12 bytes** (`MinExportPassphrase`). Sealed blob limit 64 MiB.

Restore decrypts with the passphrase and re-imports each secret into the target host's vault (the vault files are
never copied between hosts). Exporting secrets is equivalent to reading every secret, so the package documents that
it must only be exposed on restricted paths (v1 has no authentication, §90).

### 7.4 Restore

```mermaid
sequenceDiagram
    participant U as User
    participant App as csd-app (backup service)
    U->>App: upload archive (+ passphrase optional)
    App->>App: verify entry checksums and limits, migrate older format versions
    App-->>U: dry run: per-section added, changed, removed, unchanged
    U->>App: confirm (mode replace or merge)
    App->>App: single transaction applies every section
    App->>App: then import sealed secrets
    App-->>U: report
```

- **Modes:** `replace` makes a section equal to the backup; `merge` adds and updates and keeps items missing from
  the backup. Dry run changes nothing.
- **Format compatibility.** An archive of an older `format_version` is migrated up (registered migrations run before
  validation). A newer archive is refused.
- **Atomicity gap.** The vault is file-based and not part of the DB transaction. Sections commit first, then the
  secrets are imported. If the secrets import fails after the commit (an I/O failure only, since the blob is
  authenticated beforehand) the configuration stays applied and the error says so.
- The designed automatic pre-restore backup, adapter `absent` handling and routing of management-affecting network
  changes through the auto-revert transaction are the caller's responsibility and not built into the service.

### 7.5 Installer and recovery backups (tar.gz)

`installer/install.sh` writes a different kind of backup: `/var/lib/csd/backups/<kind>-<UTC ts>.tar.gz` with
`etc/csd/` and `var/lib/csd/db/` (including `-wal`/`-shm`), mode 0600, in a root-only directory. Kinds:
`pre-upgrade` (with the record `last-upgrade`: `from`, `to`, `backup`), `pre-rollback`, and `pre-restore` (written by
the recovery UI). The installer keeps the last 5 of each kind it writes; `pre-restore` archives written by the recovery UI are not pruned. They contain **no vault and no PKI**, and the DB is only
consistent because the installer stops `csd-app` and `csd-broker` first. The recovery UI lists and restores exactly
these archives (doc 13 §7). It cannot read the ZIP archives of §7.2.

## 8. Diagnostics bundle (§72)

`internal/app/diag` builds a ZIP for a selected time range. There is **no** automatic broad system dump (§72): the
package collects no hostname, interfaces, processes, dmesg or package lists beyond what a provider returns for an
explicit selector.

| Selectable content | Source (provider) |
|---|---|
| Console logs for chosen adapters or sessions | `.csl` range exported as text |
| Events | `events` rows in range (JSON lines), optional category filter |
| Bookmarks | rows in range |
| Selected PCAP files | explicit picks by id; marked `"redacted": false` in the manifest |
| csd component logs | picked by name (journal for csd units) |

Processing:
1. The bundle is **streamed** to the writer, never held in memory.
2. **Redaction runs before export.** Every text byte (log lines, every string and key of serialized events and
   bookmarks, provider error messages) passes the redactor. PCAPs cannot be text-redacted, so they are included only
   when picked and are flagged in the manifest.
3. `manifest.json` (format version, range, request, per-entry kind and path) is part of the ZIP.
4. Size: `max_bytes` per request, default **64 MiB**, minimum 128 KiB, hard cap **512 MiB**. A byte budget keeps the
   final ZIP, manifest included, within the limit: when it runs out, the current entry is cut off, remaining entries
   are skipped, and the manifest records both.

Health samples, config summaries and the `jobs` kind `diagnostics.bundle` of the original design are not part of the
package; the web UI references the job kind but the service is not mounted yet (§10).

## 9. Testing

- **`.csl` writer and reader:** `logwriter_test.go` covers writing, rolling per day, the index, overflow, redaction
  and torn-tail reads.
- **Retention:** deterministic engine with an injected clock; protected categories are asserted never deleted
  (`retention_test.go`, `policy_test.go`).
- **Backup:** round trips, tamper tests and limit tests (`backup_test.go`); the vault seal/unseal in `secrets`.
- **Routing:** `manager_test.go`, `target_test.go`.
- **Agent mounts:** `internal/agent/system/mounts_test.go` with a fake `Runner`.

## 10. Known gaps (design vs implementation)

- **Not mounted in `csd-app`.** `cmd/csd-app` currently wires only the API core, MCP, WebSocket stream and web UI.
  The storage, files, replay, log search, diff, backup, diagnostics, update and secrets packages exist and are
  tested, but their HTTP handlers are not registered, so the REST endpoints documented in their `API.md` files are
  not reachable on a running system yet. See doc 06 for the public API status.
- **Routing is not consulted by writers.** The broker writes to `<state_dir>/logs` and the agent writes captures
  under `<state_dir>/files/pcap`, regardless of `Route`. The `.csd-target` marker is written by the agent but not
  checked. The `buffer`/`refuse` fallbacks, `spool_max` and the global disk emergency floor are not built.
- **Log format.** No CRC, `seq` or record length (the torn-write resync problem in §4.2), no `fsync`, no size-based
  rotation, no automatic `.idx` rebuild, no shadow logs (ADR-014), no `.slg` syslog segments.
- **Retention.** No scheduler, no per-owner scopes, no `archive_to`, no bookmark pinning; ordering by mtime.
- **Backup.** No automatic pre-update backup is wired (the update service takes a `BackupCreator`; recovery restores
  only installer tar.gz archives); the ZIP archive and the installer archives are separate formats, and the web UI
  labels exports `.csdbak`.
- **Vault.** The vault is file-based under `/var/lib/csd/vault`; the KEK held by the agent (ADR-010) is not built.
