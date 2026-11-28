# 12 — Storage, Retention, Log Format, Backup and Diagnostics

Status: design, v1. Covers §16–§19, §41, §55, §57, §67–§72.

Binding references:
- ADR-002 and ADR-004 in [`01-architecture.md`](01-architecture.md), and `contracts.Frame`;
- paths in [`02-interfaces.md`](02-interfaces.md) §1;
- [ADR-010](decisions/ADR-010-vault-key-protection.md) (vault);
- [ADR-014](decisions/ADR-014-console-pretrigger-source.md) (shadow logs);
- [ADR-015](decisions/ADR-015-log-path-non-serial-sessions.md) (log owner keys).

The agent mount API is in [`09-host-agent-api.md`](09-host-agent-api.md) §8.

## 1. Storage targets (§67)

| Kind | Example source | Mounted by | Notes |
|---|---|---|---|
| `local` | the root filesystem (SD card) | — (always present) | The default target. Holds the DB, PKI, vault and run state. |
| `usb` | USB flash stick, identified by `fs_uuid` | agent | Removable. Hot-unplug handled (§1.3). |
| `ssd` | USB-SATA SSD, identified by `fs_uuid` | agent | Recommended for logs and pcap on a Pi 3. |
| `smb` | `//198.51.100.30/csd` | agent (`cifs`, `vers=3.0`+) | Credentials in the vault (§71), passed write-only to the agent |
| `nfs` | `198.51.100.30:/export/csd` | agent (`nfs4`) | `soft,timeo=50,retrans=2`, so a dead server never hangs writers indefinitely |

Every target has a `storage_targets` row: `id`, `kind`, `name`, `source`, `options_json`,
`secret_ref`, `state`, `free_bytes`, `total_bytes`, `last_error`, `created_at`, `updated_at`.
Non-local targets mount at `/var/lib/csd/mnt/<target-id>/`. Each target root gets a marker file
`.csd-target` containing the target id, so that a different stick at the same UUID path, or an empty mount
point, is never written to by mistake. Writers check the marker before each segment open.

### 1.1 Data categories and routing

Each category is routed to exactly one primary target (`storage_routing` table: `category`, `target_id`,
`fallback`, `path_prefix`).

| Category | Content | Allowed targets | Default | Fallback when the target is missing |
|---|---|---|---|---|
| `db` | SQLite DB + WAL | **`local` only** | local | — (not routable) |
| `pki`, `vault`, `run` | keys, vault, transient state | **`local` only** | local | — |
| `logs` | session `.csl`/`.idx`, shadow logs | any | local | `buffer` (see below) |
| `syslog` | syslog segments | any | local | `buffer` |
| `pcap` | capture outputs, rings | local, usb, ssd (rings: **no** smb/nfs) | local | `refuse` |
| `firmware` | firmware images | any | local | `refuse` |
| `configs` | config snapshots, user configs | any | local | `refuse` |
| `exports` | log exports, conversions | any | local | `refuse` |
| `backups` | backup archives | any | local | `refuse` |
| `bundles` | diagnostics bundles | any | local | `refuse` |
| `scripts`, `misc` | file manager user data | any | local | `refuse` |

Why the DB must stay local:
- SQLite's WAL and its locking (shared-memory `-shm` file, POSIX advisory locks) are not reliable on
  SMB/CIFS or NFS;
- the broker and the app open the same DB file;
- an NFS hiccup must not stall session state.

The routing API rejects `db`, `pki`, `vault` and `run` for any target other than `local`. PostgreSQL
(§69) is the supported way to put the DB elsewhere.

pcap rings are excluded from network storage because tcpdump's `-C/-W` rotation at line rate over a flaky
network mount risks blocking the capture process. Finished captures may still be *moved* to SMB/NFS by
retention (`archive_to`).

Fallback modes:
- **`buffer`** (logs and syslog only): when the primary target is missing, writers continue on
  `local` under `<state_dir>/spool/<category>/`, capped at `spool_max` (default 128 MiB in total). The
  spool is moved to the primary once it returns, and a `storage.spool_active` event is raised. If the
  spool fills, log writers emit `log_overflow` (ADR-002) and drop. Serial I/O is never blocked (§92).
- **`refuse`**: new writes fail with `unavailable` and `details.reason="target_missing"`.

### 1.2 Path layout on a target

The same layout applies on every target root. `local` uses `/var/lib/csd/`.

```
<target-root>/
  logs/<owner-key>/<YYYY-MM-DD>/<session-id>.csl      (+ .idx)
  logs/.shadow/<adapter-id>/<segment>.csl             (ADR-014)
  syslog/<listener-id>/<YYYY-MM-DD>/<HH>.slg          (+ .idx)
  pcap/rings/<ring-id>/ring.pcap0..N
  files/firmware/ files/configs/ files/pcap/ files/exports/ files/scripts/ files/bundles/ files/misc/
  backups/<YYYY-MM-DD>/csd-backup-<ts>.csdbak
  spool/<category>/...                                 (local only)
```

### 1.3 Target lifecycle

```mermaid
stateDiagram-v2
    [*] --> configured
    configured --> mounting : agent PUT storage/targets
    mounting --> mounted : mount ok and marker valid
    mounting --> error : mount failed
    mounted --> missing : device removed or server unreachable
    missing --> mounting : device back or retry every 60s
    mounted --> unmounting : user unmount or removal
    unmounting --> configured
    error --> mounting : retry with backoff max 10 min
```

Unmount drains first: open segments are closed and new segments go to fallback, then the agent unmounts.
Removing a target that still holds data requires `?migrate_to=<target>` or `?orphan=1` (data stays on the
medium, and DB rows are marked `orphaned`).

## 2. Retention and quotas (§17, §68)

`retention_policies` rows, one per category, optionally scoped to an owner key:

```yaml
- category: logs
  scope: "*"                 # or "ssh-*", or an adapter id (ADR-015 owner keys)
  max_age: 30d
  max_bytes: 4GiB            # quota for this category on its target
  rotate_at: 64MiB           # segment rotation size (logs/syslog)
  purge_above_utilization: 85%   # delete oldest in category while target fs used% > this
  archive_to: null           # optional target id: move instead of delete
- category: pcap
  max_age: 14d
  max_bytes: 2GiB
  purge_above_utilization: 80%
- category: firmware
  protected: true            # never auto-purged (§68); quota only warns
  max_bytes: 8GiB
```

Rules:
- **Protected categories** (`firmware`, `configs`, `scripts`, `misc`, `backups` user-created) are never
  auto-deleted (§68). When their quota is exceeded the system raises `storage.quota_exceeded` and refuses
  new uploads to that category with `resource_limit`. Automatic backups (pre-update, scheduled) keep the
  last N (default 5) and *those* are purged.
- **Disposable categories**: `logs`, `syslog`, `pcap` (captures and finished rings), `exports`, `bundles`,
  shadow logs.
- **The retention job** runs every 10 min and after any `health.disk_low`. Its order:
  1. age expiry;
  2. category quota;
  3. filesystem utilization;

  each time oldest-first by segment end time. Files in use (an open segment, a running capture, an export
  in progress) are skipped.
- **Bookmarks** (§18) survive log purge as DB rows, marked `log_available=false`. A bookmark may pin a log
  range (`pinned=true`), which excludes the covering segments from age and quota purge. Utilization purge
  still applies above 95 %, with an event.
- **Global emergency floor.** If the `local` filesystem drops below 5 % free or 256 MiB, all disposable
  writers on `local` pause (logs drop with `log_overflow`), and `health.disk_critical` is raised. The DB
  keeps working.

## 3. SD-card wear mitigation (§67, §88 (7))

| Measure | Detail |
|---|---|
| Log write coalescing | Flush every 1 s or 64 KiB, whichever comes first (01 §11). One `write(2)` per flush per segment. `fsync` at segment close and every `broker.log_sync_interval` (default 5 s) while unsynced data exists (§4.2). |
| Segment preallocation | None. Append-only, so there is no rewrite amplification. `.idx` entries are appended. |
| SQLite | WAL, `synchronous=NORMAL`, `wal_autocheckpoint=1000` pages, `journal_size_limit=16MiB`, `temp_store=MEMORY` (bounded by `cache_size=-8192`, i.e. 8 MiB). No per-frame or per-packet rows. Events are batched (100 ms / 50 rows per transaction). |
| Mount options | `noatime`, `commit=60` on local ext4. The installer sets these on `/var/lib/csd`'s filesystem if it is separate; otherwise it documents them. |
| tmpfs | `/run/csd` (tmpfs) for runtime and pending network-change files. Logs are **never** put on tmpfs, because they would be lost on power failure (§88 (2)). |
| Health sampling | In-memory ring only. Persisted only on threshold crossings as events. |
| Recommendation | The UI suggests routing `logs`, `syslog` and `pcap` to `ssd` when one is present, and shows estimated daily write volume per category. |
| Background logging | Off by default (§16), which bounds writes for idle ports. |

## 4. Session log format (`.csl` + `.idx`, ADR-004)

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
  body_len   u32      length of body (22 .. 16 MiB)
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

### 4.4 DB metadata (`log_segments`)

`id`, `session_id`, `owner_key`, `session_kind`, `target_id`, `rel_path`, `first_ts`, `last_ts`,
`first_seq`, `last_seq`, `bytes`, `state` (`open|closed|purged|orphaned`), `shadow`, `created_at`.
This is updated at segment open and close and every 60 s while open (`last_ts`, `bytes`). Queries by time
range use it to select segments before touching files.

### 4.5 Derived formats

| Export | How |
|---|---|
| `text` | RX/TX bytes stripped of ANSI control sequences (CSI, OSC, DCS), with optional `[2026-11-28T10:00:00.123Z RX]` prefixes per line (§16 display timezone applied at render), and TX lines tagged with source |
| `raw` | Concatenated RX bytes only (exactly what the device sent) |
| `csl` | The segment(s) cut at record boundaries with a fresh header |
| `asciicast` | asciicast v2 JSON lines (`[t, "o", data]`) for replay in external tools |

Range export by time `from/to` or by two bookmark ids. The bookmarks resolve to `ts`, and the index finds
the offsets.

### 4.6 Syslog segments (`.slg`)

Same container structure with magic `SLG1`. A record is: `ts_ns` (receive time), `src_ip` (16 bytes,
IPv4-mapped), `src_port u16`, `facility u8`, `severity u8`, `hostname/appname` (length-prefixed),
`msg` (length-prefixed, max 8 KiB, truncated with a flag), `crc32c`. The files are hourly. The `.idx` maps
time → offset, plus a per-file bloom filter (8 KiB) over source IP and hostname, for fast "messages from
198.51.100.20" queries. Syslog messages are **not** stored in the DB. Trigger hits become `events` rows.

## 5. PCAP storage (§41, §55, §56)

- Finished captures go to `files/pcap/<YYYY-MM-DD>/<name>.pcap`, with a `pcap_captures` row (`id`,
  `interface`, `filter`, `state`, `bytes`, `packets`, `started_at`, `stopped_at`, `file_id`, `trigger_id`).
- Rings live in `pcap/rings/<ring-id>/` and are written by tcpdump through the agent. Ring capacity
  (`files × file_size`) is reserved against the pcap quota at creation (admission control, doc 09 §7.1).
  A ring is never auto-purged while it runs; only its snapshots are subject to retention.
- Console→PCAP conversions (§56) write `files/pcap/converted/<ts>-<device>.pcap` plus a `.json` sidecar
  holding parser id, source session, time range and lines skipped.

## 6. File manager layout (§57–§59)

The root is `<files-target>/files/`. The top-level directories are fixed and cannot be renamed or removed;
users may create subdirectories.

| Dir | Content | Default category |
|---|---|---|
| `firmware/` | firmware images | firmware (protected) |
| `configs/` | captured and edited configs; `configs/snapshots/<device-id>/<ts>.conf` is written by config management | configs (protected) |
| `pcap/` | captures and conversions | pcap |
| `exports/` | log exports | exports |
| `scripts/` | script library files (the DB `scripts` row references them) | scripts (protected) |
| `bundles/` | diagnostics bundles | bundles |
| `misc/` | anything else | misc (protected) |

Rules:
- **Path safety.** Every API path is cleaned, made relative to the root, and rejected if it contains `..`
  or NUL, or resolves (after `EvalSymlinks`) outside the root. Symlinks are not created by the API. The
  files service opens through `openat2(RESOLVE_BENEATH)` where the kernel supports it, otherwise with a
  per-component lstat walk.
- **Metadata.** `file_objects` rows: `id`, `rel_path`, `category`, `size`, `sha256`, `mime`,
  `created_at`, `modified_at`, `origin` (`upload|capture|export|transfer|snapshot|system`), `labels_json`.
  SHA-256 is computed on write (streaming) and verified on demand (§57).
- **Uploads** are streamed to `<dir>/.upload-<ulid>.part`, then `fsync` and an atomic rename. The maximum
  size is per category (firmware 2 GiB by default) and must fit the target's free space minus a 5 % reserve.
- **Text editor** (§58): files ≤ 4 MiB are editable. Saves use optimistic concurrency
  (`If-Match: <sha256>`), with a 409 on mismatch.
- **Diff** (§59): server-side line diff (Myers, with a patience fallback) for files ≤ 4 MiB each. The output
  is hunks `{op: add|del|mod, a_start, a_lines, b_start, b_lines}`.
- **Transfer services** (§60) serve a *selected subdirectory* of the root, read-only by default.

## 7. Backup and restore (§64, §70, §71)

### 7.1 Contents

A backup is a **configuration** export, not a data dump.

Included:
- the DB export of all configuration tables: adapters (identity and user fields), devices, groups,
  serial settings, connection_profiles, macros, workflows and versions, schedules, triggers, scripts and
  their files, risk/redaction rules, maintenance windows, notification targets, workspaces, network config
  (interfaces, VLANs, routes, NAT, dnsmasq instances, DNS records, Wi-Fi APs, NTP), syslog listeners, storage
  targets and routing, retention policies, listeners, plugin metadata and grants (not plugin binaries,
  unless `include_plugins`), vendor-profile overrides, and settings;
- optional groups: `config_snapshots` files (default **on**, because they are the rollback basis for §66),
  plugins, TLS certificates.

Excluded: session logs, syslog, pcap, firmware, runtime state, PKI keys, the vault KEK and DEK (ADR-010).
Secrets are included **only** when the user provides an export passphrase; otherwise they are listed as
references that must be re-entered after restore.

### 7.2 Archive format (`.csdbak`)

```
csd-backup-20261128T100000Z.csdbak  (tar, uncompressed outer)
├── manifest.json            plaintext: format, version, created_at, source hostname, csd version,
│                            schema_version, contents[], secrets: none|encrypted, sha256 of each member
├── config.json.zst          zstd-compressed JSON: one array per table, stable ordering, ULIDs preserved
├── files/…                  included file groups (configs/snapshots, scripts) as-is
├── secrets.enc              present only if passphrase given (see 7.3)
└── manifest.sig             optional ed25519 signature by the device's backup key (integrity, not secrecy)
```

### 7.3 Secret encryption

Secrets are never written in cleartext (§70).

- **KDF:** `argon2id`, salt = 16 random bytes. Parameters: `t=3`, `m=64 MiB`, `p=1` by default, which is
  safe on a Pi 3 (about 1.5 s). They are stored in the header and must satisfy `m ≥ 19 MiB` and `t ≥ 2`.
- **Key:** 32 bytes from argon2id(passphrase, salt).
- **AEAD:** XChaCha20-Poly1305. The 24-byte nonce is random per file. The AAD is
  `"csd-backup-secrets-v1" || sha256(manifest.json)`, which binds the secrets to this specific backup's
  manifest.
- **Layout:** `magic "CSE1" | u8 kdf_id(1=argon2id) | u32 t | u32 m_kib | u8 p | salt[16] | nonce[24] |
  ciphertext+tag`.
- **Plaintext:** a JSON array of `{secret_id, name, kind, version, value_b64}`.
- Passphrase minimum: 12 characters. The UI shows an entropy estimate.

Restore decrypts with the passphrase and **re-encrypts** each secret under the target host's vault DEK.
Vault files are never copied between hosts.

### 7.4 Restore

```mermaid
sequenceDiagram
    participant U as User / Recovery UI
    participant App as csd-app (backup service)
    participant Ag as csd-agent
    U->>App: upload .csdbak (+ passphrase optional)
    App->>App: verify member sha256, schema_version compat, signature if present
    App-->>U: preview: counts per table, conflicts, network changes, secrets yes/no
    U->>App: confirm (mode: replace | merge)
    App->>App: automatic pre-restore backup of current config
    App->>App: single DB transaction: apply config (migrations up if older schema)
    App->>Ag: reconcile desired state (network via network/changes if mgmt affected)
    App-->>U: done, restart broker sessions as needed
```

- **Schema compatibility.** A backup from schema N restores on schema ≥ N (forward migrations are applied to
  the imported data in a temp DB first). A backup newer than the running schema is refused.
- **Adapters.** Identity keys are matched. Adapters absent on the new host are restored as `absent`.
- **Network config affecting the management interface** goes through the auto-revert change set (doc 09
  §5.3).
- **Recovery mode** (§82, ADR-016) can restore a backup using the same code path, linked into
  `csd-recovery` without the web UI.

## 8. Diagnostics bundle (§72)

The user selects a time range and contents. There is **no** automatic broad system dump (§72).

| Selectable content | Source |
|---|---|
| Console logs for selected sessions/owners | `.csl` range-export as text + csl |
| Events | `events` rows in range (JSON lines) |
| Bookmarks | rows in range |
| Selected PCAP files | explicit file picks |
| Syslog for selected listeners/sources | `.slg` range as text |
| csd component logs | journal for csd units in range (`journalctl -u csd-* --since/--until`, via agent `system/units` logs) |
| Health samples | the in-memory 1 h ring from the agent, if the range overlaps |
| Config summary | version, enabled features, routing table of storage categories (no secrets, no network passwords) |

Processing:
1. A job (`jobs`, kind `diagnostics.bundle`) assembles the members into
   `files/bundles/diag-<ts>.zip`, streaming them (bounded memory: 256 KiB buffers, zip store/deflate).
2. **Redaction runs before export.** All text members pass the global and vendor redaction rules (§21).
   Members that cannot be redacted (pcap) are listed in the preview with a warning, and the user must tick
   them explicitly.
3. `manifest.json` in the zip lists every member, its sha256, the redaction rules applied (ids), and the
   time range.
4. Size cap: `bundle_max` (default 512 MiB). The preview shows the estimated size and refuses above the cap
   with `resource_limit`.

## 9. Testing

- **`.csl` writer and reader:** fuzz the reader; power-cut simulation (truncate at random offsets) asserts
  that recovery reads every complete record; round-trip `Frame` → record → `Frame`.
- **Retention:** a fake clock and a fake filesystem with quotas; assert that protected categories are never
  deleted.
- **Backup:** encrypt/decrypt round-trip with fixed test vectors; tamper tests (manifest change → AEAD
  failure); restore into a fresh DB, then diff.
- **Routing:** reject `db` → smb/nfs; fallback to spool when the target is marked missing.
