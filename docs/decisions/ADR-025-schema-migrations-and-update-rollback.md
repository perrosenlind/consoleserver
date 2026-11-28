# ADR-025: DB schema migrations are owned by the app, expand-only by default; breaking changes restore the DB on rollback

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §64, §69, §77, §92 (migrations, idempotent update) |
| Related | versioned install dirs + symlink rollback ([`13-update-recovery.md`](../13-update-recovery.md)); [ADR-010](ADR-010-vault-key-protection.md) |
| Affects | `internal/db`, [`05`](../05-data-model.md), [`12`](../12-storage.md), [`13`](../13-update-recovery.md), [`14`](../14-deployment.md) |

## Context

The broker and the app both write the shared database: presence fields and session history from the broker,
everything else from the app (02 §4). §77 requires rollback of application updates, which doc 13 implements
by switching the `current` symlink. A schema migration that drops or renames columns would make the old
binaries fail after a symlink rollback. The documents also do not say who runs migrations. Finally, the
mandatory pre-update backup has to be restorable automatically, but the backup format (doc 12) encrypts
secrets with a user passphrase.

## Decision (proposed)

1. **Migrations.**
   - Only `csd-app` runs migrations, at startup, inside a transaction, and records them in
     `schema_migrations`.
   - `csd-broker` checks `schema_migrations` for the minimum version it requires and waits (with backoff,
     reported in health) until that version is present.
   - At startup the app refuses to open a SQLite DB located on a network filesystem (`statfs` magic NFS/SMB).
2. **Expand-only by default.** A release may add tables, columns and indexes. Removing or renaming them
   happens no earlier than **two releases** after the code stopped using them. Old binaries keep working
   after a rollback across any expand-only migration.
3. **Breaking migrations.** If a release must break the schema, its update manifest sets
   `breaking_schema: true`. The updater then:
   1. takes a consistent DB snapshot (`VACUUM INTO`) as part of the pre-update backup;
   2. on rollback, restores that snapshot.

   The UI warns that data written since the update (events, runs, config changes) will be lost on rollback.
4. **Pre-update backup key.** The local pre-update backup is encrypted with a random per-backup key. That key
   is wrapped by the vault KEK through the agent (ADR-010), so an automatic local rollback needs no
   passphrase. Such backups are marked `local_only`. Exporting one off-box requires re-encryption with an
   export passphrase.

## Consequences

Symlink rollback stays safe for the common case. PostgreSQL installs follow the same rules; a snapshot uses
`pg_dump` of the csd schema.

## Verification

Migration tests run the N−1 binary's queries against an N schema. An update/rollback integration test
covers a release with `breaking_schema: true`.
