# ADR-015: Log path for SSH, Telnet and local-shell sessions

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §16, §17, §29, §30 |
| Related | ADR-004 in [`01-architecture.md`](../01-architecture.md); paths in [`02-interfaces.md`](../02-interfaces.md) §1 |
| Affects | broker logging, retention, [`10`](../10-session-broker.md), [`12`](../12-storage.md), [`05`](../05-data-model.md) |

## Context

ADR-004 fixes the log path as `logs/<adapter-id>/<YYYY-MM-DD>/<session-id>.csl`. SSH, Telnet and
local-shell sessions also require logging (§29: "terminal objects behaving like serial terminals ... logging"),
but they have no adapter.

## Decision (proposed)

Generalize the first path component to a **log owner key**:

| Session kind | Owner key | Example |
|---|---|---|
| serial | `<adapter-id>` (ULID; unchanged, so ADR-004 holds for serial) | `logs/01JD3.../2026-11-28/01JD4....csl` |
| ssh | `ssh-<profile-id>` | `logs/ssh-01JD5.../2026-11-28/<session-id>.csl` |
| telnet | `telnet-<profile-id>` | |
| shell | `shell-local` | |
| ad-hoc ssh/telnet without a saved profile | `adhoc-<kind>-<sha256(host:port)[:12]>` | |

The segment format, `.idx` and retention rules are identical for all kinds. The `log_segments` table stores
`owner_key` and `session_kind`, so that queries do not parse paths.

## Consequences

Retention can target serial logs and SSH logs separately by owner-key prefix. Exports and search work across
kinds.

## Verification

Unit test of the path builder; a migration test asserting existing serial paths are unchanged.
