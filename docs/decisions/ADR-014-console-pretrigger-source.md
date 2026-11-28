# ADR-014: Console pre-trigger buffer source when background logging is off

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §16, §40, §41, §88 (2, 7) |
| Related | ADR-001, ADR-004 and §11 ("Console pre-trigger: derived from the log segments plus the session ring, so no extra RAM") in [`01-architecture.md`](../01-architecture.md) |
| Affects | trigger service, broker logging, [`10`](../10-session-broker.md), [`12`](../12-storage.md), [`15`](../15-pi3-constraints.md) |

## Context

The architecture budget says the console pre-trigger buffer is derived from log segments plus the session
ring. However, §16 makes background logging **off by default**. On a port with no interactive client and
logging off there are **no log segments**, and the session ring is only 256 KiB.

At 115 200 baud and full rate (about 11.5 KB/s), 60 s of pre-trigger needs about 690 KB. That is more than
the session ring holds, but it fits in the agent ring: 1 MiB covers about 91 s. Real console output is
bursty and usually much slower, but the guarantee has to be stated.

## Decision (proposed)

When a trigger with `pre_buffer: <duration>` fires, the pre-trigger window is sourced in this order:
1. **Log segments**, if logging was active for the whole window.
2. Otherwise, **the agent ring**. The broker reads it via `from_seq` resume (it already holds per-port seq
   ↔ timestamp). The window is cut at the requested start time.
3. If the window starts before the oldest retained frame, the export contains everything available plus an
   explicit `pre_buffer_truncated` marker, with the achieved duration and the number of bytes lost. Nothing
   is silently shortened.

**Guaranteed pre-buffers.** A trigger may set `pre_buffer_mode: guaranteed`. The broker then keeps a
**shadow log** for that port:
- disk-backed `.csl` segments in `logs/.shadow/<adapter-id>/`;
- rolling, deleted once older than `pre_buffer + 10 s`;
- never listed as a session log, never exported except through a trigger capture.

This is an explicit opt-in on the trigger, which satisfies §16. The UI shows a "shadow buffer active" badge
on the port, and the disk cost counts against the `logs` category quota.

No additional RAM buffer is introduced.

## Consequences

- Default behaviour stays RAM-neutral, but its depth is bounded by the agent ring size, which the user can
  raise per port.
- Shadow logs add SD writes. With write coalescing (1 s / 64 KiB) and tmpfs disallowed, the cost is about
  one sequential write stream per port. Doc 15 budgets it.

## Verification

- Test that a trigger with `pre_buffer=60s` on a logging-off pty port yields 60 s when the agent ring covers
  it, and an explicit truncation marker when it does not.
- Test that shadow segments are pruned on schedule.
