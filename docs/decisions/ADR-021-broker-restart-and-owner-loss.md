# ADR-021: What survives a broker restart; exclusive-owner loss; single agent stream per port

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §8, §9, §10, §79, §80, §92 |
| Related | ADR-001, ADR-002, ADR-003 in [`01-architecture.md`](../01-architecture.md); [ADR-011](ADR-011-credential-delivery-to-broker.md), [ADR-018](ADR-018-tx-modes-automation-broadcast.md) |
| Affects | [`10-session-broker.md`](../10-session-broker.md), [`09-host-agent-api.md`](../09-host-agent-api.md), [`13-update-recovery.md`](../13-update-recovery.md) |

## Context

ADR-001 guarantees that a broker restart loses no serial output that still fits in the agent ring. It does
not settle the rest of the broker's state:
- What happens to config locks, the exclusive TX owner, SSH/Telnet sessions and the agent sequence numbers
  when the **agent** restarts?
- §9 does not say what happens when the exclusive owner disconnects.
- §92 requires that "only one component owns the physical serial descriptor", but the agent API does not stop
  two broker connections from streaming the same port.

## Decision (proposed)

1. **Exclusive owner loss.** If the exclusive TX owner detaches, or stops heartbeating, for longer than the lock TTL
   (30 s), the session reverts to the mode that preceded `exclusive`. A `tx_mode_changed` event is emitted
   with `reason: owner_lost`.
2. **Broker restart.** These survive:
   - serial and shell sessions (the agent keeps the FDs and PTYs);
   - ring data, via resume `from_seq`;
   - TX mode, persisted in `run/broker/cursors.json` (doc 10 §9);
   - logging flags.

   These are lost, and each is recorded as an event:
   - config-lock leases, which clients re-acquire;
   - SSH/Telnet TCP connections, which the app re-opens for `persistent` sessions with fresh credentials
     (ADR-011);
   - pending TX that had not yet been written.

   Temporary sessions, those not marked persistent and with no remaining client, are not restored.
3. **Agent restart.**
   - The agent ring is lost, and agent per-port `seq` may restart from 1. Each agent stream begins with
     the agent's `instance_id` (a random value per agent process start). When the broker sees a new
     `instance_id`, it knows the agent seq space was reset. It re-attaches from the tail of the new ring (output the new agent already read is delivered) and records
     one session `gap` event with `Data{reason: agent_restarted}`. The count is unknown, as described in
     doc 10 §9.2. *(Implemented: the per-stream `instance_id` is the agent's `X-CSD-Ring-Epoch` header; the
     broker cursor is `{epoch, seq}`.)*
   - The **session** seq (broker level) stays monotonic, so clients never see sequence numbers reused.
   - PTYs (local shells) die with the agent, and their sessions close with `EvClosed{reason: agent_restart}`.
4. **Single writer stream per port** (doc 09 §serial):
   - The agent accepts **one** writing stream per port key. A second writer
     `GET /agent/v1/serial/ports/{key}/stream` while one is open gets `409 conflict`.
   - Exception: a writer may take over if it carries `takeover=1` from the same identity. A restarted broker
     uses this when its old TCP connection is half-open. The takeover closes the old stream first.
   - Read-only streams (`?readonly=1`, used for ADR-014 pre-trigger reads) are allowed in addition. They
     cannot send TX.

## Consequences

The §92 single-owner invariant is enforced on both sides. Clients must handle `owner_lost` and lock-loss
events.

## Verification

- Broker kill -9 test: no RX loss for output within the ring; locks gone; mode preserved.
- Agent restart test: session seq stays monotonic; exactly one gap event.
- Second stream test: 409.
