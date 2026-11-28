# ADR-018: TX modes apply to automation; broadcast risk evaluation is atomic by default

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §9, §15, §36, §37, §43, §44, §92 |
| Related | ADR-002/003 in [`01-architecture.md`](../01-architecture.md) |
| Affects | broker TX policy, workflow/macro engine, MCP, [`07`](../07-mcp.md), [`10`](../10-session-broker.md), [`11`](../11-workflow-engine.md) |

## Context

§9 defines the TX modes in terms of *clients*:
- **Exclusive TX:** one client owns TX; others are read-only.
- **Read-only:** no *interactive* client may write.

The section does not say whether non-interactive writers (macros, workflows, triggers, MCP, REST) are
subject to these modes. §15 broadcast sends one input to several sessions, but §43/§44 risk evaluation is per
device. When one broadcast target needs approval and the others do not, the behaviour is undefined.

## Decision (proposed)

**TX modes**

| Mode | Interactive writers (WEB, TCP, RFC2217 data) | Automation writers (MACRO, WORKFLOW, TRIGGER, REST, MCP) | SYSTEM |
|---|---|---|---|
| shared | allowed | allowed | allowed |
| exclusive | owner only | owner only. A run may *be* the owner: a workflow/macro step `acquire_tx: exclusive` takes ownership for the run's duration and restores the previous mode/owner afterwards | allowed only for deploy rollback (§66), audited |
| readonly | denied | **allowed** only when the writer's `source` is listed in the session's `readonly_allow_sources` (default empty, so denied) | as exclusive |

- A denied write returns `tx_denied` with `details.mode` and `details.owner`.
- Automation steps have `on_tx_denied: fail | wait(timeout)`, default `fail`.
- This keeps behaviour deterministic (§88 (9)): a human who set exclusive or readonly is never surprised by
  automation typing into the console.

**Broadcast**
- Risk is evaluated per target *before any byte is dispatched*. Policy `broadcast_risk_mode`:
  - `atomic` (default): if any target evaluates to `block`, the whole broadcast is rejected
    (`risk_blocked`, `details.targets`). If any evaluates to `approval`, **one grouped approval** covers the
    whole broadcast, and nothing is sent until it is approved; then all targets are sent in the same
    dispatch.
  - `per_target`: allowed targets are sent immediately. Each held target gets its own approval, and
    blocked targets are reported.
- TX-mode denials are also evaluated up front, under the same `atomic` or `per_target` semantics.
- All frames share `broadcast_id` (`contracts.TXRequest.BroadcastID`).

## Consequences

- Automation that must write to a console a human has locked has to request an approval, or wait.
- The UI shows grouped broadcast approvals as one item listing every target.

## Verification

Table-driven broker tests over (mode × source × owner). A broadcast test with three pty sessions where one
matches an approval rule asserts zero bytes reach any pty before approval in `atomic` mode.
