# ADR-022: Risk policy is owned by the app and pushed to the broker; per-client TX sub-queues

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §21, §43, §44, §45, §88 (1, 9), §92 |
| Related | ADR-002 (TX pipeline: mode check, then risk rules, then redaction, in the broker) in [`01-architecture.md`](../01-architecture.md); broker API in [`02-interfaces.md`](../02-interfaces.md) §4; [ADR-019](ADR-019-interactive-input-risk-redaction.md) |
| Affects | [`10`](../10-session-broker.md), [`03`](../03-component-boundaries.md), [`05`](../05-data-model.md), `contracts` |

## Context

ADR-002 runs the risk and redaction stages inside the broker. The rules themselves (`risk_rules`,
`redaction_rules`, `maintenance_windows`, vendor-profile risk patterns, plugin `risk.rules`), however, are
configured through the app, and approvals are decided in the app UI. Neither ADR-002 nor 02 §4 says how the
rules and approval decisions reach the broker.

ADR-002 also describes a single FIFO per session. If an approval hold blocked that FIFO, one MCP request
waiting for a human would freeze every other writer, interactive users included. That conflicts with
§88 (1), reliability of console access.

## Decision (proposed)

1. **Ownership.** The app's risk service owns all rules. It compiles them into an immutable, versioned
   **policy snapshot** containing risk rules with scopes, redaction rules, secret-prompt regexes, window
   state and `readonly_allow_sources`. It pushes the snapshot with
   `PUT /broker/v1/policy/risk {version, rules, overrides}` and `PUT /broker/v1/policy/redaction {version, rules, secret_prompts}` (doc 10 §14), and pushes again on every change and at every
   maintenance-window boundary. The broker persists the last snapshot in `run/broker/ruleset.json`.
2. **Approval decisions** are delivered with `POST /broker/v1/sessions/{id}/approvals/{approval_id} {decision}` (doc 10 §14). The broker
   is the only component that releases or discards the held TX.
3. **No snapshot** (first boot, or the app is unreachable and the cache is missing):
   - automation sources (REST, MCP, MACRO, WORKFLOW, TRIGGER) are refused with `unavailable: policy not loaded`;
   - interactive sources (WEB, TCP, RFC2217) are allowed with the redaction defaults (secret prompts only),
     so that console access survives (§88 (1)).

   With a cached snapshot, everything uses the cached version, and the session reports the policy version
   it is running with.
4. **TX queues.** Each session has one FIFO **per attached writer** (client id), and a single **dispatcher**
   merges them in arrival order (a global arrival counter). That arrival order is the deterministic TX order
   §92 requires.
   - A held item (approval) blocks only its own writer's queue.
   - Later items from other writers proceed.
   - When an approval is granted, the held item is dispatched at that moment, not at its original arrival
     position, and the TX echo frame records `approved_at`.
   - Each per-writer queue is bounded (default 64 items or 64 KiB). When full, the writer gets
     `resource_limit`.

## Consequences

- 02 §4 gains `PUT /broker/v1/policy/risk`, `PUT /broker/v1/policy/redaction` and `POST /broker/v1/sessions/{id}/approvals/{approval_id}`. They stay `app` only,
  which is already covered by "everything under /broker/v1".
- Ordering is deterministic per writer and across writers by arrival, except for approved items, which is
  documented.

## Verification

- Hold test: an MCP send waiting for approval does not delay WEB input.
- Restart test: the broker restarts with a cached snapshot and the app down; automation using the cached
  version still works.
- Cold-start test with no snapshot: automation is refused, and WEB works.

## Amendment (2026-11): unknown vendor, confirm, overrides

- Destructive-command protection must not depend on identification: while a session's vendor is unknown
  (no linked device vendor, no persisted `inventory.identified.<adapterId>`), the vendor-scoped
  `approval`/`confirm`/`block` rules of all vendors apply; vendor `allow` rules never do. Global defaults
  (`vendor-profiles/common.yaml`) add defence in depth for unmistakable destructive commands.
- New action `confirm` (between `approval` and `block`): the interactive user who typed the line confirms it
  in the terminal pane (critical rules: typed device name or `RUN`); automation sources get an approval.
  Destructive vendor defaults are `confirm` + `critical`; `block` remains for hard blocks.
- Built-in rules accept an `enabled` and `action` override (risk_rules row keyed by the rule id; the
  broker replaces the default with it). Risk events written by the broker are imported into the app's
  event sequence so they are queryable.
