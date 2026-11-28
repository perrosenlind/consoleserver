# ADR-020: Plugin-originated input inherits the invoking Source; risk rules can filter by principal

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §16, §43, §73, §75 |
| Related | `contracts.Source`, `contracts.RiskRule`, `contracts.Principal`; [`08-plugin-abi.md`](../08-plugin-abi.md) §5.5 and §11 |
| Affects | risk service, broker TX pipeline, plugin manager, [`05`](../05-data-model.md), [`10`](../10-session-broker.md) |

## Context

§16 lists the TX sources as WEB, MCP, REST, MACRO, WORKFLOW, RFC2217 and TCP. `contracts.Source` adds
TRIGGER and SYSTEM. Plugins with `serial.write` can type into consoles, but no `PLUGIN` source exists. Users
will want risk rules such as "plugins may never send `reload`", whatever workflow invoked the plugin.

## Options

| # | Option | Pros | Cons |
|---|---|---|---|
| A | Add `SourcePlugin = "PLUGIN"` | Simple rule scoping | Loses which automation invoked the plugin (MCP vs WORKFLOW). That matters for approvals and maintenance-window pre-authorization, which are keyed by source |
| B | Plugin writes carry the **invoking** source; `Principal.Name = "plugin:<id>"`; `RiskRule` gains an optional `principals []string` filter (glob, e.g. `plugin:*`) | Preserves both facts; additive contract change | One more rule field |

## Decision (proposed)

Option B.
- Add `Principals []string \`json:"principals,omitempty"\`` to `contracts.RiskRule`. An empty list means all
  principals.
- Matching uses `path.Match` glob semantics on `Principal.Name`.
- Logs record both the source and the principal (`.csl` records carry the source, and the event/audit record
  carries the principal).

## Consequences

- A future auth system (ADR-006) gets per-user risk rules for free: `principals: ["user:alice"]`.
- REST and MCP expose the field on `risk-rules`.

## Verification

Table test: rule `{pattern: '^reload', principals: ['plugin:*'], action: block}` blocks a plugin-originated
send invoked by a workflow, and does not block the same text from WEB.
