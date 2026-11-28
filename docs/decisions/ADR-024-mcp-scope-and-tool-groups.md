# ADR-024: MCP scope: tool groups with conservative defaults; no approval, secret or update tools

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §26, §32, §33, §43, §44, §71, §90 |
| Related | ADR-006 in [`01-architecture.md`](../01-architecture.md); [ADR-011](ADR-011-credential-delivery-to-broker.md), [ADR-012](ADR-012-script-execution-host.md), [ADR-019](ADR-019-interactive-input-risk-redaction.md) |
| Affects | [`07-mcp.md`](../07-mcp.md), [`04-threat-model.md`](../04-threat-model.md) |

## Context

§32 requires a first-class MCP server that is a client of the same services as REST. In v1 there is no
authentication (§33), and MCP clients are LLM agents that read attacker-influenced console output, which
makes prompt injection a real threat. Some operations would let an injected instruction defeat the safety
controls that §43 and §44 rely on:
- an agent approving its own held command;
- an agent reading or replacing secrets;
- an agent installing plugins or updates;
- an agent changing the MCP policy.

## Decision (proposed)

1. MCP exposes **no** tools that:
   - decide approvals (MCP may only *list* its own pending approvals and their state);
   - create, replace or delete secrets;
   - install or enable plugins, or update or roll back the system;
   - change risk, redaction or MCP policy settings.

   Those actions are reachable only through the Web UI and REST.
2. Tools are grouped. Each group can be enabled or disabled in settings, and changes are audited.
   - **On by default:** `inventory`, `sessions`, `shell`, `logs`, `automation`, `network_tools`,
     `captures`, `files`, `config`, `vendor`, `approvals_read`.
   - **Off by default:** `network_services`, `network_config`, `system`.
   - Plugin tools are in group `plugins` and are off per plugin until enabled. The authoritative table is
     [`07-mcp.md`](../07-mcp.md) §3.
3. **Default risk handling.** For MCP input, the effective action is the *stricter* of the rule's action
   and `approval`: a `block` rule still blocks, and an `allow` rule becomes `approval`. The one exception
   is a rule that explicitly lists `MCP` in `sources` with `allow`.
4. **SSH/Telnet.** MCP opens these only through saved `connection_profiles`; ad-hoc hosts are not allowed.
   Credentials therefore always come from the vault (ADR-011), and the target set is operator-curated.
5. Plugin tools are named `plugin_<slug>_<tool>` and belong to the `plugins` group.

## Consequences

An MCP agent cannot remove its own guard rails. The residual risk is that a human approves an injected
command; doc 04 records it. Approvals in v1 are safety controls, not security controls: anyone with
management-network access can approve.

## Verification

A contract test lists `tools/list` under the default policy and asserts that none of the forbidden
capabilities is present.
