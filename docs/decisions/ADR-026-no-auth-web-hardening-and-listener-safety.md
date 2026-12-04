# ADR-026: No-auth web hardening (CSRF/DNS rebinding) and auto-revert for listener and management changes

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §33, §34, §46, §47, §88 (5), §90 |
| Related | ADR-006 in [`01-architecture.md`](../01-architecture.md); management-interface safety in [`09-host-agent-api.md`](../09-host-agent-api.md) |
| Affects | [`04`](../04-threat-model.md), [`06`](../06-rest-api.md), [`09`](../09-host-agent-api.md), [`14`](../14-deployment.md) |

## Context

Without login (§33), the browser itself becomes an attack path. Any web page the operator visits can try
to send requests to the console server: cross-site request forgery, or DNS rebinding against an
IP-addressed appliance. §90 asks for conservative exposure, but cross-origin protection is not specified.

Separately, doc 09 protects the interface that carries the management session with
confirm-with-auto-revert. Changing the public **listener** bind address (`listeners`), or the HTTPS
certificate, can equally lock the operator out.

## Decision (proposed)

1. **Cross-origin protection.**
   - Every state-changing request (non-GET, and WebSocket upgrades) must carry the non-simple header
     `X-CSD-Client` (`web`, `rest`, `mcp`). That header forces a CORS preflight, and **CORS is never
     enabled**.
   - Requests carrying an `Origin` header that is not one of the configured listener origins are rejected
     with `403 forbidden`. The WebSocket `Origin` header is checked the same way.
   - The `Host` header must match a configured listener address or name; otherwise the request is rejected
     with `421`. This defeats DNS rebinding.
   - **`/mcp` exception.** Off-the-shelf MCP clients do not send custom headers, so `X-CSD-Client` is
     optional on `/mcp`. The MCP Streamable HTTP transport already requires servers to validate `Origin`.
     `/mcp` therefore relies on Origin validation (requests with a foreign `Origin` are rejected; requests
     without one are accepted, since non-browser clients send none) plus the `Host` check above. Browsers
     always send `Origin` on cross-origin POSTs, so this still blocks CSRF.
2. **Confirm with auto-revert.** Changes to `listeners`, to the active HTTPS certificate, and to the address
   or VLAN of the management interface are applied as a pending change with a confirm timer (default 120 s).
   The operator must confirm through the **new** endpoint. Without confirmation the agent (for network
   changes) or the app (for listener and certificate changes) reverts automatically.

## Consequences

curl users must add `-H 'X-CSD-Client: rest'` to state-changing calls that use the session cookie; the
docs and the CLI do so. Bearer-token requests are exempt (ADR-028 §5).

*Update 2026-12-04:* authentication now exists ([ADR-028](ADR-028-authentication-and-roles.md)). The
residual risk of a malicious management-network client is bounded by its credentials and role. These
checks remain the CSRF defence for the cookie-based web session.

## Verification

- A browser-based test page on another origin cannot POST to the API.
- A rebinding test using a `Host` that does not match is rejected.
- A listener change that is not confirmed reverts after 120 s.
