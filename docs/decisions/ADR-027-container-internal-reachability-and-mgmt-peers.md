# ADR-027: Container profile internal reachability; management-peer context for agent safety checks

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §2 (internal networking/security), §46, §47 |
| Related | ports in [`02-interfaces.md`](../02-interfaces.md) §3; [ADR-009](ADR-009-service-listeners-container-profile.md) |
| Affects | [`09`](../09-host-agent-api.md), [`14`](../14-deployment.md), `contracts` |

## Context

1. **Reachability.** In the container profile with ADR-009, the agent and broker live in the host netns and
   listen on loopback. A main `csd-app` that stays on the private bridge network cannot reach loopback. 02
   §3 says "loopback / private net" without saying how both are satisfied at once.
2. **Management peers.** To refuse unconfirmed changes to "the interface carrying the management session",
   the agent must know which client addresses are management sessions. Only the app knows them: it
   terminates the Web/REST/MCP connections.

## Decision (proposed)

1. **Reachability options.** There are two supported options:
   - **(a) recommended:** every csd container uses host networking, and internal APIs stay on `127.0.0.1`
     with mTLS.
   - **(b):** the agent and broker add `listen_extra` on the bridge gateway address (for example
     `10.88.0.1:7443`). nftables in table `inet csd` then accepts traffic on that address **only** from the
     bridge subnet.

   In both cases mTLS identity is the trust mechanism.
2. **Management-peer header.** Every app → agent `network/*` mutation carries the header
   `X-CSD-Mgmt-Peers: <comma-separated remote IPs of currently attached Web/REST/MCP clients>`, plus the
   listener address that serves them. The agent computes `carries_management_session`: does the route to any
   peer egress via the interface being changed, or is the listener address on it? Add `MgmtContext{peers,
   listener}` to `contracts` as the typed form.

## Consequences

Option (a) simplifies the deployment and is the default in compose files. Agent safety does not depend on
the app being honest, because route lookup also covers the agent's own view of established TCP sessions
to the listener port (`ss` equivalent via netlink sock_diag). The header adds peers the agent cannot see,
such as those behind the container bridge.

## Verification

An integration test in netns changes the address of the interface carrying a simulated management client,
and checks that the change is held for confirmation.
