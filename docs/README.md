# Documentation index

Design documentation for the self-hosted console server platform. Requirements are numbered `§n` in
[`00-requirements.md`](00-requirements.md), and every design document cites them by those numbers.

**Precedence when documents disagree.** First the requirements (00), then the accepted architecture and
ADR-001…006 (01), then the shared contracts (02 and `internal/contracts/`). Next come the ADRs in
[`decisions/`](decisions/), and only then the design documents 03–15. A design document never overrides
01. A genuine conflict is recorded as an ADR proposal in `decisions/`.

**Implementation status.** [02 §1](02-interfaces.md), [09](09-host-agent-api.md), [12](12-storage.md),
[13](13-update-recovery.md) and [14](14-deployment.md) describe the system **as built**, citing the package `API.md`
files, the installer and `deploy/`. Each ends with a *Known gaps* section listing designed behaviour that does not
exist yet. Documents not listed here are still pre-implementation designs and may differ from the code.

## Foundation (binding)

| Doc | Content |
|---|---|
| [00 — Requirements](00-requirements.md) | Product requirements v1, §-numbered (source of truth) |
| [01 — Architecture](01-architecture.md) | Technology choices, process topology, ADR-001…006, repo layout, milestones, Pi 3 budget |
| [02 — Interfaces](02-interfaces.md) | Filesystem layout, `csd.yaml`, ports, broker internal API, M1 REST/MCP subset, mTLS authz matrix |

## Design

| Doc | Content | Main requirements |
|---|---|---|
| [03 — Component boundaries](03-component-boundaries.md) | Every logical service; responsibilities, owned data, interfaces, privilege, failure domains, crash-survival matrix | §2, §8, §80 |
| [04 — Threat model](04-threat-model.md) | Assets, trust boundaries, attacker models, STRIDE, mitigations, residual risks, v1 no-auth stance and future auth | §2, §21, §33, §43, §71, §75, §90 |
| [05 — Data model](05-data-model.md) | Entities and relationships, DB vs files, SQLite/PostgreSQL portability | §5, §16–§22, §36–§45, §49–§57, §67–§71 |
| [06 — REST API](06-rest-api.md) | Full v1 REST surface, conventions, pagination, idempotency, errors, jobs, streaming, future auth | §31, §33, §90 |
| [07 — MCP](07-mcp.md) | MCP tools/resources/prompts, safety pipeline, output bounds, prompt-injection handling | §32, §43, §44 |
| [08 — Plugin ABI](08-plugin-abi.md) | WASM (wazero) ABI, manifest, capabilities, host functions, extension points, limits, signing | §22–§25, §56, §73–§75 |
| [09 — Host agent API](09-host-agent-api.md) | Implemented privileged agent API, authorization matrix, safety rules (auto-revert), known gaps | §2, §5–§7, §46–§55, §76, §77 |
| [10 — Session broker](10-session-broker.md) | Session lifecycle, TX modes, locks, ordering, backpressure, resume, Serial-over-IP, §92 invariants | §8–§10, §15, §16, §29, §30, §35, §92 |
| [11 — Workflow engine](11-workflow-engine.md) | Definition format, typed inputs, expression language, step types, execution model, dry run, schedules, triggers, macros | §36–§40, §43–§45 |
| [12 — Storage](12-storage.md) | Storage targets, routing, retention, SD wear, log segment format, pcap rings, backup/restore, diagnostics bundle | §16–§19, §41, §55, §57, §67–§72 |
| [13 — Update & recovery](13-update-recovery.md) | Online/offline updates, signed bundles, rollback, watchdog escalation, recovery mode, restart persistence | §77–§82 |
| [14 — Deployment](14-deployment.md) | Native vs container, topology, networks, ports, binding, PKI bootstrap, multi-arch, Podman | §2, §3, §33, §34 |
| [15 — Pi 3 constraints](15-pi3-constraints.md) | RAM/CPU/USB/SD budgets, admission control, degradation strategy, measurement plan | §41, §88 |

## Decisions ([`decisions/`](decisions/))

ADR-001…006 are accepted and live in [01](01-architecture.md). The files below are **proposals** that settle
ambiguities or contradictions found while writing the design docs. Template: [`0000-template.md`](decisions/0000-template.md).

| ADR | Status | Summary |
|---|---|---|
| [ADR-007](decisions/ADR-007-reference-userland-arm64.md) | proposed | Reference userland is arm64 (literal §1 says "ARM32 initially"); arm/v7 is a supported, CI-built target |
| [ADR-008](decisions/ADR-008-syslog-receiver-placement.md) | proposed | Syslog receiver runs unprivileged in the app with `CAP_NET_BIND_SERVICE`, not in the root agent |
| [ADR-009](decisions/ADR-009-service-listeners-container-profile.md) | proposed | Container profile: lab-facing listeners (SoIP, syslog, file transfer) use host networking, unprivileged |
| [ADR-010](decisions/ADR-010-vault-key-protection.md) | proposed | Vault envelope encryption; KEK held by the root agent, DEK unwrapped into app memory; optional sealed mode |
| [ADR-011](decisions/ADR-011-credential-delivery-to-broker.md) | proposed | App passes ephemeral SSH/Telnet credentials in `OpenSessionRequest`; no broker→app call |
| [ADR-012](decisions/ADR-012-script-execution-host.md) | proposed | Scripts run via the agent as `csd-script` in a resource-limited systemd scope |
| [ADR-013](decisions/ADR-013-nl-palette-scope.md) | proposed | NL palette = deterministic grammar + entity resolver; plans are shown, never auto-executed |
| [ADR-014](decisions/ADR-014-console-pretrigger-source.md) | proposed | Console pre-trigger comes from the agent ring when logging is off; opt-in disk shadow log for guarantees |
| [ADR-015](decisions/ADR-015-log-path-non-serial-sessions.md) | proposed | Log owner keys for SSH/Telnet/shell sessions (`ssh-<profile-id>`, `shell-local`, …) |
| [ADR-016](decisions/ADR-016-recovery-independence.md) | proposed | Recovery is a separate minimal root unit that works when the agent is down |
| [ADR-017](decisions/ADR-017-pki-clock-and-expiry.md) | proposed | PKI tolerates the Pi's missing RTC and long power-off; `pki/renew` for all identities; schedules gated on time sync |
| [ADR-018](decisions/ADR-018-tx-modes-automation-broadcast.md) | proposed | TX modes bind automation writers too; broadcast risk evaluation is atomic by default |
| [ADR-019](decisions/ADR-019-interactive-input-risk-redaction.md) | proposed | Interactive input: line assembler + gated CR; best-effort checks; typed-secret redaction via prompt detection |
| [ADR-020](decisions/ADR-020-plugin-source-and-principal-rules.md) | proposed | Plugins inherit the invoking `Source`; risk rules gain a `principals` filter instead of a `PLUGIN` source |
| [ADR-021](decisions/ADR-021-broker-restart-and-owner-loss.md) | proposed | What survives broker/agent restarts; exclusive owner lost → mode reverts after lock TTL; one agent stream per port |
| [ADR-022](decisions/ADR-022-risk-policy-ownership-and-tx-queues.md) | proposed | App owns risk policy and pushes versioned snapshots to the broker; per-writer TX sub-queues so approval holds don't block others |
| [ADR-023](decisions/ADR-023-workflow-resume-and-schedule-semantics.md) | proposed | Resume is at-most-once for side-effecting steps; deploy always finishes verify/rollback; Vixie cron + DST; trigger loop guard |
| [ADR-024](decisions/ADR-024-mcp-scope-and-tool-groups.md) | proposed | MCP cannot approve, touch secrets, install plugins/updates or change policy; tool groups with conservative defaults |
| [ADR-025](decisions/ADR-025-schema-migrations-and-update-rollback.md) | proposed | App-owned, expand-only migrations; breaking schema restores the DB snapshot on rollback; KEK-wrapped pre-update backup |
| [ADR-026](decisions/ADR-026-no-auth-web-hardening-and-listener-safety.md) | proposed | CSRF/DNS-rebinding defence without auth; auto-revert for listener, certificate and management-interface changes |
| [ADR-027](decisions/ADR-027-container-internal-reachability-and-mgmt-peers.md) | proposed | Container internal reachability (host-net recommended); `X-CSD-Mgmt-Peers` context for agent safety checks |

## Conventions used in all docs

- Example addresses: `192.0.2.0/24` (management), `198.51.100.0/24` (lab), `203.0.113.0/24` (upstream).
  Fake serials: `FT000001`, `FGT60F0000000001`. MACs: `00:00:5e:00:53:xx`.
- IDs are ULIDs. Wire timestamps are RFC 3339 UTC; frame timestamps are unix nanoseconds UTC.
- Component names: `csd-agent`, `csd-broker`, `csd-app`, `csd-recovery`, `csdctl`. mTLS identities: `agent`,
  `broker`, `app`, `recovery`, `csdctl`.
