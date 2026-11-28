# ADR-008: Syslog receiver runs unprivileged in the app (events service), not in the host agent

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §2, §40, §54, §75, §88 (6), §90 |
| Related | ADR-001/005 in [`01-architecture.md`](../01-architecture.md); [ADR-009](ADR-009-service-listeners-container-profile.md) |
| Affects | events/trigger service, [`03`](../03-component-boundaries.md), [`09`](../09-host-agent-api.md), [`14`](../14-deployment.md) |

> **Implementation note (integration, 2026-11-28):** the implemented receiver lives in the host agent
> (`internal/agent/netsvc/syslogd`, endpoints `/agent/v1/services/syslog/*`, app identity only). It is
> kept there for now: `csd-agent` drains its bounded output channel, and consumers read the bounded
> ring through the long-poll `GET /agent/v1/services/syslog/messages?since=N&wait=..`. Moving it into
> the app as decided here remains open.

## Context

§54 requires receiving syslog "on selected interfaces". The standard ports are 514/udp and 514/tcp, plus
6514/tcp for TLS. Binding a port below 1024 normally needs root or `CAP_NET_BIND_SERVICE`. §2 lists the
resources that only the host agent may touch, and syslog reception is not among them. That list covers
"DHCP/DNS/NTP services where host access is required". Syslog traffic is fully attacker-controlled input
from the lab network.

## Options

| # | Option | Pros | Cons |
|---|---|---|---|
| A | Agent binds and parses syslog, forwards to app | Agent already lives in the host netns | Puts an untrusted-input parser into the root process; enlarges the most critical component; contradicts "the agent stays small" (ADR-001) |
| B | Agent binds the socket and relays raw datagrams with the original source address to the app | Parser runs unprivileged | Extra hop and relay code in the agent; privileged code still sits on the untrusted-input path |
| C | App binds directly, with `CAP_NET_BIND_SERVICE` only (or on a port ≥ 1024) | Socket and parser both unprivileged; no agent change; simplest | The process must be in the host network namespace to bind interface addresses (see ADR-009) |

## Decision (proposed)

Option C. The **events service in `csd-app`** owns the syslog listeners.
- **Native profile:** the `csd-app` systemd unit sets `AmbientCapabilities=CAP_NET_BIND_SERVICE` and
  `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, and nothing else.
- **Container profile:** the process that hosts the listeners runs as described in ADR-009: host network,
  all capabilities dropped except `NET_BIND_SERVICE`.
- **Binding:** each listener binds to a **specific interface address**. Binding to an address on a VLAN or
  lab interface is sufficient. `SO_BINDTODEVICE` is not relied upon: before Linux 5.7 it needs `CAP_NET_RAW`, and an address bind is portable across kernels. `0.0.0.0` is
  refused unless explicitly configured.
- **Unprivileged port:** a port of 1024 or above (for example 5514) is supported and needs no capability.
- **Bounded intake, per listener:**
  - the UDP socket receive buffer;
  - a bounded parse queue (default 4096 messages);
  - a per-source token bucket (default 500 msg/s).

  Overflow increments a counter and emits a rate-limited `syslog.overflow` event. The listener never blocks
  other services.

## Consequences

- The agent API has no syslog endpoints, and doc 09 says so explicitly.
- Source attribution relies on the real UDP source address. The listener therefore must not sit behind a
  userland proxy (ADR-009).

## Verification

- Unit tests feed RFC 3164 and RFC 5424 samples through a `net.PacketConn` fake.
- An integration test (tag `integration`) asserts that the app process has only `cap_net_bind_service` in
  `CapEff` of `/proc/<pid>/status`.
