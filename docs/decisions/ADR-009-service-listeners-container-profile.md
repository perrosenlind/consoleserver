# ADR-009: Lab-facing service listeners in the container profile use host networking, unprivileged

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §2 (internal networking), §35, §46, §54, §60, §88 (5) |
| Related | [`01-architecture.md`](../01-architecture.md) §2 container profile; [ADR-008](ADR-008-syslog-receiver-placement.md) |
| Affects | [`14-deployment.md`](../14-deployment.md), compose files, broker Serial-over-IP, file-transfer servers, syslog |

## Context

In the accepted container profile, `broker` and `app` sit on a private network and "Only `app` publishes
ports". Several services, though, must listen on host interfaces that the user selects and that may be
created at runtime (VLANs, USB Ethernet, the Wi-Fi AP):
- Serial-over-IP listeners (broker, §35);
- syslog (§54);
- TFTP, FTP, HTTP and SFTP servers (§60).

Docker/Podman published ports cause two problems:
- **They are fixed when the container is created.** A TFTP server on a new VLAN would mean recreating the
  container.
- **The source address gets rewritten.** This happens behind the userland proxy (a Docker default in some
  setups) and with rootless Podman's `rootlessport`/`pasta`. It breaks per-device syslog attribution. It
  also breaks TFTP, which replies from ephemeral ports, and FTP passive data ports.

§2 asks internal traffic to stay on private networks "wherever possible", and only intentionally public
services to bind host interfaces. It does not require lab-facing listeners to sit behind port publishing.

## Options

| # | Option | Pros | Cons |
|---|---|---|---|
| A | Publish static ports | Purely private network | Cannot follow dynamic interfaces; source addresses rewritten; TFTP/FTP break |
| B | Agent relays every listener (L4 proxy in the root process) | Containers stay private | Large amount of untrusted-input code in the root process; TFTP/FTP relays are complex |
| C | Processes hosting lab-facing listeners use `network_mode: host`, non-root, `cap_drop: [ALL]`, `cap_add: [NET_BIND_SERVICE]`, read-only rootfs, no device access | Correct source addresses; dynamic binding; still unprivileged | Container shares the host netns; internal APIs must bind loopback with mTLS (already required) |

## Decision (proposed)

Option C. In the container profile:
- `csd-broker` runs with host networking for the Serial-over-IP listeners. Its internal API listens on
  `127.0.0.1:7444` with mTLS.
- A `csd-app --services=edge` container also runs with host networking and hosts the syslog receiver and
  the file-transfer servers.
- The main `csd-app` (API, Web, MCP, workflow) can either stay on the private network and publish only the
  management listener, or run with host networking if the operator prefers a single model. Both layouts
  are supported.
- Every listener still needs an explicit bind address. Nothing defaults to `0.0.0.0`.
- The isolation that matters is unchanged: privilege, filesystem and devices. These containers are not
  privileged, have no `/dev` access, and hold no capability other than `NET_BIND_SERVICE`.

## Consequences

- The private container network then carries only traffic between containers that are not on the host
  network. mTLS remains the trust mechanism; §2 already says private networking alone is not sufficient trust.
- Doc 14 documents both layouts and the rootless-Podman caveat. Rootless Podman cannot bind ports below 1024
  unless `net.ipv4.ip_unprivileged_port_start` allows it, so it defaults to ports ≥ 1024.

## Verification

Compose smoke test:
1. Create a VLAN through the agent.
2. Start a TFTP server bound to the VLAN's address.
3. Fetch a file from a netns client with source address 198.51.100.20.
4. Check syslog source attribution the same way.
