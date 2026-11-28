# ADR-017: Internal PKI under no-RTC clocks and long power-off; `pki/renew` for every identity

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §2 (internal security), §53, §79, §80 |
| Related | ADR-005 in [`01-architecture.md`](../01-architecture.md); authz matrix in [`02-interfaces.md`](../02-interfaces.md) §7 |
| Affects | `internal/pki`, agent `pki/` endpoints, [`09`](../09-host-agent-api.md), [`13`](../13-update-recovery.md), [`14`](../14-deployment.md), [`11`](../11-workflow-engine.md) (schedules) |

## Context

ADR-005 issues 30-day component certificates that are renewed at 2/3 of their lifetime **over the mTLS
channel itself**. Two problems follow.
1. **Long power-off.** A device stored for more than 30 days boots with every component certificate
   expired. Components cannot renew over mTLS, because the handshake fails.
2. **No RTC.** The Raspberry Pi 3 has no real-time clock. Until NTP sync (§53) the clock is either
   `fake-hwclock` (last shutdown time) or 1970. A clock that is behind makes freshly issued certificates
   "not yet valid". A clock that later jumps forward can expire certificates en masse. The same problem
   affects log timestamps and schedules.

In addition, the authz matrix does not grant `broker` or `app` any `pki/*` endpoint, yet both must renew.

## Decision (proposed)

1. **Authz.** Every component identity may call `POST /agent/v1/pki/renew` for **its own** identity only
   (the CSR CN/SAN must equal the caller's cert identity). `pki/issue`, `pki/revoke` and `pki/ca` are
   `csdctl` only. Add this row to the matrix in `02-interfaces.md` when the ADR is accepted.
2. **Local re-issue on agent start.** Native profile: the agent (root) re-issues on start every component
   certificate that is expired, or expires within 7 days, and writes it to `/var/lib/csd/pki/<component>/`.
   Components watch that directory (inotify) and reload their certificates without restarting. Container
   profile: the same directories are bind-mounted volumes.
3. **Validity skew.** `NotBefore = now − 48h` for all internal certificates, so that a clock running behind
   still accepts newly issued certificates. The CA certificate is valid for 10 years. CRL `NextUpdate` is
   7 days, and an expired CRL is treated as "no revocations" plus a `pki.crl_stale` health warning. It is
   not a hard failure, so internal links survive a clock jump.
4. **Clock state.** The agent exposes `time_synced` (chrony `Leap status: Normal` and stratum < 16) in
   health. Consumers that depend on wall-clock correctness act on it:
   - **Schedules:** run only when `time_synced=true` or the operator set `allow_unsynced=true`. After sync,
     missed runs follow the schedule's `catch_up` policy (`skip` by default, or `run_once`). There is never
     a burst. See doc 11.
   - **Logs:** keep recording, because the monotonic seq is authoritative. When the agent reports a clock
     step larger than 2 s, each session gets an `EvSettings`-category `clock_step` event, so the step is
     visible in replays.
5. **Monotonic-time fallback.** On first boot with no network, the installer-time timestamp stored in
   `/var/lib/csd/clock.last` serves as a lower bound. The agent refuses to set the clock earlier than that bound.

## Consequences

- Internal mTLS keeps working after any power-off length and any clock skew within ±48 h. Larger skews
  backwards are recovered by the local re-issue on agent start.
- Public HTTPS (§34) certificates are unaffected. ACME renewals are skipped while the clock is unsynced.

## Verification

- Tests with a fake clock: certificates issued at T are accepted by peers whose clock reads T − 47h.
- An agent started at T + 40d re-issues everything.
- A schedule does not fire while unsynced, and fires once after sync with `catch_up=run_once`.
