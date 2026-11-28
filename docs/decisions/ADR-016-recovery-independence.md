# ADR-016: Recovery mode must function when the host agent is down

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §81, §82 |
| Related | ADR-005 and the authz matrix (`recovery → agent: system/*, health`) in [`02-interfaces.md`](../02-interfaces.md) §7; port 8080 in §3 |
| Affects | `cmd/csd-recovery`, [`13-update-recovery.md`](../13-update-recovery.md), [`14`](../14-deployment.md), [`04`](../04-threat-model.md) |

## Context

§82 asks for a "minimal recovery environment **independent of the main stack**". It must be able to show
status and errors, restore a backup, roll back an update, apply basic network config, restart services,
reboot and shut down.

The accepted matrix gives `csd-recovery` only an mTLS client role towards the agent. The most important
recovery case, though, is a broken agent: a bad update, a crash loop, or a corrupt config. If recovery can
act only through the agent, it fails exactly when it is needed. Restoring and rolling back also means
replacing files owned by root (`/opt/csd/current` symlink, `/etc/csd`).

## Options

| # | Option | Pros | Cons |
|---|---|---|---|
| A | Recovery only calls the agent | Single privileged component | Useless when the agent is broken |
| B | Recovery is a separate root systemd unit, normally idle, with a tiny audited fixed action set; it uses the agent when healthy and falls back to direct actions (systemctl, symlink switch, `reboot`) when not | Works when the agent is down; still small | A second root binary (small, no plugins, no parsing of lab input) |

## Decision (proposed)

Option B.
- **Packaging.** `csd-recovery` is installed **outside** the versioned install dirs, at
  `/opt/csd/recovery/csd-recovery`. Updates never replace it; it is updated only by an explicit recovery-bundle
  step. That way a bad core update cannot break recovery.
- **Privileges.** It runs as root with `CapabilityBoundingSet` limited to `CAP_SYS_BOOT`,
  `CAP_NET_ADMIN` (basic network config), `CAP_DAC_OVERRIDE`, `CAP_CHOWN` and `CAP_KILL`. Unit
  sandboxing sets `ProtectHome`, a read-only `/usr`, and `ReadWritePaths=/opt/csd /etc/csd /var/lib/csd`.
- **Listening.**
  - Normally it is **not running**. `csd-recovery.socket` socket-activates it on `127.0.0.1:8080`, so it
    costs no RAM at idle (doc 15), and it exits after 10 minutes without requests.
  - In recovery mode it binds the management interface, on the same address as the main UI, port 8443.
  - Recovery mode is entered when the watchdog escalation reaches "stack failed", or when the user selects
    it, or on the kernel cmdline flag `csd.recovery=1`.
- **Fixed action set:** status, view logs (journal for csd units), roll back to the previous version,
  restore a backup bundle, set a static IP or DHCP on the management interface, restart csd units, reboot,
  shut down. It loads no plugins and parses no lab-network traffic.
- **Agent path.** When the agent is healthy, network actions go through the agent so that its safety rules
  apply (auto-revert). Direct mode uses the same auto-revert timer logic, compiled in from a shared package.
- **No login, consistent with v1** (§33). Recovery mode binds only the management interface, and every
  action is logged to `/var/lib/csd/recovery/audit.log`.

## Consequences

- There are two root components. The threat model (doc 04) lists recovery as a privileged boundary with a
  minimal surface.
- The `recovery → agent` matrix entry stays valid for the healthy-agent path.

## Verification

Integration test: stop `csd-agent`, replace `current` with a broken build, and check that recovery can
switch the symlink back and restart the stack.
