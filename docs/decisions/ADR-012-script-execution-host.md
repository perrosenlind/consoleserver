# ADR-012: Shell/Python scripts execute in an agent-spawned, unprivileged, resource-limited runner

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §30, §37, §39, §75, §88 (6) |
| Related | ADR-001 (agent owns PTYs); concurrency limits in [`01-architecture.md`](../01-architecture.md) §11 |
| Affects | [`09`](../09-host-agent-api.md) `exec/`, [`11`](../11-workflow-engine.md) script step, [`03`](../03-component-boundaries.md), [`04`](../04-threat-model.md) |

## Context

§39 requires reusable shell and Python scripts that can run manually, as workflow steps, via REST and via
MCP. If they run as child processes of `csd-app` they inherit the `csd` user. That user can read the SQLite
DB, the wrapped vault DEK file, the `app` PKI client key, and every log. In the container profile the app
image should also not need a Python interpreter. Local-shell PTYs are already spawned by the agent as user
`csd-shell` (`contracts.PTYOpenRequest`).

## Options

| # | Option | Pros | Cons |
|---|---|---|---|
| A | App forks scripts as `csd` | Simple | Scripts get the app's full data access |
| B | Agent spawns scripts as a dedicated `csd-script` user with rlimits, a cgroup and a private tmp, and no access to `/var/lib/csd` except a per-run work dir | Least privilege; same model as PTYs; uses the host's Python | One more agent endpoint |
| C | Separate runner container | Strong isolation in the container profile | Not available natively; RAM cost of another runtime on the Pi 3 |

## Decision (proposed)

Option B. `POST /agent/v1/exec/runs` (identity `app` only) starts a script.

**Request parameters**
- interpreter: `sh`, `bash` or `python3`;
- the script body, or a reference to a script file;
- args, an env allowlist and stdin;
- a timeout;
- output limits: stdout and stderr each default to 1 MiB, truncated with a marker.

**Work dir:** `/var/lib/csd/run/scripts/<run-id>/`, owned by `csd-script` and removed after the output is
collected.

**Sandbox:** the process runs as a transient systemd **service**, not a scope. Scope units accept only
resource-control settings, while the options below include exec settings. The agent starts it with
`systemd-run --wait --pipe --collect -p User=csd-script ...` (or the equivalent D-Bus `StartTransientUnit`
call) and these properties:
- `MemoryMax=64M`, `CPUQuota=50%`, `TasksMax=32`;
- `PrivateTmp` and `ProtectSystem=strict`;
- `ReadWritePaths=` set to the work dir;
- `NoNewPrivileges`.

**Network:** on by default, because scripts are network tools. It can be disabled per script with
`IPAddressDeny=any`.

**Secrets:** passed only as explicitly mapped env vars, which the app resolves per run.

**Concurrency:** limit 2 (the existing default from §11 of 01).

## Consequences

- Scripts cannot read app state. They communicate only through stdin, stdout, exit code and output files,
  which the agent collects and returns to the app.
- In the container profile the agent runs on the host, so Python comes from the host OS.
- An MCP client can run any library script (§39 requires it). That runs code as `csd-script`, which is the
  same reach as the local shell (§30). Doc 04 records this as a residual risk.

## Verification

Integration tests (tag `integration`):
- a script that tries to read `/var/lib/csd/db/csd.db` fails with EACCES;
- a memory hog is killed at 64 MiB and reported as `failed: oom`.
