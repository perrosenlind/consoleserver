# script — script library & runner (§39)

`NewRunner(Config{Store ScriptStore, WorkRoot, User, Concurrency:2, MaxQueued:16, MaxOutput:64KiB,
History:100, ShPath:"/bin/sh", PythonPath:""(python3 on PATH)})`; `Shutdown()` cancels and waits.
`ScriptStore` (List/Get/Put/Delete) is the persistence seam; `MemStore` is bounded (500 scripts).

## Script JSON

```json
{"name":"ping sweep","language":"sh","timeout":"30s",
 "params":[{"name":"subnet","type":"subnet","required":true},{"name":"count","type":"integer","default":1}],
 "body":"for ip in ...; do ping -c \"$CSD_PARAM_COUNT\" ...; done\necho '{\"alive\":3}'"}
```
`language`: `sh` (run by `/bin/sh`) or `python` (`python3 -I`). Param types match the workflow inputs:
`text, integer, boolean, ip, subnet, interface, file (relative path), device, device_group, timeout, secret`.
Defaults apply, required params are enforced, unknown params are rejected. Secret values are
`***` in run records.

## Execution contract

- **Sandbox:** a fresh dir `WorkRoot/<run>-*` (removed afterwards) is cwd, `HOME` and `TMPDIR`.
- **Clean environment:** only `PATH`, `HOME`, `TMPDIR`, `LANG`/`LC_ALL=C.UTF-8`, `CSD_WORKDIR`,
  `CSD_OUTPUT`, `CSD_RUN_ID`, `CSD_SCRIPT_ID`, and `CSD_PARAM_<NAME>` (upper-cased, non-alnum → `_`).
- **stdin:** JSON `{"run_id","script_id","params":{typed values}}`.
- **Output limits:** stdout and stderr are each capped at `MaxOutput`; the excess is discarded and
  `*_truncated` is set. The child never blocks on a full buffer.
- **Timeout:** the script timeout (default 60s, max 1h) or a cancel SIGKILLs the whole process group.
  Leftover group members are reaped after a normal exit too.
- **Outputs (for workflows):** the JSON object in the `$CSD_OUTPUT` file (≤1 MiB). Without that file,
  the last non-empty stdout line if it is a JSON object. Problems go to `output_error`.
- **States:** `queued, running, succeeded (exit 0), failed, timeout, canceled, error` (could not start).
- **Concurrency:** 2 at once; more than `Concurrency+MaxQueued` pending → `resource_limit`.
- **Missing interpreter:** `unavailable` (e.g. "python3 is not installed"); see `GET .../interpreters`.
- **User switching:** `User` runs scripts as that unprivileged user. It requires the process to be
  root, otherwise `unavailable`. Root is refused.

Go API for workflows/MCP: `Execute(ctx, scriptID, params, principal) (Run, error)` (sync; ctx cancel
kills the run). `Start` is async; also `Get`, `Wait`, `Cancel`, `Runs`.

## REST (`runner.Register(mux)`)

| Method | Path | |
|---|---|---|
| GET/POST | `/api/v1/scripts` | list / create (201) |
| GET/PUT/DELETE | `/api/v1/scripts/{id}` | |
| POST | `/api/v1/scripts/{id}/run` | `{"params":{…},"wait":"10s"}` → 202 `Run` (200 if finished within `wait`, ≤5m) |
| GET | `/api/v1/scripts/runs?script_id=` | recent runs, newest first |
| GET | `/api/v1/scripts/runs/{run}` | run status/result |
| POST | `/api/v1/scripts/runs/{run}/cancel` | 202 |
| GET | `/api/v1/scripts/interpreters` | `[{language,path,available}]` |
