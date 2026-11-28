# ADR-023: Workflow resume is at-most-once for side effects; cron and trigger loop semantics

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §37, §38, §40, §64, §66, §79, §88 (9) |
| Related | [ADR-017](ADR-017-pki-clock-and-expiry.md) (time_synced gating) |
| Affects | [`11-workflow-engine.md`](../11-workflow-engine.md), [`05`](../05-data-model.md), [`06`](../06-rest-api.md) |

## Context

§37 asks for resumable, persisted workflow runs, and §79 for state that survives a restart. The
requirements say nothing about steps that were **in flight** when the process died: a `send` may or may not
have reached the device. Cron semantics are also unspecified (day-of-month vs day-of-week, DST, overlapping
runs), and so is protection against a trigger re-firing on output caused by its own action.

## Decision (proposed)

1. **Resume.** At app start, runs that were `running` or `waiting` become `interrupted` and are resumed
   automatically (doc 11 §7.2). A workflow can opt out with `resume: manual`, in which case
   `POST /runs/{id}/resume` continues it. On resume:
   - **Idempotent** steps are re-executed (at-least-once): `wait`, `expect`, `condition`, `set`,
     `network_tool`, `config_capture`, `file_transfer` get.
   - **`script`** steps are re-attached to the agent exec run, not re-executed.
   - **Side-effecting** steps are *not* re-executed (at-most-once): `send`, `send_expect`, `notify`,
     `config_deploy` apply, `file_transfer` put, and plugin steps whose `effects` are non-empty. They are marked
     `failed` with `code=unavailable, details.reason=interrupted`, and follow the step's failure path unless the
     author set `retry: {on: [unavailable]}`.
2. **`config_deploy`.** Once the apply phase has started, verification (§66) and, on failure, rollback are
   always executed. This holds even after cancel or restart. Cancel during apply is deferred to the end of
   the rollback stage.
3. **Cron.**
   - Five fields with Vixie semantics: when both day-of-month and day-of-week are restricted, a day matches if
     *either* matches.
   - Evaluated in the schedule's timezone (default: the system display timezone). During DST, a non-existent
     local time fires at the next valid minute, and a repeated hour fires once.
   - `overlap: skip` (default for schedules) skips a fire while the previous run of the same schedule is active.
   - Schedules are gated on `time_synced` (ADR-017), with `catch_up: skip | run_once`.
4. **Trigger loop guard.** Every trigger has:
   - `ignore_self` (default true): RX within 2 s after TX from a run started by this trigger is ignored;
   - `cooldown` (default 30 s; `triggers.cooldown_ms` in doc 05);
   - `rate_limit` (`{max, per}`, doc 11 §11). Excess firings increment `suppressed_count` and emit one
     `trigger.suppressed` event per minute.

## Consequences

Authors must opt in to re-sending. Doc 05 carries `run_steps.cursor_json`, `workflow_runs.resume_mode`,
`workflow_runs.concurrency_key`, `schedules.catch_up`, `schedules.allow_unsynced`, `schedules.missed_count`,
`schedules.overlap`, `triggers.ignore_self` and `triggers.suppressed_count`.

## Verification

- Kill the app during a `send` step: on resume the step is `failed` (`details.reason=interrupted`) and no duplicate
  bytes reach the pty.
- Golden tests for cron across DST in a non-UTC timezone.
