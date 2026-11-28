// Schedule editor (§38): once / interval / cron with next-runs preview and an
// enable toggle that keeps the definition.

import { useEffect, useRef, useState } from 'preact/hooks';
import { toast, toastError } from '../../../state/toasts';
import { confirmDialog } from '../../../ui/dialogs';
import { problemsOf, type WorkflowApi } from '../api';
import { cronError, previewSchedule } from '../cron';
import { parseDuration, strictDurationError } from '../duration';
import type { RefData } from '../refs';
import { isZeroTime, type Definition, type Schedule, type ScheduleKind } from '../types';
import { coerceInputs } from '../inputs';
import { DurationInput, Field, Select, Toggle } from './fields';
import { RunInputsForm } from './RunDialog';

export const CRON_PRESETS: { label: string; expr: string }[] = [
  { label: 'Every hour', expr: '0 * * * *' },
  { label: 'Daily 02:30', expr: '30 2 * * *' },
  { label: 'Weekdays 06:00', expr: '0 6 * * 1-5' },
  { label: 'Sundays 03:00', expr: '0 3 * * 0' },
  { label: 'Monthly (1st, 00:00)', expr: '@monthly' },
];

/** RFC3339 <-> <input type=datetime-local> (in the browser's local zone). */
export function toLocalInput(t: string | undefined): string {
  if (!t || isZeroTime(t)) return '';
  const d = new Date(t);
  if (Number.isNaN(d.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function fromLocalInput(v: string): string | undefined {
  if (!v) return undefined;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

/** Client-side schedule checks (server Validate is authoritative). */
export function scheduleProblems(s: Schedule): Record<string, string> {
  const e: Record<string, string> = {};
  if (!s.name?.trim()) e['name'] = 'required';
  if (!s.workflow_id) e['workflow_id'] = 'required';
  if (s.kind === 'once' && isZeroTime(s.at)) e['at'] = 'required';
  if (s.kind === 'interval') {
    const ms = parseDuration(s.every ?? '');
    if (ms === null) e['every'] = 'use a Go duration like 15m or 1h';
    else if (ms < 1000) e['every'] = 'must be at least 1s';
  }
  if (s.kind === 'cron') {
    const ce = cronError(s.cron ?? '');
    if (ce) e['cron'] = ce;
  }
  if (strictDurationError(s.jitter)) e['jitter'] = strictDurationError(s.jitter)!;
  if (s.timezone) {
    try {
      new Intl.DateTimeFormat('en-US', { timeZone: s.timezone });
    } catch {
      e['timezone'] = 'unknown IANA time zone';
    }
  }
  if (!isZeroTime(s.start_at) && !isZeroTime(s.end_at) && Date.parse(s.end_at!) <= Date.parse(s.start_at!)) e['end_at'] = 'must be after start';
  return e;
}

export function newSchedule(workflowId = ''): Schedule {
  return { id: '', name: '', workflow_id: workflowId, enabled: true, kind: 'cron', cron: '0 3 * * *', timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC', missed_policy: 'skip' };
}

export function ScheduleEditor({ schedule, isNew, api, refs, onSaved, onDeleted, now = () => Date.now() }: { schedule: Schedule; isNew: boolean; api: WorkflowApi; refs: RefData; onSaved?: (s: Schedule) => void; onDeleted?: (id: string) => void; now?: () => number }) {
  const [s, setS] = useState<Schedule>(schedule);
  const [fresh, setFresh] = useState(isNew);
  const [saved, setSaved] = useState(isNew ? '' : JSON.stringify(schedule));
  const [preview, setPreview] = useState<{ times: string[]; source: 'server' | 'local' } | null>(null);
  const [serverErr, setServerErr] = useState<string[] | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  // (the page re-keys this component per schedule, so state is initialised once)
  useEffect(() => {
    void refs.ensure('workflows');
  }, []);
  const errs = scheduleProblems(s);
  const set = (patch: Partial<Schedule>) => {
    setS((prev) => ({ ...prev, ...patch }));
    setServerErr(null);
  };
  const dirty = JSON.stringify(s) !== saved;

  // next-runs preview: server first, local fallback
  useEffect(() => {
    if (timer.current) clearTimeout(timer.current);
    const bad = errs['every'] || errs['cron'] || errs['at'] || errs['timezone'];
    if (bad) {
      setPreview(null);
      return;
    }
    timer.current = setTimeout(() => {
      api.previewSchedule(s, 5).then(
        (times) => setPreview({ times, source: 'server' }),
        () => setPreview({ times: previewSchedule(s, now(), 5), source: 'local' }),
      );
    }, 250);
    return () => {
      if (timer.current) clearTimeout(timer.current);
    };
  }, [s.kind, s.cron, s.every, s.at, s.timezone, s.start_at, s.end_at]);

  // list items may be summaries: fetch the full definition for its typed inputs
  const [full, setFull] = useState<Definition | null>(null);
  useEffect(() => {
    setFull(null);
    if (!s.workflow_id) return;
    let live = true;
    api.getWorkflow(s.workflow_id).then(
      (d) => live && setFull(d),
      () => live && setFull(null),
    );
    return () => {
      live = false;
    };
  }, [s.workflow_id]);
  const wf = full ?? (refs.workflows.value ?? []).find((w) => w.id === s.workflow_id);
  const save = async () => {
    if (Object.keys(errs).length) return toast('Fix the highlighted fields first.', 'warning');
    try {
      const body = { ...s, inputs: wf ? coerceInputs(wf.inputs ?? [], s.inputs ?? {}) : s.inputs };
      const r = fresh ? await api.createSchedule(body) : await api.updateSchedule(body);
      const next = r && typeof r === 'object' && 'kind' in r ? r : body;
      setS(next);
      setSaved(JSON.stringify(next));
      setFresh(false);
      toast(`Saved schedule ${next.name}`, 'success');
      onSaved?.(next);
    } catch (e) {
      const p = problemsOf(e);
      if (p) setServerErr(p);
      else toastError(e, 'Save failed');
    }
  };
  const toggle = async (on: boolean) => {
    if (fresh) return set({ enabled: on });
    try {
      const r = await api.setScheduleEnabled(s.id, on);
      const next = r && typeof r === 'object' && 'enabled' in r ? { ...s, ...r } : { ...s, enabled: on };
      setS(next);
      setSaved(JSON.stringify(next));
      toast(on ? 'Schedule enabled' : 'Schedule disabled (definition kept)', 'success');
      onSaved?.(next);
    } catch (e) {
      toastError(e, 'Could not change schedule');
    }
  };
  const remove = async () => {
    if (!(await confirmDialog({ title: `Delete schedule ${s.name}?`, body: 'Disable it instead to keep the definition.', confirmLabel: 'Delete', danger: true }))) return;
    try {
      await api.deleteSchedule(s.id);
      onDeleted?.(s.id);
    } catch (e) {
      toastError(e, 'Delete failed');
    }
  };
  const tz = s.timezone || 'UTC';
  const fmt = (t: string) => {
    try {
      return new Date(t).toLocaleString(undefined, { timeZone: tz, dateStyle: 'medium', timeStyle: 'short' }) + ` (${tz})`;
    } catch {
      return t;
    }
  };

  return (
    <div class="wfe-schedule">
      <div class="wfe-toolbar" role="toolbar" aria-label="Schedule">
        <div class="wfe-title">
          <span class="strong">{s.name || 'New schedule'}</span>
          {dirty && <span class="wfe-dirty" aria-label="Unsaved changes">●</span>}
        </div>
        <label class="wfe-inline">
          <Toggle checked={s.enabled} label="Enabled" onChange={toggle} /> {s.enabled ? 'Enabled' : 'Disabled'}
        </label>
        <span class="spacer" />
        <button type="button" class="btn btn-sm btn-primary" disabled={!dirty && !fresh} onClick={save}>
          Save
        </button>
        {!fresh && (
          <button type="button" class="btn btn-sm btn-danger" onClick={remove}>
            Delete
          </button>
        )}
      </div>
      <div class="wfe-schedule-body">
        <div class="wfe-schedule-main">
        <div class="wfe-form">
          <Field label="Name" required error={errs['name'] && s.name !== '' ? errs['name'] : null}>
            {(id) => <input id={id} class="wfe-input" value={s.name} onInput={(e) => set({ name: (e.target as HTMLInputElement).value })} />}
          </Field>
          <Field label="Workflow" required error={errs['workflow_id'] && !fresh ? errs['workflow_id'] : null}>
            {(id) => (
              <Select
                id={id}
                value={s.workflow_id}
                options={[{ value: '', label: refs.workflows.value === null ? 'Loading…' : '— select —' }, ...(refs.workflows.value ?? []).map((w) => ({ value: w.id, label: w.name || w.id }))]}
                onChange={(v) => set({ workflow_id: v, inputs: {} })}
              />
            )}
          </Field>
          <Field label="Kind" wide>
            {() => (
              <div class="wfe-seg" role="radiogroup" aria-label="Schedule kind">
                {(['once', 'interval', 'cron'] as ScheduleKind[]).map((k) => (
                  <button type="button" role="radio" aria-checked={s.kind === k} class={`wfe-seg-btn${s.kind === k ? ' on' : ''}`} onClick={() => set({ kind: k })}>
                    {k === 'once' ? 'Once' : k === 'interval' ? 'Interval' : 'Cron'}
                  </button>
                ))}
              </div>
            )}
          </Field>
          {s.kind === 'once' && (
            <Field label="At" required error={errs['at']}>
              {(id) => <input id={id} class="wfe-input" type="datetime-local" value={toLocalInput(s.at)} onInput={(e) => set({ at: fromLocalInput((e.target as HTMLInputElement).value) })} />}
            </Field>
          )}
          {s.kind === 'interval' && (
            <Field label="Every" required error={errs['every']} hint="Fires at start + k × every">
              {(id) => <DurationInput id={id} value={s.every ?? ''} label="Every" placeholder="e.g. 15m, 6h" onInput={(v) => set({ every: v })} />}
            </Field>
          )}
          {s.kind === 'cron' && (
            <Field label="Cron" required error={errs['cron']} hint="minute hour day-of-month month day-of-week (or @daily, @hourly…)">
              {(id) => (
                <div class="wfe-row">
                  <input id={id} class="wfe-input mono" value={s.cron ?? ''} onInput={(e) => set({ cron: (e.target as HTMLInputElement).value })} />
                  <Select label="Cron preset" value="" options={[{ value: '', label: 'Presets…' }, ...CRON_PRESETS.map((p) => ({ value: p.expr, label: p.label }))]} onChange={(v) => v && set({ cron: v })} />
                </div>
              )}
            </Field>
          )}
          {s.kind !== 'once' && (
            <Field label="Time zone" error={errs['timezone']} hint="IANA name, e.g. Europe/Stockholm (default UTC)">
              {(id) => <input id={id} class="wfe-input mono" value={s.timezone ?? ''} placeholder="UTC" onInput={(e) => set({ timezone: (e.target as HTMLInputElement).value || undefined })} />}
            </Field>
          )}
          {s.kind !== 'once' && (
            <>
              <Field label="Start at" hint="Interval anchor / earliest activation">
                {(id) => <input id={id} class="wfe-input" type="datetime-local" value={toLocalInput(s.start_at)} onInput={(e) => set({ start_at: fromLocalInput((e.target as HTMLInputElement).value) })} />}
              </Field>
              <Field label="End at" error={errs['end_at']}>
                {(id) => <input id={id} class="wfe-input" type="datetime-local" value={toLocalInput(s.end_at)} onInput={(e) => set({ end_at: fromLocalInput((e.target as HTMLInputElement).value) })} />}
              </Field>
            </>
          )}
          <Field label="Missed runs" hint="After downtime or while the clock is unsynced">
            {(id) => <Select id={id} value={s.missed_policy || 'skip'} options={[{ value: 'skip', label: 'Skip (record as missed)' }, { value: 'run_once', label: 'Run once' }]} onChange={(v) => set({ missed_policy: v as Schedule['missed_policy'] })} />}
          </Field>
          <Field label="Jitter" error={errs['jitter']} hint="Random delay added to each activation">
            {(id) => <DurationInput id={id} value={s.jitter ?? ''} onInput={(v) => set({ jitter: v || undefined })} />}
          </Field>
        </div>
        {wf && (wf.inputs ?? []).length > 0 && (
          <section class="wfe-section">
            <div class="wfe-label">Inputs for {wf.name || wf.id}</div>
            <RunInputsForm inputs={wf.inputs ?? []} values={s.inputs ?? {}} refs={refs} onChange={(v) => set({ inputs: v })} showErrors={!fresh} />
          </section>
        )}
        {serverErr && (
          <div class="wfe-notice err" role="alert">
            <ul>
              {serverErr.map((p) => (
                <li>{p}</li>
              ))}
            </ul>
          </div>
        )}
        </div>
        <aside class="wfe-schedule-aside" aria-label="Next runs">
          <div class="wfe-label">
            Next runs {preview?.source === 'local' && <span class="muted small">(local estimate; server preview unavailable)</span>}
          </div>
          {!s.enabled && <p class="muted small">Disabled: nothing will fire until it is enabled again.</p>}
          {preview === null ? (
            <p class="muted small">—</p>
          ) : preview.times.length ? (
            <ol class="wfe-ilist mono small">
              {preview.times.map((t) => (
                <li>{fmt(t)}</li>
              ))}
            </ol>
          ) : (
            <p class="muted small">No upcoming activations.</p>
          )}
          {!fresh && (
            <p class="muted small">
              Runs: {s.run_count ?? 0}, missed: {s.missed_count ?? 0}
              {!isZeroTime(s.last_run) && <> · last {new Date(s.last_run!).toLocaleString()}</>}
              {s.last_error && <span class="wfe-err"> · {s.last_error}</span>}
            </p>
          )}
        </aside>
      </div>
    </div>
  );
}
