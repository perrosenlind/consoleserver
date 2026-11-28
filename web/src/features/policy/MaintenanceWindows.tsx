import { useEffect, useState } from 'preact/hooks';
import type { Source } from '../../api/types';
import { serverTimeZone } from '../../state/settings';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { timeZoneOptions } from '../../util/format';
import {
  SOURCES,
  createWindow,
  deleteWindow,
  listRiskRules,
  listWindows,
  patchWindow,
  type MaintenanceWindow,
  type MaintenanceWindowInput,
  type OneOffSpan,
  type RiskRule,
  type WeeklySpan,
} from './api';
import { act } from './lib/http';
import { useLoad, useNow } from './lib/hooks';
import { WEEKDAYS, describeWeekly, hm, isOvernight, utcToZoned, windowOpenAt, zonedParts, zonedToUtc } from './lib/tz';
import { ChipSelect, ErrorCallout, SectionHead, StringList, Toggle } from './lib/ui';

export function emptyWindow(tz = serverTimeZone.value ?? 'UTC'): MaintenanceWindowInput {
  return { name: '', tz, weekly: [], one_off: [], enabled: true, pre_authorized_rule_ids: [], pre_authorized_actions: [], pre_authorized_sources: [] };
}

export function validateWindow(w: MaintenanceWindowInput): string | null {
  if (!w.name.trim()) return 'Name is required';
  const weekly = w.weekly ?? [];
  const oneOff = w.one_off ?? [];
  if (weekly.length === 0 && oneOff.length === 0) return 'Add at least one weekly or one-off span';
  for (const s of weekly) {
    if (s.days.length === 0) return 'Each weekly span needs at least one day';
    if (Number.isNaN(hm(s.start)) || Number.isNaN(hm(s.end))) return 'Times must be HH:MM';
    if (hm(s.start) === hm(s.end)) return 'Start and end must differ (end before start = overnight)';
  }
  for (const s of oneOff) {
    const a = Date.parse(s.start);
    const b = Date.parse(s.end);
    if (Number.isNaN(a) || Number.isNaN(b)) return 'One-off spans need a start and end';
    if (b <= a) return 'One-off end must be after start';
  }
  return null;
}

function nowIn(tz: string, now: number): string {
  const p = zonedParts(now, tz);
  return `${WEEKDAYS[p.weekday]} ${String(p.hour).padStart(2, '0')}:${String(p.minute).padStart(2, '0')}`;
}

export function WindowEditor({ initial, rules, onSave, onCancel }: { initial: MaintenanceWindowInput; rules: RiskRule[]; onSave: (w: MaintenanceWindowInput) => Promise<boolean>; onCancel: () => void }) {
  const [w, setW] = useState<MaintenanceWindowInput>(initial);
  const [busy, setBusy] = useState(false);
  const up = (p: Partial<MaintenanceWindowInput>) => setW((c) => ({ ...c, ...p }));
  const weekly = w.weekly ?? [];
  const oneOff = w.one_off ?? [];
  const setWeekly = (i: number, p: Partial<WeeklySpan>) => up({ weekly: weekly.map((s, j) => (j === i ? { ...s, ...p } : s)) });
  const setOneOff = (i: number, p: Partial<OneOffSpan>) => up({ one_off: oneOff.map((s, j) => (j === i ? { ...s, ...p } : s)) });
  const err = validateWindow(w);
  const tz = w.tz || 'UTC';
  const zones = timeZoneOptions().filter((z) => z !== 'browser');
  const pre = w.pre_authorized_rule_ids ?? [];
  return (
    <form
      class="card pa-editor"
      aria-label="Maintenance window editor"
      onSubmit={async (e) => {
        e.preventDefault();
        if (err) return;
        setBusy(true);
        try {
          await onSave(w);
        } finally {
          setBusy(false);
        }
      }}
    >
      <div class="form-grid">
        <label class="field">
          <span>Name</span>
          <input value={w.name} aria-label="Window name" onInput={(e) => up({ name: e.currentTarget.value })} />
        </label>
        <label class="field">
          <span>Time zone (spans are wall-clock times in this zone)</span>
          <select value={tz} aria-label="Window time zone" onChange={(e) => up({ tz: e.currentTarget.value })}>
            {(zones.includes(tz) ? zones : [tz, ...zones]).map((z) => (
              <option value={z}>{z}</option>
            ))}
          </select>
        </label>
      </div>
      <SectionHead title="Weekly" sub="End at or before start = overnight (e.g. Sat 22:00 → Sun 06:00)">
        <button type="button" class="btn btn-xs" onClick={() => up({ weekly: [...weekly, { days: [6], start: '22:00', end: '06:00' }] })}>
          <Icon name="plus" /> Weekly span
        </button>
      </SectionHead>
      {weekly.map((s, i) => (
        <div class="pa-action-item" aria-label={`Weekly span ${i + 1}`}>
          <div class="pa-row">
            <div class="chips" role="group" aria-label={`Days for span ${i + 1}`}>
              {WEEKDAYS.map((d, di) => (
                <button type="button" aria-pressed={s.days.includes(di)} class={`chip ${s.days.includes(di) ? 'on' : ''}`} onClick={() => setWeekly(i, { days: s.days.includes(di) ? s.days.filter((x) => x !== di) : [...s.days, di].sort() })}>
                  {d}
                </button>
              ))}
            </div>
            <label class="field">
              <span>Start</span>
              <input type="time" value={s.start} aria-label={`Start ${i + 1}`} onInput={(e) => setWeekly(i, { start: e.currentTarget.value })} />
            </label>
            <label class="field">
              <span>End</span>
              <input type="time" value={s.end} aria-label={`End ${i + 1}`} onInput={(e) => setWeekly(i, { end: e.currentTarget.value })} />
            </label>
            <button type="button" class="icon-btn danger" aria-label={`Remove weekly span ${i + 1}`} onClick={() => up({ weekly: weekly.filter((_, j) => j !== i) })}>
              <Icon name="trash" />
            </button>
          </div>
          <span class="small muted">
            {describeWeekly(s)}
            {isOvernight(s) && hm(s.start) !== hm(s.end) && <span class="badge">overnight</span>}
          </span>
        </div>
      ))}
      <SectionHead title="One-off" sub={`Absolute spans, entered in ${tz}`}>
        <button type="button" class="btn btn-xs" onClick={() => up({ one_off: [...oneOff, { start: '', end: '' }] })}>
          <Icon name="plus" /> One-off span
        </button>
      </SectionHead>
      {oneOff.map((s, i) => (
        <div class="pa-row pa-action-item" aria-label={`One-off span ${i + 1}`}>
          <label class="field">
            <span>From</span>
            <input type="datetime-local" value={utcToZoned(s.start, tz)} aria-label={`One-off start ${i + 1}`} onInput={(e) => setOneOff(i, { start: zonedToUtc(e.currentTarget.value, tz) })} />
          </label>
          <label class="field">
            <span>To</span>
            <input type="datetime-local" value={utcToZoned(s.end, tz)} aria-label={`One-off end ${i + 1}`} onInput={(e) => setOneOff(i, { end: zonedToUtc(e.currentTarget.value, tz) })} />
          </label>
          <button type="button" class="icon-btn danger" aria-label={`Remove one-off span ${i + 1}`} onClick={() => up({ one_off: oneOff.filter((_, j) => j !== i) })}>
            <Icon name="trash" />
          </button>
        </div>
      ))}
      <SectionHead title="Pre-authorized while open" sub="Requests matching these are allowed without approval inside the window, and need approval again outside it." />
      <div class="field">
        <span>Risk rules</span>
        <div class="chips" role="group" aria-label="Pre-authorized rules">
          {rules
            .filter((r) => r.action !== 'allow')
            .map((r) => (
              <button type="button" aria-pressed={pre.includes(r.id)} class={`chip ${pre.includes(r.id) ? 'on' : ''}`} onClick={() => up({ pre_authorized_rule_ids: pre.includes(r.id) ? pre.filter((x) => x !== r.id) : [...pre, r.id] })}>
                {r.name}
              </button>
            ))}
          {rules.length === 0 && <span class="muted small">No risk rules.</span>}
        </div>
      </div>
      <div class="field">
        <span>Actions (e.g. config.apply, workflow:nightly-*)</span>
        <StringList label="Pre-authorized actions" values={w.pre_authorized_actions ?? []} placeholder="add action…" onChange={(v) => up({ pre_authorized_actions: v })} />
      </div>
      <div class="field">
        <span>Only for sources (none = all)</span>
        <ChipSelect label="Pre-authorized sources" options={SOURCES} values={(w.pre_authorized_sources ?? []) as Source[]} onChange={(v) => up({ pre_authorized_sources: v })} allLabel="All" />
      </div>
      <label class="check small">
        <input type="checkbox" checked={w.enabled !== false} onChange={(e) => up({ enabled: e.currentTarget.checked })} /> Enabled
      </label>
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={onCancel}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err || busy}>
          Save window
        </button>
      </div>
    </form>
  );
}

export function MaintenanceWindowsTab({ focusId }: { focusId?: string }) {
  const wins = useLoad(listWindows, [] as MaintenanceWindow[]);
  const rules = useLoad(listRiskRules, [] as RiskRule[]);
  const [editing, setEditing] = useState<{ id?: string; init: MaintenanceWindowInput } | null>(null);
  const now = useNow(15000);
  useEffect(() => {
    if (!focusId) return;
    const w = wins.data.find((x) => x.id === focusId);
    if (w) setEditing({ id: w.id, init: toInput(w) });
  }, [focusId, wins.data]);

  const save = async (w: MaintenanceWindowInput) => {
    const id = editing?.id;
    const res = await act(attempt, () => (id ? patchWindow(id, w) : createWindow(w)), 'Save window');
    if (!res) return false;
    const s = res.v ?? { ...w, id: id ?? '' };
    toast(`Window “${s.name}” saved`, 'success');
    setEditing(null);
    await wins.reload();
    return true;
  };
  const remove = async (w: MaintenanceWindow) => {
    const used = rules.data.filter((r) => r.maintenance_window === w.id);
    const ok = await confirmDialog({
      title: `Delete window “${w.name}”?`,
      body: used.length ? `${used.length} risk rule(s) reference it: ${used.map((r) => r.name).join(', ')}. They will stop applying.` : 'Pre-authorizations tied to it stop immediately.',
      confirmLabel: 'Delete',
      danger: true,
    });
    if (!ok) return;
    if ((await attempt(() => deleteWindow(w.id).then(() => true), 'Delete window')) !== undefined) await wins.reload();
  };
  const toggle = async (w: MaintenanceWindow, enabled: boolean) => {
    const res = await act(attempt, () => patchWindow(w.id, { enabled }), 'Toggle window');
    if (res) wins.set((cur) => cur.map((x) => (x.id === w.id ? { ...x, ...res.v, enabled } : x)));
  };

  return (
    <div>
      <SectionHead title="Maintenance windows" sub="Risk policies auto-allow pre-approved operations inside a window and revert outside it.">
        <button class="btn btn-sm btn-primary" onClick={() => setEditing({ init: emptyWindow() })}>
          <Icon name="plus" /> New window
        </button>
      </SectionHead>
      <ErrorCallout error={wins.error} what="maintenance windows" />
      {editing && <WindowEditor key={editing.id ?? 'new'} initial={editing.init} rules={rules.data} onSave={save} onCancel={() => setEditing(null)} />}
      <section class="card flush">
        <table class="table" aria-label="Maintenance windows">
          <thead>
            <tr>
              <th>On</th>
              <th>Name</th>
              <th>Status</th>
              <th>Time zone</th>
              <th>Schedule</th>
              <th>Pre-authorized</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {wins.data.map((w) => {
              const open = w.active ?? windowOpenAt(w, now);
              const tz = w.tz || 'UTC';
              return (
                <tr key={w.id} class={focusId === w.id ? 'conflict' : ''}>
                  <td>
                    <Toggle checked={w.enabled !== false} label={`Enable ${w.name}`} onChange={(v) => toggle(w, v)} />
                  </td>
                  <td>{w.name}</td>
                  <td>{w.enabled === false ? <span class="muted">disabled</span> : open ? <span class="badge badge-warn">open now</span> : <span class="muted">closed</span>}</td>
                  <td class="small">
                    <span class="mono">{tz}</span>
                    <div class="muted">now {nowIn(tz, now)}</div>
                  </td>
                  <td class="small">
                    {(w.weekly ?? []).map((s) => (
                      <div>{describeWeekly(s)}</div>
                    ))}
                    {(w.one_off ?? []).map((s) => (
                      <div>
                        {utcToZoned(s.start, tz).replace('T', ' ')} → {utcToZoned(s.end, tz).replace('T', ' ')}
                      </div>
                    ))}
                  </td>
                  <td class="small">
                    {(w.pre_authorized_rule_ids ?? []).map((id) => rules.data.find((r) => r.id === id)?.name ?? id).join(', ')}
                    {(w.pre_authorized_actions ?? []).length > 0 && <div class="mono">{w.pre_authorized_actions!.join(', ')}</div>}
                  </td>
                  <td class="actions">
                    <button class="icon-btn" aria-label={`Edit ${w.name}`} onClick={() => setEditing({ id: w.id, init: toInput(w) })}>
                      <Icon name="edit" />
                    </button>
                    <button class="icon-btn danger" aria-label={`Delete ${w.name}`} onClick={() => remove(w)}>
                      <Icon name="trash" />
                    </button>
                  </td>
                </tr>
              );
            })}
            {wins.data.length === 0 && (
              <tr>
                <td colSpan={7} class="muted">
                  {wins.loading ? 'Loading…' : 'No maintenance windows.'}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </section>
    </div>
  );
}

export function toInput(w: MaintenanceWindow): MaintenanceWindowInput {
  const { id: _i, active: _a, next_open: _n, ...rest } = w;
  return { ...emptyWindow(w.tz), ...rest };
}
