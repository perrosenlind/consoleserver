import { useState } from 'preact/hooks';
import { adapters, devices, groups } from '../../state/data';
import { effectiveTimeZone } from '../../state/settings';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatDateTime, isZeroTime, parseGoDuration } from '../../util/format';
import {
  createTrigger,
  deleteTrigger,
  listMacros,
  listTargets,
  listTriggers,
  listWorkflows,
  setTriggerEnabled,
  testTriggerDef,
  updateTrigger,
  type NamedRef,
  type NotifyTarget,
  type Trigger,
  type TriggerAction,
  type TriggerInput,
  type TriggerSource,
} from './api';
import { act } from './lib/http';
import { useLoad } from './lib/hooks';
import { compileGoRegex } from './lib/regex';
import { ChipSelect, EmptyRow, ErrorCallout, PatternTester, SectionHead, StringList, Toggle } from './lib/ui';
import { isHardRegexError } from './RiskRules';

export const MAX_ACTIONS = 8;
export const SEVERITIES = ['debug', 'info', 'notice', 'warning', 'error', 'critical'] as const;

export interface ActionDef {
  type: string;
  label: string;
  /** default params when added */
  defaults: Record<string, unknown>;
}

export const ACTION_DEFS: ActionDef[] = [
  { type: 'create_event', label: 'Create event', defaults: {} },
  { type: 'create_bookmark', label: 'Create bookmark', defaults: { comment: 'trigger: ${match}' } },
  { type: 'webhook', label: 'Webhook', defaults: { target: '' } },
  { type: 'ntfy', label: 'ntfy', defaults: { target: '' } },
  { type: 'start_logging', label: 'Start console logging', defaults: { duration: '5m' } },
  { type: 'start_pcap', label: 'Start PCAP (pre/post window)', defaults: { interface: 'eth0', filter: '', pre: '60s', post: '5m' } },
  { type: 'capture_incident', label: 'Capture incident (log pre/post)', defaults: { pre: '60s', post: '5m', format: 'text' } },
  { type: 'run_macro', label: 'Run macro', defaults: { macro_id: '' } },
  { type: 'run_workflow', label: 'Run workflow', defaults: { workflow_id: '' } },
];

export function actionLabel(t: string): string {
  return ACTION_DEFS.find((a) => a.type === t)?.label ?? t;
}

export function emptyTrigger(): TriggerInput {
  return {
    name: '',
    enabled: true,
    sources: ['console'],
    condition: { type: 'regex', pattern: '', case_insensitive: false },
    scope: {},
    limits: { cooldown: '1m' },
    severity: 'warning',
    actions: [{ type: 'create_event' }],
  };
}

function durOk(v: unknown, max?: number): boolean {
  if (v === undefined || v === '') return true;
  const ms = parseGoDuration(String(v));
  return Number.isFinite(ms) && ms >= 0 && (max === undefined || ms <= max);
}

export function validateTrigger(t: TriggerInput): string | null {
  if (!t.name.trim()) return 'Name is required';
  if (t.sources.length === 0) return 'Pick at least one source (console or syslog)';
  const p = t.condition.pattern;
  if (!p) return 'Pattern is required';
  if (p.length > 1024) return 'Pattern longer than 1024 bytes';
  if (t.condition.type === 'regex') {
    const c = compileGoRegex(p);
    if (isHardRegexError(c.error)) return `Invalid regex: ${c.error}`;
  }
  const wl = t.condition.window_lines ?? 0;
  if (wl < 0 || wl > 32) return 'Window lines must be 0–32';
  for (const k of ['debounce', 'cooldown', 'rate_per'] as const) if (!durOk(t.limits?.[k])) return `Invalid ${k} duration`;
  if (t.actions.length === 0) return 'Add at least one action';
  if (t.actions.length > MAX_ACTIONS) return `At most ${MAX_ACTIONS} actions`;
  for (const [i, a] of t.actions.entries()) {
    const n = i + 1;
    const pr = a.params ?? {};
    if ((a.type === 'webhook' || a.type === 'ntfy') && !pr.target) return `Action ${n}: choose a notification target`;
    if (a.type === 'run_macro' && !pr.macro_id) return `Action ${n}: choose a macro`;
    if (a.type === 'run_workflow' && !pr.workflow_id) return `Action ${n}: choose a workflow`;
    if (a.type === 'start_pcap' && !pr.interface) return `Action ${n}: interface is required`;
    if (a.type === 'start_logging' && !durOk(pr.duration, 24 * 3600e3)) return `Action ${n}: duration must be a Go duration ≤ 24h`;
    for (const k of ['pre', 'post']) if (!durOk(pr[k])) return `Action ${n}: invalid ${k} duration`;
  }
  return null;
}

/** Remove empty-string params and empty scope lists before sending. */
export function cleanTrigger(t: TriggerInput): TriggerInput {
  const scope: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(t.scope ?? {}) as [string, unknown][]) {
    if (Array.isArray(v) ? v.length > 0 : v !== undefined && v !== '') scope[k] = v;
  }
  const limits: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(t.limits ?? {}) as [string, unknown][]) if (v !== undefined && v !== '' && !(typeof v === 'number' && Number.isNaN(v))) limits[k] = v;
  return {
    ...t,
    scope: scope as TriggerInput['scope'],
    limits: limits as TriggerInput['limits'],
    actions: t.actions.map((a) => {
      const params: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(a.params ?? {})) if (v !== '' && v !== undefined) params[k] = v;
      return Object.keys(params).length ? { type: a.type, params } : { type: a.type };
    }),
  };
}

function Param({ label, value, onChange, placeholder, mono = true }: { label: string; value: unknown; onChange: (v: string) => void; placeholder?: string; mono?: boolean }) {
  return (
    <label class="field">
      <span>{label}</span>
      <input class={mono ? 'mono' : ''} value={value === undefined ? '' : String(value)} placeholder={placeholder} aria-label={label} onInput={(e) => onChange(e.currentTarget.value)} />
    </label>
  );
}

function JsonParam({ label, value, onChange }: { label: string; value: unknown; onChange: (v: unknown) => void }) {
  const [text, setText] = useState(value === undefined ? '' : JSON.stringify(value));
  const [bad, setBad] = useState(false);
  return (
    <label class="field">
      <span>{label} (JSON object, ${'{var}'} placeholders allowed)</span>
      <input
        class="mono"
        value={text}
        aria-label={label}
        placeholder='{"reason":"${match}"}'
        onInput={(e) => {
          const v = e.currentTarget.value;
          setText(v);
          if (!v.trim()) {
            setBad(false);
            onChange(undefined);
            return;
          }
          try {
            const o = JSON.parse(v) as unknown;
            const ok = typeof o === 'object' && o !== null && !Array.isArray(o);
            setBad(!ok);
            if (ok) onChange(o);
          } catch {
            setBad(true);
          }
        }}
      />
      {bad && <span class="field-error">Must be a JSON object</span>}
    </label>
  );
}

export function ActionParams({ a, set, targets, macros, workflows }: { a: TriggerAction; set: (p: Record<string, unknown>) => void; targets: NotifyTarget[]; macros: NamedRef[]; workflows: NamedRef[] }) {
  const p = a.params ?? {};
  const s = (k: string) => (v: unknown) => set({ ...p, [k]: v });
  switch (a.type) {
    case 'create_event':
      return (
        <div class="pa-row">
          <Param label="Message" value={p.message} onChange={s('message')} placeholder="${line}" />
          <label class="field">
            <span>Severity</span>
            <select value={String(p.severity ?? '')} aria-label="Event severity" onChange={(e) => s('severity')(e.currentTarget.value)}>
              <option value="">(trigger severity)</option>
              {SEVERITIES.map((x) => (
                <option value={x}>{x}</option>
              ))}
            </select>
          </label>
        </div>
      );
    case 'create_bookmark':
      return <Param label="Comment" value={p.comment} onChange={s('comment')} />;
    case 'webhook':
    case 'ntfy': {
      const opts = targets.filter((t) => t.type === a.type);
      return (
        <label class="field">
          <span>Target</span>
          <select value={String(p.target ?? '')} aria-label={`${a.type} target`} onChange={(e) => s('target')(e.currentTarget.value)}>
            <option value="">— choose —</option>
            {opts.map((t) => (
              <option value={t.id}>{t.name}</option>
            ))}
          </select>
          {opts.length === 0 && <span class="muted small">No {a.type} targets — add one under Notifications.</span>}
        </label>
      );
    }
    case 'start_logging':
      return <Param label="Duration (≤ 24h)" value={p.duration} onChange={s('duration')} placeholder="5m" />;
    case 'start_pcap':
      return (
        <div class="pa-row">
          <Param label="Interface" value={p.interface} onChange={s('interface')} placeholder="eth0" />
          <Param label="BPF filter" value={p.filter} onChange={s('filter')} placeholder="host 192.0.2.1" />
          <Param label="Pre window" value={p.pre} onChange={s('pre')} placeholder="60s" />
          <Param label="Post window" value={p.post} onChange={s('post')} placeholder="5m" />
          <Param label="Max bytes" value={p.max_bytes} onChange={(v) => s('max_bytes')(v === '' ? undefined : Number(v))} />
        </div>
      );
    case 'capture_incident':
      return (
        <div class="pa-row">
          <Param label="Pre window" value={p.pre} onChange={s('pre')} placeholder="60s" />
          <Param label="Post window" value={p.post} onChange={s('post')} placeholder="5m" />
          <label class="field">
            <span>Format</span>
            <select value={String(p.format ?? 'text')} aria-label="Incident format" onChange={(e) => s('format')(e.currentTarget.value)}>
              {['text', 'raw', 'csl'].map((f) => (
                <option value={f}>{f}</option>
              ))}
            </select>
          </label>
          <label class="check small">
            <input type="checkbox" checked={p.export !== false} onChange={(e) => s('export')(e.currentTarget.checked ? undefined : false)} /> Export log
          </label>
          <p class="pa-help">The pre window only has content if the session was already logging.</p>
        </div>
      );
    case 'run_macro':
      return (
        <div class="pa-row">
          <label class="field">
            <span>Macro</span>
            <select value={String(p.macro_id ?? '')} aria-label="Macro" onChange={(e) => s('macro_id')(e.currentTarget.value)}>
              <option value="">— choose —</option>
              {macros.map((m) => (
                <option value={m.id}>{m.name}</option>
              ))}
            </select>
          </label>
          <Param label="Session id (default: matching session)" value={p.session_id} onChange={s('session_id')} placeholder="${session_id}" />
          <JsonParam label="Variables" value={p.vars} onChange={s('vars')} />
        </div>
      );
    case 'run_workflow':
      return (
        <div class="pa-row">
          <label class="field">
            <span>Workflow</span>
            <select value={String(p.workflow_id ?? '')} aria-label="Workflow" onChange={(e) => s('workflow_id')(e.currentTarget.value)}>
              <option value="">— choose —</option>
              {workflows.map((m) => (
                <option value={m.id}>{m.name}</option>
              ))}
            </select>
          </label>
          <JsonParam label="Inputs" value={p.inputs} onChange={s('inputs')} />
        </div>
      );
  }
  return <JsonParam label="Params" value={p} onChange={(v) => set((v as Record<string, unknown>) ?? {})} />;
}

export function ActionsBuilder({ actions, onChange, targets, macros, workflows }: { actions: TriggerAction[]; onChange: (a: TriggerAction[]) => void; targets: NotifyTarget[]; macros: NamedRef[]; workflows: NamedRef[] }) {
  const [add, setAdd] = useState(ACTION_DEFS[0]!.type);
  const move = (i: number, d: number) => {
    const j = i + d;
    if (j < 0 || j >= actions.length) return;
    const n = [...actions];
    [n[i], n[j]] = [n[j]!, n[i]!];
    onChange(n);
  };
  return (
    <div>
      <div class="pa-actions-list">
        {actions.map((a, i) => (
          <div class="pa-action-item" aria-label={`Action ${i + 1}: ${actionLabel(a.type)}`}>
            <header>
              <b class="small">
                {i + 1}. {actionLabel(a.type)}
              </b>
              <span class="spacer" />
              <button type="button" class="icon-btn" aria-label={`Move action ${i + 1} up`} disabled={i === 0} onClick={() => move(i, -1)}>
                ↑
              </button>
              <button type="button" class="icon-btn" aria-label={`Move action ${i + 1} down`} disabled={i === actions.length - 1} onClick={() => move(i, 1)}>
                ↓
              </button>
              <button type="button" class="icon-btn danger" aria-label={`Remove action ${i + 1}`} onClick={() => onChange(actions.filter((_, j) => j !== i))}>
                <Icon name="trash" />
              </button>
            </header>
            <ActionParams a={a} targets={targets} macros={macros} workflows={workflows} set={(params) => onChange(actions.map((x, j) => (j === i ? { ...x, params } : x)))} />
          </div>
        ))}
      </div>
      <div class="pa-row">
        <select value={add} aria-label="Action type to add" onChange={(e) => setAdd(e.currentTarget.value)}>
          {ACTION_DEFS.map((d) => (
            <option value={d.type}>{d.label}</option>
          ))}
        </select>
        <button
          type="button"
          class="btn btn-sm"
          disabled={actions.length >= MAX_ACTIONS}
          onClick={() => {
            const d = ACTION_DEFS.find((x) => x.type === add)!;
            onChange([...actions, Object.keys(d.defaults).length ? { type: d.type, params: { ...d.defaults } } : { type: d.type }]);
          }}
        >
          <Icon name="plus" /> Add action
        </button>
        <span class="muted small">
          {actions.length}/{MAX_ACTIONS}. Actions run in order; placeholders: <span class="mono">${'{match}'} ${'{line}'} ${'{group1}'} ${'{session_id}'} ${'{device_id}'}</span>
        </span>
      </div>
    </div>
  );
}

function MultiSelect({ label, options, values, onChange }: { label: string; options: { id: string; name: string }[]; values: string[]; onChange: (v: string[]) => void }) {
  return (
    <label class="field">
      <span>{label}</span>
      <select multiple size={Math.min(4, Math.max(2, options.length))} aria-label={label} onChange={(e) => onChange(Array.from(e.currentTarget.selectedOptions).map((o) => o.value))}>
        {options.map((o) => (
          <option value={o.id} selected={values.includes(o.id)}>
            {o.name}
          </option>
        ))}
      </select>
    </label>
  );
}

export function TriggerEditor({ initial, onSave, onCancel, targets, macros, workflows }: { initial: TriggerInput; onSave: (t: TriggerInput) => Promise<boolean>; onCancel: () => void; targets: NotifyTarget[]; macros: NamedRef[]; workflows: NamedRef[] }) {
  const [t, setT] = useState<TriggerInput>(initial);
  const up = (p: Partial<TriggerInput>) => setT((c) => ({ ...c, ...p }));
  const cond = (p: Partial<TriggerInput['condition']>) => setT((c) => ({ ...c, condition: { ...c.condition, ...p } }));
  const scope = (p: Partial<NonNullable<TriggerInput['scope']>>) => setT((c) => ({ ...c, scope: { ...c.scope, ...p } }));
  const limits = (p: Partial<NonNullable<TriggerInput['limits']>>) => setT((c) => ({ ...c, limits: { ...c.limits, ...p } }));
  const err = validateTrigger(t);
  const sc = t.scope ?? {};
  const hasSyslog = t.sources.includes('syslog');
  const hasConsole = t.sources.includes('console');
  return (
    <form
      class="card pa-editor"
      aria-label="Trigger editor"
      onSubmit={async (e) => {
        e.preventDefault();
        if (!err) await onSave(cleanTrigger(t));
      }}
    >
      <div class="form-grid">
        <label class="field">
          <span>Name</span>
          <input value={t.name} aria-label="Trigger name" onInput={(e) => up({ name: e.currentTarget.value })} />
        </label>
        <label class="field">
          <span>Severity</span>
          <select value={t.severity ?? 'warning'} aria-label="Trigger severity" onChange={(e) => up({ severity: e.currentTarget.value })}>
            {SEVERITIES.map((s) => (
              <option value={s}>{s}</option>
            ))}
          </select>
        </label>
      </div>
      <div class="field">
        <span>Inspect</span>
        <ChipSelect<TriggerSource> label="Trigger sources" options={['console', 'syslog']} values={t.sources} onChange={(sources) => up({ sources })} />
        <span class="muted small">Console: RX lines of active sessions (ANSI stripped, matched per complete line). Syslog: received messages.</span>
      </div>
      <div class="pa-row">
        <label class="field" style="flex: 0 0 120px">
          <span>Match</span>
          <select value={t.condition.type} aria-label="Match type" onChange={(e) => cond({ type: e.currentTarget.value as 'literal' | 'regex' })}>
            <option value="literal">literal</option>
            <option value="regex">regex (RE2)</option>
          </select>
        </label>
        <label class="field" style="flex: 3 1 300px">
          <span>Pattern</span>
          <input class="mono" value={t.condition.pattern} aria-label="Trigger pattern" placeholder="became (primary|master)" onInput={(e) => cond({ pattern: e.currentTarget.value })} />
        </label>
        <label class="check small">
          <input type="checkbox" checked={!!t.condition.case_insensitive} onChange={(e) => cond({ case_insensitive: e.currentTarget.checked })} /> Ignore case
        </label>
        <label class="field" style="flex: 0 0 110px">
          <span>Window lines</span>
          <input type="number" min={0} max={32} value={t.condition.window_lines ?? 0} aria-label="Window lines" onInput={(e) => cond({ window_lines: Number(e.currentTarget.value) || 0 })} />
        </label>
      </div>
      <PatternTester
        pattern={t.condition.pattern}
        literal={t.condition.type === 'literal'}
        caseInsensitive={t.condition.case_insensitive}
        initialSample={'Kernel panic - not syncing: VFS\nport3 link down\nHA member became primary'}
        onServerTest={async (sample) => {
          const r = await attempt(() => testTriggerDef(sample, cleanTrigger(t)), 'Trigger test');
          if (!r) return undefined;
          const m = (r.matches ?? []).filter((x) => x.matched !== false);
          return { matched: m.length, detail: m[0]?.match ? `first: “${m[0].match}”` : undefined };
        }}
      />
      <SectionHead title="Scope" sub="Empty = everything" />
      <div class="form-grid">
        {hasConsole && <MultiSelect label="Adapters" options={adapters.value.map((a) => ({ id: a.id, name: a.name }))} values={sc.adapter_ids ?? []} onChange={(v) => scope({ adapter_ids: v })} />}
        <MultiSelect label="Devices" options={devices.value.map((d) => ({ id: d.id, name: d.name }))} values={sc.device_ids ?? []} onChange={(v) => scope({ device_ids: v })} />
        <MultiSelect label="Groups" options={groups.value.map((g) => ({ id: g.id, name: g.name }))} values={sc.groups ?? []} onChange={(v) => scope({ groups: v })} />
        <div class="field">
          <span>Vendors</span>
          <StringList label="Scope vendors" values={sc.vendors ?? []} placeholder="fortinet" onChange={(v) => scope({ vendors: v })} />
        </div>
        {hasSyslog && (
          <>
            <div class="field">
              <span>Syslog hosts (globs)</span>
              <StringList label="Syslog hosts" values={sc.syslog_hosts ?? []} placeholder="192.0.2.*" onChange={(v) => scope({ syslog_hosts: v })} />
            </div>
            <label class="field">
              <span>Max syslog severity (0 emerg … 7 debug)</span>
              <select value={sc.max_syslog_severity ?? ''} aria-label="Max syslog severity" onChange={(e) => scope({ max_syslog_severity: e.currentTarget.value === '' ? undefined : Number(e.currentTarget.value) })}>
                <option value="">any</option>
                {[0, 1, 2, 3, 4, 5, 6, 7].map((n) => (
                  <option value={n}>{n}</option>
                ))}
              </select>
            </label>
          </>
        )}
      </div>
      <SectionHead title="Limits" />
      <div class="pa-row">
        <Param label="Cooldown" value={t.limits?.cooldown} onChange={(v) => limits({ cooldown: v })} placeholder="1m" />
        <Param label="Debounce" value={t.limits?.debounce} onChange={(v) => limits({ debounce: v })} placeholder="2s" />
        <Param label="Rate max" value={t.limits?.rate_max} onChange={(v) => limits({ rate_max: v === '' ? undefined : Number(v) })} placeholder="10" />
        <Param label="Rate per" value={t.limits?.rate_per} onChange={(v) => limits({ rate_per: v })} placeholder="1h" />
      </div>
      <SectionHead title="Actions" />
      <ActionsBuilder actions={t.actions} onChange={(actions) => up({ actions })} targets={targets} macros={macros} workflows={workflows} />
      <label class="check small">
        <input type="checkbox" checked={t.enabled} onChange={(e) => up({ enabled: e.currentTarget.checked })} /> Enabled
      </label>
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={onCancel}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err}>
          Save trigger
        </button>
      </div>
    </form>
  );
}

export function toTriggerInput(t: Trigger): TriggerInput {
  const { id: _i, builtin: _b, created_at: _c, updated_at: _u, stats: _s, ...rest } = t;
  return { ...emptyTrigger(), ...rest, scope: rest.scope ?? {}, limits: rest.limits ?? {} };
}

export function TriggersTab() {
  const triggers = useLoad(listTriggers, [] as Trigger[]);
  const targets = useLoad(() => listTargets().catch(() => [] as NotifyTarget[]), [] as NotifyTarget[]);
  const macros = useLoad(() => listMacros().catch(() => [] as NamedRef[]), [] as NamedRef[]);
  const workflows = useLoad(() => listWorkflows().catch(() => [] as NamedRef[]), [] as NamedRef[]);
  const [editing, setEditing] = useState<{ id?: string; init: TriggerInput } | null>(null);
  const tz = effectiveTimeZone();
  const save = async (t: TriggerInput) => {
    const id = editing?.id;
    const res = await act(attempt, () => (id ? updateTrigger(id, t) : createTrigger(t)), 'Save trigger');
    if (!res) return false;
    const s = res.v ?? { ...t, id: id ?? '' };
    toast(`Trigger “${s.name}” saved`, 'success');
    setEditing(null);
    await triggers.reload();
    return true;
  };
  const toggle = async (t: Trigger, on: boolean) => {
    const r = await act(attempt, () => setTriggerEnabled(t.id, on), 'Toggle trigger');
    if (r !== undefined) triggers.set((cur) => cur.map((x) => (x.id === t.id ? { ...x, enabled: on } : x)));
  };
  const remove = async (t: Trigger) => {
    if (!(await confirmDialog({ title: `Delete trigger “${t.name}”?`, confirmLabel: 'Delete', danger: true }))) return;
    if ((await attempt(() => deleteTrigger(t.id).then(() => true), 'Delete trigger')) !== undefined) await triggers.reload();
  };
  return (
    <div>
      <SectionHead title="Triggers" sub="Watch console output and syslog; fire events, bookmarks, notifications, logging, PCAP, macros or workflows.">
        <button class="btn btn-sm btn-primary" onClick={() => setEditing({ init: emptyTrigger() })}>
          <Icon name="plus" /> New trigger
        </button>
      </SectionHead>
      <ErrorCallout error={triggers.error} what="triggers" />
      {editing && <TriggerEditor key={editing.id ?? 'new'} initial={editing.init} onSave={save} onCancel={() => setEditing(null)} targets={targets.data} macros={macros.data} workflows={workflows.data} />}
      <section class="card flush">
        <table class="table" aria-label="Triggers">
          <thead>
            <tr>
              <th>On</th>
              <th>Name</th>
              <th>Sources</th>
              <th>Pattern</th>
              <th>Actions</th>
              <th class="num">Fired</th>
              <th>Last fired</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {triggers.data.map((t) => (
              <tr key={t.id}>
                <td>
                  <Toggle checked={t.enabled} label={`Enable ${t.name}`} onChange={(v) => toggle(t, v)} />
                </td>
                <td>
                  {t.name} {t.builtin && <span class="badge badge-ro">default</span>}
                </td>
                <td class="small">{t.sources.join(', ')}</td>
                <td class="mono small">
                  {t.condition.type === 'literal' ? '“' + t.condition.pattern + '”' : '/' + t.condition.pattern + '/'}
                  {t.condition.case_insensitive ? 'i' : ''}
                </td>
                <td class="small">{t.actions.map((a) => actionLabel(a.type)).join(' → ')}</td>
                <td class="num">{t.stats?.fired ?? 0}</td>
                <td class="small nowrap">{isZeroTime(t.stats?.last_fired) ? <span class="muted">never</span> : formatDateTime(t.stats!.last_fired, tz)}</td>
                <td class="actions">
                  <button class="icon-btn" aria-label={`Edit ${t.name}`} onClick={() => setEditing({ id: t.id, init: toTriggerInput(t) })}>
                    <Icon name="edit" />
                  </button>
                  {!t.builtin && (
                    <button class="icon-btn danger" aria-label={`Delete ${t.name}`} onClick={() => remove(t)}>
                      <Icon name="trash" />
                    </button>
                  )}
                </td>
              </tr>
            ))}
            {triggers.data.length === 0 && <EmptyRow cols={8} text={triggers.loading ? 'Loading…' : 'No triggers.'} />}
          </tbody>
        </table>
      </section>
    </div>
  );
}
