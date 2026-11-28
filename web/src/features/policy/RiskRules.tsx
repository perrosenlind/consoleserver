import { useState } from 'preact/hooks';
import type { Source } from '../../api/types';
import { devices } from '../../state/data';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import {
  ACTION_PREFIX,
  SOURCES,
  createRiskRule,
  deleteRiskRule,
  evaluateRisk,
  listRiskRules,
  listWindows,
  patchRiskRule,
  type EvaluateResult,
  type MaintenanceWindow,
  type RiskAction,
  type RiskRule,
  type RiskRuleInput,
} from './api';
import { act } from './lib/http';
import { useLoad } from './lib/hooks';
import { compileGoRegex } from './lib/regex';
import { ScopePicker, scopeLabel, validateScope } from './lib/scope';
import { ChipSelect, EmptyRow, ErrorCallout, PatternTester, SectionHead, Toggle } from './lib/ui';

export const RISK_ACTIONS: { id: RiskAction; label: string; hint: string }[] = [
  { id: 'block', label: 'Block', hint: 'Never sent. The caller gets risk_blocked.' },
  { id: 'approval', label: 'Require approval', hint: 'Held until approved in the queue.' },
  { id: 'allow', label: 'Allow', hint: 'Explicitly allows (e.g. automation). With a maintenance window: pre-authorizes only while it is open.' },
];

export function emptyRiskRule(): RiskRuleInput {
  return { name: '', pattern: '', scope: 'global', action: 'approval', sources: [], enabled: true, description: '' };
}

export function isActionRule(r: { pattern: string }): boolean {
  return r.pattern.startsWith(ACTION_PREFIX);
}

/** A regex error is "hard" unless it only reflects JS-vs-RE2 differences. */
export function isHardRegexError(err: string | null): boolean {
  return !!err && !/server tester/.test(err);
}

export function validateRiskRule(r: RiskRuleInput): string | null {
  if (!r.name.trim()) return 'Name is required';
  if (!r.pattern.trim()) return 'Pattern is required';
  const pat = isActionRule(r) ? r.pattern.slice(ACTION_PREFIX.length) : r.pattern;
  if (!pat.trim()) return 'Action pattern is required after "action:"';
  const c = compileGoRegex(pat);
  if (isHardRegexError(c.error)) return `Invalid regex: ${c.error}`;
  const se = validateScope(r.scope, ['global', 'vendor', 'device', 'profile']);
  if (se) return se;
  return null;
}

export function RiskRuleEditor({ initial, windows, onSave, onCancel, onOpenWindow }: { initial: RiskRuleInput; windows: MaintenanceWindow[]; onSave: (r: RiskRuleInput) => Promise<boolean>; onCancel: () => void; onOpenWindow?: (id: string) => void }) {
  const [r, setR] = useState<RiskRuleInput>(initial);
  const [busy, setBusy] = useState(false);
  const up = (p: Partial<RiskRuleInput>) => setR((c) => ({ ...c, ...p }));
  const action = isActionRule(r);
  const pat = action ? r.pattern.slice(ACTION_PREFIX.length) : r.pattern;
  const setPat = (v: string) => up({ pattern: action ? ACTION_PREFIX + v : v });
  const err = validateRiskRule(r);
  const re = compileGoRegex(pat || 'x');
  return (
    <form
      class="card pa-editor"
      aria-label="Risk rule editor"
      onSubmit={async (e) => {
        e.preventDefault();
        if (err) return;
        setBusy(true);
        try {
          await onSave(r);
        } finally {
          setBusy(false);
        }
      }}
    >
      <div class="form-grid">
        <label class="field">
          <span>Name</span>
          <input value={r.name} aria-label="Rule name" onInput={(e) => up({ name: e.currentTarget.value })} />
        </label>
        <label class="field">
          <span>Matches</span>
          <select
            value={action ? 'action' : 'line'}
            aria-label="Match kind"
            onChange={(e) => up({ pattern: e.currentTarget.value === 'action' ? ACTION_PREFIX + pat : pat })}
          >
            <option value="line">Command line (TX)</option>
            <option value="action">Action name (e.g. config.apply)</option>
          </select>
        </label>
        <label class="field" style="grid-column: 1 / -1">
          <span>{action ? 'Action regex' : 'Command regex (RE2)'}</span>
          <input class="mono" value={pat} aria-label="Rule pattern" placeholder={action ? 'config\\.apply|firmware\\..*' : '(?i)^\\s*(execute\\s+)?factoryreset'} onInput={(e) => setPat(e.currentTarget.value)} />
          {pat && re.error && <span class={isHardRegexError(re.error) ? 'field-error' : 'muted small'}>{re.error}</span>}
        </label>
        <label class="field" style="grid-column: 1 / -1">
          <span>Description</span>
          <input value={r.description ?? ''} aria-label="Rule description" onInput={(e) => up({ description: e.currentTarget.value })} />
        </label>
      </div>
      <ScopePicker value={r.scope} onChange={(scope) => up({ scope })} />
      <div class="field">
        <span>Action</span>
        <div class="seg small" role="radiogroup" aria-label="Rule action">
          {RISK_ACTIONS.map((a) => (
            <button type="button" role="radio" aria-checked={r.action === a.id} class={r.action === a.id ? 'on' : ''} title={a.hint} onClick={() => up({ action: a.id })}>
              {a.label}
            </button>
          ))}
        </div>
        <span class="muted small">{RISK_ACTIONS.find((a) => a.id === r.action)?.hint}</span>
      </div>
      <div class="field">
        <span>Sources (none selected = all sources)</span>
        <ChipSelect label="Rule sources" options={SOURCES} values={(r.sources ?? []) as Source[]} onChange={(sources) => up({ sources })} allLabel="All" />
      </div>
      <div class="pa-row">
        <label class="field">
          <span>Maintenance window</span>
          <select value={r.maintenance_window ?? ''} aria-label="Maintenance window" onChange={(e) => up({ maintenance_window: e.currentTarget.value || undefined })}>
            <option value="">— always —</option>
            {windows.map((w) => (
              <option value={w.id}>{w.name || w.id}</option>
            ))}
          </select>
        </label>
        {r.maintenance_window && onOpenWindow && (
          <button type="button" class="btn btn-sm" onClick={() => onOpenWindow(r.maintenance_window!)}>
            Open window
          </button>
        )}
      </div>
      {r.maintenance_window && (
        <p class="pa-help">
          {r.action === 'allow'
            ? 'Pre-authorization: while the window is open this turns “require approval” into allow at the same or a less specific scope. It never overrides a block, and outside the window it has no effect.'
            : 'The rule only applies while the window is open.'}
        </p>
      )}
      <label class="check small">
        <input type="checkbox" checked={r.enabled} onChange={(e) => up({ enabled: e.currentTarget.checked })} /> Enabled
      </label>
      {!action && <PatternTester pattern={pat} label="Sample command lines" initialSample={'execute factoryreset\nshow system status'} />}
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={onCancel}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err || busy}>
          Save rule
        </button>
      </div>
    </form>
  );
}

function PolicyEvaluator() {
  const [text, setText] = useState('');
  const [source, setSource] = useState<Source>('WEB');
  const [device, setDevice] = useState('');
  const [res, setRes] = useState<EvaluateResult | null>(null);
  return (
    <section class="card" aria-label="Policy evaluator">
      <SectionHead title="Test the policy" sub="Side-effect-free: evaluates the saved policy on the server" />
      <div class="pa-row">
        <label class="field" style="flex: 3 1 260px">
          <span>Command</span>
          <input class="mono" value={text} aria-label="Evaluate command" onInput={(e) => setText(e.currentTarget.value)} />
        </label>
        <label class="field">
          <span>Source</span>
          <select value={source} aria-label="Evaluate source" onChange={(e) => setSource(e.currentTarget.value as Source)}>
            {SOURCES.map((s) => (
              <option value={s}>{s}</option>
            ))}
          </select>
        </label>
        <label class="field">
          <span>Device</span>
          <select value={device} aria-label="Evaluate device" onChange={(e) => setDevice(e.currentTarget.value)}>
            <option value="">— any —</option>
            {devices.value.map((d) => (
              <option value={d.id}>{d.name}</option>
            ))}
          </select>
        </label>
        <button
          class="btn btn-sm"
          disabled={!text}
          onClick={async () => {
            const r = await attempt(() => evaluateRisk({ text, source, device_id: device || undefined }), 'Evaluate');
            setRes(r ?? null);
          }}
        >
          Evaluate
        </button>
      </div>
      {res && (
        <p role="status">
          Verdict: <b class={res.action === 'block' ? 'err' : res.action === 'approval' ? 'warn-text' : ''}>{res.action}</b>
          {res.rule_id && <span class="muted"> by rule {res.rule_id}</span>}
          {res.reason && <span class="muted"> — {res.reason}</span>}
        </p>
      )}
    </section>
  );
}

export function RiskRulesTab({ onOpenWindow }: { onOpenWindow?: (id: string) => void }) {
  const rules = useLoad(listRiskRules, [] as RiskRule[]);
  const windows = useLoad(listWindows, [] as MaintenanceWindow[]);
  const [editing, setEditing] = useState<{ id?: string; init: RiskRuleInput } | null>(null);
  const user = rules.data.filter((r) => !r.builtin);
  const vendor = rules.data.filter((r) => r.builtin);
  const winName = (id?: string) => (id ? (windows.data.find((w) => w.id === id)?.name ?? id) : '');

  const save = async (r: RiskRuleInput): Promise<boolean> => {
    const id = editing?.id;
    const res = await act(attempt, () => (id ? patchRiskRule(id, r) : createRiskRule(r)), 'Save risk rule');
    if (!res) return false;
    const saved = res.v ?? { ...r, id: id ?? '' };
    toast(`Risk rule “${saved.name}” saved`, 'success');
    setEditing(null);
    await rules.reload();
    return true;
  };
  const toggle = async (r: RiskRule, enabled: boolean) => {
    const res = await act(attempt, () => patchRiskRule(r.id, { enabled }), 'Toggle rule');
    if (res) rules.set((cur) => cur.map((x) => (x.id === r.id ? { ...x, ...res.v, enabled: res.v?.enabled ?? enabled } : x)));
  };
  const remove = async (r: RiskRule) => {
    if (!(await confirmDialog({ title: `Delete risk rule “${r.name}”?`, body: 'Commands it matched will fall through to other rules or the default.', confirmLabel: 'Delete', danger: true }))) return;
    if ((await attempt(() => deleteRiskRule(r.id).then(() => true), 'Delete rule')) !== undefined) await rules.reload();
  };

  return (
    <div>
      <SectionHead title="Risk rules" sub="Checked for every source: WEB, MCP, REST, macros, workflows, triggers. Most specific scope wins; within a scope block > approval > allow.">
        <button class="btn btn-sm btn-primary" onClick={() => setEditing({ init: emptyRiskRule() })}>
          <Icon name="plus" /> New rule
        </button>
      </SectionHead>
      <ErrorCallout error={rules.error} what="risk rules" />
      {editing && <RiskRuleEditor initial={editing.init} windows={windows.data} onSave={save} onCancel={() => setEditing(null)} onOpenWindow={onOpenWindow} />}
      <section class="card flush">
        <table class="table" aria-label="Custom risk rules">
          <thead>
            <tr>
              <th>On</th>
              <th>Name</th>
              <th>Pattern</th>
              <th>Scope</th>
              <th>Action</th>
              <th>Sources</th>
              <th>Window</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {user.map((r) => (
              <tr key={r.id}>
                <td>
                  <Toggle checked={r.enabled} label={`Enable ${r.name}`} onChange={(v) => toggle(r, v)} />
                </td>
                <td>{r.name}</td>
                <td class="mono small">{r.pattern}</td>
                <td class="small">{scopeLabel(r.scope)}</td>
                <td>
                  <span class={`badge ${r.action === 'block' ? 'badge-err' : r.action === 'approval' ? 'badge-warn' : ''}`}>{r.action}</span>
                </td>
                <td class="small">{r.sources?.length ? r.sources.join(', ') : 'all'}</td>
                <td class="small">
                  {r.maintenance_window && (
                    <button class="link" onClick={() => onOpenWindow?.(r.maintenance_window!)}>
                      {winName(r.maintenance_window)}
                    </button>
                  )}
                </td>
                <td class="actions">
                  <button
                    class="icon-btn"
                    aria-label={`Edit ${r.name}`}
                    onClick={() =>
                      setEditing({
                        id: r.id,
                        init: { name: r.name, pattern: r.pattern, scope: r.scope, action: r.action, sources: r.sources ?? [], maintenance_window: r.maintenance_window, enabled: r.enabled, description: r.description, priority: r.priority },
                      })
                    }
                  >
                    <Icon name="edit" />
                  </button>
                  <button class="icon-btn danger" aria-label={`Delete ${r.name}`} onClick={() => remove(r)}>
                    <Icon name="trash" />
                  </button>
                </td>
              </tr>
            ))}
            {user.length === 0 && <EmptyRow cols={8} text={rules.loading ? 'Loading…' : 'No custom rules yet.'} />}
          </tbody>
        </table>
      </section>
      <SectionHead title="Vendor default rules" sub="From vendor profiles; read-only except enable/disable." />
      <section class="card flush">
        <table class="table" aria-label="Vendor default rules">
          <thead>
            <tr>
              <th>On</th>
              <th>Vendor</th>
              <th>Name</th>
              <th>Pattern</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {vendor.map((r) => (
              <tr key={r.id}>
                <td>
                  <Toggle checked={r.enabled} label={`Enable ${r.name}`} onChange={(v) => toggle(r, v)} />
                </td>
                <td class="small">{r.vendor ?? scopeLabel(r.scope)}</td>
                <td>{r.name}</td>
                <td class="mono small">{r.pattern}</td>
                <td>
                  <span class={`badge ${r.action === 'block' ? 'badge-err' : r.action === 'approval' ? 'badge-warn' : ''}`}>{r.action}</span>
                </td>
              </tr>
            ))}
            {vendor.length === 0 && <EmptyRow cols={5} text="No vendor default rules reported." />}
          </tbody>
        </table>
      </section>
      <PolicyEvaluator />
    </div>
  );
}
