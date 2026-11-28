import { useEffect, useState } from 'preact/hooks';
import type { Source } from '../../api/types';
import { devices } from '../../state/data';
import { subSegment } from '../../state/route';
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
  { id: 'confirm', label: 'Confirm', hint: 'The user who typed it confirms in the terminal; automation (MCP/REST/macro/workflow) needs an approval.' },
  { id: 'approval', label: 'Require approval', hint: 'Held until approved in the queue.' },
  { id: 'allow', label: 'Allow', hint: 'Explicitly allows (e.g. automation). With a maintenance window: pre-authorizes only while it is open.' },
];

export function emptyRiskRule(): RiskRuleInput {
  return { name: '', pattern: '', scope: 'global', action: 'approval', sources: [], enabled: true, description: '', consequence: '', critical: false };
}

/** Badge class per action: block = error, confirm = dashed warning, approval = warning. */
export function actionBadgeClass(a: RiskAction | string | undefined): string {
  return a === 'block' ? 'badge-err' : a === 'confirm' ? 'badge-confirm' : a === 'approval' ? 'badge-warn' : '';
}

/** Text class for an evaluate verdict. */
export function verdictClass(a: RiskAction | string): string {
  return a === 'block' ? 'err' : a === 'approval' || a === 'confirm' ? 'warn-text' : '';
}

/** Editable copy of a user rule (all wire fields the editor knows). */
export function toRiskInput(r: RiskRule): RiskRuleInput {
  return {
    name: r.name,
    pattern: r.pattern,
    scope: r.scope,
    action: r.action,
    sources: r.sources ?? [],
    maintenance_window: r.maintenance_window,
    enabled: r.enabled,
    description: r.description,
    priority: r.priority,
    consequence: r.consequence ?? '',
    critical: !!r.critical,
  };
}

function CriticalBadge() {
  return (
    <span class="badge badge-err" title="Critical: confirming requires typing the device name (or RUN)">
      critical
    </span>
  );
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
        <label class="field" style="grid-column: 1 / -1">
          <span>Consequence (shown in the terminal when the rule matches)</span>
          <input value={r.consequence ?? ''} aria-label="Rule consequence" placeholder="Wipes the configuration and resets the device to factory defaults." onInput={(e) => up({ consequence: e.currentTarget.value })} />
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
        <input type="checkbox" checked={!!r.critical} aria-label="Critical" onChange={(e) => up({ critical: e.currentTarget.checked })} /> Critical — confirming/approving requires typing the device name (or RUN)
      </label>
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
          Verdict: <b class={verdictClass(res.action)}>{res.action}</b>
          {res.action === 'confirm' && <span class="muted"> (WEB: the typing user confirms in the terminal; automation needs an approval)</span>}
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
  // #/policy/risk/<rule id>: highlight and scroll to that rule (e.g. from a terminal block notice).
  const focusId = subSegment(1);
  useEffect(() => {
    if (!focusId || rules.loading) return;
    const row = [...document.querySelectorAll<HTMLElement>('tr[data-rule]')].find((el) => el.dataset['rule'] === focusId);
    row?.scrollIntoView?.({ block: 'center' });
  }, [focusId, rules.loading, rules.data.length]);
  const rowClass = (r: RiskRule) => (r.id === focusId ? 'conflict risk-focus' : '');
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
  const setAction = async (r: RiskRule, action: RiskAction) => {
    if (action === r.action) return;
    const res = await act(attempt, () => patchRiskRule(r.id, { action }), 'Change rule action');
    if (!res) return;
    if (res.v && typeof res.v === 'object' && 'id' in res.v) rules.set((cur) => cur.map((x) => (x.id === r.id ? { ...x, ...res.v } : x)));
    else await rules.reload();
    toast(`“${r.name}” now ${action}`, 'success');
  };
  const reset = async (r: RiskRule) => {
    if ((await attempt(() => deleteRiskRule(r.id).then(() => true), 'Reset rule')) === undefined) return;
    toast(`“${r.name}” reset to its default`, 'success');
    await rules.reload();
  };
  const remove = async (r: RiskRule) => {
    if (!(await confirmDialog({ title: `Delete risk rule “${r.name}”?`, body: 'Commands it matched will fall through to other rules or the default.', confirmLabel: 'Delete', danger: true }))) return;
    if ((await attempt(() => deleteRiskRule(r.id).then(() => true), 'Delete rule')) !== undefined) await rules.reload();
  };

  return (
    <div>
      <SectionHead title="Risk rules" sub="Checked for every source: WEB, MCP, REST, macros, workflows, triggers. Most specific scope wins; within a scope the strictest action wins.">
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
              <tr key={r.id} data-rule={r.id} class={rowClass(r)}>
                <td>
                  <Toggle checked={r.enabled} label={`Enable ${r.name}`} onChange={(v) => toggle(r, v)} />
                </td>
                <td>
                  {r.name}
                  {r.consequence && <div class="muted small">{r.consequence}</div>}
                </td>
                <td class="mono small">{r.pattern}</td>
                <td class="small">{scopeLabel(r.scope)}</td>
                <td>
                  <span class={`badge ${actionBadgeClass(r.action)}`}>{r.action}</span>
                  {r.critical && <CriticalBadge />}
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
                    onClick={() => setEditing({ id: r.id, init: toRiskInput(r) })}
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
      <SectionHead title="Built-in rules" sub="Vendor-profile, plugin and global defaults. Pattern and scope are fixed; enable/disable and the action can be changed, and reset to the default." />
      <section class="card flush">
        <table class="table" aria-label="Vendor default rules">
          <thead>
            <tr>
              <th>On</th>
              <th>Vendor / scope</th>
              <th>Name</th>
              <th>Pattern</th>
              <th>Action</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {vendor.map((r) => (
              <tr key={r.id} data-rule={r.id} class={rowClass(r)}>
                <td>
                  <Toggle checked={r.enabled} label={`Enable ${r.name}`} onChange={(v) => toggle(r, v)} />
                </td>
                <td class="small">{r.scope === 'global' ? 'global' : (r.vendor ?? scopeLabel(r.scope))}</td>
                <td>
                  {r.name}
                  {r.consequence && <div class="muted small">{r.consequence}</div>}
                </td>
                <td class="mono small">{r.pattern}</td>
                <td>
                  <select class={`badge ${actionBadgeClass(r.action)}`} value={r.action} aria-label={`Action for ${r.name}`} title={RISK_ACTIONS.find((a) => a.id === r.action)?.hint} onChange={(e) => void setAction(r, e.currentTarget.value as RiskAction)}>
                    {RISK_ACTIONS.map((a) => (
                      <option value={a.id}>{a.label}</option>
                    ))}
                  </select>
                  {r.critical && <CriticalBadge />}
                </td>
                <td class="actions">
                  {r.overridden && (
                    <>
                      <span class="badge" title={r.action_override ? `Action changed from the default to ${r.action_override}` : 'Changed from the default'}>
                        overridden
                      </span>
                      <button class="btn btn-sm" aria-label={`Reset ${r.name} to default`} title="Reset enabled and action to the default" onClick={() => void reset(r)}>
                        Reset to default
                      </button>
                    </>
                  )}
                </td>
              </tr>
            ))}
            {vendor.length === 0 && <EmptyRow cols={6} text="No built-in rules reported." />}
          </tbody>
        </table>
      </section>
      <PolicyEvaluator />
    </div>
  );
}
