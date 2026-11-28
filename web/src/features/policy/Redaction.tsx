import { useState } from 'preact/hooks';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { createRedactionRule, deleteRedactionRule, listRedactionRules, patchRedactionRule, testRedaction, type RedactionRule, type RedactionRuleInput } from './api';
import { act } from './lib/http';
import { useLoad } from './lib/hooks';
import { DEFAULT_REPLACEMENT, compileGoRegex, redactPreview } from './lib/regex';
import { ScopePicker, scopeLabel, validateScope } from './lib/scope';
import { EmptyRow, ErrorCallout, SectionHead, Toggle } from './lib/ui';
import { isHardRegexError } from './RiskRules';

export const SAMPLE_TEXT = 'set password hunter2\nsnmp-server community s3cr3t RO\ncurl -H "Authorization: Bearer abc.def" https://192.0.2.1/\nshow interfaces';

export function isBuiltinRedaction(r: RedactionRule): boolean {
  return !!r.builtin || r.id.startsWith('builtin.');
}

export function validateRedaction(r: RedactionRuleInput): string | null {
  if (!r.name.trim()) return 'Name is required';
  if (!r.pattern.trim()) return 'Pattern is required';
  const c = compileGoRegex(r.pattern);
  if (isHardRegexError(c.error)) return `Invalid regex: ${c.error}`;
  return validateScope(r.scope, ['global', 'vendor', 'profile']);
}

export function emptyRedaction(): RedactionRuleInput {
  return { name: '', pattern: '', scope: 'global', enabled: true, replacement: '' };
}

/** Live tester: the saved enabled rules plus an optional draft rule. */
export function RedactionTester({ rules, draft }: { rules: RedactionRule[]; draft?: RedactionRuleInput }) {
  const [text, setText] = useState(SAMPLE_TEXT);
  const [server, setServer] = useState<string | null>(null);
  const all = [...rules.filter((r) => r.enabled), ...(draft && draft.pattern ? [draft] : [])];
  const prev = redactPreview(all, text);
  return (
    <div class="pa-tester" aria-label="Redaction tester">
      <label class="field">
        <span>Test text (e.g. a console session or config snippet)</span>
        <textarea rows={5} class="mono" value={text} aria-label="Redaction test text" onInput={(e) => setText(e.currentTarget.value)} />
      </label>
      <div class="pa-tester-head small">
        <span role="status">
          {prev.count} span{prev.count === 1 ? '' : 's'} masked (browser preview)
        </span>
        <span class="spacer" />
        <button
          type="button"
          class="btn btn-xs"
          onClick={async () => {
            const r = await attempt(() => testRedaction(text, draft && draft.pattern ? [draft] : undefined), 'Redaction test');
            setServer(r ? r.text : null);
          }}
        >
          Test on server
        </button>
      </div>
      {prev.errors.length > 0 && <div class="muted small">{prev.errors.join('; ')}</div>}
      <pre class="pa-tester-out mono small" aria-label="Redacted preview">
        {prev.text}
      </pre>
      {server !== null && (
        <>
          <div class="small muted">Server result (authoritative):</div>
          <pre class="pa-tester-out mono small" aria-label="Server redacted result">
            {server}
          </pre>
        </>
      )}
    </div>
  );
}

export function RedactionEditor({ initial, rules, onSave, onCancel }: { initial: RedactionRuleInput; rules: RedactionRule[]; onSave: (r: RedactionRuleInput) => Promise<boolean>; onCancel: () => void }) {
  const [r, setR] = useState(initial);
  const up = (p: Partial<RedactionRuleInput>) => setR((c) => ({ ...c, ...p }));
  const err = validateRedaction(r);
  const re = r.pattern ? compileGoRegex(r.pattern) : null;
  return (
    <form
      class="card pa-editor"
      aria-label="Redaction rule editor"
      onSubmit={async (e) => {
        e.preventDefault();
        if (!err) await onSave(r);
      }}
    >
      <div class="form-grid">
        <label class="field">
          <span>Name</span>
          <input value={r.name} aria-label="Redaction name" onInput={(e) => up({ name: e.currentTarget.value })} />
        </label>
        <label class="field">
          <span>Replacement (default {DEFAULT_REPLACEMENT})</span>
          <input value={r.replacement ?? ''} aria-label="Replacement" placeholder={DEFAULT_REPLACEMENT} onInput={(e) => up({ replacement: e.currentTarget.value })} />
        </label>
        <label class="field" style="grid-column: 1 / -1">
          <span>Pattern (RE2). Capture group 1 is masked when present, otherwise the whole match.</span>
          <input class="mono" value={r.pattern} aria-label="Redaction pattern" placeholder="(?i)\bpsk\s+(\S+)" onInput={(e) => up({ pattern: e.currentTarget.value })} />
          {re?.error && <span class={isHardRegexError(re.error) ? 'field-error' : 'muted small'}>{re.error}</span>}
        </label>
      </div>
      <ScopePicker value={r.scope} kinds={['global', 'vendor', 'profile']} onChange={(scope) => up({ scope })} />
      <label class="check small">
        <input type="checkbox" checked={r.enabled} onChange={(e) => up({ enabled: e.currentTarget.checked })} /> Enabled
      </label>
      <RedactionTester rules={rules} draft={r} />
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={onCancel}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err}>
          Save rule
        </button>
      </div>
    </form>
  );
}

export function RedactionTab() {
  const rules = useLoad(listRedactionRules, [] as RedactionRule[]);
  const [editing, setEditing] = useState<{ id?: string; init: RedactionRuleInput } | null>(null);
  const save = async (r: RedactionRuleInput) => {
    const id = editing?.id;
    const res = await act(attempt, () => (id ? patchRedactionRule(id, r) : createRedactionRule(r)), 'Save redaction rule');
    if (!res) return false;
    const s = res.v ?? { ...r, id: id ?? '' };
    toast(`Redaction rule “${s.name}” saved`, 'success');
    setEditing(null);
    await rules.reload();
    return true;
  };
  const toggle = async (r: RedactionRule, enabled: boolean) => {
    const s = await act(attempt, () => patchRedactionRule(r.id, { enabled }), 'Toggle redaction rule');
    if (s) rules.set((cur) => cur.map((x) => (x.id === r.id ? { ...x, enabled } : x)));
  };
  const remove = async (r: RedactionRule) => {
    if (!(await confirmDialog({ title: `Delete redaction rule “${r.name}”?`, body: 'Future logs and exports will no longer mask what it matched.', confirmLabel: 'Delete', danger: true }))) return;
    if ((await attempt(() => deleteRedactionRule(r.id).then(() => true), 'Delete redaction rule')) !== undefined) await rules.reload();
  };
  // When editing an existing rule, the tester should not apply its saved version twice.
  const others = editing?.id ? rules.data.filter((x) => x.id !== editing.id) : rules.data;
  return (
    <div>
      <SectionHead title="Redaction rules" sub="Mask secrets in logged TX/RX, exports and diagnostics. Built-in rules cover passwords, keys, tokens, PSKs, SNMP communities.">
        <button class="btn btn-sm btn-primary" onClick={() => setEditing({ init: emptyRedaction() })}>
          <Icon name="plus" /> New rule
        </button>
      </SectionHead>
      <ErrorCallout error={rules.error} what="redaction rules" />
      {editing && <RedactionEditor key={editing.id ?? 'new'} initial={editing.init} rules={others} onSave={save} onCancel={() => setEditing(null)} />}
      <section class="card flush">
        <table class="table" aria-label="Redaction rules">
          <thead>
            <tr>
              <th>On</th>
              <th>Name</th>
              <th>Pattern</th>
              <th>Scope</th>
              <th>Replacement</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rules.data.map((r) => {
              const builtin = isBuiltinRedaction(r);
              return (
                <tr key={r.id}>
                  <td>
                    <Toggle checked={r.enabled} label={`Enable ${r.name}`} onChange={(v) => toggle(r, v)} />
                  </td>
                  <td>
                    {r.name} {builtin && <span class="badge badge-ro">built-in</span>}
                  </td>
                  <td class="mono small">{r.pattern}</td>
                  <td class="small">{scopeLabel(r.scope)}</td>
                  <td class="mono small">{r.replacement || DEFAULT_REPLACEMENT}</td>
                  <td class="actions">
                    {!builtin && (
                      <>
                        <button class="icon-btn" aria-label={`Edit ${r.name}`} onClick={() => setEditing({ id: r.id, init: { name: r.name, pattern: r.pattern, scope: r.scope, enabled: r.enabled, replacement: r.replacement ?? '', kind: r.kind } })}>
                          <Icon name="edit" />
                        </button>
                        <button class="icon-btn danger" aria-label={`Delete ${r.name}`} onClick={() => remove(r)}>
                          <Icon name="trash" />
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              );
            })}
            {rules.data.length === 0 && <EmptyRow cols={6} text={rules.loading ? 'Loading…' : 'No redaction rules.'} />}
          </tbody>
        </table>
      </section>
      {!editing && (
        <section class="card">
          <SectionHead title="Live tester" sub="All enabled rules" />
          <RedactionTester rules={rules.data} />
        </section>
      )}
    </div>
  );
}
