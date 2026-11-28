// Macro editor (§36): metadata, variables and an ordered step list of
// send / sleep / wait_for / expect_any / set_var / fail / goto.

import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { toast, toastError } from '../../../state/toasts';
import { confirmDialog, openDialog } from '../../../ui/dialogs';
import { problemsOf, type WorkflowApi } from '../api';
import { History } from '../history';
import { changeOp, cleanMacro, insertItem, macroLabels, macroProblems, macroProblemsByStep, moveItem, newMacroStep, OP_LABELS, removeItem, replaceItem } from '../macroModel';
import type { RefData } from '../refs';
import { macroFromSource, macroToSource, type SourceFormat } from '../source';
import type { Scope } from '../template';
import { CASE_ACTIONS, MACRO_OPS, type Macro, type MacroCase, type MacroOp, type MacroResult, type MacroStep } from '../types';
import { DurationInput, Field, KeyValue, Section, Select, TemplateInput, Toggle } from './fields';
import { RefPicker } from './SchemaForm';

const MACRO_SCOPE_DEF = { id: '', name: '', steps: [] };

/** Template scope for macros: vars.* (macro vars + captures) and inputs.*. */
export function macroScope(m: Macro): Scope {
  const vars: Record<string, unknown> = { ...(m.vars ?? {}) };
  for (const s of m.steps) {
    if (s.var) vars[s.var] = '';
    for (const c of s.cases ?? []) if (c.var) vars[c.var] = '';
  }
  return { def: { ...MACRO_SCOPE_DEF, vars }, catalog: [] };
}

function OnTimeout({ value, onChange, labels }: { value: string | undefined; onChange: (v: string | undefined) => void; labels: string[] }) {
  const v = value ?? '';
  const isGoto = v.startsWith('goto:');
  return (
    <div class="wfe-row">
      <Select label="On timeout" value={isGoto ? 'goto' : v} options={[{ value: '', label: 'fail (default)' }, { value: 'continue', label: 'continue' }, { value: 'goto', label: 'go to label' }]} onChange={(x) => onChange(x === 'goto' ? `goto:${labels[0] ?? ''}` : x || undefined)} />
      {isGoto && <Select label="Timeout label" value={v.slice(5)} options={['', ...labels]} onChange={(x) => onChange(`goto:${x}`)} />}
    </div>
  );
}

function CaseRow({ c, set, remove, labels, scope, i }: { c: MacroCase; set: (c: MacroCase) => void; remove: () => void; labels: string[]; scope: Scope; i: number }) {
  return (
    <div class="wfe-case" role="group" aria-label={`Case ${i + 1}`}>
      <div class="wfe-row">
        <TemplateInput value={c.pattern} scope={scope} label={`Case ${i + 1} pattern`} placeholder="pattern" onInput={(v) => set({ ...c, pattern: v })} />
        <label class="wfe-inline">
          <input type="checkbox" checked={!!c.regex} onChange={(e) => set({ ...c, regex: (e.target as HTMLInputElement).checked || undefined })} /> regex
        </label>
        <Select label={`Case ${i + 1} action`} value={c.action ?? ''} options={[{ value: '', label: 'continue' }, ...CASE_ACTIONS.filter((a) => a !== 'continue').map((a) => ({ value: a, label: a }))]} onChange={(v) => set({ ...c, action: (v || undefined) as MacroCase['action'] })} />
        <button type="button" class="btn btn-xs" aria-label={`Remove case ${i + 1}`} onClick={remove}>
          ×
        </button>
      </div>
      <div class="wfe-row">
        {c.action === 'goto' && <Select label={`Case ${i + 1} label`} value={c.goto ?? ''} options={['', ...labels]} onChange={(v) => set({ ...c, goto: v || undefined })} />}
        {c.action === 'send' && <TemplateInput value={c.send ?? ''} scope={scope} label={`Case ${i + 1} send`} placeholder="text to send (e.g. space for pagers)" onInput={(v) => set({ ...c, send: v })} />}
        {c.action === 'fail' && <input class="wfe-input" value={c.message ?? ''} aria-label={`Case ${i + 1} message`} placeholder="failure message" onInput={(e) => set({ ...c, message: (e.target as HTMLInputElement).value || undefined })} />}
        <input class="wfe-input mono wfe-narrow" value={c.var ?? ''} aria-label={`Case ${i + 1} capture variable`} placeholder="capture var" onInput={(e) => set({ ...c, var: (e.target as HTMLInputElement).value || undefined })} />
        {c.var && <input class="wfe-input mono wfe-narrow" value={c.group ?? ''} aria-label={`Case ${i + 1} group`} placeholder="group" onInput={(e) => set({ ...c, group: (e.target as HTMLInputElement).value || undefined })} />}
      </div>
    </div>
  );
}

export function MacroStepRow({ s, i, n, set, onMove, onRemove, onInsert, labels, scope, problems }: { s: MacroStep; i: number; n: number; set: (s: MacroStep) => void; onMove: (to: number) => void; onRemove: () => void; onInsert: () => void; labels: string[]; scope: Scope; problems?: string[] }) {
  return (
    <li class={`wfe-mstep op-${s.op}${problems ? ' wfe-invalid' : ''}`} aria-label={`Step ${i + 1}: ${OP_LABELS[s.op]}`}>
      <div class="wfe-mstep-head">
        <span class="wfe-mstep-n mono">{i + 1}</span>
        <Select label={`Step ${i + 1} operation`} value={s.op} options={MACRO_OPS.map((o) => ({ value: o, label: OP_LABELS[o] }))} onChange={(v) => set(changeOp(s, v as MacroOp))} />
        <input class="wfe-input mono wfe-narrow" placeholder="label" aria-label={`Step ${i + 1} label`} value={s.label ?? ''} onInput={(e) => set({ ...s, label: (e.target as HTMLInputElement).value || undefined })} />
        <span class="spacer" />
        <button type="button" class="btn btn-xs" aria-label={`Move step ${i + 1} up`} disabled={i === 0} onClick={() => onMove(i - 1)}>
          ↑
        </button>
        <button type="button" class="btn btn-xs" aria-label={`Move step ${i + 1} down`} disabled={i === n - 1} onClick={() => onMove(i + 1)}>
          ↓
        </button>
        <button type="button" class="btn btn-xs" aria-label={`Insert step after ${i + 1}`} onClick={onInsert}>
          +
        </button>
        <button type="button" class="btn btn-xs" aria-label={`Remove step ${i + 1}`} onClick={onRemove}>
          ×
        </button>
      </div>
      <div class="wfe-mstep-body">
        {s.op === 'send' && (
          <div class="wfe-row">
            <TemplateInput value={s.text ?? ''} scope={scope} label={`Step ${i + 1} text`} placeholder="text to send (empty = just Enter)" onInput={(v) => set({ ...s, text: v })} />
            <label class="wfe-inline">
              <Toggle checked={s.newline !== false} label={`Step ${i + 1} append newline`} onChange={(v) => set({ ...s, newline: v ? undefined : false })} /> newline
            </label>
            <label class="wfe-inline">
              <Toggle checked={!!s.secret} label={`Step ${i + 1} secret`} onChange={(v) => set({ ...s, secret: v || undefined })} /> secret
            </label>
          </div>
        )}
        {s.op === 'sleep' && <DurationInput value={s.duration ?? ''} label={`Step ${i + 1} duration`} onInput={(v) => set({ ...s, duration: v })} />}
        {s.op === 'wait_for' && (
          <>
            <div class="wfe-row">
              <TemplateInput value={s.pattern ?? ''} scope={scope} label={`Step ${i + 1} pattern`} placeholder="literal or regex to wait for" onInput={(v) => set({ ...s, pattern: v })} />
              <label class="wfe-inline">
                <input type="checkbox" checked={!!s.regex} onChange={(e) => set({ ...s, regex: (e.target as HTMLInputElement).checked || undefined })} /> regex
              </label>
            </div>
            <div class="wfe-row">
              <DurationInput value={s.timeout ?? ''} label={`Step ${i + 1} timeout`} placeholder="timeout (default)" onInput={(v) => set({ ...s, timeout: v || undefined })} />
              <OnTimeout value={s.on_timeout} labels={labels} onChange={(v) => set({ ...s, on_timeout: v })} />
              <input class="wfe-input mono wfe-narrow" value={s.var ?? ''} aria-label={`Step ${i + 1} capture variable`} placeholder="capture var" onInput={(e) => set({ ...s, var: (e.target as HTMLInputElement).value || undefined })} />
              {s.var && <input class="wfe-input mono wfe-narrow" value={s.group ?? ''} aria-label={`Step ${i + 1} group`} placeholder="group" onInput={(e) => set({ ...s, group: (e.target as HTMLInputElement).value || undefined })} />}
            </div>
          </>
        )}
        {s.op === 'expect_any' && (
          <>
            {(s.cases ?? []).map((c, ci) => (
              <CaseRow c={c} i={ci} labels={labels} scope={scope} set={(nc) => set({ ...s, cases: replaceItem(s.cases ?? [], ci, nc) })} remove={() => set({ ...s, cases: removeItem(s.cases ?? [], ci) })} />
            ))}
            <div class="wfe-row">
              <button type="button" class="btn btn-xs" onClick={() => set({ ...s, cases: [...(s.cases ?? []), { pattern: '' }] })}>
                + Case
              </button>
              <DurationInput value={s.timeout ?? ''} label={`Step ${i + 1} timeout`} placeholder="timeout (default)" onInput={(v) => set({ ...s, timeout: v || undefined })} />
              <OnTimeout value={s.on_timeout} labels={labels} onChange={(v) => set({ ...s, on_timeout: v })} />
            </div>
          </>
        )}
        {s.op === 'set_var' && (
          <div class="wfe-row">
            <input class="wfe-input mono wfe-narrow" value={s.var ?? ''} aria-label={`Step ${i + 1} variable`} placeholder="variable" onInput={(e) => set({ ...s, var: (e.target as HTMLInputElement).value })} />
            <TemplateInput value={s.value ?? ''} scope={scope} label={`Step ${i + 1} value`} placeholder="value template (empty = last capture)" onInput={(v) => set({ ...s, value: v || undefined })} />
          </div>
        )}
        {s.op === 'fail' && <TemplateInput value={s.message ?? ''} scope={scope} label={`Step ${i + 1} message`} placeholder="failure message" onInput={(v) => set({ ...s, message: v })} />}
        {s.op === 'goto' && <Select label={`Step ${i + 1} target label`} value={s.goto ?? ''} options={['', ...labels]} onChange={(v) => set({ ...s, goto: v })} />}
        {problems && (
          <ul class="wfe-problems">
            {problems.map((p) => (
              <li>{p}</li>
            ))}
          </ul>
        )}
      </div>
    </li>
  );
}

function MacroRunDialog({ macro, api, refs, close }: { macro: Macro; api: WorkflowApi; refs: RefData; close: (v: null) => void }) {
  const [kind, setKind] = useState<'session_id' | 'device' | 'device_group'>('device');
  const [target, setTarget] = useState('');
  const [vars, setVars] = useState<Record<string, unknown>>({ ...(macro.vars ?? {}) });
  const [res, setRes] = useState<MacroResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    void refs.ensure(kind === 'device_group' ? 'groups' : 'devices');
  }, [kind]);
  const opts = kind === 'device' ? (refs.devices.value ?? []).map((d) => ({ value: d.id, label: d.name || d.id })) : kind === 'device_group' ? (refs.groups.value ?? []).map((g) => ({ value: g.id, label: g.name || g.id })) : [];
  const go = async () => {
    setBusy(true);
    setError(null);
    try {
      const v: Record<string, string> = {};
      for (const [k, x] of Object.entries(vars)) v[k] = String(x ?? '');
      setRes(await api.runMacro(macro.id, { [kind]: target, vars: v }));
    } catch (e) {
      setError(String((e as Error)?.message ?? e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div>
      <h2 class="dlg-title">Run macro {macro.name || macro.id}</h2>
      {!res ? (
        <div class="wfe-form">
          <Field label="Target" required>
            {(id) => (
              <div class="wfe-target">
                <div class="wfe-seg" role="radiogroup" aria-label="Target kind">
                  {(['session_id', 'device', 'device_group'] as const).map((k) => (
                    <button type="button" role="radio" aria-checked={kind === k} class={`wfe-seg-btn${kind === k ? ' on' : ''}`} onClick={() => setKind(k)}>
                      {k === 'session_id' ? 'Session' : k === 'device' ? 'Device' : 'Group'}
                    </button>
                  ))}
                </div>
                {kind === 'session_id' ? <input id={id} class="wfe-input mono" value={target} onInput={(e) => setTarget((e.target as HTMLInputElement).value)} /> : <RefPicker id={id} value={target} onChange={setTarget} options={opts} label="Target" />}
              </div>
            )}
          </Field>
          {Object.keys(vars).length > 0 && (
            <Field label="Variables" wide>
              {() => <KeyValue value={vars} label="Variables" onChange={setVars} />}
            </Field>
          )}
        </div>
      ) : (
        <div class="wfe-macro-result">
          <p>
            <span class={`wfe-st wfe-st-${res.status === 'succeeded' ? 'ok' : 'err'}`}>{res.status}</span> {res.error && <span class="wfe-err">{res.error}</span>}
          </p>
          <pre class="wfe-pre wfe-transcript">
            {res.transcript.map((t) => (
              <div class={`t-${t.kind}`}>
                <span class="muted">{String(t.step + 1).padStart(2)} {t.kind.toUpperCase()} </span>
                {t.text}
              </div>
            ))}
          </pre>
        </div>
      )}
      {error && (
        <p class="wfe-err" role="alert">
          {error}
        </p>
      )}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close(null)}>
          Close
        </button>
        {!res && (
          <button type="button" class="btn btn-primary" disabled={busy || !target} onClick={go}>
            {busy ? 'Running…' : 'Run'}
          </button>
        )}
      </div>
    </div>
  );
}

export function MacroEditor({ macro, isNew, api, refs, onSaved, onDeleted }: { macro: Macro; isNew: boolean; api: WorkflowApi; refs: RefData; onSaved?: (m: Macro) => void; onDeleted?: (id: string) => void }) {
  const [m, setM] = useState<Macro>(macro);
  const [saved, setSaved] = useState(isNew ? '' : JSON.stringify(macro));
  const [fresh, setFresh] = useState(isNew);
  const [srcMode, setSrcMode] = useState<SourceFormat | null>(null);
  const [srcText, setSrcText] = useState('');
  const [srcErr, setSrcErr] = useState<string | null>(null);
  const [serverProbs, setServerProbs] = useState<string[]>([]);
  const hist = useMemo(() => new History<Macro>(100), [macro.id]);
  const [, bump] = useState(0);
  // reset only when a different macro is opened (not on mount: effects may run after the first edits)
  const openKey = `${macro.id}\u0000${isNew}`;
  const lastKey = useRef(openKey);
  useEffect(() => {
    if (lastKey.current === openKey) return;
    lastKey.current = openKey;
    setM(macro);
    setSaved(isNew ? '' : JSON.stringify(macro));
    setFresh(isNew);
    hist.clear();
  }, [openKey]);
  // latest value, so several updates before a re-render compose correctly
  const cur = useRef(m);
  cur.current = m;
  const update = (next: Macro | ((c: Macro) => Macro), key?: string) => {
    const prev = cur.current;
    const n = typeof next === 'function' ? next(prev) : next;
    hist.push(prev, key);
    cur.current = n;
    setM(n);
    setServerProbs([]);
    bump((x) => x + 1);
  };
  const steps = (fn: (s: MacroStep[]) => MacroStep[], key?: string) => update((c) => ({ ...c, steps: fn(c.steps) }), key);
  const probs = [...macroProblems(m), ...serverProbs];
  const byStep = macroProblemsByStep(probs);
  const labels = macroLabels(m);
  const scope = macroScope(m);
  const dirty = JSON.stringify(m) !== saved;
  const setStep = (i: number, s: MacroStep) => steps((l) => replaceItem(l, i, s), `step:${i}`);

  const save = async () => {
    if (!m.id || !m.name) return toast('Set an ID and a name first.', 'warning');
    try {
      const body = cleanMacro(m);
      const r = fresh ? await api.createMacro(body) : await api.updateMacro(body);
      const next = r && Array.isArray(r.steps) ? r : body;
      setM(next);
      setSaved(JSON.stringify(next));
      setFresh(false);
      refs.invalidate('macros');
      toast(`Saved macro ${next.name}`, 'success');
      onSaved?.(next);
    } catch (e) {
      const p = problemsOf(e);
      if (p) setServerProbs(p);
      else toastError(e, 'Save failed');
    }
  };
  const remove = async () => {
    if (!(await confirmDialog({ title: `Delete macro ${m.name || m.id}?`, confirmLabel: 'Delete', danger: true }))) return;
    try {
      await api.deleteMacro(m.id);
      refs.invalidate('macros');
      onDeleted?.(m.id);
    } catch (e) {
      toastError(e, 'Delete failed');
    }
  };
  const openSource = (f: SourceFormat) => {
    setSrcMode(f);
    setSrcText(macroToSource(m, f));
    setSrcErr(null);
  };
  const applySource = (t: string) => {
    setSrcText(t);
    try {
      const next = macroFromSource(t, srcMode!);
      setSrcErr(null);
      if (JSON.stringify(next) !== JSON.stringify(m)) update(next, 'source');
    } catch (e) {
      setSrcErr((e as Error).message);
    }
  };
  const onKey = (e: KeyboardEvent) => {
    const mod = e.ctrlKey || e.metaKey;
    if (!mod) return;
    const k = e.key.toLowerCase();
    if (k === 's') {
      e.preventDefault();
      void save();
    } else if (k === 'z' && (e.target as HTMLElement).tagName !== 'INPUT' && (e.target as HTMLElement).tagName !== 'TEXTAREA') {
      e.preventDefault();
      const r = e.shiftKey ? hist.redo(m) : hist.undo(m);
      if (r) {
        setM(r);
        bump((x) => x + 1);
      }
    }
  };
  const meta = (patch: Partial<Macro>, key: string) => update((c) => ({ ...c, ...patch }), `meta:${key}`);

  return (
    <div class="wfe-macro" onKeyDown={onKey}>
      <div class="wfe-toolbar" role="toolbar" aria-label="Macro">
        <div class="wfe-title">
          <span class="strong">{m.name || m.id || 'Untitled macro'}</span>
          {dirty && <span class="wfe-dirty" aria-label="Unsaved changes">●</span>}
        </div>
        <button type="button" class="btn btn-sm" disabled={!hist.canUndo} onClick={() => { const r = hist.undo(m); if (r) { setM(r); bump((x) => x + 1); } }}>
          Undo
        </button>
        <button type="button" class="btn btn-sm" disabled={!hist.canRedo} onClick={() => { const r = hist.redo(m); if (r) { setM(r); bump((x) => x + 1); } }}>
          Redo
        </button>
        <button type="button" class={`btn btn-sm${srcMode ? ' on' : ''}`} aria-pressed={!!srcMode} onClick={() => (srcMode ? setSrcMode(null) : openSource('yaml'))}>
          {srcMode ? 'Steps' : 'Source'}
        </button>
        <span class="spacer" />
        <button type="button" class="btn btn-sm" disabled={fresh || dirty} title={dirty ? 'Save first' : 'Run on a session, device or group'} onClick={() => void openDialog<null>((close) => <MacroRunDialog macro={m} api={api} refs={refs} close={close} />, null, { wide: true })}>
          ▶ Run
        </button>
        <button type="button" class="btn btn-sm btn-primary" disabled={!dirty && !fresh} onClick={save}>
          Save
        </button>
        {!fresh && (
          <button type="button" class="btn btn-sm btn-danger" onClick={remove}>
            Delete
          </button>
        )}
      </div>
      <div class="wfe-macro-body">
        <div class="wfe-macro-meta">
          <Section title="Macro">
            <div class="wfe-form">
              <Field label="ID" required>
                {(id) => <input id={id} class="wfe-input mono" value={m.id} disabled={!fresh} onInput={(e) => meta({ id: (e.target as HTMLInputElement).value }, 'id')} />}
              </Field>
              <Field label="Name" required>
                {(id) => <input id={id} class="wfe-input" value={m.name} onInput={(e) => meta({ name: (e.target as HTMLInputElement).value }, 'name')} />}
              </Field>
              <Field label="Vendor" hint="Vendor profile id; runs on other vendors are refused">
                {(id) => <input id={id} class="wfe-input mono" value={m.vendor ?? ''} placeholder="e.g. fortinet" onInput={(e) => meta({ vendor: (e.target as HTMLInputElement).value || undefined }, 'vendor')} />}
              </Field>
              <Field label="Description" wide>
                {(id) => <textarea id={id} rows={2} class="wfe-input" value={m.description ?? ''} onInput={(e) => meta({ description: (e.target as HTMLTextAreaElement).value || undefined }, 'description')} />}
              </Field>
              <Field label="Newline" hint="Appended by send steps (default \r)">
                {(id) => <Select id={id} value={m.newline ?? ''} options={[{ value: '', label: '\\r (default)' }, { value: '\n', label: '\\n' }, { value: '\r\n', label: '\\r\\n' }]} onChange={(v) => meta({ newline: v || undefined }, 'newline')} />}
              </Field>
              <Field label="Default timeout" hint="For wait_for / expect_any (default 30s)">
                {(id) => <DurationInput id={id} value={m.default_timeout ?? ''} onInput={(v) => meta({ default_timeout: v || undefined }, 'default_timeout')} />}
              </Field>
              <Field label="Max duration" hint="Whole macro (default 10m)">
                {(id) => <DurationInput id={id} value={m.max_duration ?? ''} onInput={(v) => meta({ max_duration: v || undefined }, 'max_duration')} />}
              </Field>
            </div>
          </Section>
          <Section title={`Variables (${Object.keys(m.vars ?? {}).length})`}>
            <p class="muted small">Defaults for {'${vars.<name>}'}; overridable per run. Captures also set variables.</p>
            <KeyValue value={m.vars ?? {}} label="Variables" keyPattern={/^[A-Za-z_][A-Za-z0-9_]{0,63}$/} onChange={(v) => meta({ vars: Object.keys(v).length ? (Object.fromEntries(Object.entries(v).map(([k, x]) => [k, String(x ?? '')])) as Record<string, string>) : undefined }, 'vars')} />
          </Section>
          {byStep.get(-1) && (
            <ul class="wfe-problems">
              {byStep.get(-1)!.map((p) => (
                <li>{p}</li>
              ))}
            </ul>
          )}
        </div>
        <div class="wfe-macro-steps">
          {srcMode ? (
            <div class="wfe-source">
              <div class="wfe-source-bar">
                <div class="wfe-seg" role="radiogroup" aria-label="Format">
                  {(['yaml', 'json'] as const).map((f) => (
                    <button type="button" role="radio" aria-checked={srcMode === f} class={`wfe-seg-btn${srcMode === f ? ' on' : ''}`} onClick={() => openSource(f)}>
                      {f.toUpperCase()}
                    </button>
                  ))}
                </div>
                <span class="spacer" />
                {srcErr ? <span class="wfe-err small">{srcErr}</span> : <span class="muted small">In sync</span>}
              </div>
              <textarea class="wfe-source-text mono" spellcheck={false} aria-label="Macro source" value={srcText} onInput={(e) => applySource((e.target as HTMLTextAreaElement).value)} />
            </div>
          ) : (
            <>
              <ol class="wfe-msteps">
                {m.steps.map((s, i) => (
                  <MacroStepRow
                    s={s}
                    i={i}
                    n={m.steps.length}
                    labels={labels}
                    scope={scope}
                    problems={byStep.get(i)}
                    set={(x) => setStep(i, x)}
                    onMove={(to) => steps((l) => moveItem(l, i, to))}
                    onRemove={() => steps((l) => removeItem(l, i))}
                    onInsert={() => steps((l) => insertItem(l, i + 1, newMacroStep('send')))}
                  />
                ))}
              </ol>
              <div class="wfe-row wfe-madd" role="group" aria-label="Add step">
                <span class="muted small">Add:</span>
                {MACRO_OPS.map((op) => (
                  <button type="button" class="btn btn-xs" onClick={() => steps((l) => [...l, newMacroStep(op)])}>
                    {OP_LABELS[op]}
                  </button>
                ))}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
