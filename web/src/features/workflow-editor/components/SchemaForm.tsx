// Param form auto-generated from a node type's JSON Schema (see schemaForm.ts).

import { useEffect, useState } from 'preact/hooks';
import { isTemplate } from '../duration';
import type { RefData, RefKind } from '../refs';
import { coerce, currentTarget, formErrors, formFor, setTargetKind, type FieldDesc, type TargetKey } from '../schemaForm';
import type { Scope } from '../template';
import type { Definition, InputType, NodeSpec } from '../types';
import { DurationInput, Field, formatLoose, KeyValue, parseLoose, Select, StringList, TemplateInput, Toggle } from './fields';

export interface SchemaFormProps {
  spec: NodeSpec | undefined;
  params: Record<string, unknown>;
  onChange: (params: Record<string, unknown>, key: string) => void;
  scope: Scope;
  refs: RefData;
  def: Definition;
  stepId: string;
}

const TARGET_LABEL: Record<TargetKey, string> = { session_id: 'Session', device: 'Device', device_group: 'Device group' };

/** `${inputs.x}` options for inputs of the given types. */
export function inputRefs(def: Definition, types: InputType[]): { value: string; label: string }[] {
  return (def.inputs ?? []).filter((i) => types.includes(i.type)).map((i) => ({ value: `\${inputs.${i.name}}`, label: `input: ${i.label || i.name}` }));
}

function useRefs(refs: RefData, kind: RefKind | null) {
  useEffect(() => {
    if (kind) void refs.ensure(kind);
  }, [kind]);
}

/** Select over known items + input references, with a free-text fallback. */
export function RefPicker(p: { id?: string; value: string; onChange: (v: string) => void; options: { value: string; label: string }[]; label: string; scope?: Scope; loading?: boolean }) {
  const known = p.value === '' || p.options.some((o) => o.value === p.value);
  const [custom, setCustom] = useState(!known);
  useEffect(() => {
    if (!known) setCustom(true);
  }, [known]);
  if (custom) {
    return (
      <div class="wfe-row">
        {p.scope ? <TemplateInput id={p.id} value={p.value} onInput={p.onChange} scope={p.scope} label={p.label} /> : <input id={p.id} class="wfe-input mono" value={p.value} aria-label={p.label} onInput={(e) => p.onChange((e.target as HTMLInputElement).value)} />}
        <button type="button" class="btn btn-xs" title="Pick from list" aria-label={`Pick ${p.label} from list`} onClick={() => setCustom(false)}>
          ▾
        </button>
      </div>
    );
  }
  return (
    <div class="wfe-row">
      <select
        id={p.id}
        class="wfe-input"
        value={p.value}
        aria-label={p.label}
        onChange={(e) => {
          const v = (e.target as HTMLSelectElement).value;
          if (v === '\u0000custom') setCustom(true);
          else p.onChange(v);
        }}
      >
        <option value="">{p.loading ? 'Loading…' : '— select —'}</option>
        {p.options.map((o) => (
          <option value={o.value}>{o.label}</option>
        ))}
        <option value={'\u0000custom'}>Custom / template…</option>
      </select>
    </div>
  );
}

function pickerOptions(kind: FieldDesc['kind'] | TargetKey, refs: RefData, def: Definition): { options: { value: string; label: string }[]; loading: boolean; ref: RefKind | null } {
  switch (kind) {
    case 'device':
      return { ref: 'devices', loading: refs.devices.value === null, options: [...inputRefs(def, ['device']), ...(refs.devices.value ?? []).map((d) => ({ value: d.id, label: d.name || d.id }))] };
    case 'device_group':
      return { ref: 'groups', loading: refs.groups.value === null, options: [...inputRefs(def, ['device_group']), ...(refs.groups.value ?? []).map((g) => ({ value: g.id, label: g.name || g.id }))] };
    case 'interface':
      return { ref: 'interfaces', loading: refs.interfaces.value === null, options: [...inputRefs(def, ['interface']), ...(refs.interfaces.value ?? []).map((n) => ({ value: n, label: n }))] };
    case 'macro':
      return { ref: 'macros', loading: refs.macros.value === null, options: (refs.macros.value ?? []).map((m) => ({ value: m.id, label: `${m.name || m.id}${m.vendor ? ` (${m.vendor})` : ''}` })) };
    case 'workflow':
      return { ref: 'workflows', loading: refs.workflows.value === null, options: (refs.workflows.value ?? []).filter((w) => w.id !== def.id).map((w) => ({ value: w.id, label: w.name || w.id })) };
    case 'secret':
      return { ref: null, loading: false, options: inputRefs(def, ['secret']) };
    case 'session_id':
      return { ref: null, loading: false, options: [] };
  }
  return { ref: null, loading: false, options: [] };
}

function FieldControl(p: { f: FieldDesc; id: string; value: unknown; set: (v: unknown) => void; props: SchemaFormProps }) {
  const { f, id, value, set, props } = p;
  const pick = pickerOptions(f.kind, props.refs, props.def);
  useRefs(props.refs, pick.ref);
  const str = formatLoose(value);
  const stepIds = props.def.steps.map((s) => s.id).filter((s) => s !== props.stepId);
  switch (f.kind) {
    case 'boolean': {
      const expr = typeof value === 'string' && value !== 'true' && value !== 'false';
      return (
        <div class="wfe-row">
          {expr ? (
            <TemplateInput id={id} value={str} onInput={set} scope={props.scope} label={f.label} />
          ) : (
            <Select id={id} label={f.label} value={value === undefined ? '' : String(value)} options={[{ value: '', label: 'default' }, { value: 'true', label: 'true' }, { value: 'false', label: 'false' }]} onChange={(v) => set(v === '' ? undefined : v === 'true')} />
          )}
          <button type="button" class={`btn btn-xs${expr ? ' on' : ''}`} title="Use an expression" aria-pressed={expr} aria-label={`${f.label}: expression mode`} onClick={() => set(expr ? undefined : '${}')}>
            ƒx
          </button>
        </div>
      );
    }
    case 'enum':
      return isTemplate(value) ? (
        <TemplateInput id={id} value={str} onInput={set} scope={props.scope} label={f.label} />
      ) : (
        <Select id={id} label={f.label} value={str} options={['', ...(f.options ?? [])]} onChange={(v) => set(v || undefined)} />
      );
    case 'number':
      return <TemplateInput id={id} value={str} onInput={(v) => set(coerce('number', v))} scope={props.scope} label={f.label} placeholder="number or ${…}" />;
    case 'duration':
      return isTemplate(value) ? <TemplateInput id={id} value={str} onInput={set} scope={props.scope} label={f.label} /> : <DurationInput lenient id={id} value={str} label={f.label} onInput={(v) => set(coerce('duration', v))} />;
    case 'secret':
    case 'device':
    case 'device_group':
    case 'interface':
    case 'macro':
    case 'workflow':
      return <RefPicker id={id} value={str} onChange={(v) => set(v || undefined)} options={pick.options} loading={pick.loading} label={f.label} scope={props.scope} />;
    case 'expression':
      return <TemplateInput id={id} value={str} onInput={(v) => set(v || undefined)} scope={props.scope} mode="expression" label={f.label} placeholder="e.g. steps.ping.outputs.success == true" />;
    case 'stepList':
      return <StringList value={Array.isArray(value) ? value.map(String) : []} onChange={(v) => set(v)} label={f.label} options={stepIds} placeholder="step id…" />;
    case 'list':
      return <StringList value={Array.isArray(value) ? value.map(String) : []} onChange={(v) => set(v.length ? v : undefined)} label={f.label} />;
    case 'map':
      return <KeyValue value={value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {}} onChange={(v) => set(Object.keys(v).length ? v : undefined)} label={f.label} scope={props.scope} loose />;
    case 'json':
      return <JsonField id={id} value={value} onChange={set} label={f.label} />;
    case 'branches':
      return <BranchesField value={value} onChange={set} props={props} stepIds={stepIds} />;
    case 'textarea':
      return <TemplateInput id={id} value={str} onInput={(v) => set(v === '' ? undefined : v)} scope={props.scope} multiline label={f.label} />;
    default:
      return <TemplateInput id={id} value={str} onInput={(v) => set(v === '' ? undefined : v)} scope={props.scope} label={f.label} />;
  }
}

export function JsonField(p: { id?: string; value: unknown; onChange: (v: unknown) => void; label: string }) {
  const [text, setText] = useState(p.value === undefined ? '' : typeof p.value === 'string' ? p.value : JSON.stringify(p.value, null, 2));
  const [err, setErr] = useState<string | null>(null);
  return (
    <>
      <textarea
        id={p.id}
        class="wfe-input mono"
        rows={4}
        value={text}
        aria-label={p.label}
        aria-invalid={!!err}
        onInput={(e) => {
          const t = (e.target as HTMLTextAreaElement).value;
          setText(t);
          if (t.trim() === '') {
            setErr(null);
            p.onChange(undefined);
            return;
          }
          const v = parseLoose(t);
          if (typeof v === 'string' && /^\s*[[{]/.test(t)) {
            setErr('invalid JSON');
            return;
          }
          setErr(null);
          p.onChange(v);
        }}
      />
      {err && <div class="wfe-err">{err}</div>}
    </>
  );
}

interface BranchRow {
  name?: string;
  when?: string;
  steps?: string[];
}

function BranchesField(p: { value: unknown; onChange: (v: unknown) => void; props: SchemaFormProps; stepIds: string[] }) {
  const rows: BranchRow[] = Array.isArray(p.value) ? (p.value as BranchRow[]) : [];
  const set = (i: number, r: BranchRow) => p.onChange(rows.map((x, j) => (j === i ? r : x)));
  return (
    <div class="wfe-branches">
      {rows.map((r, i) => (
        <div class="wfe-branch" role="group" aria-label={`Branch ${i + 1}`}>
          <div class="wfe-row">
            <input class="wfe-input mono" value={r.name ?? ''} placeholder="name" aria-label={`Branch ${i + 1} name`} onInput={(e) => set(i, { ...r, name: (e.target as HTMLInputElement).value })} />
            <button type="button" class="btn btn-xs" aria-label={`Remove branch ${r.name ?? i + 1}`} onClick={() => p.onChange(rows.filter((_, j) => j !== i))}>
              ×
            </button>
          </div>
          <TemplateInput value={r.when ?? ''} mode="expression" scope={p.props.scope} label={`Branch ${i + 1} when`} placeholder="when (expression)" onInput={(v) => set(i, { ...r, when: v })} />
          <StringList value={r.steps ?? []} label={`Branch ${i + 1} steps`} options={p.stepIds} onChange={(v) => set(i, { ...r, steps: v })} placeholder="step id…" />
        </div>
      ))}
      <button type="button" class="btn btn-xs" onClick={() => p.onChange([...rows, { name: `b${rows.length + 1}`, when: 'true', steps: [] }])}>
        + Branch
      </button>
    </div>
  );
}

export function SchemaForm(props: SchemaFormProps) {
  const layout = formFor(props.spec);
  const errs = formErrors(layout, props.params);
  const set = (key: string, v: unknown) => {
    const next = { ...props.params };
    if (v === undefined) delete next[key];
    else next[key] = v;
    props.onChange(next, key);
  };
  const target = layout.target;
  const tKind = target ? (currentTarget(props.params, target.keys) ?? (props.params && target.keys.find((k) => k in props.params)) ?? target.keys[1] ?? target.keys[0]!) : null;
  const tPick = tKind ? pickerOptions(tKind, props.refs, props.def) : null;
  useRefs(props.refs, tPick?.ref ?? null);
  if (!props.spec) return <p class="muted small">Unknown node type; edit params in the source view.</p>;
  return (
    <div class="wfe-form">
      {target && tKind && (
        <Field label="Target" required error={errs['target']}>
          {(id) => (
            <div class="wfe-target">
              <div class="wfe-seg" role="radiogroup" aria-label="Target kind">
                {target.keys.map((k) => (
                  <button type="button" role="radio" aria-checked={tKind === k} class={`wfe-seg-btn${tKind === k ? ' on' : ''}`} onClick={() => props.onChange(setTargetKind(props.params, target.keys, k), 'target')}>
                    {TARGET_LABEL[k]}
                  </button>
                ))}
              </div>
              {tKind === 'session_id' ? (
                <TemplateInput id={id} value={formatLoose(props.params[tKind])} scope={props.scope} label={TARGET_LABEL[tKind]} onInput={(v) => set(tKind, v)} placeholder="session id or ${…}" />
              ) : (
                <RefPicker id={id} value={formatLoose(props.params[tKind])} onChange={(v) => set(tKind, v)} options={tPick!.options} loading={tPick!.loading} label={TARGET_LABEL[tKind]} scope={props.scope} />
              )}
            </div>
          )}
        </Field>
      )}
      {layout.fields.map((f) => (
        <Field label={f.label} required={f.required} error={errs[f.key]} hint={f.description} wide={f.kind === 'textarea' || f.kind === 'branches' || f.kind === 'map' || f.kind === 'json'}>
          {(id) => <FieldControl f={f} id={id} value={props.params[f.key]} set={(v) => set(f.key, v)} props={props} />}
        </Field>
      ))}
    </div>
  );
}
