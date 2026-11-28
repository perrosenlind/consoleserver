// Workflow-level settings: identity, run limits, typed inputs (§37) and vars.

import { durationError } from '../duration';
import { clone, NAME_RE, STEP_ID_RE } from '../graph';
import { INPUT_TYPE_LABELS, inputError, normalizeInput } from '../inputs';
import type { EditorStore } from '../store';
import { INPUT_TYPES, type Definition, type InputType, type WorkflowInput } from '../types';
import { DurationInput, Field, formatLoose, KeyValue, parseLoose, Section, Select, Toggle } from './fields';

export function newInput(def: Definition, type: InputType = 'text'): WorkflowInput {
  const taken = new Set((def.inputs ?? []).map((i) => i.name));
  let n = 1;
  while (taken.has(`input${n}`)) n++;
  return { name: `input${n}`, type };
}

/** Problems for one input spec (name, duplicates, default validity). */
export function inputSpecProblems(def: Definition, i: WorkflowInput, index: number): string[] {
  const probs: string[] = [];
  if (!NAME_RE.test(i.name)) probs.push('name: letter or _ first, then letters, digits or _');
  if ((def.inputs ?? []).some((x, j) => j !== index && x.name === i.name)) probs.push('duplicate name');
  if (i.type === 'secret' && i.default !== undefined && i.default !== '') probs.push('secrets cannot have defaults');
  if (i.default !== undefined && i.default !== '' && i.type !== 'secret') {
    const e = inputError({ ...i, required: false, enum: i.enum }, i.default);
    if (e) probs.push(`default: ${e}`);
  }
  if (i.pattern) {
    try {
      new RegExp(i.pattern);
    } catch {
      probs.push('pattern: invalid regex');
    }
  }
  return probs;
}

function InputRow({ store, input, index }: { store: EditorStore; input: WorkflowInput; index: number }) {
  const def = store.def.value;
  const set = (patch: Partial<WorkflowInput>, key: string) =>
    store.apply((d) => {
      const n = clone(d);
      n.inputs = (n.inputs ?? []).map((x, j) => (j === index ? normalizeInput({ ...x, ...patch }) : x));
      return n;
    }, `input:${index}:${key}`);
  const move = (dir: -1 | 1) =>
    store.apply((d) => {
      const n = clone(d);
      const list = n.inputs ?? [];
      const j = index + dir;
      if (j < 0 || j >= list.length) return d;
      [list[index], list[j]] = [list[j]!, list[index]!];
      return n;
    });
  const probs = inputSpecProblems(def, input, index);
  const hasRange = input.type === 'integer' || input.type === 'text' || input.type === 'timeout';
  const rangeHint = input.type === 'text' ? 'length (bytes)' : input.type === 'timeout' ? 'seconds' : 'value';
  return (
    <div class={`wfe-input-row${probs.length ? ' wfe-invalid' : ''}`} role="group" aria-label={`Input ${input.name}`}>
      <div class="wfe-row">
        <input class="wfe-input mono" value={input.name} aria-label="Input name" onInput={(e) => set({ name: (e.target as HTMLInputElement).value }, 'name')} />
        <Select label="Input type" value={input.type} options={INPUT_TYPES.map((t) => ({ value: t, label: INPUT_TYPE_LABELS[t]! }))} onChange={(v) => set({ type: v as InputType, default: undefined, enum: undefined }, 'type')} />
        <label class="wfe-inline">
          <Toggle checked={!!input.required} label={`${input.name} required`} onChange={(v) => set({ required: v }, 'required')} /> required
        </label>
        <button type="button" class="btn btn-xs" aria-label={`Move ${input.name} up`} disabled={index === 0} onClick={() => move(-1)}>
          ↑
        </button>
        <button type="button" class="btn btn-xs" aria-label={`Move ${input.name} down`} disabled={index === (def.inputs?.length ?? 0) - 1} onClick={() => move(1)}>
          ↓
        </button>
        <button
          type="button"
          class="btn btn-xs"
          aria-label={`Remove input ${input.name}`}
          onClick={() =>
            store.apply((d) => {
              const n = clone(d);
              n.inputs = (n.inputs ?? []).filter((_, j) => j !== index);
              if (!n.inputs.length) delete n.inputs;
              return n;
            })
          }
        >
          ×
        </button>
      </div>
      <div class="wfe-grid2">
        <input class="wfe-input" placeholder="label" aria-label="Input label" value={input.label ?? ''} onInput={(e) => set({ label: (e.target as HTMLInputElement).value || undefined }, 'label')} />
        {input.type === 'boolean' ? (
          <Select label="Default" value={input.default === undefined ? '' : String(input.default)} options={[{ value: '', label: 'no default' }, { value: 'true', label: 'default: true' }, { value: 'false', label: 'default: false' }]} onChange={(v) => set({ default: v === '' ? undefined : v === 'true' }, 'default')} />
        ) : input.type === 'timeout' ? (
          <DurationInput value={formatLoose(input.default)} label="Default" placeholder="default (e.g. 5m)" onInput={(v) => set({ default: v || undefined }, 'default')} />
        ) : (
          <input
            class="wfe-input mono"
            placeholder={input.type === 'secret' ? 'secrets have no default' : 'default'}
            disabled={input.type === 'secret'}
            aria-label="Default"
            value={formatLoose(input.default)}
            onInput={(e) => {
              const v = (e.target as HTMLInputElement).value;
              set({ default: v === '' ? undefined : input.type === 'integer' && /^-?\d+$/.test(v) ? Number(v) : v }, 'default');
            }}
          />
        )}
        <input class="wfe-input wfe-span2" placeholder="description" aria-label="Input description" value={input.description ?? ''} onInput={(e) => set({ description: (e.target as HTMLInputElement).value || undefined }, 'description')} />
        {(input.type === 'text' || input.type === 'integer') && (
          <input
            class="wfe-input mono wfe-span2"
            placeholder="allowed values (comma separated)"
            aria-label="Allowed values"
            value={(input.enum ?? []).map(String).join(', ')}
            onInput={(e) => {
              const vals = (e.target as HTMLInputElement).value.split(',').map((x) => x.trim()).filter(Boolean);
              set({ enum: vals.length ? vals.map((v) => (input.type === 'integer' && /^-?\d+$/.test(v) ? Number(v) : v)) : undefined }, 'enum');
            }}
          />
        )}
        {hasRange && (
          <>
            <input class="wfe-input" type="number" placeholder={`min ${rangeHint}`} aria-label="Minimum" value={input.min ?? ''} onInput={(e) => set({ min: (e.target as HTMLInputElement).value === '' ? undefined : Number((e.target as HTMLInputElement).value) }, 'min')} />
            <input class="wfe-input" type="number" placeholder={`max ${rangeHint}`} aria-label="Maximum" value={input.max ?? ''} onInput={(e) => set({ max: (e.target as HTMLInputElement).value === '' ? undefined : Number((e.target as HTMLInputElement).value) }, 'max')} />
          </>
        )}
        {input.type === 'text' && <input class="wfe-input mono wfe-span2" placeholder="pattern (regex)" aria-label="Pattern" value={input.pattern ?? ''} onInput={(e) => set({ pattern: (e.target as HTMLInputElement).value || undefined }, 'pattern')} />}
      </div>
      {probs.length > 0 && (
        <ul class="wfe-problems">
          {probs.map((p) => (
            <li>{p}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function WorkflowSettings({ store }: { store: EditorStore }) {
  const def = store.def.value;
  const setDef = (patch: Partial<Definition>, key: string) =>
    store.apply((d) => {
      const n: Definition = { ...clone(d), ...patch };
      for (const k of Object.keys(patch) as (keyof Definition)[]) if (patch[k] === undefined) delete n[k];
      return n;
    }, `wf:${key}`);
  const idErr = def.id && !STEP_ID_RE.test(def.id) ? 'letter first, then letters, digits, _ or -' : null;
  return (
    <div class="wfe-settings">
      <Section title="Workflow">
        <div class="wfe-form">
          <Field label="ID" required error={idErr} hint={store.isNew.value ? 'Used in URLs and sub_workflow references' : 'IDs cannot change after the first save'}>
            {(id) => <input id={id} class="wfe-input mono" value={def.id} disabled={!store.isNew.value} onInput={(e) => setDef({ id: (e.target as HTMLInputElement).value }, 'id')} />}
          </Field>
          <Field label="Name" required>
            {(id) => <input id={id} class="wfe-input" value={def.name} onInput={(e) => setDef({ name: (e.target as HTMLInputElement).value }, 'name')} />}
          </Field>
          <Field label="Description" wide>
            {(id) => <textarea id={id} rows={2} class="wfe-input" value={def.description ?? ''} onInput={(e) => setDef({ description: (e.target as HTMLTextAreaElement).value || undefined }, 'description')} />}
          </Field>
          <Field label="Concurrency" hint="Parallel steps per run (default 4, max 16)" error={def.concurrency !== undefined && (def.concurrency < 0 || def.concurrency > 16) ? 'must be 0..16' : null}>
            {(id) => (
              <input
                id={id}
                class="wfe-input"
                type="number"
                min={0}
                max={16}
                value={def.concurrency ?? ''}
                onInput={(e) => {
                  const v = (e.target as HTMLInputElement).value;
                  setDef({ concurrency: v === '' ? undefined : Number(v) }, 'concurrency');
                }}
              />
            )}
          </Field>
          <Field label="Run timeout" hint="Bounds the whole run (empty = none)" error={def.timeout ? durationError(def.timeout) : null}>
            {(id) => <DurationInput id={id} value={def.timeout ?? ''} label="Run timeout" onInput={(v) => setDef({ timeout: v || undefined }, 'timeout')} />}
          </Field>
        </div>
      </Section>
      <Section
        title={`Inputs (${def.inputs?.length ?? 0})`}
        actions={
          <button type="button" class="btn btn-xs" onClick={() => store.apply((d) => ({ ...clone(d), inputs: [...(d.inputs ?? []), newInput(d)] }))}>
            + Input
          </button>
        }
      >
        {(def.inputs ?? []).map((i, idx) => (
          <InputRow store={store} input={i} index={idx} key={idx} />
        ))}
        {!def.inputs?.length && <p class="muted small">No inputs. Typed inputs are asked for when the workflow runs and are available as {'${inputs.<name>}'}.</p>}
      </Section>
      <Section title={`Variables (${Object.keys(def.vars ?? {}).length})`}>
        <p class="muted small">Initial run variables, available as {'${vars.<name>}'}; set_variable steps can change them. Values are strings, or JSON literals (numbers, true/false, lists, objects).</p>
        <KeyValue value={def.vars ?? {}} label="Variables" keyPattern={NAME_RE} loose onChange={(v) => setDef({ vars: Object.keys(v).length ? (v as Record<string, unknown>) : undefined }, 'vars')} />
      </Section>
    </div>
  );
}

export { parseLoose };
