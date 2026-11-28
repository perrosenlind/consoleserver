// Right-hand inspector for the selected step: id/name, params (schema form),
// condition, timeout, retry, on_failure (+goto target), outputs, idempotency
// and dependencies.

import { useState } from 'preact/hooks';
import { durationError } from '../duration';
import { ancestors, canConnect, clone, disconnect, GraphError, handlerIds, NAME_RE, renameStep, setFailure, STEP_ID_RE, updateStep } from '../graph';
import type { RefData } from '../refs';
import type { EditorStore } from '../store';
import type { Scope } from '../template';
import type { Retry, Step } from '../types';
import { Badge, DurationInput, Field, KeyValue, Section, Select, TemplateInput } from './fields';
import { SchemaForm } from './SchemaForm';

export function Inspector({ store, refs }: { store: EditorStore; refs: RefData }) {
  const step = store.selectedStep.value;
  const sel = store.selection.value;
  if (!step) {
    return (
      <div class="wfe-inspector-empty">
        {sel.length > 1 ? (
          <>
            <p>
              <b>{sel.length}</b> steps selected.
            </p>
            <div class="wfe-row">
              <button type="button" class="btn btn-sm" onClick={() => store.duplicate()}>
                Duplicate
              </button>
              <button type="button" class="btn btn-sm btn-danger" onClick={() => store.deleteSelection()}>
                Delete
              </button>
            </div>
          </>
        ) : (
          <p class="muted">Select a step to edit it, or drag a step type from the palette onto the canvas.</p>
        )}
      </div>
    );
  }
  return <StepInspector key={step.id} store={store} refs={refs} step={step} />;
}

function StepInspector({ store, refs, step }: { store: EditorStore; refs: RefData; step: Step }) {
  const def = store.def.value;
  const spec = store.specOf(step.type);
  const [idDraft, setIdDraft] = useState(step.id);
  const [idErr, setIdErr] = useState<string | null>(null);
  const problems = store.problemsByStep.value.get(step.id) ?? [];
  const scope: Scope = { def, catalog: store.catalog.value, stepId: step.id };
  const outScope: Scope = { ...scope, withResult: true, resultFields: spec?.outputs ?? [] };
  const patch = (fn: (s: Step) => void, key: string) => {
    store.apply((d) => {
      const s = clone(d.steps.find((x) => x.id === step.id)!);
      fn(s);
      return updateStep(d, step.id, s);
    }, `${step.id}:${key}`);
  };
  const commitId = () => {
    const v = idDraft.trim();
    if (v === step.id) return setIdErr(null);
    if (!STEP_ID_RE.test(v)) return setIdErr('letter first, then letters, digits, _ or - (max 64)');
    try {
      renameStep(def, step.id, v);
    } catch (e) {
      return setIdErr((e as GraphError).message);
    }
    setIdErr(null);
    store.apply((d) => renameStep(d, step.id, v));
    store.select([v]);
  };
  const handlers = handlerIds(def);
  const anc = ancestors(def, step.id);
  const gotoOptions = def.steps.filter((s) => s.id !== step.id && !anc.has(s.id) && (s.id === step.goto || canConnect(def, step.id, 'fail', s.id) === null));
  const retry = step.retry;
  const setRetry = (r: Partial<Retry> | null) =>
    patch((s) => {
      if (r === null) delete s.retry;
      else s.retry = { ...(s.retry ?? { max: 0 }), ...r };
    }, 'retry');

  return (
    <div class="wfe-inspector" aria-label={`Step ${step.id}`}>
      <div class="wfe-insp-head">
        <span class={`wfe-cat c-${spec?.category ?? 'flow'}`}>{spec?.category ?? '?'}</span>
        <div class="grow">
          <div class="strong">{spec?.title ?? step.type}</div>
          <div class="muted small mono">{step.type}</div>
        </div>
        {handlers.has(step.id) && <Badge kind="err">failure handler</Badge>}
      </div>
      {spec?.description && <p class="muted small wfe-insp-desc">{spec.description}</p>}
      {problems.length > 0 && (
        <ul class="wfe-problems" aria-label="Problems">
          {problems.map((p) => (
            <li>{p}</li>
          ))}
        </ul>
      )}
      <Section title="Step">
        <div class="wfe-form">
          <Field label="ID" required error={idErr}>
            {(id) => (
              <input
                id={id}
                class="wfe-input mono"
                value={idDraft}
                onInput={(e) => setIdDraft((e.target as HTMLInputElement).value)}
                onBlur={commitId}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') commitId();
                  if (e.key === 'Escape') setIdDraft(step.id);
                }}
              />
            )}
          </Field>
          <Field label="Name">
            {(id) => <input id={id} class="wfe-input" value={step.name ?? ''} onInput={(e) => patch((s) => ((e.target as HTMLInputElement).value ? (s.name = (e.target as HTMLInputElement).value) : delete s.name), 'name')} />}
          </Field>
        </div>
      </Section>
      <Section title="Parameters">
        <SchemaForm
          spec={spec}
          params={step.params ?? {}}
          def={def}
          stepId={step.id}
          refs={refs}
          scope={scope}
          onChange={(params, key) =>
            patch((s) => {
              if (Object.keys(params).length) s.params = params;
              else delete s.params;
            }, 'p.' + key)
          }
        />
      </Section>
      <Section title="Flow control">
        <div class="wfe-form">
          <Field label="Condition" hint="Expression or ${…}; falsy skips the step">
            {(id) => (
              <TemplateInput
                id={id}
                value={step.condition ?? ''}
                mode="expression"
                scope={scope}
                label="Condition"
                placeholder="e.g. steps.ping.status == 'succeeded'"
                onInput={(v) => patch((s) => (v ? (s.condition = v) : delete s.condition), 'condition')}
              />
            )}
          </Field>
          <Field label="Timeout" hint="Per attempt" error={step.timeout ? durationError(step.timeout) : null}>
            {(id) => <DurationInput id={id} value={step.timeout ?? ''} label="Timeout" onInput={(v) => patch((s) => (v ? (s.timeout = v) : delete s.timeout), 'timeout')} />}
          </Field>
          <Field label="On failure">
            {(id) => (
              <div class="wfe-row">
                <Select
                  id={id}
                  label="On failure"
                  value={step.on_failure ?? ''}
                  options={[
                    { value: '', label: 'fail (default)' },
                    { value: 'continue', label: 'continue' },
                    { value: 'goto', label: 'go to handler…' },
                  ]}
                  onChange={(v) => store.apply((d) => setFailure(d, step.id, v as '' | 'continue' | 'goto'))}
                />
                {step.on_failure === 'goto' && (
                  <Select
                    label="Failure handler"
                    value={step.goto ?? ''}
                    options={[{ value: '', label: '— handler step —' }, ...gotoOptions.map((s) => ({ value: s.id, label: s.id }))]}
                    onChange={(v) => {
                      if (!store.apply((d) => setFailure(d, step.id, 'goto', v || undefined))) {
                        /* error shown via lastError */
                      }
                    }}
                  />
                )}
              </div>
            )}
          </Field>
          <div class="wfe-field wfe-wide">
            <div class="wfe-label">
              Retry
              <label class="wfe-inline">
                <input type="checkbox" checked={!!retry} onChange={(e) => setRetry((e.target as HTMLInputElement).checked ? { max: 3, backoff: '5s' } : null)} /> enabled
              </label>
            </div>
            {retry && (
              <div class="wfe-grid4">
                <label>
                  <span class="wfe-sub">max</span>
                  <input
                    class="wfe-input"
                    type="number"
                    min={0}
                    max={10}
                    value={retry.max}
                    aria-label="Retry max"
                    onInput={(e) => setRetry({ max: Math.max(0, Math.min(10, Number((e.target as HTMLInputElement).value) || 0)) })}
                  />
                </label>
                <label>
                  <span class="wfe-sub">backoff</span>
                  <DurationInput value={retry.backoff ?? ''} label="Retry backoff" onInput={(v) => setRetry({ backoff: v || undefined })} />
                </label>
                <label>
                  <span class="wfe-sub">factor</span>
                  <input class="wfe-input" type="number" min={0} max={4} step={0.5} value={retry.factor ?? ''} aria-label="Retry factor" onInput={(e) => setRetry({ factor: (e.target as HTMLInputElement).value === '' ? undefined : Number((e.target as HTMLInputElement).value) })} />
                </label>
                <label>
                  <span class="wfe-sub">max backoff</span>
                  <DurationInput value={retry.max_backoff ?? ''} label="Retry max backoff" onInput={(v) => setRetry({ max_backoff: v || undefined })} />
                </label>
              </div>
            )}
          </div>
          <Field label="Idempotent" hint={`Re-run on resume after restart (type default: ${spec?.idempotent ? 'yes' : 'no'})`}>
            {(id) => (
              <Select
                id={id}
                label="Idempotent"
                value={step.idempotent === undefined ? '' : String(step.idempotent)}
                options={[
                  { value: '', label: 'type default' },
                  { value: 'true', label: 'yes' },
                  { value: 'false', label: 'no' },
                ]}
                onChange={(v) => patch((s) => (v === '' ? delete s.idempotent : (s.idempotent = v === 'true')), 'idempotent')}
              />
            )}
          </Field>
        </div>
      </Section>
      <Section title="Outputs" collapsed={!step.outputs}>
        <p class="muted small">Name → template evaluated after success; raw node outputs are available as result.* ({(spec?.outputs ?? []).join(', ') || 'none'}).</p>
        <KeyValue
          value={step.outputs ?? {}}
          label="Outputs"
          keyPattern={NAME_RE}
          scope={outScope}
          onChange={(v) => patch((s) => (Object.keys(v).length ? (s.outputs = v as Record<string, string>) : delete s.outputs), 'outputs')}
        />
      </Section>
      <Section title="Dependencies" collapsed={!step.depends_on?.length}>
        {step.depends_on?.length ? (
          <ul class="wfe-deps">
            {step.depends_on.map((d) => (
              <li>
                <button type="button" class="wfe-link mono" onClick={() => store.select([d])}>
                  {d}
                </button>
                <button type="button" class="btn btn-xs" aria-label={`Remove dependency ${d}`} onClick={() => store.apply((x) => disconnect(x, { kind: 'dep', from: d, to: step.id }))}>
                  ×
                </button>
              </li>
            ))}
          </ul>
        ) : (
          <p class="muted small">{handlers.has(step.id) ? 'Failure handlers run only via goto.' : 'Root step: starts when the run starts.'}</p>
        )}
      </Section>
    </div>
  );
}
