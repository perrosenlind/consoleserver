// Run dialog: typed input form (§37) -> impact check -> start run.

import { useEffect, useState } from 'preact/hooks';
import { openDialog } from '../../../ui/dialogs';
import { problemsOf, type WorkflowApi } from '../api';
import { coerceInputs, hasHostBits, INPUT_TYPE_LABELS, inputErrors, initialValues } from '../inputs';
import type { RefData, RefKind } from '../refs';
import type { Definition, Impact, Run, WorkflowInput } from '../types';
import { DurationInput, Field, Select, Toggle } from './fields';
import { ImpactView, summarizeImpact } from './DryRunPanel';

const REF_FOR: Partial<Record<WorkflowInput['type'], RefKind>> = { device: 'devices', device_group: 'groups', interface: 'interfaces', secret: 'secrets' };

function InputControl({ input, id, value, onChange, refs }: { input: WorkflowInput; id: string; value: unknown; onChange: (v: unknown) => void; refs?: RefData }) {
  const kind = REF_FOR[input.type];
  useEffect(() => {
    if (kind && refs) void refs.ensure(kind);
  }, [kind]);
  const str = value === undefined || value === null ? '' : String(value);
  if (input.enum?.length) {
    return <Select id={id} value={str} label={input.label || input.name} options={[{ value: '', label: '— select —' }, ...input.enum.map((v) => ({ value: String(v), label: String(v) }))]} onChange={(v) => onChange(v === '' ? undefined : v)} />;
  }
  const options: { value: string; label: string }[] | null =
    refs && kind
      ? kind === 'devices'
        ? (refs.devices.value ?? []).map((d) => ({ value: d.id, label: d.name || d.id }))
        : kind === 'groups'
          ? (refs.groups.value ?? []).map((g) => ({ value: g.id, label: g.name || g.id }))
          : kind === 'interfaces'
            ? (refs.interfaces.value ?? []).map((n) => ({ value: n, label: n }))
            : (refs.secrets.value ?? []).map((s) => ({ value: s.id, label: s.name }))
      : null;
  switch (input.type) {
    case 'boolean':
      return <Toggle id={id} checked={value === true || value === 'true'} label={input.label || input.name} onChange={onChange} />;
    case 'integer':
      return <input id={id} class="wfe-input" type="number" step={1} min={input.min} max={input.max} value={str} onInput={(e) => onChange((e.target as HTMLInputElement).value)} />;
    case 'timeout':
      return <DurationInput id={id} value={str} label={input.label || input.name} onInput={onChange} />;
    case 'secret':
      return (
        <>
          <input id={id} class="wfe-input mono" list={`${id}-l`} value={str} placeholder="secret reference (vault id)" autoComplete="off" onInput={(e) => onChange((e.target as HTMLInputElement).value)} />
          <datalist id={`${id}-l`}>
            {(options ?? []).map((o) => (
              <option value={o.value}>{o.label}</option>
            ))}
          </datalist>
        </>
      );
    default:
      if (options && options.length) {
        return (
          <>
            <input id={id} class="wfe-input mono" list={`${id}-l`} value={str} placeholder={INPUT_TYPE_LABELS[input.type]} onInput={(e) => onChange((e.target as HTMLInputElement).value)} />
            <datalist id={`${id}-l`}>
              {options.map((o) => (
                <option value={o.value}>{o.label}</option>
              ))}
            </datalist>
          </>
        );
      }
      return (
        <input
          id={id}
          class="wfe-input mono"
          value={str}
          placeholder={input.type === 'ip' ? '192.0.2.10' : input.type === 'subnet' ? '192.0.2.0/24' : input.type === 'file' ? 'configs/router.conf' : INPUT_TYPE_LABELS[input.type]}
          onInput={(e) => onChange((e.target as HTMLInputElement).value)}
        />
      );
  }
}

/** Typed input form. `lenient` hides "required" errors (dry runs accept partial inputs). */
export function RunInputsForm(p: { inputs: WorkflowInput[]; values: Record<string, unknown>; onChange: (v: Record<string, unknown>) => void; refs?: RefData; compact?: boolean; lenient?: boolean; showErrors?: boolean }) {
  const errs = inputErrors(p.inputs, p.values);
  return (
    <div class={`wfe-form${p.compact ? ' compact' : ''}`}>
      {p.inputs.map((i) => {
        let err: string | null = errs[i.name] ?? null;
        if (err === 'required' && (p.lenient || !p.showErrors)) err = null;
        const v = p.values[i.name];
        const hint = i.type === 'subnet' && typeof v === 'string' && hasHostBits(v) ? 'host bits will be cleared' : i.description || INPUT_TYPE_LABELS[i.type];
        return (
          <Field label={i.label || i.name} required={i.required && i.default === undefined} error={err} hint={hint}>
            {(id) => <InputControl input={i} id={id} value={v} refs={p.refs} onChange={(x) => p.onChange({ ...p.values, [i.name]: x })} />}
          </Field>
        );
      })}
    </div>
  );
}

interface RunDialogProps {
  def: Definition;
  api: WorkflowApi;
  refs?: RefData;
  prev?: Record<string, unknown>;
  close: (r: Run | null) => void;
}

function RunDialogBody({ def, api, refs, prev, close }: RunDialogProps) {
  const inputs = def.inputs ?? [];
  const [values, setValues] = useState<Record<string, unknown>>(() => initialValues(inputs, prev));
  const [stage, setStage] = useState<'form' | 'confirm'>('form');
  const [imp, setImp] = useState<Impact | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tried, setTried] = useState(false);
  const errs = inputErrors(inputs, values);
  const start = async () => {
    setBusy(true);
    setError(null);
    try {
      const r = await api.startRun(def.id, coerceInputs(inputs, values));
      lastInputs.set(def.id, values);
      close(r);
    } catch (e) {
      const p = problemsOf(e);
      setError(p ? p.join('; ') : String((e as Error)?.message ?? e));
    } finally {
      setBusy(false);
    }
  };
  const submit = async () => {
    setTried(true);
    if (Object.keys(errs).length) return;
    if (stage === 'confirm') return start();
    setBusy(true);
    setError(null);
    let impact: Impact | null = null;
    try {
      impact = await api.dryRun(def, coerceInputs(inputs, values));
    } catch {
      impact = null; // preview unavailable: the runtime risk pipeline still applies
    }
    setBusy(false);
    const s = impact ? summarizeImpact(impact) : null;
    if (impact && s && (s.destructive || s.approvals || s.blocked)) {
      setImp(impact);
      setStage('confirm');
      return;
    }
    await start();
  };
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      <h2 class="dlg-title">Run {def.name || def.id}</h2>
      {stage === 'form' ? (
        inputs.length ? (
          <RunInputsForm inputs={inputs} values={values} onChange={setValues} refs={refs} showErrors={tried} />
        ) : (
          <p class="muted">This workflow has no inputs.</p>
        )
      ) : (
        <div class="wfe-confirm">
          <div class="notice notice-warning wfe-notice" role="alert">
            Review the impact before starting. Destructive commands may require approval while the run is in progress.
          </div>
          {imp && <ImpactView imp={imp} />}
        </div>
      )}
      {error && (
        <p class="wfe-err" role="alert">
          {error}
        </p>
      )}
      <div class="dlg-actions">
        {stage === 'confirm' && (
          <button type="button" class="btn" onClick={() => setStage('form')}>
            Back
          </button>
        )}
        <button type="button" class="btn" onClick={() => close(null)}>
          Cancel
        </button>
        <button type="submit" class={`btn ${stage === 'confirm' ? 'btn-danger' : 'btn-primary'}`} disabled={busy}>
          {busy ? 'Starting…' : stage === 'confirm' ? 'Run anyway' : 'Run'}
        </button>
      </div>
    </form>
  );
}

/** Remembers the last inputs per workflow for the session (not secrets' values: they are references). */
export const lastInputs = new Map<string, Record<string, unknown>>();

export function openRunDialog(def: Definition, api: WorkflowApi, refs?: RefData): Promise<Run | null> {
  return openDialog<Run | null>((close) => <RunDialogBody def={def} api={api} refs={refs} prev={lastInputs.get(def.id)} close={close} />, null, { wide: true });
}
