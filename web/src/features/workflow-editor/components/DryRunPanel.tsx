// Dry-run / impact preview (§37): terminals, interfaces, files, commands,
// services, destructive flags and expected approvals/blocks.

import { useState } from 'preact/hooks';
import { problemsOf, type WorkflowApi } from '../api';
import type { EditorStore } from '../store';
import type { CommandImpact, Impact } from '../types';
import { Badge, Section } from './fields';
import { RunInputsForm } from './RunDialog';
import { coerceInputs, initialValues } from '../inputs';

export interface ImpactSummary {
  destructive: boolean;
  approvals: number;
  blocked: number;
  commands: number;
  terminals: number;
  warnings: number;
  unresolved: number;
}

export function needsApproval(c: CommandImpact): boolean {
  return (c.risk ?? []).some((r) => r.action === 'approval' || r.action === 'confirm');
}

export function summarizeImpact(imp: Impact): ImpactSummary {
  const cmds = imp.commands ?? [];
  return {
    destructive: !!imp.destructive || cmds.some((c) => c.destructive),
    approvals: cmds.filter(needsApproval).length,
    blocked: cmds.filter((c) => c.blocked).length,
    commands: cmds.length,
    terminals: (imp.terminals ?? []).length,
    warnings: (imp.warnings ?? []).length,
    unresolved: cmds.filter((c) => c.unresolved).length + (imp.terminals ?? []).filter((t) => t.unresolved).length,
  };
}

function StepLink({ id, store }: { id: string; store?: EditorStore }) {
  const top = id.split('/')[0]!;
  if (!store || !store.def.value.steps.some((s) => s.id === top)) return <span class="mono">{id}</span>;
  return (
    <button type="button" class="wfe-link mono" onClick={() => store.select([top])}>
      {id}
    </button>
  );
}

export function ImpactView({ imp, store }: { imp: Impact; store?: EditorStore }) {
  const s = summarizeImpact(imp);
  return (
    <div class="wfe-impact">
      <div class="wfe-impact-summary" role="status">
        {s.destructive ? <Badge kind="err">potentially destructive</Badge> : <Badge kind="ok">no destructive effects found</Badge>}
        {s.approvals > 0 && <Badge kind="warn">{s.approvals} approval{s.approvals > 1 ? 's' : ''} expected</Badge>}
        {s.blocked > 0 && <Badge kind="err">{s.blocked} blocked</Badge>}
        <Badge>{s.commands} command{s.commands === 1 ? '' : 's'}</Badge>
        <Badge>{s.terminals} terminal{s.terminals === 1 ? '' : 's'}</Badge>
        {s.unresolved > 0 && <Badge kind="info" title="Depends on values only known at run time">{s.unresolved} unresolved</Badge>}
      </div>
      {s.approvals + s.blocked > 0 && (
        <div class="wfe-notice warn" role="alert">
          {s.blocked > 0 ? 'Some commands match a blocking risk rule and will fail. ' : ''}
          {s.approvals > 0 ? 'Some commands match approval rules: the run will pause until an operator approves them. ' : ''}
          The runtime risk check is authoritative.
        </div>
      )}
      {imp.warnings?.length > 0 && (
        <Section title={`Warnings (${imp.warnings.length})`}>
          <ul class="wfe-warnings">
            {imp.warnings.map((w) => (
              <li>{w}</li>
            ))}
          </ul>
        </Section>
      )}
      <Section title={`Commands (${imp.commands?.length ?? 0})`} collapsed={!imp.commands?.length}>
        <table class="table compact wfe-table">
          <thead>
            <tr>
              <th>Step</th>
              <th>Target</th>
              <th>Command</th>
              <th>Risk</th>
            </tr>
          </thead>
          <tbody>
            {(imp.commands ?? []).map((c) => (
              <tr class={c.blocked ? 'wfe-row-err' : c.destructive ? 'wfe-row-warn' : ''}>
                <td>
                  <StepLink id={c.step_id} store={store} />
                </td>
                <td class="mono">{c.target}</td>
                <td class="mono wfe-cmd">
                  {c.text}
                  {c.unresolved && <Badge kind="info">template</Badge>}
                  {c.secret && <Badge>secret</Badge>}
                </td>
                <td>
                  {(c.risk ?? []).map((r) => (
                    <Badge kind={r.action === 'block' ? 'err' : r.action === 'approval' || r.action === 'confirm' ? 'warn' : 'muted'} title={r.rule_id}>
                      {r.action}: {r.name || r.rule_id}
                    </Badge>
                  ))}
                  {c.destructive && !(c.risk ?? []).length && <Badge kind="warn">destructive</Badge>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Section>
      <Section title={`Terminals (${imp.terminals?.length ?? 0})`} collapsed={!imp.terminals?.length}>
        <ul class="wfe-ilist">
          {(imp.terminals ?? []).map((t) => (
            <li>
              <StepLink id={t.step_id} store={store} /> → <span class="mono">{t.session_id || t.device_id || t.group}</span>
              {t.group && t.device_id && <span class="muted"> (group {t.group})</span>}
              {t.vendor && <Badge>{t.vendor}</Badge>}
              {t.unresolved && <Badge kind="info">unresolved</Badge>}
            </li>
          ))}
        </ul>
      </Section>
      <Section title={`Interfaces (${imp.interfaces?.length ?? 0})`} collapsed={!imp.interfaces?.length}>
        <ul class="wfe-ilist">
          {(imp.interfaces ?? []).map((i) => (
            <li>
              <StepLink id={i.step_id} store={store} /> → <span class="mono">{i.name}</span>
              {i.unresolved && <Badge kind="info">unresolved</Badge>}
            </li>
          ))}
        </ul>
      </Section>
      <Section title={`Files (${imp.files?.length ?? 0})`} collapsed={!imp.files?.length}>
        <ul class="wfe-ilist">
          {(imp.files ?? []).map((f) => (
            <li>
              <StepLink id={f.step_id} store={store} /> <Badge kind={f.access === 'write' ? 'warn' : 'muted'}>{f.access}</Badge> <span class="mono">{f.path}</span>
              {f.unresolved && <Badge kind="info">unresolved</Badge>}
            </li>
          ))}
        </ul>
      </Section>
      <Section title={`Services (${imp.services?.length ?? 0})`} collapsed={!imp.services?.length}>
        <ul class="wfe-ilist">
          {(imp.services ?? []).map((s) => (
            <li>
              <StepLink id={s.step_id} store={store} /> <Badge>{s.kind}</Badge> <span class="mono">{s.name}</span>
            </li>
          ))}
        </ul>
      </Section>
      <Section title={`Steps (${imp.steps?.length ?? 0})`} collapsed>
        <ol class="wfe-ilist">
          {(imp.steps ?? []).map((st) => (
            <li>
              <StepLink id={st.id} store={store} /> <span class="muted mono">{st.type}</span>
              {st.will_skip && <Badge>will skip</Badge>}
              {st.conditional && !st.will_skip && <Badge kind="info">conditional</Badge>}
              {st.destructive && <Badge kind="err">destructive</Badge>}
              {st.unresolved?.length ? <span class="muted small"> needs {st.unresolved.join(', ')}</span> : null}
              {st.sub_workflow && (
                <div class="wfe-sub-impact">
                  <ImpactView imp={st.sub_workflow} />
                </div>
              )}
            </li>
          ))}
        </ol>
      </Section>
    </div>
  );
}

export function DryRunPanel({ store, api }: { store: EditorStore; api: WorkflowApi }) {
  const def = store.def.value;
  const [values, setValues] = useState<Record<string, unknown>>(() => initialValues(def.inputs ?? []));
  const [imp, setImp] = useState<Impact | null>(null);
  const [problems, setProblems] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true);
    setError(null);
    setProblems(null);
    try {
      setImp(await api.dryRun(store.def.value, coerceInputs(store.def.value.inputs ?? [], values)));
    } catch (e) {
      setImp(null);
      const p = problemsOf(e);
      if (p) {
        setProblems(p);
        store.serverProblems.value = p;
      } else setError(String((e as Error)?.message ?? e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div class="wfe-dryrun">
      <p class="muted small">Static preview of what a run would touch. No side effects. Inputs are optional here: missing values show up as unresolved.</p>
      {(def.inputs ?? []).length > 0 && <RunInputsForm inputs={def.inputs ?? []} values={values} onChange={setValues} compact lenient />}
      <button type="button" class="btn btn-primary btn-sm" disabled={busy} onClick={run}>
        {busy ? 'Analysing…' : imp ? 'Re-run dry run' : 'Run dry run'}
      </button>
      {error && (
        <p class="wfe-err" role="alert">
          {error}
        </p>
      )}
      {problems && (
        <div class="wfe-notice err" role="alert">
          <b>The workflow is invalid:</b>
          <ul>
            {problems.map((p) => (
              <li>{p}</li>
            ))}
          </ul>
        </div>
      )}
      {imp && <ImpactView imp={imp} store={store} />}
    </div>
  );
}
