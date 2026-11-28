import { useEffect, useRef, useState } from 'preact/hooks';
import { devices, groups } from '../../state/data';
import { effectiveTimeZone } from '../../state/settings';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatDateTime, parseGoDuration } from '../../util/format';
import {
  PARAM_TYPES,
  cancelRun,
  createScript,
  deleteScript,
  getRun,
  interpreters,
  listRuns,
  listScripts,
  listSecretMeta,
  runScript,
  updateScript,
  type ParamType,
  type Script,
  type ScriptInput,
  type ScriptParam,
  type ScriptRun,
  type SecretMeta,
} from './api';
import { act } from './lib/http';
import { useLoad } from './lib/hooks';
import { EmptyRow, ErrorCallout, SectionHead } from './lib/ui';

export const RUN_POLL_MS = 1000;
export const TERMINAL_STATES = ['succeeded', 'failed', 'timeout', 'canceled', 'error'];
const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

export function emptyScript(): ScriptInput {
  return { name: '', description: '', language: 'sh', timeout: '60s', params: [], body: '#!/bin/sh\n# params arrive as $CSD_PARAM_<NAME>; write JSON outputs to "$CSD_OUTPUT"\necho "hello"\n' };
}

export function validateScript(s: ScriptInput): string | null {
  if (!s.name.trim()) return 'Name is required';
  if (!s.body.trim()) return 'Script body is required';
  if (s.timeout) {
    const ms = parseGoDuration(s.timeout);
    if (!Number.isFinite(ms) || ms <= 0 || ms > 3600e3) return 'Timeout must be a duration up to 1h';
  }
  const seen = new Set<string>();
  for (const p of s.params ?? []) {
    if (!NAME_RE.test(p.name)) return `Parameter name “${p.name}” must be letters, digits, _ (not starting with a digit)`;
    const k = p.name.toUpperCase();
    if (seen.has(k)) return `Duplicate parameter “${p.name}” (env names are upper-cased)`;
    seen.add(k);
    if (p.default !== undefined && p.default !== '' && coerceParam(p.type, p.default) === undefined) return `Default for “${p.name}” is not a valid ${p.type}`;
  }
  return null;
}

/** Convert a form value to the typed JSON value; undefined if invalid. */
export function coerceParam(t: ParamType, v: unknown): unknown {
  if (v === undefined || v === '') return undefined;
  const s = String(v).trim();
  switch (t) {
    case 'integer':
      return /^-?\d+$/.test(s) ? Number(s) : undefined;
    case 'boolean':
      if (typeof v === 'boolean') return v;
      return s === 'true' ? true : s === 'false' ? false : undefined;
    case 'ip':
      return /^(\d{1,3}\.){3}\d{1,3}$/.test(s) || /^[0-9a-f:]+$/i.test(s) ? s : undefined;
    case 'subnet':
      return /^[0-9a-f.:]+\/\d{1,3}$/i.test(s) ? s : undefined;
    case 'timeout':
      return Number.isFinite(parseGoDuration(s)) ? s : undefined;
    case 'file':
      return s.startsWith('/') || s.split('/').includes('..') ? undefined : s;
    default:
      return s;
  }
}

export function buildRunParams(params: ScriptParam[], values: Record<string, unknown>): { params: Record<string, unknown>; error: string | null } {
  const out: Record<string, unknown> = {};
  for (const p of params) {
    const raw = values[p.name];
    if (raw === undefined || raw === '') {
      if (p.required && (p.default === undefined || p.default === '')) return { params: out, error: `“${p.name}” is required` };
      continue;
    }
    const v = coerceParam(p.type, raw);
    if (v === undefined) return { params: out, error: `“${p.name}” is not a valid ${p.type}` };
    out[p.name] = v;
  }
  return { params: out, error: null };
}

function ParamsEditor({ params, onChange }: { params: ScriptParam[]; onChange: (p: ScriptParam[]) => void }) {
  const set = (i: number, p: Partial<ScriptParam>) => onChange(params.map((x, j) => (j === i ? { ...x, ...p } : x)));
  return (
    <div class="field">
      <span>Parameters (passed as $CSD_PARAM_NAME and on stdin as JSON)</span>
      <table class="table" aria-label="Parameters">
        <thead>
          <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Required</th>
            <th>Default</th>
            <th>Description</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {params.map((p, i) => (
            <tr>
              <td>
                <input class="mono" value={p.name} aria-label={`Param ${i + 1} name`} onInput={(e) => set(i, { name: e.currentTarget.value })} />
              </td>
              <td>
                <select value={p.type} aria-label={`Param ${i + 1} type`} onChange={(e) => set(i, { type: e.currentTarget.value as ParamType, default: undefined })}>
                  {PARAM_TYPES.map((t) => (
                    <option value={t}>{t}</option>
                  ))}
                </select>
              </td>
              <td>
                <input type="checkbox" checked={!!p.required} aria-label={`Param ${i + 1} required`} onChange={(e) => set(i, { required: e.currentTarget.checked })} />
              </td>
              <td>
                {p.type === 'secret' ? (
                  <span class="muted small">— (secrets have no default)</span>
                ) : (
                  <input value={p.default === undefined ? '' : String(p.default)} aria-label={`Param ${i + 1} default`} onInput={(e) => set(i, { default: e.currentTarget.value === '' ? undefined : (coerceParam(p.type, e.currentTarget.value) ?? e.currentTarget.value) })} />
                )}
              </td>
              <td>
                <input value={p.description ?? ''} aria-label={`Param ${i + 1} description`} onInput={(e) => set(i, { description: e.currentTarget.value })} />
              </td>
              <td>
                <button type="button" class="icon-btn danger" aria-label={`Remove param ${i + 1}`} onClick={() => onChange(params.filter((_, j) => j !== i))}>
                  <Icon name="trash" />
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <div>
        <button type="button" class="btn btn-xs" onClick={() => onChange([...params, { name: `param${params.length + 1}`, type: 'text' }])}>
          <Icon name="plus" /> Parameter
        </button>
      </div>
    </div>
  );
}

export function ScriptEditor({ initial, onSave, onCancel, available }: { initial: ScriptInput; onSave: (s: ScriptInput) => Promise<boolean>; onCancel: () => void; available: Record<string, boolean> }) {
  const [s, setS] = useState(initial);
  const up = (p: Partial<ScriptInput>) => setS((c) => ({ ...c, ...p }));
  const err = validateScript(s);
  return (
    <form
      class="card pa-editor"
      aria-label="Script editor"
      onSubmit={async (e) => {
        e.preventDefault();
        if (!err) await onSave(s);
      }}
    >
      <div class="form-grid">
        <label class="field">
          <span>Name</span>
          <input value={s.name} aria-label="Script name" onInput={(e) => up({ name: e.currentTarget.value })} />
        </label>
        <div class="pa-row">
          <label class="field">
            <span>Language</span>
            <select value={s.language} aria-label="Language" onChange={(e) => up({ language: e.currentTarget.value as 'sh' | 'python' })}>
              <option value="sh">sh</option>
              <option value="python">python (python3 -I)</option>
            </select>
          </label>
          <label class="field">
            <span>Timeout (≤ 1h)</span>
            <input value={s.timeout ?? ''} aria-label="Script timeout" onInput={(e) => up({ timeout: e.currentTarget.value })} />
          </label>
        </div>
        <label class="field" style="grid-column: 1 / -1">
          <span>Description</span>
          <input value={s.description ?? ''} aria-label="Script description" onInput={(e) => up({ description: e.currentTarget.value })} />
        </label>
      </div>
      {available[s.language] === false && <div class="callout callout-warn">The {s.language} interpreter is not installed on this host; runs will fail with “unavailable”.</div>}
      <ParamsEditor params={s.params ?? []} onChange={(params) => up({ params })} />
      <label class="field">
        <span>Body</span>
        <textarea class="pa-textarea" rows={12} spellcheck={false} value={s.body} aria-label="Script body" onInput={(e) => up({ body: e.currentTarget.value })} />
      </label>
      <p class="pa-help">
        Runs in a fresh sandbox dir with a clean environment (<code>PATH HOME TMPDIR CSD_WORKDIR CSD_OUTPUT CSD_RUN_ID CSD_SCRIPT_ID CSD_PARAM_*</code>). Outputs for workflows: a JSON object in <code>$CSD_OUTPUT</code>, or the last stdout line if it is a JSON object. stdout/stderr are capped (64 KiB).
      </p>
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={onCancel}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err}>
          Save script
        </button>
      </div>
    </form>
  );
}

function ParamInput({ p, value, onChange, secrets }: { p: ScriptParam; value: unknown; onChange: (v: unknown) => void; secrets: SecretMeta[] }) {
  const label = `${p.name}${p.required ? ' *' : ''} (${p.type})`;
  if (p.type === 'boolean')
    return (
      <label class="check small">
        <input type="checkbox" checked={value === true || (value === undefined && p.default === true)} aria-label={p.name} onChange={(e) => onChange(e.currentTarget.checked)} /> {label}
      </label>
    );
  let input;
  if (p.type === 'secret')
    input = (
      <select value={String(value ?? '')} aria-label={p.name} onChange={(e) => onChange(e.currentTarget.value)}>
        <option value="">— choose vault secret —</option>
        {secrets.map((s) => (
          <option value={s.id}>
            {s.name} ({s.kind})
          </option>
        ))}
      </select>
    );
  else if (p.type === 'device' || p.type === 'device_group') {
    const opts = p.type === 'device' ? devices.value : groups.value;
    input = (
      <select value={String(value ?? '')} aria-label={p.name} onChange={(e) => onChange(e.currentTarget.value)}>
        <option value="">—</option>
        {opts.map((o) => (
          <option value={o.id}>{o.name}</option>
        ))}
      </select>
    );
  } else
    input = (
      <input
        class="mono"
        inputMode={p.type === 'integer' ? 'numeric' : undefined}
        value={value === undefined ? '' : String(value)}
        placeholder={p.default === undefined ? '' : String(p.default)}
        aria-label={p.name}
        onInput={(e) => onChange(e.currentTarget.value)}
      />
    );
  return (
    <label class="field">
      <span>
        {label}
        {p.description ? ` — ${p.description}` : ''}
      </span>
      {input}
    </label>
  );
}

export function RunResult({ run, tz }: { run: ScriptRun; tz: string }) {
  const done = TERMINAL_STATES.includes(run.state);
  return (
    <div aria-label="Run result">
      <p class="small">
        Run <span class="mono">{run.id}</span>: <span class={`state ${run.state === 'succeeded' ? 'state-active' : done ? 'state-closed err' : 'state-degraded'}`}>{run.state}</span>
        {run.exit_code !== undefined && <> · exit {run.exit_code}</>}
        {run.started_at && <> · started {formatDateTime(run.started_at, tz)}</>}
        {run.error && <span class="err"> · {run.error}</span>}
      </p>
      <div class="small muted">stdout{run.stdout_truncated ? ' (truncated)' : ''}</div>
      <pre class="pa-output mono small" aria-label="stdout">
        {run.stdout || ' '}
      </pre>
      <div class="small muted">stderr{run.stderr_truncated ? ' (truncated)' : ''}</div>
      <pre class="pa-output mono small" aria-label="stderr">
        {run.stderr || ' '}
      </pre>
      {(run.outputs || run.output_error) && (
        <>
          <div class="small muted">outputs</div>
          {run.output_error && <div class="field-error">{run.output_error}</div>}
          {run.outputs && <pre class="pa-output mono small" aria-label="outputs">{JSON.stringify(run.outputs, null, 2)}</pre>}
        </>
      )}
    </div>
  );
}

export function RunPanel({ script, secrets, onRan }: { script: Script; secrets: SecretMeta[]; onRan?: () => void }) {
  const [values, setValues] = useState<Record<string, unknown>>({});
  const [run, setRun] = useState<ScriptRun | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const tz = effectiveTimeZone();
  useEffect(
    () => () => {
      if (timer.current) clearTimeout(timer.current);
    },
    [],
  );
  useEffect(() => {
    setValues({});
    setRun(null);
  }, [script.id]);
  const follow = (r: ScriptRun) => {
    setRun(r);
    if (TERMINAL_STATES.includes(r.state)) {
      onRan?.();
      return;
    }
    timer.current = setTimeout(async () => {
      const n = await attempt(() => getRun(r.id), 'Run status');
      if (n) follow(n);
    }, RUN_POLL_MS);
  };
  const go = async () => {
    const b = buildRunParams(script.params ?? [], values);
    setErr(b.error);
    if (b.error) return;
    const r = await attempt(() => runScript(script.id, b.params), `Run ${script.name}`);
    if (r) follow(r);
  };
  return (
    <section class="card" aria-label={`Run ${script.name}`}>
      <SectionHead title={`Run “${script.name}”`} sub={`${script.language}, timeout ${script.timeout ?? '60s'}`} />
      {(script.params ?? []).length === 0 && <p class="muted small">No parameters.</p>}
      <div class="form-grid">
        {(script.params ?? []).map((p) => (
          <ParamInput p={p} value={values[p.name]} secrets={secrets} onChange={(v) => setValues((c) => ({ ...c, [p.name]: v }))} />
        ))}
      </div>
      {err && <div class="field-error">{err}</div>}
      <div class="row">
        <button class="btn btn-primary btn-sm" onClick={go} disabled={!!run && !TERMINAL_STATES.includes(run.state)}>
          <Icon name="bolt" /> Run
        </button>
        {run && !TERMINAL_STATES.includes(run.state) && (
          <button class="btn btn-sm btn-danger" onClick={() => attempt(() => cancelRun(run.id), 'Cancel run')}>
            Cancel
          </button>
        )}
      </div>
      {run && <RunResult run={run} tz={tz} />}
    </section>
  );
}

export function ScriptsTab() {
  const scripts = useLoad(listScripts, [] as Script[]);
  const interp = useLoad(() => interpreters().catch(() => []), [] as { language: string; available: boolean }[]);
  const secrets = useLoad(() => listSecretMeta().catch(() => [] as SecretMeta[]), [] as SecretMeta[]);
  const [sel, setSel] = useState<string | null>(null);
  const runs = useLoad(() => (sel ? listRuns(sel) : Promise.resolve([] as ScriptRun[])), [] as ScriptRun[], [sel]);
  const [editing, setEditing] = useState<{ id?: string; init: ScriptInput } | null>(null);
  const [viewRun, setViewRun] = useState<ScriptRun | null>(null);
  const tz = effectiveTimeZone();
  const available = Object.fromEntries(interp.data.map((i) => [i.language, i.available]));
  const cur = scripts.data.find((s) => s.id === sel);
  const save = async (s: ScriptInput) => {
    const id = editing?.id;
    const res = await act(attempt, () => (id ? updateScript(id, s) : createScript(s)), 'Save script');
    if (!res) return false;
    const r = res.v ?? { ...s, id: id ?? '' };
    toast(`Script “${r.name}” saved`, 'success');
    setEditing(null);
    setSel(r.id);
    await scripts.reload();
    return true;
  };
  const remove = async (s: Script) => {
    if (!(await confirmDialog({ title: `Delete script “${s.name}”?`, body: 'Workflows that use it will fail.', confirmLabel: 'Delete', danger: true }))) return;
    if ((await attempt(() => deleteScript(s.id).then(() => true), 'Delete script')) !== undefined) {
      if (sel === s.id) setSel(null);
      await scripts.reload();
    }
  };
  return (
    <div>
      <SectionHead title="Script library" sub="Shell and Python scripts: run manually, from workflows, REST or MCP.">
        {interp.data.map((i) => (
          <span class={`badge ${i.available ? '' : 'badge-warn'}`}>
            {i.language}: {i.available ? 'available' : 'missing'}
          </span>
        ))}
        <button class="btn btn-sm btn-primary" onClick={() => setEditing({ init: emptyScript() })}>
          <Icon name="plus" /> New script
        </button>
      </SectionHead>
      <ErrorCallout error={scripts.error} what="scripts" />
      {editing && <ScriptEditor key={editing.id ?? 'new'} initial={editing.init} available={available} onSave={save} onCancel={() => setEditing(null)} />}
      <section class="card flush">
        <table class="table" aria-label="Scripts">
          <thead>
            <tr>
              <th>Name</th>
              <th>Language</th>
              <th>Params</th>
              <th>Timeout</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {scripts.data.map((s) => (
              <tr key={s.id} class={sel === s.id ? 'conflict' : ''}>
                <td>
                  <button class="link" onClick={() => setSel(s.id)}>
                    {s.name}
                  </button>
                  {s.description && <div class="muted small">{s.description}</div>}
                </td>
                <td>
                  <span class="badge">{s.language}</span>
                </td>
                <td class="mono small">{(s.params ?? []).map((p) => `${p.name}:${p.type}${p.required ? '*' : ''}`).join(', ')}</td>
                <td class="small">{s.timeout ?? '60s'}</td>
                <td class="actions">
                  <button class="btn btn-xs" onClick={() => setSel(s.id)}>
                    Run…
                  </button>
                  <button
                    class="icon-btn"
                    aria-label={`Edit ${s.name}`}
                    onClick={() => {
                      const { id: _i, created_at: _c, updated_at: _u, ...rest } = s;
                      setEditing({ id: s.id, init: rest });
                    }}
                  >
                    <Icon name="edit" />
                  </button>
                  <button class="icon-btn danger" aria-label={`Delete ${s.name}`} onClick={() => remove(s)}>
                    <Icon name="trash" />
                  </button>
                </td>
              </tr>
            ))}
            {scripts.data.length === 0 && <EmptyRow cols={5} text={scripts.loading ? 'Loading…' : 'No scripts.'} />}
          </tbody>
        </table>
      </section>
      {cur && <RunPanel script={cur} secrets={secrets.data} onRan={() => runs.reload()} />}
      {cur && (
        <section class="card flush">
          <table class="table" aria-label="Recent runs">
            <thead>
              <tr>
                <th>Started</th>
                <th>State</th>
                <th>Exit</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {runs.data.map((r) => (
                <tr key={r.id}>
                  <td class="small mono">{formatDateTime(r.started_at, tz)}</td>
                  <td>{r.state}</td>
                  <td>{r.exit_code ?? ''}</td>
                  <td>
                    <button class="btn btn-xs" onClick={() => setViewRun(r)}>
                      Details
                    </button>
                  </td>
                </tr>
              ))}
              {runs.data.length === 0 && <EmptyRow cols={4} text="No runs yet." />}
            </tbody>
          </table>
        </section>
      )}
      {viewRun && (
        <section class="card">
          <SectionHead title="Run details">
            <button class="icon-btn" aria-label="Close run details" onClick={() => setViewRun(null)}>
              <Icon name="x" />
            </button>
          </SectionHead>
          <RunResult run={viewRun} tz={tz} />
        </section>
      )}
    </div>
  );
}
