// Live run view (polls GET /runs/{id}) and runs history.

import { useEffect, useRef, useState } from 'preact/hooks';
import { confirmDialog } from '../../../ui/dialogs';
import type { WorkflowApi } from '../api';
import { elapsed, RunPoller, runProgress, runSteps, statusClass } from '../runs';
import { runFinished, type Run } from '../types';
import { Badge } from './fields';

export function RunView({ runId, api, onRun, onClose, onSelectStep, pollMs = 1000 }: { runId: string; api: WorkflowApi; onRun?: (r: Run) => void; onClose?: () => void; onSelectStep?: (id: string) => void; pollMs?: number }) {
  const [run, setRun] = useState<Run | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const poller = useRef<RunPoller | null>(null);
  useEffect(() => {
    const p = new RunPoller(
      { getRun: (id) => api.getRun(id) },
      runId,
      (r) => {
        setRun(r);
        setError(null);
        onRun?.(r);
      },
      (e) => setError(String((e as Error)?.message ?? e)),
      pollMs,
    );
    poller.current = p;
    p.start();
    return () => p.stop();
  }, [runId]);

  const cancel = async () => {
    if (!run) return;
    const deploying = runSteps(run).some((s) => s.type === 'config_deploy' && s.state.status === 'running');
    const ok = await confirmDialog({
      title: 'Cancel run?',
      body: deploying ? 'A config deploy is in progress: it will still verify and roll back if needed before stopping.' : 'Running steps are cancelled; sent commands are not undone.',
      confirmLabel: 'Cancel run',
      cancelLabel: 'Keep running',
      danger: true,
    });
    if (!ok) return;
    try {
      const r = await api.cancelRun(run.id);
      if (r && typeof r === 'object' && 'status' in r) {
        setRun(r);
        onRun?.(r);
      }
      void poller.current?.tick();
    } catch (e) {
      setError(String((e as Error)?.message ?? e));
    }
  };

  if (!run) return <div class="wfe-run">{error ? <p class="wfe-err">{error}</p> : <p class="muted">Loading run {runId}…</p>}</div>;
  const prog = runProgress(run);
  const finished = runFinished(run.status);
  return (
    <div class="wfe-run" aria-live="polite">
      <div class="wfe-run-head">
        <span class={`wfe-st wfe-st-${statusClass(run.status)}`}>{run.status}</span>
        <span class="mono small">{run.id}</span>
        <span class="muted small">{elapsed(run.started_at || run.created_at, run.finished_at)}</span>
        <span class="spacer" />
        {!finished && (
          <button type="button" class="btn btn-sm btn-danger" onClick={cancel}>
            Cancel
          </button>
        )}
        {onClose && (
          <button type="button" class="btn btn-sm" onClick={onClose} aria-label="Close run view">
            ×
          </button>
        )}
      </div>
      <div class="wfe-progress" role="progressbar" aria-valuemin={0} aria-valuemax={prog.total} aria-valuenow={prog.done} aria-label="Run progress">
        <div class={`wfe-progress-bar${prog.failed ? ' err' : ''}`} style={{ width: `${prog.total ? (prog.done / prog.total) * 100 : 0}%` }} />
      </div>
      {run.error && (
        <p class="wfe-err" role="alert">
          {run.error}
        </p>
      )}
      {error && <p class="wfe-err small">poll: {error}</p>}
      <ul class="wfe-run-steps">
        {runSteps(run).map((s) => (
          <li class={`wfe-run-step wfe-rs-${statusClass(s.state.status)}`}>
            <button type="button" class="wfe-run-step-head" aria-expanded={open === s.id} onClick={() => {
              setOpen(open === s.id ? null : s.id);
              onSelectStep?.(s.id);
            }}>
              <span class={`wfe-dot wfe-st-${statusClass(s.state.status)}`} aria-hidden="true" />
              <span class="mono">{s.id}</span>
              <span class="muted small">{s.type}</span>
              <span class="spacer" />
              {s.state.attempt && s.state.attempt > 1 ? <Badge kind="warn">attempt {s.state.attempt}</Badge> : null}
              {s.state.handled && <Badge kind="info">handled</Badge>}
              {s.state.approval_id && s.state.status === 'running' && <Badge kind="warn">awaiting approval</Badge>}
              <span class="small">{s.state.status}</span>
              <span class="muted small">{elapsed(s.state.started_at, s.state.finished_at)}</span>
            </button>
            {open === s.id && (
              <div class="wfe-run-detail">
                {s.state.error && (
                  <p class="wfe-err">
                    {s.state.error_code ? <span class="mono">[{s.state.error_code}] </span> : null}
                    {s.state.error}
                  </p>
                )}
                {s.state.reason && <p class="muted small">{s.state.reason}</p>}
                {s.state.approval_id && <p class="small">Approval: <span class="mono">{s.state.approval_id}</span></p>}
                {s.state.child_run_id && <p class="small">Child run: <span class="mono">{s.state.child_run_id}</span></p>}
                {s.state.outputs && Object.keys(s.state.outputs).length > 0 ? <pre class="wfe-pre">{JSON.stringify(s.state.outputs, null, 2)}</pre> : <p class="muted small">No outputs.</p>}
              </div>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

export function RunsHistory({ workflowId, api, onOpen, refreshKey }: { workflowId?: string; api: WorkflowApi; onOpen: (id: string) => void; refreshKey?: number }) {
  const [runs, setRuns] = useState<Run[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = () => {
    setError(null);
    api.listRuns(workflowId).then(
      (r) => setRuns([...r].sort((a, b) => (b.created_at ?? '').localeCompare(a.created_at ?? ''))),
      (e) => {
        setRuns([]);
        setError(String((e as Error)?.message ?? e));
      },
    );
  };
  useEffect(load, [workflowId, refreshKey]);
  return (
    <div class="wfe-history">
      <div class="wfe-row">
        <span class="strong">Runs</span>
        <span class="spacer" />
        <button type="button" class="btn btn-xs" onClick={load} aria-label="Refresh runs">
          ↻
        </button>
      </div>
      {error && <p class="wfe-err small">{error}</p>}
      {runs === null ? (
        <p class="muted small">Loading…</p>
      ) : runs.length === 0 ? (
        <p class="muted small">No runs yet.</p>
      ) : (
        <table class="table compact wfe-table">
          <thead>
            <tr>
              <th>Status</th>
              <th>Started</th>
              <th>Duration</th>
              <th>Trigger</th>
            </tr>
          </thead>
          <tbody>
            {runs.map((r) => (
              <tr>
                <td>
                  <button type="button" class="wfe-link" onClick={() => onOpen(r.id)}>
                    <span class={`wfe-st wfe-st-${statusClass(r.status)}`}>{r.status}</span>
                  </button>
                </td>
                <td class="small">{new Date(r.started_at && !r.started_at.startsWith('0001') ? r.started_at : r.created_at).toLocaleString()}</td>
                <td class="small">{runFinished(r.status) ? elapsed(r.started_at || r.created_at, r.finished_at) : '…'}</td>
                <td class="small">{r.trigger?.type ?? ''}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
