// Preview → Deploy → live job for one configuration change (§63–66).

import { useEffect, useState } from 'preact/hooks';
import { ApiError, errorText } from '../../api/client';
import { currentView } from '../../state/workspace';
import { Icon } from '../../ui/Icon';
import { formatDateTime, formatDuration } from '../../util/format';
import { UnifiedText } from '../files/DiffView';
import { changeSettled, configsApi, timing } from './api';
import { Stepper } from './Stepper';
import type { Change, Check, ConfigJob, DeployRequest, PreviewCommand, RiskAction, VerifyResult } from './types';

export function riskBadge(a: RiskAction | '' | undefined) {
  if (a === 'block') return <span class="badge badge-err">block</span>;
  if (a === 'approval') return <span class="badge badge-warn">approval</span>;
  if (a === 'confirm') return <span class="badge badge-confirm">confirm</span>;
  return <span class="badge cx-allow">allow</span>;
}

export function describeCheck(c: Check): string {
  switch (c.type) {
    case 'ping':
      return `ping ${c.target ?? '?'}${c.count ? ` ×${c.count}` : ''}`;
    case 'ssh':
      return `SSH reachable ${c.target ?? '?'}`;
    case 'prompt':
      return 'CLI prompt returns';
    case 'expect':
      return `"${c.command ?? ''}" matches /${c.expect ?? ''}/`;
    default:
      return String((c as Check).type);
  }
}

function CommandsTable({ cmds, total, truncated }: { cmds: PreviewCommand[]; total: number; truncated?: boolean }) {
  return (
    <>
      <table class="table cx-commands" aria-label="Commands to be sent">
        <thead>
          <tr>
            <th class="num">#</th>
            <th>Phase</th>
            <th>Command (exact, redacted)</th>
            <th>Risk</th>
          </tr>
        </thead>
        <tbody>
          {cmds.map((c) => (
            <tr key={c.index} class={c.risk.action !== 'allow' ? `cx-risk-${c.risk.action}` : undefined}>
              <td class="num small muted">{c.index + 1}</td>
              <td class="small muted">{c.phase}</td>
              <td class="mono small cx-cmd">{c.command}</td>
              <td>
                {riskBadge(c.risk.action)}
                {c.risk.reason && <div class="small muted">{c.risk.reason}</div>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {truncated && <p class="small warn-text">Showing {cmds.length} of {total} commands.</p>}
    </>
  );
}

export function PreviewSummary({ c }: { c: Change }) {
  const p = c.preview;
  return (
    <div class="cx-preview">
      <dl class="kv cx-kv">
        <dt>Target</dt>
        <dd class="mono">{p.target}</dd>
        <dt>Device</dt>
        <dd>
          {p.device_id} · {p.vendor}
          {p.platform ? `/${p.platform}` : ''}
        </dd>
        <dt>Session</dt>
        <dd class="mono small">
          {p.session_id} ({p.method})
        </dd>
        <dt>Expected operation</dt>
        <dd>
          <b>{p.operation}</b> · strategy <span class="mono">{p.strategy}</span>
          {p.confirm_minutes ? ` · commit confirmed ${p.confirm_minutes} min` : ''}
          {p.save ? ' · save after success' : ''}
        </dd>
        <dt>Estimated duration</dt>
        <dd>{p.estimated_duration}</dd>
        <dt>Candidate</dt>
        <dd class="small">
          {p.candidate_lines} lines · <span class="mono">{p.candidate_sha256.slice(0, 16)}</span>
          {p.already_present ? ` · ${p.already_present} already present` : ''}
        </dd>
        <dt>Compared with</dt>
        <dd class="small">{p.base_config_id ? `${p.base_config_id}${p.base_captured_at ? ` (captured ${formatDateTime(p.base_captured_at)})` : ''}` : <span class="warn-text">no previous capture</span>}</dd>
        <dt>Verification</dt>
        <dd class="small">{p.verification.map(describeCheck).join(' · ') || 'none'}</dd>
        <dt>Risk</dt>
        <dd>
          {riskBadge(p.risk.highest || 'allow')}
          {p.risk.blocked > 0 && <span class="err small"> {p.risk.blocked} blocked</span>}
          {p.risk.approval > 0 && <span class="warn-text small"> {p.risk.approval} need approval</span>}
          {p.risk.rules?.length ? <span class="muted small"> · rules {p.risk.rules.join(', ')}</span> : null}
        </dd>
      </dl>
      {p.warnings?.map((w) => (
        <div class="callout callout-warn small">
          <Icon name="warn" /> {w}
        </div>
      ))}
      <h3 class="dlg-sub">
        Diff vs running config <span class="small muted">+{p.diff.added} −{p.diff.removed}</span>
        {p.diff.approximate && <span class="small warn-text"> · approximate</span>}
        {p.diff.truncated && <span class="small warn-text"> · truncated</span>}
      </h3>
      {p.diff.unified ? <UnifiedText text={p.diff.unified} /> : <p class="muted small">No textual differences.</p>}
      <h3 class="dlg-sub">Commands to be sent ({p.commands_total})</h3>
      <CommandsTable cmds={p.commands} total={p.commands_total} truncated={p.commands_truncated} />
    </div>
  );
}

export function goToApprovals(): void {
  currentView.value = 'approvals';
}

export interface DeployState {
  ackNoBackup: boolean;
  reason: string;
  approvalId: string;
  noRollback: boolean;
}

export function deployRequest(changeId: string, s: DeployState): DeployRequest {
  const r: DeployRequest = { change_id: changeId };
  if (s.ackNoBackup) {
    r.acknowledge_no_backup = true;
    r.no_backup_reason = s.reason.trim();
  }
  if (s.approvalId.trim()) r.approval_id = s.approvalId.trim();
  if (s.noRollback) r.no_rollback = true;
  return r;
}

export function DeployPanel({ c, onJob }: { c: Change; onJob: (j: ConfigJob) => void }) {
  const [s, setS] = useState<DeployState>({ ackNoBackup: false, reason: '', approvalId: c.approval_id ?? '', noRollback: false });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [approval, setApproval] = useState<string | null>(null);
  const blocked = c.preview.risk.blocked > 0;
  const needsApproval = c.preview.risk.approval > 0;
  const ackInvalid = s.ackNoBackup && !s.reason.trim();
  const deploy = async () => {
    setBusy(true);
    setErr(null);
    try {
      onJob(await configsApi.deploy(deployRequest(c.id, s)));
    } catch (e) {
      if (e instanceof ApiError && e.isApprovalRequired) {
        const id = e.approvalId ?? '';
        setApproval(id || 'pending');
        setS((x) => ({ ...x, approvalId: id }));
      } else if (e instanceof ApiError && e.code === 'conflict' && typeof e.details?.job_id === 'string') {
        setErr(`Another job is running on ${c.device_id} (${e.details.job_id}). Wait for it to finish.`);
      } else setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <section class="cx-deploy">
      <div class="callout callout-info cx-backup">
        <Icon name="lock" /> <b>Mandatory pre-change backup.</b> The running config is captured (reason <span class="mono">pre-change</span>) before anything is sent. If the capture fails, the deploy aborts and nothing reaches the device.
      </div>
      {blocked && (
        <div class="callout callout-err">
          <Icon name="warn" /> {c.preview.risk.blocked} command(s) are blocked by risk policy. This change cannot be deployed; edit the candidate and preview again.
        </div>
      )}
      {needsApproval && !approval && (
        <div class="callout callout-warn">
          {c.preview.risk.approval} command(s) need approval. Deploying creates a <span class="mono">config.apply</span> approval request; retry once it is approved.
        </div>
      )}
      {approval && (
        <div class="callout callout-warn cx-approval" role="status">
          <b>Approval required.</b> Approval <span class="mono">{approval}</span> was queued; nothing was sent.{' '}
          <button class="link" onClick={goToApprovals}>
            Open the approvals queue
          </button>
          , then retry here once it is approved.
        </div>
      )}
      <details class={`cx-nobackup${s.ackNoBackup ? ' on' : ''}`}>
        <summary class="cx-danger-text">
          <Icon name="warn" /> Deploy without a backup (dangerous)…
        </summary>
        <p class="small">
          Only for devices where capturing the running config is technically impossible. If the pre-change capture fails, the deploy continues <b>without any way to roll back to the previous config</b>. The skip is recorded on the change and raised as a <span class="mono">config.backup.skipped</span> event.
        </p>
        <label class="check cx-danger-text">
          <input type="checkbox" checked={s.ackNoBackup} onChange={(e) => setS({ ...s, ackNoBackup: e.currentTarget.checked })} aria-label="Acknowledge deploying without backup" />I understand: continue without a backup if the capture fails
        </label>
        {s.ackNoBackup && (
          <label class="field">
            <span>Reason (required, recorded in the audit trail)</span>
            <textarea rows={2} value={s.reason} onInput={(e) => setS({ ...s, reason: e.currentTarget.value })} aria-label="No-backup reason" />
          </label>
        )}
      </details>
      <div class="row cx-deploy-row">
        <label class="field cx-approval-id">
          <span>Approval id</span>
          <input class="mono" value={s.approvalId} placeholder={needsApproval ? 'required after approval' : 'not needed'} onInput={(e) => setS({ ...s, approvalId: e.currentTarget.value })} aria-label="Approval id" />
        </label>
        <label class="check small">
          <input type="checkbox" checked={s.noRollback} onChange={(e) => setS({ ...s, noRollback: e.currentTarget.checked })} aria-label="No automatic rollback" />
          no automatic rollback on failure
        </label>
        <span class="spacer" />
        <button class={`btn ${s.ackNoBackup ? 'btn-danger' : 'btn-primary'}`} disabled={busy || blocked || ackInvalid} onClick={deploy}>
          {busy ? 'Submitting…' : s.ackNoBackup ? 'Deploy (backup may be skipped)' : approval ? 'Retry deploy' : 'Deploy'}
        </button>
      </div>
      {ackInvalid && <div class="field-error">A reason is required to deploy without a backup.</div>}
      {err && <div class="callout callout-err">{err}</div>}
    </section>
  );
}

export function VerifyList({ v, title }: { v: VerifyResult; title: string }) {
  return (
    <div class="cx-verify">
      <h3 class="dlg-sub">
        {title} {v.ok ? <span class="badge cx-allow">passed</span> : <span class="badge badge-err">failed</span>}
      </h3>
      <ul class="cx-checks">
        {v.checks.map((r, i) => (
          <li key={i} class={r.ok ? 'cx-ok' : 'cx-fail'}>
            <span aria-hidden="true">{r.ok ? '✓' : '✕'}</span> {describeCheck(r.check)}
            <span class="muted small"> · {formatDuration(r.duration / 1e6)}</span>
            {r.message && <div class="small muted">{r.message}</div>}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Polls the job and the change until the change settles. */
export function LiveChange({ changeId, job: initialJob, pollMs = timing.pollMs }: { changeId: string; job?: ConfigJob | null; pollMs?: number }) {
  const [c, setC] = useState<Change | null>(null);
  const [job, setJob] = useState<ConfigJob | null>(initialJob ?? null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    let dead = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let j: ConfigJob | null = initialJob ?? null;
    // One request chain at a time; the next poll is scheduled only after the
    // previous one finished, so slow responses are never discarded.
    const poll = async () => {
      let ch: Change | null = null;
      try {
        // Job first, then the change: once the job is done, the change read
        // after it is final (parallel reads could settle on a stale "failed"
        // while the rollback is still being recorded).
        if (j && j.state !== 'succeeded' && j.state !== 'failed') j = await configsApi.job(j.id);
        ch = await configsApi.change(changeId);
        if (dead) return;
        setC(ch);
        setJob(j);
        setErr(null);
      } catch (e) {
        if (dead) return;
        setErr(errorText(e));
      }
      if (!ch || !changeSettled(ch, j)) timer = setTimeout(() => void poll(), pollMs);
    };
    void poll();
    return () => {
      dead = true;
      clearTimeout(timer);
    };
  }, [changeId]);
  const settled = !!c && changeSettled(c, job);
  if (!c) return err ? <div class="callout callout-err">{err}</div> : <p class="muted">Loading change…</p>;
  const jobDone = !job || job.state === 'succeeded' || job.state === 'failed';
  return (
    <div class="cx-live">
      <div class="row">
        <h3 class="dlg-sub">
          Change <span class="mono">{c.id}</span>
        </h3>
        <span class={`badge cx-state-${c.state}`}>{c.state.replace('_', ' ')}</span>
        <span class="spacer" />
        {!settled && <span class="muted small">live…</span>}
      </div>
      <Stepper change={c} jobDone={jobDone} />
      {err && <div class="callout callout-err small">{err}</div>}
      {job?.error && <div class="callout callout-err small">{job.error.message}</div>}
      <div class="cx-results">
        <div>
          <h3 class="dlg-sub">Backup</h3>
          {c.backup.skipped ? (
            <div class="callout callout-err small">
              <Icon name="warn" /> Backup skipped (acknowledged): {c.backup.skip_reason}
              {c.backup.capture_error && <div class="muted">capture error: {c.backup.capture_error}</div>}
            </div>
          ) : c.backup.config_id ? (
            <p class="small">
              <span class="badge cx-reason-pre-change">pre-change</span> <span class="mono">{c.backup.config_id}</span>
              {c.backup.checkpoint && <span class="muted"> · on-device checkpoint</span>}
            </p>
          ) : c.backup.capture_error ? (
            <div class="callout callout-err small">Capture failed: {c.backup.capture_error}</div>
          ) : (
            <p class="muted small">pending</p>
          )}
        </div>
        {c.deploy && (
          <div>
            <h3 class="dlg-sub">Deploy</h3>
            <p class="small">
              {c.deploy.lines_sent}/{c.deploy.lines_total} lines via {c.deploy.method} ({c.deploy.strategy}){c.deploy.committed ? ' · committed' : ''}
            </p>
            {c.deploy.failed_at && (
              <div class="callout callout-err small">
                Failed at <span class="mono">{c.deploy.failed_at}</span>
                {c.deploy.error_line && <div class="mono">{c.deploy.error_line}</div>}
              </div>
            )}
            {c.deploy.error && !c.deploy.failed_at && <div class="callout callout-err small">{c.deploy.error}</div>}
            {c.deploy.tx_mode_error && <div class="small warn-text">TX mode: {c.deploy.tx_mode_error}</div>}
            {c.deploy.compare && <UnifiedText text={c.deploy.compare} />}
          </div>
        )}
        {c.verify && <VerifyList v={c.verify} title="Verification" />}
        {c.rollback && (
          <div>
            <h3 class="dlg-sub">
              Rollback {c.rollback.ok ? <span class="badge cx-allow">ok</span> : <span class="badge badge-err">{c.rollback.path === 'none' ? 'not possible' : 'failed'}</span>}
            </h3>
            <p class="small">
              path <b>{c.rollback.path}</b>
              {c.rollback.method && ` via ${c.rollback.method}`}
              {c.rollback.session_id && <span class="mono"> ({c.rollback.session_id})</span>}
              {c.rollback.config_id && (
                <>
                  {' '}
                  to <span class="mono">{c.rollback.config_id}</span>
                </>
              )}
            </p>
            {c.rollback.message && <p class="small">{c.rollback.message}</p>}
            {c.rollback.commands?.length ? <pre class="mono small cx-pre">{c.rollback.commands.join('\n')}</pre> : null}
            {c.rollback.verify && <VerifyList v={c.rollback.verify} title="Post-rollback check" />}
          </div>
        )}
      </div>
      <details class="cx-events">
        <summary class="small">Events ({c.events.length}{c.events_dropped ? `, ${c.events_dropped} dropped` : ''})</summary>
        <ul class="small">
          {c.events.map((e, i) => (
            <li key={i} class={`cx-ev-${e.level}`}>
              <span class="mono muted">{formatDateTime(e.ts)}</span> <span class="mono">{e.state}</span> {e.message}
            </li>
          ))}
        </ul>
      </details>
    </div>
  );
}

/** The whole flow for a freshly previewed change. */
export function ChangeFlow({ change, onClose }: { change: Change; onClose: () => void }) {
  const [job, setJob] = useState<ConfigJob | null>(null);
  const deployed = !!job || change.state !== 'previewed';
  return (
    <section class="card cx-flow">
      <header class="row">
        <h2>{deployed ? 'Deploying change' : 'Preview'}</h2>
        <span class="spacer" />
        <button class="btn btn-sm" onClick={onClose}>
          Close
        </button>
      </header>
      {!deployed && (
        <>
          <PreviewSummary c={change} />
          <DeployPanel c={change} onJob={setJob} />
        </>
      )}
      {deployed && (
        <>
          <LiveChange changeId={change.id} job={job} />
          <details class="cx-events">
            <summary class="small">Preview</summary>
            <PreviewSummary c={change} />
          </details>
        </>
      )}
    </section>
  );
}
