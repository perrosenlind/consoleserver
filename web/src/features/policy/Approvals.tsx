import { useEffect, useState } from 'preact/hooks';
import { devicesById, sessionsById } from '../../state/data';
import { effectiveTimeZone } from '../../state/settings';
import { attempt, toast } from '../../state/toasts';
import { openDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatDateTime } from '../../util/format';
import { approve, deny, listRiskRules, type Approval, type RiskRule } from './api';
import { approvals, approvalsError, approvalsLive, isPending, nowTick, refreshApprovals, sortApprovals, subscribeApprovals, upsertApproval } from './approvalsStore';
import { countdown } from './lib/hooks';
import { ErrorCallout, SectionHead } from './lib/ui';

export const SOON_MS = 60_000;

export function contextEntries(ctx: Record<string, unknown> | undefined): [string, string][] {
  if (!ctx) return [];
  return Object.entries(ctx).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)]);
}

function DecisionForm({ a, verb, close }: { a: Approval; verb: 'approve' | 'deny'; close: (v: string | null) => void }) {
  const [comment, setComment] = useState('');
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        close(comment);
      }}
    >
      <h2 class="dlg-title">{verb === 'approve' ? 'Approve' : 'Deny'} request?</h2>
      <div class="dlg-body">
        <p>
          <b>{a.source}</b> wants to run <span class="mono">{a.action}</span>
          {a.device_id && (
            <>
              {' '}
              on <b>{devicesById.value.get(a.device_id)?.name ?? a.device_id}</b>
            </>
          )}
          :
        </p>
        {a.command && <pre class="pa-output mono small">{a.command}</pre>}
        {verb === 'approve' && <p class="muted small">Approving lets this exact request through once. Nothing else is authorized.</p>}
      </div>
      <label class="field">
        <span>Comment (audited, optional)</span>
        <input autoFocus value={comment} aria-label="Decision comment" onInput={(e) => setComment(e.currentTarget.value)} />
      </label>
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close(null)}>
          Cancel
        </button>
        <button type="submit" class={`btn ${verb === 'approve' ? 'btn-primary' : 'btn-danger'}`}>
          {verb === 'approve' ? 'Approve' : 'Deny'}
        </button>
      </div>
    </form>
  );
}

export async function decide(a: Approval, verb: 'approve' | 'deny'): Promise<void> {
  const comment = await openDialog<string | null>((close) => <DecisionForm a={a} verb={verb} close={close} />, null);
  if (comment === null) return;
  const res = await attempt(() => (verb === 'approve' ? approve(a.id, comment) : deny(a.id, comment)).then((r) => ({ r })), verb === 'approve' ? 'Approve' : 'Deny');
  if (!res) return;
  const r = res.r;
  upsertApproval(r && typeof r === 'object' && 'id' in r ? r : { ...a, state: verb === 'approve' ? 'approved' : 'denied' });
  toast(verb === 'approve' ? 'Approved' : 'Denied', verb === 'approve' ? 'success' : 'info');
}

function ApprovalCard({ a, rule, now, tz }: { a: Approval; rule?: RiskRule; now: number; tz: string }) {
  const pending = isPending(a, now);
  const left = Date.parse(a.expires_at) - now;
  const dev = a.device_id ? devicesById.value.get(a.device_id) : undefined;
  const sess = a.session_id ? sessionsById.value.get(a.session_id) : undefined;
  const state = a.state === 'pending' && !pending ? 'expired' : a.state;
  return (
    <section class={`card pa-approval ${pending ? 'card-attn' : ''}`} aria-label={`Approval ${a.id}`}>
      <div>
        <div class="meta">
          <span class="badge">{a.source}</span>
          <span>
            Device: <b>{dev?.name ?? a.device_id ?? '—'}</b>
          </span>
          {a.session_id && (
            <span>
              Session: <span class="mono">{sess?.title ?? a.session_id}</span>
            </span>
          )}
          <span>
            Action: <span class="mono">{a.action}</span>
          </span>
          <span>
            Rule: <b>{a.rule_name ?? rule?.name ?? a.rule_id}</b>
            {rule && <span class="muted"> ({rule.scope})</span>}
          </span>
        </div>
        {a.command && (
          <div class="cmd" title="Redacted by the server">
            {a.command}
          </div>
        )}
        {contextEntries(a.context).length > 0 && (
          <div class="meta">
            {contextEntries(a.context).map(([k, v]) => (
              <span>
                {k}: <span class="mono">{v}</span>
              </span>
            ))}
          </div>
        )}
        <div class="meta">
          <span>Requested {formatDateTime(a.created_at, tz)}</span>
          {a.decided_by && <span>Decided by {a.decided_by}</span>}
          {a.comment && <span>“{a.comment}”</span>}
        </div>
      </div>
      <div class="acts">
        {pending ? (
          <>
            <span class={`pa-countdown ${left < SOON_MS ? 'soon' : ''}`} title={`Expires ${formatDateTime(a.expires_at, tz)}`} aria-label="Expires in">
              <Icon name="clock" /> {countdown(a.expires_at, now)}
            </span>
            <div class="row">
              <button class="btn btn-sm btn-primary" onClick={() => decide(a, 'approve')}>
                Approve
              </button>
              <button class="btn btn-sm btn-danger" onClick={() => decide(a, 'deny')}>
                Deny
              </button>
            </div>
          </>
        ) : (
          <span class={`state state-${state === 'approved' ? 'active' : 'closed'}`}>{state}</span>
        )}
      </div>
    </section>
  );
}

export function ApprovalsTab() {
  const [rules, setRules] = useState<Map<string, RiskRule>>(new Map());
  const [showDecided, setShowDecided] = useState(true);
  useEffect(() => subscribeApprovals(), []);
  useEffect(() => {
    listRiskRules()
      .then((r) => setRules(new Map(r.map((x) => [x.id, x]))))
      .catch(() => {});
  }, []);
  const now = nowTick.value;
  const tz = effectiveTimeZone();
  const sorted = sortApprovals(approvals.value, now);
  const pending = sorted.filter((a) => isPending(a, now));
  const decided = sorted.filter((a) => !isPending(a, now));
  return (
    <div>
      <SectionHead title="Approval queue" sub={`${pending.length} pending`}>
        <span class="muted small" title="Live updates">
          {approvalsLive.value === 'sse' ? 'live' : approvalsLive.value === 'poll' ? 'polling' : ''}
          {approvalsLive.value !== 'off' && <span class="dot st-ok pulse" />}
        </span>
        <label class="check small">
          <input type="checkbox" checked={showDecided} onChange={(e) => setShowDecided(e.currentTarget.checked)} />
          Show decided
        </label>
        <button class="btn btn-sm" onClick={() => refreshApprovals()}>
          <Icon name="refresh" /> Refresh
        </button>
      </SectionHead>
      <ErrorCallout error={approvalsError.value} what="approvals" />
      {pending.length === 0 && <p class="muted">No pending approvals. Requests that match a risk rule with action “approval” appear here.</p>}
      {pending.map((a) => (
        <ApprovalCard key={a.id} a={a} rule={rules.get(a.rule_id)} now={now} tz={tz} />
      ))}
      {showDecided && decided.length > 0 && (
        <>
          <h3 class="small muted">Recently decided / expired</h3>
          {decided.slice(0, 50).map((a) => (
            <ApprovalCard key={a.id} a={a} rule={rules.get(a.rule_id)} now={now} tz={tz} />
          ))}
        </>
      )}
    </div>
  );
}
