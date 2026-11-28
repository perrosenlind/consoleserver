import { useEffect, useState } from 'preact/hooks';
import { devicesById, sessionsById } from '../../state/data';
import { effectiveTimeZone } from '../../state/settings';
import { attempt, toast } from '../../state/toasts';
import { phraseMatchesText } from '../../terminal/riskNotice';
import { openDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatDateTime } from '../../util/format';
import { approve, deny, listRiskRules, type Approval, type RiskRule } from './api';
import { approvals, approvalsError, approvalsLive, isPending, nowTick, refreshApprovals, sortApprovals, subscribeApprovals, upsertApproval } from './approvalsStore';
import { countdown } from './lib/hooks';
import { ErrorCallout, SectionHead } from './lib/ui';

export const SOON_MS = 60_000;

export function contextEntries(ctx: Record<string, unknown> | undefined, skip: readonly string[] = []): [string, string][] {
  if (!ctx) return [];
  return Object.entries(ctx)
    .filter(([k]) => !skip.includes(k))
    .map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)]);
}

/** Context keys rendered explicitly on the card (not in the generic list). */
export const SHOWN_CONTEXT = ['mode', 'consequence', 'rule_name', 'critical', 'confirm_phrase'] as const;

/** Typed phrase a critical approval needs (context.confirm_phrase), if any. */
export function confirmPhraseOf(a: Approval): string | undefined {
  const v = a.context?.['confirm_phrase'];
  return typeof v === 'string' && v ? v : undefined;
}

/** Case-insensitive, trimmed, Unicode-normalized phrase match; no phrase required = ok. */
export function phraseMatches(phrase: string | undefined, typed: string): boolean {
  return phraseMatchesText(phrase, typed);
}

export interface Decision {
  comment: string;
  confirm?: string;
}

function DecisionForm({ a, verb, close }: { a: Approval; verb: 'approve' | 'deny'; close: (v: Decision | null) => void }) {
  const [comment, setComment] = useState('');
  const [typed, setTyped] = useState('');
  const phrase = verb === 'approve' ? confirmPhraseOf(a) : undefined;
  const ok = phraseMatches(phrase, typed);
  const consequence = typeof a.context?.['consequence'] === 'string' ? (a.context['consequence'] as string) : '';
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (!ok) return;
        close(phrase ? { comment, confirm: typed.trim() } : { comment });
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
        {consequence && <p class="small">{consequence}</p>}
        {verb === 'approve' && <p class="muted small">Approving lets this exact request through once. Nothing else is authorized.</p>}
      </div>
      {phrase && (
        <label class="field">
          <span>
            Critical: type <b class="mono">{phrase}</b> to confirm
          </span>
          <input class="mono" value={typed} autoComplete="off" aria-label={`Type ${phrase} to confirm`} onInput={(e) => setTyped(e.currentTarget.value)} />
        </label>
      )}
      <label class="field">
        <span>Comment (audited, optional)</span>
        <input autoFocus={!phrase} value={comment} aria-label="Decision comment" onInput={(e) => setComment(e.currentTarget.value)} />
      </label>
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close(null)}>
          Cancel
        </button>
        <button type="submit" disabled={!ok} class={`btn ${verb === 'approve' ? 'btn-primary' : 'btn-danger'}`}>
          {verb === 'approve' ? 'Approve' : 'Deny'}
        </button>
      </div>
    </form>
  );
}

export async function decide(a: Approval, verb: 'approve' | 'deny'): Promise<void> {
  const v = await openDialog<Decision | string | null>((close) => <DecisionForm a={a} verb={verb} close={close} />, null);
  if (v === null) return;
  const d: Decision = typeof v === 'string' ? { comment: v } : v;
  const phrase = verb === 'approve' ? confirmPhraseOf(a) : undefined;
  if (phrase && !phraseMatches(phrase, d.confirm ?? '')) {
    toast(`Type ${phrase} to approve this critical request`, 'warning');
    return;
  }
  const res = await attempt(() => (verb === 'approve' ? approve(a.id, d.comment, phrase ? d.confirm : undefined) : deny(a.id, d.comment)).then((r) => ({ r })), verb === 'approve' ? 'Approve' : 'Deny');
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
  const ctx = a.context ?? {};
  const mode = typeof ctx['mode'] === 'string' ? ctx['mode'] : '';
  const consequence = typeof ctx['consequence'] === 'string' ? ctx['consequence'] : '';
  const ctxRuleName = typeof ctx['rule_name'] === 'string' ? ctx['rule_name'] : '';
  const critical = ctx['critical'] === true || !!confirmPhraseOf(a);
  const extra = contextEntries(a.context, SHOWN_CONTEXT);
  return (
    <section class={`card pa-approval ${pending ? 'card-attn' : ''}`} aria-label={`Approval ${a.id}`}>
      <div>
        <div class="meta">
          <span class="badge">{a.source}</span>
          {mode && (
            <span class={`badge ${mode === 'confirm' ? 'badge-confirm' : 'badge-warn'}`} title={mode === 'confirm' ? 'Interactive confirm rule (the typing user may confirm in the terminal)' : 'Approval rule'}>
              {mode}
            </span>
          )}
          {critical && <span class="badge badge-err">critical</span>}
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
            Rule: <b>{a.rule_name ?? (ctxRuleName || undefined) ?? rule?.name ?? a.rule_id}</b>
            {rule && <span class="muted"> ({rule.scope})</span>}
          </span>
        </div>
        {a.command && (
          <div class="cmd" title="Redacted by the server">
            {a.command}
          </div>
        )}
        {consequence && <div class="small">{consequence}</div>}
        {extra.length > 0 && (
          <div class="meta">
            {extra.map(([k, v]) => (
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
