// In-pane UI for refused terminal input: the blocked-line banner and the
// held-line confirm/approval prompt. Rendered in the pane chrome below the
// terminal (never inside xterm, never a modal). A critical rule's phrase
// field takes focus when the prompt opens (so the phrase can be typed at
// once) and Enter in that field runs the line once the phrase matches;
// Enter anywhere else, in particular in the terminal, never confirms:
// [Run anyway] needs an explicit click or that field's Enter.

import { useEffect, useRef, useState } from 'preact/hooks';
import { devicesById } from '../state/data';
import type { TermController } from './controller';
import { APPROVALS_HREF, phraseOk, riskRuleHref, scopeText, type RiskBlock, type RiskInfo, type RiskPrompt } from './riskNotice';

function deviceText(i: RiskInfo): string | undefined {
  return i.deviceName ?? (i.deviceId ? (devicesById.value.get(i.deviceId)?.name ?? i.deviceId) : undefined);
}

/** "on CONSOLE-02 · FGT-LAB-A" (pane title and device, whichever are known). */
function where(i: RiskInfo, paneTitle?: string): string {
  const parts = [paneTitle, deviceText(i)].filter((x, idx, a): x is string => !!x && a.indexOf(x) === idx);
  return parts.length ? ` on ${parts.join(' · ')}` : '';
}

function RuleLine({ i, paneTitle, verb }: { i: RiskInfo; paneTitle?: string; verb: string }) {
  const sc = scopeText(i.scope, i.vendor);
  return (
    <>
      {i.command ? (
        <>
          <code class="risk-cmd">{i.command}</code> {verb}{' '}
        </>
      ) : (
        `This line ${verb} `
      )}
      risk rule <b>‘{i.ruleName}’</b>
      {sc && ` (${sc})`}
      {where(i, paneTitle)}.
    </>
  );
}

/** Link attrs for a Policy page route; a popout window has no hash router, so open the main app in a new tab. */
export function policyLinkProps(href: string, standalone?: boolean): { href: string; target?: string; rel?: string } {
  return standalone ? { href: '/' + href, target: '_blank', rel: 'noopener' } : { href };
}

function VendorHint({ i }: { i: RiskInfo }) {
  if (!i.vendorUnknown) return null;
  return <div class="risk-hint">Vendor not identified yet — rules of all vendors apply.</div>;
}

export function RiskBanner({ ctl, b, paneTitle, standalone }: { ctl: TermController; b: RiskBlock; paneTitle?: string; standalone?: boolean }) {
  const blockRule = !b.action || b.action === 'block';
  return (
    <div class="risk-banner" role="alert" aria-label="Blocked by risk rule" onMouseDown={(e) => e.stopPropagation()}>
      <span key={b.at} class="risk-pulse" aria-hidden="true" />
      <div class="risk-text">
        <div>
          <b>⛔ Blocked by risk rule ‘{b.ruleName}’.</b> Nothing was sent. The text is still on the device's input line — use Clear line (or Backspace) to erase it.
          {b.count > 1 && (
            <span class="badge badge-err risk-count" title="Times blocked">
              ×{b.count}
            </span>
          )}
        </div>
        <div class="risk-detail">
          <RuleLine i={b} paneTitle={paneTitle} verb="matches" />
          {b.consequence && <> {b.consequence}</>}
        </div>
        <VendorHint i={b} />
        {blockRule && (
          <div class="risk-hint">
            To run it intentionally, change the rule in{' '}
            <a {...policyLinkProps(riskRuleHref(b.ruleId), standalone)} class="link">
              Policy → Risk rules
            </a>{' '}
            to “confirm” or “approval”, disable it, or use a maintenance window.
          </div>
        )}
      </div>
      <div class="risk-acts">
        <button type="button" class="btn btn-sm" onClick={() => ctl.riskClearLine()}>
          Clear line
        </button>
        <button type="button" class="icon-btn" aria-label="Dismiss" title="Dismiss" onClick={() => ctl.dismissRiskBlock()}>
          ×
        </button>
      </div>
    </div>
  );
}

export function RiskPromptView({ ctl, p, paneTitle, standalone }: { ctl: TermController; p: RiskPrompt; paneTitle?: string; standalone?: boolean }) {
  // The text lives in the controller too: parent re-renders, identity refreshes
  // and the broker-id -> mirror-id swap of approvalId must never wipe it. Only
  // a different prompt (key) starts from scratch.
  const [typed, setTypedState] = useState(ctl.riskTyped);
  const setTyped = (v: string) => {
    ctl.riskTyped = v;
    setTypedState(v);
  };
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const lastKey = useRef(p.key);
  useEffect(() => {
    if (lastKey.current === p.key) return;
    lastKey.current = p.key;
    ctl.riskTyped = '';
    setTypedState('');
    setErr(null);
  }, [p.key]);
  const phraseRef = useRef<HTMLInputElement>(null);
  const needsPhrase = !!p.confirmPhrase;
  useEffect(() => {
    if (needsPhrase) phraseRef.current?.focus();
  }, [p.key, needsPhrase]);
  const ok = phraseOk(p, typed);
  const approval = p.mode === 'approval';
  const run = async () => {
    if (busy || !ok) return;
    setBusy(true);
    setErr(null);
    try {
      const e = await ctl.riskApprove(typed);
      if (e) setErr(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div
      class={`risk-prompt${p.critical ? ' critical' : ''}`}
      role="alertdialog"
      aria-label={approval ? 'Command requires approval' : 'Confirm risky command'}
      onMouseDown={(e) => e.stopPropagation()}
      onKeyDown={(e) => {
        if (e.key === 'Escape') {
          e.preventDefault();
          e.stopPropagation();
          ctl.riskCancel();
        }
      }}
    >
      <span key={p.flash} class="risk-pulse" aria-hidden="true" />
      <div class="risk-text">
        <div>
          <b>⚠ </b>
          <RuleLine i={p} paneTitle={paneTitle} verb={approval ? 'requires approval by' : 'matches'} />
          {p.consequence && <> {p.consequence}</>}
        </div>
        <div class="risk-detail">
          The line is held — nothing after it was sent.
          {approval && (
            <>
              {' '}
              It is also waiting in the{' '}
              <a {...policyLinkProps(APPROVALS_HREF, standalone)} class="link">
                Policy → Approvals
              </a>{' '}
              queue.
            </>
          )}
          {p.partial && !p.ruleId && ' Details are loading…'}
        </div>
        <VendorHint i={p} />
        {p.confirmPhrase && (
          <label class="risk-phrase">
            <span>
              Type <b class="mono">{p.confirmPhrase}</b> to confirm
            </span>
            <input
              ref={phraseRef}
              class="mono"
              value={typed}
              aria-label={`Type ${p.confirmPhrase} to confirm`}
              autoComplete="off"
              spellcheck={false}
              onInput={(e) => setTyped(e.currentTarget.value)}
              onKeyDown={(e) => {
                // Enter in this field runs the line once the phrase matches (a deliberate act);
                // it is the only Enter that ever confirms.
                if (e.key !== 'Enter') return;
                e.preventDefault();
                e.stopPropagation();
                void run();
              }}
            />
          </label>
        )}
        {err && (
          <div class="field-error" role="status">
            {err}
          </div>
        )}
      </div>
      <div class="risk-acts">
        <button
          type="button"
          class="btn btn-sm btn-danger"
          disabled={!ok || busy}
          title={ok ? undefined : `Type ${p.confirmPhrase} first`}
          onKeyDown={(e) => {
            if (e.key === 'Enter') e.preventDefault(); // explicit click only
          }}
          onKeyUp={(e) => {
            if (e.key === ' ') e.preventDefault();
          }}
          onClick={() => void run()}
        >
          {approval ? 'Approve & run' : 'Run anyway'}
        </button>
        <button type="button" class="btn btn-sm" onClick={() => ctl.riskCancel()}>
          Cancel
        </button>
      </div>
    </div>
  );
}

/** Banner + prompt for one pane (renders nothing when there is no refused input). */
export function RiskStrip({ ctl, paneTitle, standalone }: { ctl: TermController; paneTitle?: string; standalone?: boolean }) {
  const { block, prompt } = ctl.risk.value;
  if (!block && !prompt) return null;
  return (
    <div class="risk-strip">
      {prompt && <RiskPromptView ctl={ctl} p={prompt} paneTitle={paneTitle} standalone={standalone} />}
      {block && !prompt && <RiskBanner ctl={ctl} b={block} paneTitle={paneTitle} standalone={standalone} />}
    </div>
  );
}
