// Apply-with-auto-revert UX shared by listener changes and guarded network
// (Wi-Fi) transactions, plus a banner that finds pending changes on load —
// so a change can be confirmed from the NEW address after the old one dropped.

import { useEffect, useState } from 'preact/hooks';
import { errorText } from '../../api/client';
import { toast } from '../../state/toasts';
import { openDialog } from '../../ui/dialogs';
import { countdown, useNow } from '../policy/lib/hooks';
import { settingsApi } from './api';
import { DEFAULT_TXN_SECONDS, wifiApi, type Transaction } from './wifi';
import '../policy/policy.css';

export interface PendingChange {
  kind: 'listener' | 'network';
  id: string;
  expires_at: string;
  label: string;
  link?: string;
}

function ops(p: PendingChange) {
  return p.kind === 'listener'
    ? { confirm: () => settingsApi.confirmListeners(p.id), revert: () => settingsApi.revertListeners(p.id) }
    : { confirm: () => wifiApi.confirmTxn(p.id), revert: () => wifiApi.revertTxn(p.id) };
}

/** Countdown + "Confirm (keep)" / "Revert now". Resolves 'confirmed' | 'reverted' | 'expired' | 'dismissed'. */
export function PendingChangeBody({ p, close }: { p: PendingChange; close: (v: string) => void }) {
  const now = useNow(1000);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const left = countdown(p.expires_at, now);
  const expired = left === 'expired';
  const run = async (fn: () => Promise<void>, v: string) => {
    setBusy(true);
    try {
      await fn();
      close(v);
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  };
  const o = ops(p);
  return (
    <div aria-label="Pending change">
      <h2 class="dlg-title">Confirm change: {p.label}</h2>
      <div class="dlg-body">
        {expired ? (
          <p class="err" role="status">
            The confirmation window has passed. The server reverted the change.
          </p>
        ) : (
          <>
            <p>
              Applied provisionally. Unless you confirm, it reverts automatically in{' '}
              <span class="pa-countdown soon" role="timer">
                {left}
              </span>
              .
            </p>
            <p class="small muted">
              If this page stops responding, wait for the revert — or open the new address (Settings shows this banner there) and confirm from it, which proves it is reachable.
              {p.link && (
                <>
                  {' '}
                  <a href={p.link} target="_blank" rel="noopener" class="mono">
                    {p.link}
                  </a>
                </>
              )}
            </p>
          </>
        )}
        {err && <div class="field-error">{err}</div>}
      </div>
      <div class="dlg-actions">
        {expired ? (
          <button class="btn" onClick={() => close('expired')}>
            Close
          </button>
        ) : (
          <>
            <button class="btn" disabled={busy} onClick={() => run(o.revert, 'reverted')}>
              Revert now
            </button>
            <button class="btn btn-primary" disabled={busy} onClick={() => run(o.confirm, 'confirmed')}>
              Confirm (keep)
            </button>
          </>
        )}
      </div>
    </div>
  );
}

const valid = (s: string | undefined): s is string => !!s && !Number.isNaN(Date.parse(s));

/** Label for a /network/transactions entry; `kind` is "iface" | "wifi" (absent on older servers). */
export function txnLabel(t: Transaction, fallback = 'Network change'): string {
  return t.kind === 'wifi' ? 'Wi-Fi change' : t.kind === 'iface' ? 'Interface change' : fallback;
}

/** Pending entries only (state absent = pending), with a usable id. */
export function pendingOnly(ts: unknown): Transaction[] {
  if (!Array.isArray(ts)) return [];
  return ts.filter((t): t is Transaction => !!t && typeof t === 'object' && typeof (t as Transaction).id === 'string' && ((t as Transaction).state ?? 'pending') === 'pending');
}

export function txnChange(t: Transaction, label: string): PendingChange {
  // Wi-Fi transactions carry expires_at, interface transactions deadline.
  const exp = valid(t.expires_at) ? t.expires_at : valid(t.deadline) ? t.deadline : new Date(Date.now() + DEFAULT_TXN_SECONDS * 1000).toISOString();
  return { kind: 'network', id: t.id, expires_at: exp, label: t.interface ? `${label} (${t.interface})` : label };
}

/** Open the countdown dialog and toast the outcome. */
export async function followPending(p: PendingChange): Promise<string> {
  const v = await openDialog<string>((close) => <PendingChangeBody p={p} close={close} />, 'dismissed');
  if (v === 'confirmed') toast(`${p.label}: confirmed`, 'success');
  else if (v === 'reverted' || v === 'expired') toast(`${p.label}: reverted`, 'warning');
  return v;
}

export async function loadPendingChanges(kinds: PendingChange['kind'][] = ['listener', 'network']): Promise<PendingChange[]> {
  const out: PendingChange[] = [];
  if (kinds.includes('listener')) {
    try {
      const r = await settingsApi.getListeners();
      const p = !Array.isArray(r) ? r?.pending : undefined;
      if (p) out.push({ kind: 'listener', id: p.id, expires_at: p.revert_at, label: 'Listener configuration', link: p.confirm_url });
    } catch {
      /* best effort */
    }
  }
  if (kinds.includes('network')) {
    try {
      for (const t of pendingOnly(await wifiApi.pendingTxns())) out.push(txnChange(t, txnLabel(t)));
    } catch {
      /* endpoint may not exist */
    }
  }
  return out;
}

/**
 * Banner listing pending auto-revert changes with Confirm/Revert. Mount it in
 * the app shell (like <ApprovalBadge/>) so the new address lands on it.
 */
export function PendingChangesBanner({ kinds }: { kinds?: PendingChange['kind'][] }) {
  const [list, setList] = useState<PendingChange[]>([]);
  useEffect(() => {
    let alive = true;
    void loadPendingChanges(kinds).then((l) => alive && setList(l));
    return () => {
      alive = false;
    };
  }, []);
  if (list.length === 0) return null;
  return (
    <div class="pa-warning" role="alert" aria-label="Pending changes">
      <h2>Unconfirmed change{list.length > 1 ? 's' : ''} — will auto-revert</h2>
      {list.map((p) => (
        <div class="row">
          <span>
            {p.label}: reverts in <PendingTimer at={p.expires_at} />
          </span>
          <button
            class="btn btn-sm btn-primary"
            onClick={async () => {
              await followPending(p);
              setList((c) => c.filter((x) => x.id !== p.id));
            }}
          >
            Review…
          </button>
        </div>
      ))}
    </div>
  );
}

function PendingTimer({ at }: { at: string }) {
  const now = useNow(1000);
  return <span class="pa-countdown soon">{countdown(at, now)}</span>;
}
