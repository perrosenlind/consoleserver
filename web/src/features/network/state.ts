// Network-section state: interface list and the (at most one) pending management
// transaction. The revert itself is server-side; the UI only shows the deadline and
// offers Confirm / Revert.

import { signal } from '@preact/signals';
import { ApiError } from '../../api/client';
import { toast, toastError } from '../../state/toasts';
import { net } from './api';
import type { ChangeResult, NetInterface, Transaction } from './types';
import { inSubnet, isIPv4 } from './util';

export const interfaces = signal<NetInterface[]>([]);
export const interfacesLoaded = signal(false);
export const interfacesError = signal<string | null>(null);

export interface TxView {
  tx: Transaction;
  /** Local-clock deadline (ms since epoch), corrected for gross clock skew. */
  localDeadline: number;
  /** Set once the UI stopped hearing from the server while pending. */
  unreachable?: boolean;
}

export const pendingTx = signal<TxView | null>(null);
/** The last finished transaction (confirmed/reverted), shown until dismissed. */
export const txOutcome = signal<Transaction | null>(null);

export async function refreshInterfaces(): Promise<void> {
  try {
    interfaces.value = await net().interfaces();
    interfacesError.value = null;
  } catch (e) {
    interfacesError.value = e instanceof Error ? e.message : String(e);
  } finally {
    interfacesLoaded.value = true;
  }
}

export function upsertInterface(i: NetInterface): void {
  const list = interfaces.value;
  interfaces.value = list.some((x) => x.name === i.name) ? list.map((x) => (x.name === i.name ? i : x)) : [...list, i];
}

/**
 * Maps the server deadline onto the local clock. If the server and browser clocks
 * disagree by more than the whole revert window, fall back to "window length from
 * now" so the countdown is still meaningful.
 */
export function anchorDeadline(tx: Transaction, now = Date.now()): number {
  const dl = Date.parse(tx.deadline);
  const cr = Date.parse(tx.created_at);
  if (!Number.isFinite(dl)) return now;
  const total = Number.isFinite(cr) ? dl - cr : 0;
  const remaining = dl - now;
  if (total > 0 && (remaining > total + 2000 || remaining < -2000)) return now + total;
  return dl;
}

export function trackTx(tx: Transaction, now = Date.now()): void {
  if (tx.state === 'pending') {
    // A poll that was in flight when we confirmed/reverted must not resurrect it.
    if (txOutcome.value?.id === tx.id) return;
    const cur = pendingTx.value;
    pendingTx.value = { tx, localDeadline: cur?.tx.id === tx.id ? cur.localDeadline : anchorDeadline(tx, now) };
    txOutcome.value = null;
  } else {
    if (pendingTx.value?.tx.id === tx.id || !pendingTx.value) pendingTx.value = null;
    txOutcome.value = tx;
  }
}

/** Re-reads the transaction list; resolves a vanished pending tx to its final state. */
export async function refreshTx(): Promise<void> {
  const prev = pendingTx.value;
  try {
    const list = await net().transactions();
    const p = list.find((t) => t.state === 'pending');
    if (p) {
      trackTx(p);
      return;
    }
    if (prev) {
      try {
        trackTx(await net().transaction(prev.tx.id));
      } catch {
        pendingTx.value = null;
      }
      void refreshInterfaces();
    }
  } catch {
    // The change may have cut us off: keep the countdown, flag it.
    if (pendingTx.value) pendingTx.value = { ...pendingTx.value, unreachable: true };
  }
}

export async function confirmPending(): Promise<void> {
  const p = pendingTx.value;
  if (!p) return;
  try {
    const tx = await net().confirmTx(p.tx.id);
    trackTx(tx.state ? tx : { ...p.tx, state: 'confirmed' });
    toast(`Kept: ${p.tx.description || p.tx.link}`, 'success');
  } catch (e) {
    toastError(e, 'Confirm');
    await refreshTx();
  }
  void refreshInterfaces();
}

export async function revertPending(): Promise<void> {
  const p = pendingTx.value;
  if (!p) return;
  try {
    const tx = await net().revertTx(p.tx.id);
    trackTx(tx.state ? tx : { ...p.tx, state: 'reverted' });
    toast(`Reverted: ${p.tx.description || p.tx.link}`, tx.revert_error ? 'error' : 'info');
  } catch (e) {
    toastError(e, 'Revert');
    await refreshTx();
  }
  void refreshInterfaces();
}

/**
 * Runs an interface change and handles the transaction it may open. Returns the
 * result, or undefined on failure (already toasted).
 */
export async function applyChange(label: string, fn: () => Promise<ChangeResult>): Promise<ChangeResult | undefined> {
  try {
    const r = await fn();
    if (r?.interface) upsertInterface(r.interface);
    if (r?.pending && r.transaction) {
      trackTx(r.transaction);
      toast(`${label}: applied — confirm before the deadline or it reverts automatically`, 'warning', 8000);
    } else {
      toast(`${label}: applied`, 'success');
    }
    void refreshInterfaces();
    return r;
  } catch (e) {
    if (e instanceof ApiError && e.code === 'conflict' && typeof e.details?.['transaction_id'] === 'string') {
      toast(`${label}: another management change is pending — confirm or revert it first`, 'error');
      await refreshTx();
      return undefined;
    }
    toastError(e, label);
    return undefined;
  }
}

/**
 * IPv4 prefixes in `addrs` that overlap a management interface's subnet (other
 * than `self`). The agent treats such a change as a management change too.
 */
export function mgmtOverlaps(addrs: string[], list: NetInterface[], self: string): string[] {
  const out: string[] = [];
  for (const a of addrs) {
    const [ip, l] = a.split('/');
    if (!ip || !isIPv4(ip)) continue;
    for (const i of list) {
      if (!i.management || i.name === self) continue;
      for (const m of i.addrs ?? []) {
        const [mip, ml] = m.split('/');
        if (!mip || !isIPv4(mip)) continue;
        const len = Math.min(Number(l ?? 32), Number(ml ?? 32));
        if (inSubnet(ip, `${mip}/${len}`)) out.push(`${a} overlaps ${i.name} ${m}`);
      }
    }
  }
  return out;
}
