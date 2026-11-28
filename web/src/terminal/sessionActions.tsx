// User-facing session operations (TX mode, config lock, BREAK, lines, logging,
// bookmarks, export). All confirmations use in-app dialogs.

import type { Session, TXMode } from '../api/types';
import { upsertSession, adaptersById } from '../state/data';
import { api } from '../state/services';
import { settings } from '../state/settings';
import { attempt, toast } from '../state/toasts';
import { confirmDialog, promptDialog } from '../ui/dialogs';
import { fileSafe } from '../util/format';
import { downloadText, downloadUrl } from './clipboard';
import type { TermController } from './controller';

export type LockState = 'none' | 'mine' | 'other';

export function lockState(s: Session | null | undefined, clientId = api().clientId, now = Date.now()): LockState {
  const l = s?.config_lock;
  if (!l) return 'none';
  if (l.expires_at && Date.parse(l.expires_at) < now) return 'none';
  return l.holder === clientId ? 'mine' : 'other';
}

export function txOwnerLabel(s: Session | null | undefined, clientId = api().clientId): string {
  if (!s || s.tx_mode !== 'exclusive') return '';
  if (!s.tx_owner) return 'unowned';
  if (s.tx_owner === clientId) return 'you';
  const a = s.clients?.find((c) => c.client_id === s.tx_owner);
  return a ? `${a.source} ${a.client_id.replace(/^web-/, '').slice(0, 8)}` : s.tx_owner.replace(/^web-/, '').slice(0, 8);
}

async function refresh(c: TermController | undefined, id: string): Promise<void> {
  try {
    const s = await api().getSession(id);
    upsertSession(s);
    c?.updateSession(s);
  } catch {
    /* stream events will catch up */
  }
}

export async function setTxMode(s: Session, mode: TXMode, c?: TermController): Promise<void> {
  if (mode === s.tx_mode && (mode !== 'exclusive' || s.tx_owner === api().clientId)) return;
  if (mode === 'exclusive' && s.tx_owner && s.tx_owner !== api().clientId) {
    const ok = await confirmDialog({
      title: 'Take exclusive TX?',
      body: `Another client (${txOwnerLabel(s)}) currently owns exclusive TX on ${s.title}. Taking over makes them read-only.`,
      confirmLabel: 'Take exclusive TX',
      danger: true,
    });
    if (!ok) return;
  }
  if (mode === 'readonly') {
    const ok = await confirmDialog({
      title: 'Make session read-only?',
      body: 'No interactive client (including you) will be able to type into this session until the mode is changed back.',
      confirmLabel: 'Read-only',
    });
    if (!ok) return;
  }
  await attempt(() => api().setTxMode(s.id, mode, mode === 'exclusive' ? api().clientId : undefined), 'TX mode');
  await refresh(c, s.id);
}

export async function acquireLock(s: Session, c?: TermController): Promise<boolean> {
  const lease = await attempt(() => api().acquireLock(s.id), 'Config lock');
  if (lease) {
    toast(`Config lock acquired on ${s.title}`, 'success');
    await refresh(c, s.id);
    return true;
  }
  await refresh(c, s.id);
  return false;
}

export async function releaseLock(s: Session, c?: TermController): Promise<void> {
  await attempt(() => api().releaseLock(s.id), 'Release lock');
  await refresh(c, s.id);
}

export async function forceReleaseLock(s: Session, c?: TermController): Promise<void> {
  const ok = await confirmDialog({
    title: 'Force-release config lock?',
    body: `The lock on ${s.title} is held by ${s.config_lock?.source ?? ''} ${s.config_lock?.holder ?? 'another client'}. Forcing release is audited and may interrupt their change.`,
    confirmLabel: 'Force release',
    danger: true,
  });
  if (!ok) return;
  await attempt(() => api().forceReleaseLock(s.id), 'Force release');
  await refresh(c, s.id);
}

export async function forceTakeoverLock(s: Session, c?: TermController): Promise<void> {
  const ok = await confirmDialog({
    title: 'Force-takeover config lock?',
    body: `You will become the lock holder on ${s.title}, replacing ${s.config_lock?.holder ?? 'the current holder'}. This is audited.`,
    confirmLabel: 'Take over lock',
    danger: true,
  });
  if (!ok) return;
  const r = await attempt(() => api().forceTakeoverLock(s.id), 'Force takeover');
  if (r) toast('Config lock taken over', 'warning');
  await refresh(c, s.id);
}

export async function sendBreak(s: Session, c?: TermController, skipConfirm = false): Promise<void> {
  const dur = settings.value.breakDuration;
  if (!skipConfirm) {
    const ok = await confirmDialog({
      title: `Send BREAK to ${s.title}?`,
      body: (
        <>
          <p>
            A serial BREAK ({dur}) can drop some devices into <b>ROM monitor / boot loader</b> (e.g. Cisco ROMMON, Juniper, some
            switches), halting the running system.
          </p>
          <p>Only continue if that is what you intend.</p>
        </>
      ),
      confirmLabel: 'Send BREAK',
      danger: true,
    });
    if (!ok) return;
  }
  const r = await attempt(() => api().sendBreak(s.id, dur).then(() => true), 'BREAK');
  if (r !== undefined) c?.flash({ kind: 'warning', text: `BREAK (${dur}) sent` });
}

export async function setLines(s: Session, lines: { dtr: boolean; rts: boolean }, c?: TermController): Promise<void> {
  const r = await attempt(() => api().setLines(s.id, lines).then(() => true), 'DTR/RTS');
  if (r !== undefined && c) c.lines.value = lines;
}

export async function setLogging(s: Session, enabled: boolean, c?: TermController): Promise<void> {
  const r = await attempt(() => api().setLogging(s.id, enabled).then(() => true), 'Logging');
  if (r !== undefined) toast(`Logging ${enabled ? 'started' : 'stopped'} on ${s.title}`, 'success');
  await refresh(c, s.id);
}

export async function addBookmark(s: Session, c?: TermController, comment?: string): Promise<void> {
  const text =
    comment ??
    (await promptDialog({
      title: `Bookmark ${s.title}`,
      label: 'Comment (optional)',
      placeholder: 'e.g. HA failover observed here',
      confirmLabel: 'Add bookmark',
    }));
  if (text === null) return;
  const b = await attempt(() => api().addBookmark(s.id, text), 'Bookmark');
  if (b) {
    toast(`Bookmark added${text ? `: ${text}` : ''}`, 'success');
    c?.flash({ kind: 'info', text: `★ Bookmark${text ? `: ${text}` : ''}` });
  }
}

export async function closeSession(s: Session): Promise<boolean> {
  const bg = s.kind === 'serial' && adaptersById.value.get(s.target)?.background_logging;
  const ok = await confirmDialog({
    title: `Close session ${s.title}?`,
    body: `This ends the broker session for all attached clients${bg ? '. Background logging on this adapter continues.' : '.'}`,
    confirmLabel: 'Close session',
    danger: true,
  });
  if (!ok) return false;
  return (await attempt(() => api().closeSession(s.id).then(() => true), 'Close session')) ?? false;
}

export function exportBuffer(s: Session, c: TermController, kind: 'ansi' | 'text'): void {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  downloadText(`${fileSafe(s.title)}-${stamp}.${kind === 'ansi' ? 'ansi.txt' : 'txt'}`, c.bufferContents(kind));
}

export function downloadLog(s: Session, q: { from?: string; to?: string; format?: 'text' | 'raw' | 'csl' } = {}): void {
  const ext = q.format === 'csl' ? 'csl' : q.format === 'raw' ? 'bin' : 'log';
  downloadUrl(`${fileSafe(s.title)}.${ext}`, api().logUrl(s.id, q));
}
