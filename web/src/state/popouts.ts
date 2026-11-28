// Pop-out terminals (§12): a session opened in its own browser window at
// /popout/session/:id. The parent tracks open windows, shows a placeholder in
// the pane, and remembers which were open so they can be restored after a
// reload (browsers only allow window.open from a user gesture, so restore is a
// button, not automatic).

import { signal } from '@preact/signals';
import { safeLocalStorage, type KV } from '../api/clientId';

export const POPOUT_PREFIX = '/popout/session/';
const KEY = 'csd.popouts';
export const CHANNEL = 'csd-popouts';
export const MAX_POPOUTS = 32;

export interface WindowLike {
  closed: boolean;
  focus(): void;
  close(): void;
}

export interface PopoutEnv {
  open(url: string, name: string, features: string): WindowLike | null;
  kv: KV | null;
  setInterval(fn: () => void, ms: number): unknown;
  clearInterval(h: unknown): void;
}

/** Session ids currently popped out from this window. */
export const popouts = signal<ReadonlySet<string>>(new Set());
/** Session ids that were popped out before the last reload (restorable). */
export const restorablePopouts = signal<string[]>([]);

const windows = new Map<string, WindowLike>();
let pollHandle: unknown = null;

function defaultEnv(): PopoutEnv {
  return {
    open: (u, n, f) => window.open(u, n, f),
    kv: safeLocalStorage(),
    setInterval: (fn, ms) => setInterval(fn, ms),
    clearInterval: (h) => clearInterval(h as ReturnType<typeof setInterval>),
  };
}

let env: PopoutEnv | null = null;
export function setPopoutEnv(e: PopoutEnv | null): void {
  env = e;
}
function E(): PopoutEnv {
  env ??= defaultEnv();
  return env;
}

export function popoutUrl(sessionId: string): string {
  return POPOUT_PREFIX + encodeURIComponent(sessionId);
}

/** Parse "/popout/session/<id>" -> id, else null. */
export function parsePopoutPath(pathname: string): string | null {
  if (!pathname.startsWith(POPOUT_PREFIX)) return null;
  const rest = pathname.slice(POPOUT_PREFIX.length).replace(/\/+$/, '');
  if (!rest || rest.includes('/')) return null;
  try {
    return decodeURIComponent(rest);
  } catch {
    return null;
  }
}

function persist(): void {
  try {
    E().kv?.setItem(KEY, JSON.stringify([...popouts.value]));
  } catch {
    /* ignore */
  }
}

export function loadRestorable(): string[] {
  try {
    const raw = E().kv?.getItem(KEY);
    const v = raw ? (JSON.parse(raw) as unknown) : [];
    restorablePopouts.value = Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string').slice(0, MAX_POPOUTS) : [];
  } catch {
    restorablePopouts.value = [];
  }
  return restorablePopouts.value;
}

function setOpen(ids: Iterable<string>): void {
  popouts.value = new Set(ids);
  persist();
}

function ensurePolling(): void {
  if (pollHandle || windows.size === 0) return;
  pollHandle = E().setInterval(checkClosed, 1000);
}

export function checkClosed(): void {
  let changed = false;
  for (const [id, w] of windows) {
    if (w.closed) {
      windows.delete(id);
      changed = true;
    }
  }
  if (changed) setOpen(windows.keys());
  if (windows.size === 0 && pollHandle) {
    E().clearInterval(pollHandle);
    pollHandle = null;
  }
}

/** Open (or focus) a pop-out window. Returns false when blocked by the browser. */
export function openPopout(sessionId: string, size: { width: number; height: number } = { width: 960, height: 600 }): boolean {
  const existing = windows.get(sessionId);
  if (existing && !existing.closed) {
    existing.focus();
    return true;
  }
  if (windows.size >= MAX_POPOUTS) return false;
  const w = E().open(popoutUrl(sessionId), `csd-popout-${sessionId}`, `popup,width=${size.width},height=${size.height}`);
  if (!w) return false;
  windows.set(sessionId, w);
  setOpen(windows.keys());
  restorablePopouts.value = restorablePopouts.value.filter((x) => x !== sessionId);
  ensurePolling();
  return true;
}

/** Close a pop-out and bring the terminal back into the pane. */
export function closePopout(sessionId: string): void {
  const w = windows.get(sessionId);
  windows.delete(sessionId);
  try {
    w?.close();
  } catch {
    /* ignore */
  }
  setOpen(windows.keys());
}

export function focusPopout(sessionId: string): void {
  windows.get(sessionId)?.focus();
}

/** Called when a pop-out reports (via BroadcastChannel) that it is closing. */
export function popoutClosed(sessionId: string): void {
  if (!windows.has(sessionId)) return;
  windows.delete(sessionId);
  setOpen(windows.keys());
}

export function restorePopouts(alive: (id: string) => boolean): number {
  let n = 0;
  for (const id of restorablePopouts.value) if (alive(id) && openPopout(id)) n++;
  restorablePopouts.value = [];
  return n;
}

export function dismissRestorable(): void {
  restorablePopouts.value = [];
  persist();
}

/** Test helper. */
export function resetPopouts(): void {
  windows.clear();
  if (pollHandle) E().clearInterval(pollHandle);
  pollHandle = null;
  popouts.value = new Set();
  restorablePopouts.value = [];
}

export interface ChannelLike {
  postMessage(m: unknown): void;
  close(): void;
  onmessage: ((ev: { data: unknown }) => void) | null;
}

/** Parent side: listen for pop-out lifecycle messages. */
export function listenPopoutChannel(ch: ChannelLike | null = makeChannel()): () => void {
  if (!ch) return () => {};
  ch.onmessage = (ev) => {
    const d = ev.data as { t?: string; sessionId?: string } | null;
    if (d?.t === 'popout-closed' && typeof d.sessionId === 'string') popoutClosed(d.sessionId);
  };
  return () => ch.close();
}

export function makeChannel(): ChannelLike | null {
  return typeof BroadcastChannel === 'function' ? (new BroadcastChannel(CHANNEL) as unknown as ChannelLike) : null;
}
