// Live approval queue shared by the Approvals tab and the top-bar badge.
// SSE (GET /approvals/stream) when available, with a polling fallback/safety net.

import { computed, signal } from '@preact/signals';
import { errorText } from '../../api/client';
import { APPROVALS_STREAM, listApprovals, type Approval } from './api';
import { apiUrl } from './lib/http';

export const approvals = signal<Approval[]>([]);
export const approvalsError = signal<string | null>(null);
export const approvalsLive = signal<'sse' | 'poll' | 'off'>('off');
/** Bumped every second-ish by consumers that render countdowns; kept here so expiry filtering is testable. */
export const nowTick = signal(Date.now());

export const POLL_MS = 5000;
export const SSE_SAFETY_POLL_MS = 30000;

export function isPending(a: Approval, now = Date.now()): boolean {
  return a.state === 'pending' && !(Date.parse(a.expires_at) <= now);
}

export const pendingCount = computed(() => approvals.value.filter((a) => isPending(a, nowTick.value)).length);

/** Pending first (soonest expiry first), then the rest newest first. */
export function sortApprovals(list: Approval[], now = Date.now()): Approval[] {
  return [...list].sort((a, b) => {
    const pa = isPending(a, now);
    const pb = isPending(b, now);
    if (pa !== pb) return pa ? -1 : 1;
    if (pa) return Date.parse(a.expires_at) - Date.parse(b.expires_at);
    return a.created_at < b.created_at ? 1 : a.created_at > b.created_at ? -1 : 0;
  });
}

export function upsertApproval(a: Approval): void {
  const cur = approvals.value;
  const i = cur.findIndex((x) => x.id === a.id);
  approvals.value = i < 0 ? [a, ...cur].slice(0, 500) : cur.map((x) => (x.id === a.id ? { ...x, ...a } : x));
}

export async function refreshApprovals(): Promise<void> {
  try {
    const list = await listApprovals();
    approvals.value = list;
    approvalsError.value = null;
  } catch (e) {
    approvalsError.value = errorText(e);
  }
}

export interface EventSourceLike {
  onmessage: ((e: MessageEvent) => void) | null;
  onerror: ((e: Event) => void) | null;
  addEventListener(type: string, fn: (e: MessageEvent) => void): void;
  close(): void;
}
export type EventSourceCtor = new (url: string) => EventSourceLike;

let esCtor: EventSourceCtor | null | undefined;
/** Tests inject a fake EventSource (null = force polling). */
export function setEventSource(c: EventSourceCtor | null | undefined): void {
  esCtor = c;
}
function eventSourceCtor(): EventSourceCtor | null {
  if (esCtor !== undefined) return esCtor;
  const g = (globalThis as { EventSource?: EventSourceCtor }).EventSource;
  return g ?? null;
}

let refs = 0;
let generation = 0;
let es: EventSourceLike | null = null;
let poll: ReturnType<typeof setInterval> | null = null;
let tick: ReturnType<typeof setInterval> | null = null;

function handleFrame(e: MessageEvent): void {
  try {
    const d = JSON.parse(String(e.data)) as Approval | { approval?: Approval };
    const a = (d as { approval?: Approval }).approval ?? (d as Approval);
    if (a && typeof a.id === 'string') upsertApproval(a);
  } catch {
    /* ignore malformed frame */
  }
}

function startPolling(ms: number): void {
  if (poll) clearInterval(poll);
  poll = setInterval(() => void refreshApprovals(), ms);
}

function openStream(): void {
  const C = eventSourceCtor();
  if (!C) {
    approvalsLive.value = 'poll';
    startPolling(POLL_MS);
    return;
  }
  try {
    es = new C(apiUrl(APPROVALS_STREAM));
  } catch {
    es = null;
    approvalsLive.value = 'poll';
    startPolling(POLL_MS);
    return;
  }
  approvalsLive.value = 'sse';
  es.onmessage = handleFrame;
  es.addEventListener('approval', handleFrame);
  es.onerror = () => {
    // Endpoint missing or connection lost: fall back to polling.
    es?.close();
    es = null;
    approvalsLive.value = 'poll';
    startPolling(POLL_MS);
  };
  startPolling(SSE_SAFETY_POLL_MS);
}

/** Ref-counted live subscription; returns the unsubscribe function. */
export function subscribeApprovals(): () => void {
  refs++;
  if (refs === 1) {
    void refreshApprovals();
    openStream();
    tick = setInterval(() => (nowTick.value = Date.now()), 1000);
  }
  let done = false;
  const gen = generation;
  return () => {
    if (done || gen !== generation) return;
    done = true;
    refs--;
    if (refs === 0) stopAll();
  };
}

function stopAll(): void {
  es?.close();
  es = null;
  if (poll) clearInterval(poll);
  if (tick) clearInterval(tick);
  poll = tick = null;
  approvalsLive.value = 'off';
}

/** Test helper. */
export function resetApprovalsStore(): void {
  refs = 0;
  generation++;
  stopAll();
  approvals.value = [];
  approvalsError.value = null;
  nowTick.value = Date.now();
  esCtor = undefined;
}
