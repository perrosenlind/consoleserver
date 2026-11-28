// WebSocket terminal stream client (docs/02-interfaces.md §5, JSON protocol).
//
// Resume semantics: the broker delivers frames *after* from_seq, so a
// reconnect passes from_seq=lastSeq and anything with seq <= lastSeq is
// dropped as a duplicate. A gap is reported when the server says so (ev type
// "gap") or when the first frame after a resume skips ahead (seq > lastSeq+1).
// lastSeq only ever holds a seq received by this instance (one pane, one page
// load): the very first connect sends no from_seq, so the server replays the
// retained ring.
//
// Server gap events carry their lost seq range in ev.data.from_seq/to_seq
// (seq = to_seq) when it is known; a gap with neither a positive count nor a
// valid range (e.g. "agent restarted", count unknown) is passed on as an
// event but never reported as a gap.
//
// The class is DOM-free: WebSocket constructor and timers are injectable so the
// reconnect logic is unit-tested with fakes.

import type { ErrorBody, Session, SessionEvent, Source, WsClientMessage, WsServerMessage } from '../api/types';
import { b64ToBytes, bytesToB64 } from '../util/base64';

export type StreamStatus = 'idle' | 'connecting' | 'open' | 'reconnecting' | 'closed';

export interface DataFrame {
  dir: 'rx' | 'tx';
  seq: number;
  /** unix ns (ms-accurate only) */
  ts: number;
  src?: Source;
  cid?: string;
  data: Uint8Array;
}

export interface GapInfo {
  /** frames lost (server ev gap count, or seq delta); always > 0 except for 'reset' */
  lost: number;
  /** lost seq range (inclusive, fromSeq <= toSeq) when known */
  fromSeq?: number;
  toSeq?: number;
  reason: 'server' | 'resume' | 'reset';
}

/**
 * Normalises a server gap event. Returns null for a gap that reports no
 * loss (count 0/missing and no valid range) — those must not be shown.
 */
export function serverGap(ev: SessionEvent): GapInfo | null {
  const count = typeof ev.count === 'number' && Number.isFinite(ev.count) && ev.count > 0 ? Math.floor(ev.count) : 0;
  const from = ev.data?.['from_seq'];
  const to = ev.data?.['to_seq'];
  const ranged = typeof from === 'number' && typeof to === 'number' && from >= 1 && from <= to;
  if (ranged) return { lost: count || to - from + 1, fromSeq: from, toSeq: to, reason: 'server' };
  if (count > 0) return { lost: count, reason: 'server' };
  return null;
}

export interface StreamHandlers {
  onHello?(session: Session, headSeq: number, resumed: boolean): void;
  onData?(f: DataFrame): void;
  onEvent?(ev: SessionEvent, seq: number, ts: number): void;
  onGap?(g: GapInfo): void;
  /** Server refused a client message (`{t:'error'}`), e.g. risk_blocked / approval_required. */
  onError?(err: ErrorBody): void;
  onStatus?(s: StreamStatus, detail?: { attempt: number; retryInMs?: number }): void;
}

export interface WebSocketLike {
  readyState: number;
  onopen: ((ev: unknown) => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onclose: ((ev: { code: number; reason: string }) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  send(data: string): void;
  close(code?: number, reason?: string): void;
}

export type WebSocketCtor = new (url: string) => WebSocketLike;

export interface Timers {
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(h: unknown): void;
  setInterval(fn: () => void, ms: number): unknown;
  clearInterval(h: unknown): void;
  now(): number;
}

export const realTimers: Timers = {
  setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
  clearTimeout: (h) => globalThis.clearTimeout(h as ReturnType<typeof setTimeout>),
  setInterval: (fn, ms) => globalThis.setInterval(fn, ms),
  clearInterval: (h) => globalThis.clearInterval(h as ReturnType<typeof setInterval>),
  now: () => Date.now(),
};

export interface StreamOptions {
  /** Builds the ws URL; fromSeq undefined on the very first connect (server picks: live tail/ring replay). */
  url(fromSeq: number | undefined): string;
  WebSocket?: WebSocketCtor;
  timers?: Timers;
  pingIntervalMs?: number;
  /** No message (pong or data) for this long => socket considered dead. */
  deadAfterMs?: number;
  backoffMinMs?: number;
  backoffMaxMs?: number;
  handlers?: StreamHandlers;
}

const WS_OPEN = 1;
const WS_CONNECTING = 0;

export class TerminalStream {
  private ws: WebSocketLike | null = null;
  private lastSeq: number | undefined;
  private resumePending = false;
  private attempt = 0;
  private stopped = true;
  private pingTimer: unknown = null;
  private retryTimer: unknown = null;
  private lastRx = 0;
  private size: { cols: number; rows: number } | null = null;
  private helloSeen = false;
  private sessionClosed = false;
  status: StreamStatus = 'idle';
  readonly opts: Required<Omit<StreamOptions, 'handlers' | 'WebSocket'>> & { WebSocket: WebSocketCtor };
  handlers: StreamHandlers;

  constructor(opts: StreamOptions) {
    const WS = opts.WebSocket ?? (globalThis.WebSocket as unknown as WebSocketCtor | undefined);
    if (!WS) throw new Error('no WebSocket implementation');
    this.opts = {
      url: opts.url,
      WebSocket: WS,
      timers: opts.timers ?? realTimers,
      pingIntervalMs: opts.pingIntervalMs ?? 10_000,
      deadAfterMs: opts.deadAfterMs ?? 25_000,
      backoffMinMs: opts.backoffMinMs ?? 500,
      backoffMaxMs: opts.backoffMaxMs ?? 10_000,
    };
    this.handlers = opts.handlers ?? {};
  }

  get seq(): number | undefined {
    return this.lastSeq;
  }

  get connected(): boolean {
    return this.ws?.readyState === WS_OPEN && this.helloSeen;
  }

  start(): void {
    if (!this.stopped) return;
    this.stopped = false;
    this.sessionClosed = false;
    this.connect();
  }

  /** Intentional close: no reconnect. */
  stop(): void {
    this.stopped = true;
    this.clearTimers();
    const ws = this.ws;
    this.ws = null;
    if (ws) {
      ws.onopen = ws.onmessage = ws.onclose = ws.onerror = null;
      try {
        ws.close(1000, 'client closed');
      } catch {
        /* ignore */
      }
    }
    this.setStatus('closed');
  }

  /** Force a reconnect now (e.g. user clicked "Reconnect"). */
  reconnectNow(): void {
    if (this.stopped) {
      this.start();
      return;
    }
    this.attempt = 0;
    this.dropSocket();
    this.connect();
  }

  /**
   * Send TX bytes. Returns false if not connected (input is dropped, never queued).
   * `bid` tags the input as part of one broadcast (same id on every session).
   */
  send(data: Uint8Array | string, bid?: string): boolean {
    if (!this.connected) return false;
    const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
    if (bytes.length === 0) return true;
    return this.sendMsg(bid ? { t: 'in', d: bytesToB64(bytes), bid } : { t: 'in', d: bytesToB64(bytes) });
  }

  resize(cols: number, rows: number): void {
    if (cols <= 0 || rows <= 0) return;
    if (this.size && this.size.cols === cols && this.size.rows === rows) return;
    this.size = { cols, rows };
    if (this.connected) this.sendMsg({ t: 'resize', cols, rows });
  }

  private sendMsg(m: WsClientMessage): boolean {
    const ws = this.ws;
    if (!ws || ws.readyState !== WS_OPEN) return false;
    try {
      ws.send(JSON.stringify(m));
      return true;
    } catch {
      return false;
    }
  }

  private connect(): void {
    if (this.stopped) return;
    this.clearTimers();
    this.helloSeen = false;
    this.resumePending = this.lastSeq !== undefined;
    this.setStatus(this.attempt === 0 && this.lastSeq === undefined ? 'connecting' : 'reconnecting', {
      attempt: this.attempt,
    });
    let ws: WebSocketLike;
    try {
      ws = new this.opts.WebSocket(this.opts.url(this.lastSeq));
    } catch {
      this.scheduleRetry();
      return;
    }
    this.ws = ws;
    ws.onopen = () => {
      this.lastRx = this.opts.timers.now();
      this.startPing();
    };
    ws.onmessage = (ev) => this.onMessage(ev.data);
    ws.onerror = () => {
      /* onclose follows */
    };
    ws.onclose = () => {
      if (this.ws !== ws) return;
      this.ws = null;
      this.clearTimers();
      if (this.stopped) return;
      if (this.sessionClosed) {
        this.stopped = true;
        this.setStatus('closed');
        return;
      }
      this.scheduleRetry();
    };
  }

  private dropSocket(): void {
    const ws = this.ws;
    this.ws = null;
    this.clearTimers();
    if (ws) {
      ws.onopen = ws.onmessage = ws.onclose = ws.onerror = null;
      try {
        if (ws.readyState === WS_OPEN || ws.readyState === WS_CONNECTING) ws.close(4000, 'reconnect');
      } catch {
        /* ignore */
      }
    }
  }

  private scheduleRetry(): void {
    if (this.stopped) return;
    const base = Math.min(this.opts.backoffMaxMs, this.opts.backoffMinMs * 2 ** this.attempt);
    // +-20% jitter, deterministic enough for tests (Math.random mocked or ignored by tolerance).
    const delay = Math.round(base * (0.8 + 0.4 * Math.random()));
    this.attempt++;
    this.setStatus('reconnecting', { attempt: this.attempt, retryInMs: delay });
    this.retryTimer = this.opts.timers.setTimeout(() => {
      this.retryTimer = null;
      this.connect();
    }, delay);
  }

  private startPing(): void {
    if (this.pingTimer) this.opts.timers.clearInterval(this.pingTimer);
    this.pingTimer = this.opts.timers.setInterval(() => {
      const idle = this.opts.timers.now() - this.lastRx;
      if (idle >= this.opts.deadAfterMs) {
        // Dead socket (no pong / no data): tear down and reconnect.
        this.dropSocket();
        this.scheduleRetry();
        return;
      }
      this.sendMsg({ t: 'ping' });
    }, this.opts.pingIntervalMs);
  }

  private clearTimers(): void {
    if (this.pingTimer) this.opts.timers.clearInterval(this.pingTimer);
    if (this.retryTimer) this.opts.timers.clearTimeout(this.retryTimer);
    this.pingTimer = null;
    this.retryTimer = null;
  }

  private setStatus(s: StreamStatus, detail?: { attempt: number; retryInMs?: number }): void {
    this.status = s;
    this.handlers.onStatus?.(s, detail);
  }

  private onMessage(raw: unknown): void {
    this.lastRx = this.opts.timers.now();
    if (typeof raw !== 'string') return; // web protocol is JSON text only
    let m: WsServerMessage;
    try {
      m = JSON.parse(raw) as WsServerMessage;
    } catch {
      return;
    }
    switch (m.t) {
      case 'pong':
        return;
      case 'hello': {
        const resumed = this.lastSeq !== undefined;
        if (resumed && typeof m.head_seq === 'number' && m.head_seq < this.lastSeq!) {
          // Server-side sequence restarted (session recreated / ring lost).
          this.handlers.onGap?.({ lost: 0, reason: 'reset' });
          this.lastSeq = m.head_seq;
          this.resumePending = false;
        }
        this.helloSeen = true;
        this.attempt = 0;
        this.setStatus('open');
        if (this.size) this.sendMsg({ t: 'resize', cols: this.size.cols, rows: this.size.rows });
        this.handlers.onHello?.(m.session, m.head_seq, resumed);
        if (m.session?.state === 'closed') this.sessionClosed = true;
        return;
      }
      case 'rx':
      case 'tx':
      case 'ev':
        this.onFrame(m);
        return;
      case 'error': {
        // Not a stream frame: no seq, never touches resume state.
        const e = m.error as unknown;
        if (!e || typeof e !== 'object') return;
        const b = e as Partial<ErrorBody>;
        if (typeof b.code !== 'string' || !b.code) return;
        const details = b.details && typeof b.details === 'object' && !Array.isArray(b.details) ? b.details : undefined;
        this.handlers.onError?.({ code: b.code as ErrorBody['code'], message: typeof b.message === 'string' ? b.message : '', ...(details ? { details } : {}) });
        return;
      }
      default:
        return;
    }
  }

  private onFrame(m: Extract<WsServerMessage, { t: 'rx' | 'tx' | 'ev' }>): void {
    const seq = m.seq;
    if (typeof seq !== 'number') return;
    if (this.lastSeq !== undefined) {
      if (seq <= this.lastSeq) return; // duplicate after resume
      const serverGap = m.t === 'ev' && m.ev?.type === 'gap'; // server reports it itself; don't double-count
      if (this.resumePending && !serverGap && seq > this.lastSeq + 1) {
        this.handlers.onGap?.({ lost: seq - this.lastSeq - 1, fromSeq: this.lastSeq + 1, toSeq: seq - 1, reason: 'resume' });
      }
    }
    this.resumePending = false;
    this.lastSeq = seq;
    if (m.t === 'ev') {
      const ev = m.ev;
      if (!ev) return;
      if (ev.type === 'gap') {
        const g = serverGap(ev);
        if (g) this.handlers.onGap?.(g);
      }
      if (ev.type === 'closed') this.sessionClosed = true;
      this.handlers.onEvent?.(ev, seq, m.ts);
      return;
    }
    const data = m.d ? b64ToBytes(m.d) : new Uint8Array(0);
    this.handlers.onData?.({ dir: m.t, seq, ts: m.ts, src: m.src, cid: m.cid, data });
  }
}
