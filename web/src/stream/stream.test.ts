import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Session } from '../api/types';
import { b64ToBytes, textToB64 } from '../util/base64';
import { realTimers, TerminalStream, type DataFrame, type GapInfo, type StreamStatus, type Timers, type WebSocketLike } from './stream';

class FakeWS implements WebSocketLike {
  static all: FakeWS[] = [];
  static throwNext = false;
  readyState = 0;
  onopen: ((ev: unknown) => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: ((ev: { code: number; reason: string }) => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  sent: unknown[] = [];
  closed: { code?: number; reason?: string } | null = null;
  constructor(public url: string) {
    if (FakeWS.throwNext) {
      FakeWS.throwNext = false;
      throw new Error('bad url');
    }
    FakeWS.all.push(this);
  }
  send(d: string) {
    this.sent.push(JSON.parse(d));
  }
  close(code?: number, reason?: string) {
    this.closed = { code, reason };
    this.readyState = 3;
  }
  // test helpers
  open() {
    this.readyState = 1;
    this.onopen?.({});
  }
  msg(m: unknown) {
    this.onmessage?.({ data: typeof m === 'string' ? m : JSON.stringify(m) });
  }
  hello(head = 0, state: Session['state'] = 'active') {
    this.msg({ t: 'hello', session: { id: 's1', state } as Session, head_seq: head });
  }
  rx(seq: number, text = 'x', t: 'rx' | 'tx' = 'rx') {
    this.msg({ t, seq, ts: seq * 1e6, d: textToB64(text), src: 'WEB', cid: 'c' });
  }
  drop() {
    this.readyState = 3;
    this.onclose?.({ code: 1006, reason: '' });
  }
}

function fakeTimers(): Timers & { advance(ms: number): void; t: number } {
  const tm = {
    t: 0,
    advance(ms: number) {
      vi.advanceTimersByTime(ms);
      tm.t += ms;
    },
    setTimeout: (fn: () => void, ms: number) => setTimeout(fn, ms),
    clearTimeout: (h: unknown) => clearTimeout(h as ReturnType<typeof setTimeout>),
    setInterval: (fn: () => void, ms: number) => setInterval(fn, ms),
    clearInterval: (h: unknown) => clearInterval(h as ReturnType<typeof setInterval>),
    now: () => Date.now(),
  };
  return tm;
}

function setup() {
  const timers = fakeTimers();
  const urls: Array<number | undefined> = [];
  const data: DataFrame[] = [];
  const gaps: GapInfo[] = [];
  const statuses: StreamStatus[] = [];
  const events: string[] = [];
  const hellos: boolean[] = [];
  const s = new TerminalStream({
    url: (from) => {
      urls.push(from);
      return `ws://x/stream${from === undefined ? '' : `?from_seq=${from}`}`;
    },
    WebSocket: FakeWS,
    timers,
    handlers: {
      onData: (f) => data.push(f),
      onGap: (g) => gaps.push(g),
      onStatus: (st) => statuses.push(st),
      onEvent: (ev) => events.push(ev.type),
      onHello: (_s, _h, resumed) => hellos.push(resumed),
    },
  });
  const last = () => FakeWS.all[FakeWS.all.length - 1]!;
  return { s, timers, urls, data, gaps, statuses, events, hellos, last };
}

beforeEach(() => {
  FakeWS.all = [];
  vi.useFakeTimers();
  vi.spyOn(Math, 'random').mockReturnValue(0.5); // no jitter
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const text = (f: DataFrame) => new TextDecoder().decode(f.data);

describe('TerminalStream', () => {
  it('connects without from_seq first and decodes rx/tx frames', () => {
    const { s, urls, data, last, statuses, hellos } = setup();
    s.start();
    s.start(); // idempotent
    expect(FakeWS.all).toHaveLength(1);
    expect(urls).toEqual([undefined]);
    expect(statuses).toEqual(['connecting']);
    const ws = last();
    ws.open();
    expect(s.connected).toBe(false); // hello not yet seen
    ws.hello(10);
    expect(s.connected).toBe(true);
    expect(hellos).toEqual([false]);
    ws.rx(11, 'héllo');
    ws.rx(12, 'abc', 'tx');
    expect(data.map(text)).toEqual(['héllo', 'abc']);
    expect(data[1]!.dir).toBe('tx');
    expect(data[0]!.src).toBe('WEB');
    expect(s.seq).toBe(12);
    expect(statuses).toContain('open');
  });

  it('ignores junk, binary and pong messages', () => {
    const { s, data, last } = setup();
    s.start();
    last().open();
    last().hello();
    last().msg('not json');
    last().onmessage?.({ data: new ArrayBuffer(4) });
    last().msg({ t: 'pong' });
    last().msg({ t: 'weird' });
    last().msg({ t: 'rx' }); // no seq
    last().msg({ t: 'rx', seq: 1, ts: 0 }); // no data
    expect(data).toHaveLength(1);
    expect(data[0]!.data.length).toBe(0);
  });

  it('reconnects with backoff and resumes from last seq, dropping duplicates', () => {
    const { s, urls, data, last, timers, hellos, gaps } = setup();
    s.start();
    last().open();
    last().hello(0);
    last().rx(1, 'a');
    last().rx(2, 'b');
    last().drop();
    expect(s.status).toBe('reconnecting');
    expect(FakeWS.all).toHaveLength(1);
    timers.advance(499);
    expect(FakeWS.all).toHaveLength(1);
    timers.advance(1);
    expect(FakeWS.all).toHaveLength(2);
    expect(urls).toEqual([undefined, 2]);
    last().open();
    last().hello(3);
    expect(hellos).toEqual([false, true]);
    last().rx(2, 'b-dup');
    last().rx(3, 'c');
    expect(data.map(text)).toEqual(['a', 'b', 'c']);
    expect(gaps).toEqual([]);
  });

  it('backs off exponentially up to the max and resets after hello', () => {
    const { s, last, timers } = setup();
    s.start();
    const delays: number[] = [];
    for (let i = 0; i < 6; i++) {
      const before = FakeWS.all.length;
      last().drop();
      let waited = 0;
      while (FakeWS.all.length === before) {
        timers.advance(100);
        waited += 100;
      }
      delays.push(waited);
    }
    expect(delays).toEqual([500, 1000, 2000, 4000, 8000, 10000]);
    last().open();
    last().hello();
    last().drop();
    const before = FakeWS.all.length;
    timers.advance(500);
    expect(FakeWS.all.length).toBe(before + 1);
  });

  it('reports a resume gap when frames were lost', () => {
    const { s, last, timers, gaps, data } = setup();
    s.start();
    last().open();
    last().hello();
    last().rx(5);
    last().drop();
    timers.advance(500);
    last().open();
    last().hello(20);
    last().rx(9);
    expect(gaps).toEqual([{ lost: 3, fromSeq: 6, toSeq: 8, reason: 'resume' }]);
    last().rx(11); // after the first frame, seq jumps are not "resume" gaps
    expect(gaps).toHaveLength(1);
    expect(data).toHaveLength(3);
  });

  it('does not double-count when the first frame after resume is a server gap event', () => {
    const { s, last, timers, gaps } = setup();
    s.start();
    last().open();
    last().hello();
    last().rx(5);
    last().drop();
    timers.advance(500);
    last().open();
    last().hello(30);
    last().msg({ t: 'ev', seq: 19, ts: 1, ev: { type: 'gap', count: 14, data: { from_seq: 6, to_seq: 19 } } });
    expect(gaps).toEqual([{ lost: 14, fromSeq: 6, toSeq: 19, reason: 'server' }]);
    last().rx(20);
    expect(gaps).toHaveLength(1);
  });

  it('reports server gap events and passes all events through', () => {
    const { s, last, gaps, events } = setup();
    s.start();
    last().open();
    last().hello();
    last().msg({ t: 'ev', seq: 9, ts: 1, ev: { type: 'gap', count: 4, data: { from_seq: 6, to_seq: 9 } } });
    last().msg({ t: 'ev', seq: 11, ts: 1, ev: { type: 'lock_changed' } });
    last().msg({ t: 'ev', seq: 12, ts: 1 }); // no ev body
    last().msg({ t: 'ev', seq: 13, ts: 1, ev: { type: 'gap', count: 2 } }); // count, range unknown
    expect(gaps).toEqual([
      { lost: 4, fromSeq: 6, toSeq: 9, reason: 'server' },
      { lost: 2, reason: 'server' },
    ]);
    expect(events).toEqual(['gap', 'lock_changed', 'gap']);
  });

  // Device regression: a replayed "agent restarted" gap (count unknown)
  // was shown as "Gap: some frames lost (seq 6248–6247)".
  it('never reports a gap without loss (count 0/missing, empty or inverted range)', () => {
    const { s, last, gaps, events, data } = setup();
    s.start();
    last().open();
    last().hello(6260);
    last().rx(6247, 'switch login: ');
    last().msg({ t: 'ev', seq: 6248, ts: 1, ev: { type: 'gap', message: 'agent restarted', data: { reason: 'agent_restarted', count: 'unknown' } } });
    last().msg({ t: 'ev', seq: 6249, ts: 1, ev: { type: 'gap', count: 0 } });
    last().msg({ t: 'ev', seq: 6250, ts: 1, ev: { type: 'gap', data: { from_seq: 9, to_seq: 3 } } });
    last().msg({ t: 'ev', seq: 6251, ts: 1, ev: { type: 'gap', data: { from_seq: 0, to_seq: 3 } } });
    last().msg({ t: 'ev', seq: 6252, ts: 1, ev: { type: 'gap', count: -1 } });
    expect(gaps).toEqual([]);
    expect(events).toEqual(['gap', 'gap', 'gap', 'gap', 'gap']); // still visible as events
    expect(data.map(text)).toEqual(['switch login: ']);
    expect(s.seq).toBe(6252);
  });

  it('first attach to an existing session receives the replayed history without a gap', () => {
    const { s, last, urls, gaps, data } = setup();
    s.start();
    expect(urls).toEqual([undefined]); // no from_seq: server replays the ring
    last().open();
    last().hello(6260);
    for (let seq = 6200; seq <= 6247; seq++) last().rx(seq, seq === 6247 ? 'login: ' : '.');
    expect(gaps).toEqual([]);
    expect(data).toHaveLength(48);
    expect(text(data[47]!)).toBe('login: ');
  });

  it('derives a range from data when count is missing', () => {
    const { s, last, gaps } = setup();
    s.start();
    last().open();
    last().hello();
    last().msg({ t: 'ev', seq: 7, ts: 1, ev: { type: 'gap', data: { from_seq: 5, to_seq: 7 } } });
    expect(gaps).toEqual([{ lost: 3, fromSeq: 5, toSeq: 7, reason: 'server' }]);
  });

  it('detects a server-side sequence reset', () => {
    const { s, last, timers, gaps, data } = setup();
    s.start();
    last().open();
    last().hello();
    last().rx(100);
    last().drop();
    timers.advance(500);
    last().open();
    last().hello(3);
    expect(gaps).toEqual([{ lost: 0, reason: 'reset' }]);
    expect(s.seq).toBe(3);
    last().rx(4, 'new');
    expect(data.map(text)).toEqual(['x', 'new']);
  });

  it('pings every 10s and reconnects a dead socket', () => {
    const { s, last, timers } = setup();
    s.start();
    const ws = last();
    ws.open();
    ws.hello();
    timers.advance(10_000);
    expect(ws.sent).toEqual([{ t: 'ping' }]);
    ws.msg({ t: 'pong' });
    timers.advance(10_000);
    expect(ws.sent).toHaveLength(2);
    // no more pongs: dead after 25s of silence
    timers.advance(20_000);
    expect(ws.closed?.code).toBe(4000);
    expect(s.status).toBe('reconnecting');
    timers.advance(500);
    expect(FakeWS.all).toHaveLength(2);
  });

  it('sends input as base64 and only while connected', () => {
    const { s, last } = setup();
    expect(s.send('x')).toBe(false);
    s.start();
    last().open();
    expect(s.send('x')).toBe(false); // before hello
    last().hello();
    expect(s.send('é')).toBe(true);
    expect(s.send(new Uint8Array([3]))).toBe(true);
    expect(s.send('')).toBe(true);
    const ins = last().sent as Array<{ t: string; d: string }>;
    expect(ins.map((m) => m.t)).toEqual(['in', 'in']);
    expect(Array.from(b64ToBytes(ins[0]!.d))).toEqual([0xc3, 0xa9]);
    expect(Array.from(b64ToBytes(ins[1]!.d))).toEqual([3]);
    expect(ins[0]).not.toHaveProperty('bid');
    expect(s.send('z', 'bc1')).toBe(true);
    expect((last().sent as Array<{ bid?: string }>).at(-1)!.bid).toBe('bc1');
  });

  it('send returns false when the socket throws', () => {
    const { s, last } = setup();
    s.start();
    last().open();
    last().hello();
    last().send = () => {
      throw new Error('x');
    };
    expect(s.send('a')).toBe(false);
  });

  it('remembers size and re-sends it after every hello', () => {
    const { s, last, timers } = setup();
    s.resize(80, 24); // before connect: remembered only
    s.resize(0, 10); // ignored
    s.start();
    last().open();
    last().hello();
    expect(last().sent).toEqual([{ t: 'resize', cols: 80, rows: 24 }]);
    s.resize(80, 24); // unchanged: no message
    s.resize(100, 30);
    expect(last().sent).toHaveLength(2);
    last().drop();
    timers.advance(500);
    last().open();
    last().hello();
    expect(last().sent).toEqual([{ t: 'resize', cols: 100, rows: 30 }]);
  });

  it('stop() closes without reconnecting', () => {
    const { s, last, timers, statuses } = setup();
    s.start();
    last().open();
    last().hello();
    const ws = last();
    s.stop();
    expect(ws.closed?.code).toBe(1000);
    expect(statuses[statuses.length - 1]).toBe('closed');
    timers.advance(60_000);
    expect(FakeWS.all).toHaveLength(1);
  });

  it('does not reconnect after the session closed', () => {
    const { s, last, timers } = setup();
    s.start();
    last().open();
    last().hello();
    last().msg({ t: 'ev', seq: 1, ts: 0, ev: { type: 'closed' } });
    last().drop();
    timers.advance(60_000);
    expect(FakeWS.all).toHaveLength(1);
    expect(s.status).toBe('closed');
  });

  it('treats hello with a closed session as terminal', () => {
    const { s, last, timers } = setup();
    s.start();
    last().open();
    last().hello(0, 'closed');
    last().drop();
    timers.advance(60_000);
    expect(s.status).toBe('closed');
  });

  it('reconnectNow resets backoff and replaces the socket', () => {
    const { s, last, urls } = setup();
    s.reconnectNow(); // when stopped: starts
    expect(FakeWS.all).toHaveLength(1);
    last().open();
    last().hello();
    last().rx(7);
    const old = last();
    s.reconnectNow();
    expect(old.closed?.code).toBe(4000);
    expect(FakeWS.all).toHaveLength(2);
    expect(urls).toEqual([undefined, 7]);
    old.drop(); // stale close must be ignored
    expect(FakeWS.all).toHaveLength(2);
  });

  it('retries when the WebSocket constructor throws', () => {
    const { s, timers } = setup();
    FakeWS.throwNext = true;
    s.start();
    expect(FakeWS.all).toHaveLength(0);
    timers.advance(500);
    expect(FakeWS.all).toHaveLength(1);
  });

  it('requires a WebSocket implementation', () => {
    const g = globalThis as { WebSocket?: unknown };
    const saved = g.WebSocket;
    g.WebSocket = undefined;
    expect(() => new TerminalStream({ url: () => '' })).toThrow(/WebSocket/);
    g.WebSocket = saved;
  });

  it('exposes real timers', () => {
    const fn = vi.fn();
    const h = realTimers.setTimeout(fn, 5);
    realTimers.clearTimeout(h);
    const i = realTimers.setInterval(fn, 5);
    realTimers.clearInterval(i);
    vi.advanceTimersByTime(20);
    expect(fn).not.toHaveBeenCalled();
    expect(typeof realTimers.now()).toBe('number');
  });
});

describe('TerminalStream error frames', () => {
  it('passes {t:"error"} to onError without touching seq; ignores malformed ones', () => {
    const errors: unknown[] = [];
    const { s, last, data } = setup();
    s.handlers.onError = (e) => errors.push(e);
    s.start();
    last().open();
    last().hello(5);
    last().rx(6);
    last().msg({ t: 'error', error: { code: 'risk_blocked', message: 'blocked', details: { rule_id: 'r1' } } });
    last().msg({ t: 'error', error: { code: 'tx_denied' } }); // message missing -> ''
    last().msg({ t: 'error', error: { code: 'invalid_argument', message: 'x', details: ['nope'] } }); // array details dropped
    last().msg({ t: 'error' });
    last().msg({ t: 'error', error: 'str' });
    last().msg({ t: 'error', error: { code: 7 } });
    last().msg({ t: 'error', error: { code: '' } });
    expect(errors).toEqual([
      { code: 'risk_blocked', message: 'blocked', details: { rule_id: 'r1' } },
      { code: 'tx_denied', message: '' },
      { code: 'invalid_argument', message: 'x' },
    ]);
    expect(s.seq).toBe(6);
    last().rx(7);
    expect(data).toHaveLength(2);
  });

  it('error frames without an onError handler are ignored', () => {
    const { s, last } = setup();
    s.start();
    last().open();
    last().hello();
    expect(() => last().msg({ t: 'error', error: { code: 'risk_blocked', message: 'm' } })).not.toThrow();
  });
});
