import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { textToB64 } from '../../../util/base64';
import { apiFrameSource, ReplayEngine, type FrameSource, type ReplayFrame } from './engine';

const enc = new TextEncoder();
const dec = new TextDecoder();
const fr = (t: number, s: string, dir: 'rx' | 'tx' = 'rx'): ReplayFrame => ({ t, dir, data: enc.encode(s) });

/** Paged in-memory source; records the from_ms of each request. */
function memSource(frames: ReplayFrame[], pageSize = 100) {
  const calls: number[] = [];
  const source: FrameSource = async (from) => {
    calls.push(from);
    const rest = frames.filter((f) => f.t >= from);
    const page = rest.slice(0, pageSize);
    const done = rest.length <= pageSize;
    const next = done ? undefined : rest[pageSize]!.t;
    return { frames: page, nextMs: next, done };
  };
  return { source, calls };
}

function sink() {
  const s = { out: '', writes: 0, resets: 0, write: (d: Uint8Array) => ((s.out += dec.decode(d)), s.writes++), reset: () => ((s.out = ''), s.resets++) };
  return s;
}

const FRAMES = [fr(0, 'a'), fr(1000, 'b'), fr(3000, 'c')];

function setup(frames = FRAMES, o: Partial<ConstructorParameters<typeof ReplayEngine>[0]> = {}, pageSize = 100) {
  const src = memSource(frames, pageSize);
  const sk = sink();
  const e = new ReplayEngine({ source: src.source, sink: sk, durationMs: frames.at(-1)?.t ?? 0, ...o });
  return { e, sk, src };
}

const step = (ms: number) => vi.advanceTimersByTimeAsync(ms);

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

describe('ReplayEngine', () => {
  it('plays at 1x with original timing and ends', async () => {
    const { e, sk } = setup();
    e.play();
    await step(0);
    expect(sk.out).toBe('a');
    await step(999);
    expect(sk.out).toBe('a');
    await step(1);
    expect(sk.out).toBe('ab');
    await step(1999);
    expect(sk.out).toBe('ab');
    await step(1);
    expect(sk.out).toBe('abc');
    expect(e.state.value).toMatchObject({ playing: false, ended: true, position: 3000 });
  });

  it.each([
    [2, 500, 1500],
    [10, 100, 300],
  ] as const)('speed %sx scales delays', async (speed, tb, tc) => {
    const { e, sk } = setup();
    e.setSpeed(speed);
    e.play();
    await step(tb - 1);
    expect(sk.out).toBe('a');
    await step(1);
    expect(sk.out).toBe('ab');
    await step(tc - tb);
    expect(sk.out).toBe('abc');
  });

  it('max speed writes everything without waiting, batching frames', async () => {
    const frames = Array.from({ length: 50 }, (_, i) => fr(i * 60_000, String(i % 10)));
    const { e, sk } = setup(frames, { batchBytes: 16 });
    e.setSpeed('max');
    e.play();
    for (let i = 0; i < 10; i++) await step(5);
    expect(sk.out.length).toBe(50);
    expect(sk.writes).toBeLessThan(50); // coalesced
    expect(e.state.value.ended).toBe(true);
  });

  it('pause stops output and keeps the interpolated position; resume continues', async () => {
    const { e, sk } = setup();
    e.play();
    await step(400);
    expect(e.currentPosition()).toBeCloseTo(400, 0);
    e.pause();
    expect(e.state.value).toMatchObject({ playing: false });
    expect(e.state.value.position).toBeCloseTo(400, 0);
    await step(10_000);
    expect(sk.out).toBe('a');
    e.play();
    await step(599);
    expect(sk.out).toBe('a');
    await step(1);
    expect(sk.out).toBe('ab');
    e.toggle();
    expect(e.state.value.playing).toBe(false);
    e.toggle();
    expect(e.state.value.playing).toBe(true);
  });

  it('seek backwards resets the terminal and re-renders up to the target', async () => {
    const { e, sk } = setup();
    e.setSpeed('max');
    e.play();
    await step(0);
    await step(0);
    expect(sk.out).toBe('abc');
    e.setSpeed(1);
    await e.seek(1500);
    expect(sk.resets).toBe(1);
    expect(sk.out).toBe('ab');
    expect(e.state.value).toMatchObject({ position: 1500, ended: false, playing: false });
    e.play();
    await step(1499);
    expect(sk.out).toBe('ab');
    await step(1);
    expect(sk.out).toBe('abc');
  });

  it('seek forward fast-forwards without reset and keeps playing', async () => {
    const { e, sk } = setup();
    e.play();
    await step(0);
    const resets = sk.resets;
    await e.seek(2000);
    expect(sk.resets).toBe(resets);
    expect(sk.out).toBe('ab');
    expect(e.state.value.playing).toBe(true);
    await step(1000);
    expect(sk.out).toBe('abc');
    await e.seek(-50);
    expect(e.state.value.position).toBe(0);
    expect(sk.out).toBe('a');
    await e.seek(1e9);
    expect(e.state.value.position).toBe(3000);
  });

  it('compresses idle gaps when enabled', async () => {
    const frames = [fr(0, 'a'), fr(60_000, 'b'), fr(60_200, 'c')];
    const { e, sk } = setup(frames, { idleCapMs: 1000 });
    e.setCompressIdle(true);
    e.play();
    await step(1000);
    expect(sk.out).toBe('ab');
    expect(e.state.value.position).toBe(60_000);
    await step(200); // short gaps keep real timing
    expect(sk.out).toBe('abc');
  });

  it('changing speed or compression mid-gap reschedules from the current position', async () => {
    const frames = [fr(0, 'a'), fr(10_000, 'b')];
    const { e, sk } = setup(frames);
    e.play();
    await step(2000);
    e.setSpeed(10); // 8000 ms left -> 800 ms
    await step(799);
    expect(sk.out).toBe('a');
    await step(1);
    expect(sk.out).toBe('ab');

    const s2 = setup(frames, { idleCapMs: 500 });
    s2.e.play();
    await step(100);
    s2.e.setCompressIdle(true);
    await step(500);
    expect(s2.sk.out).toBe('ab');
  });

  it('pages frames from the source and prefetches ahead', async () => {
    const frames = Array.from({ length: 10 }, (_, i) => fr(i * 10, String(i)));
    const { e, sk, src } = setup(frames, { prefetchFrames: 2 }, 3);
    e.play();
    await step(200);
    expect(sk.out).toBe('0123456789');
    expect(src.calls).toEqual([0, 30, 60, 90]);
    expect(e.buffered).toBe(10);
  });

  it('skips TX frames but keeps their timing', async () => {
    const { e, sk } = setup([fr(0, 'a'), fr(100, 'typed', 'tx'), fr(200, 'b')]);
    e.play();
    await step(200);
    expect(sk.out).toBe('ab');
    await e.seek(150);
    expect(sk.out).toBe('a');
  });

  it('play after the end restarts from the beginning', async () => {
    const { e, sk } = setup([fr(0, 'a'), fr(10, 'b')]);
    e.play();
    await step(10);
    expect(e.state.value.ended).toBe(true);
    e.play();
    await step(0);
    expect(sk.out).toBe('a');
    expect(e.state.value.playing).toBe(true);
    await step(10);
    expect(sk.out).toBe('ab');
  });

  it('reports source errors and stops', async () => {
    const sk = sink();
    const e = new ReplayEngine({ source: () => Promise.reject(new Error('gone')), sink: sk, durationMs: 100 });
    e.play();
    await step(0);
    await step(0);
    expect(e.state.value.error).toBe('gone');
    expect(e.state.value.ended).toBe(true);
  });

  it('a newer seek supersedes an in-flight one; dispose stops everything', async () => {
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => (release = r));
    const sk = sink();
    const e = new ReplayEngine({
      source: async (from) => {
        if (from === 0) await gate;
        return { frames: FRAMES.filter((f) => f.t >= from), done: true };
      },
      sink: sk,
      durationMs: 3000,
    });
    const first = e.seek(3000);
    const second = e.seek(500);
    release();
    await first;
    await second;
    expect(e.state.value.position).toBe(500);
    expect(sk.out).toBe('a');
    e.play();
    e.dispose();
    await step(5000);
    expect(sk.out).toBe('a');
    e.play();
    expect(e.duration).toBe(3000);
  });

  it('guards against a source that never advances', async () => {
    const sk = sink();
    let n = 0;
    const e = new ReplayEngine({
      source: async () => {
        n++;
        return { frames: [fr(5, 'x')], nextMs: 0, done: false };
      },
      sink: sk,
      durationMs: 10,
    });
    e.play();
    await step(100);
    expect(n).toBe(1);
    expect(e.state.value.ended).toBe(true);
  });
});

describe('apiFrameSource', () => {
  it('maps the wire format', async () => {
    const replayFrames = vi.fn(async () => ({ frames: [{ t_ms: 5, dir: 'rx' as const, data_b64: textToB64('hé') }], next_ms: 6, done: false }));
    const src = apiFrameSource({ replayFrames }, 's1', 1024);
    const page = await src(0);
    expect(replayFrames).toHaveBeenCalledWith('s1', { from_ms: 0, max_bytes: 1024 }, undefined);
    expect(page.nextMs).toBe(6);
    expect(page.done).toBe(false);
    expect(dec.decode(page.frames[0]!.data)).toBe('hé');
    expect(page.frames[0]!.t).toBe(5);
  });
});
