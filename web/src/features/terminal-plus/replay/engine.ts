// Session replay scheduler (§19): play/pause/seek, 1x/2x/10x/max, optional
// idle-gap compression. DOM-free; the clock and the frame source are injected
// so it runs under fake timers.
//
// Frames are paged in from the server in order and kept in memory. Seeking
// backwards resets the sink and re-renders every RX frame up to the target as
// fast as possible (terminal state depends on the whole history); seeking
// forward just fast-forwards from the current frame.

import { signal } from '@preact/signals';
import { b64ToBytes } from '../../../util/base64';
import type { TerminalPlusApi } from '../api';

export interface ReplayFrame {
  t: number;
  dir: 'rx' | 'tx';
  data: Uint8Array;
}

export interface FramePage {
  frames: ReplayFrame[];
  nextMs?: number;
  done: boolean;
}

export type FrameSource = (fromMs: number, signal?: AbortSignal) => Promise<FramePage>;

export interface ReplaySink {
  write(data: Uint8Array): void;
  reset(): void;
}

export type ReplaySpeed = 1 | 2 | 10 | 'max';
export const REPLAY_SPEEDS: ReplaySpeed[] = [1, 2, 10, 'max'];

export interface Clock {
  now(): number;
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(h: unknown): void;
}

export const realClock: Clock = {
  now: () => Date.now(),
  setTimeout: (fn, ms) => setTimeout(fn, ms),
  clearTimeout: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
};

export interface ReplayState {
  /** Session-relative position in ms. */
  position: number;
  playing: boolean;
  speed: ReplaySpeed;
  compressIdle: boolean;
  ended: boolean;
  loading: boolean;
  error: string | null;
}

export interface ReplayEngineOptions {
  source: FrameSource;
  sink: ReplaySink;
  durationMs: number;
  clock?: Clock;
  /** Gaps longer than this are shortened to it when compressIdle is on. Default 1000 ms. */
  idleCapMs?: number;
  /** Max bytes written per tick at "max" speed / when seeking, before yielding. */
  batchBytes?: number;
  /** Prefetch the next page when fewer than this many frames are buffered ahead. */
  prefetchFrames?: number;
  speed?: ReplaySpeed;
  compressIdle?: boolean;
}

export class ReplayEngine {
  readonly state = signal<ReplayState>({ position: 0, playing: false, speed: 1, compressIdle: false, ended: false, loading: false, error: null });

  private readonly clock: Clock;
  private readonly frames: ReplayFrame[] = [];
  private idx = 0;
  private nextFrom = 0;
  private done = false;
  private pos = 0;
  private gen = 0;
  private timer: unknown = null;
  private wait: { start: number; ms: number; from: number; to: number } | null = null;
  private loadP: Promise<void> | null = null;
  private disposed = false;

  constructor(private readonly o: ReplayEngineOptions) {
    this.clock = o.clock ?? realClock;
    this.patch({ speed: o.speed ?? 1, compressIdle: o.compressIdle ?? false });
  }

  get duration(): number {
    return this.o.durationMs;
  }

  /** Buffered frame count (for tests/diagnostics). */
  get buffered(): number {
    return this.frames.length;
  }

  private patch(p: Partial<ReplayState>): void {
    this.state.value = { ...this.state.value, ...p };
  }

  /** Interpolated position (smooth slider while waiting for the next frame). */
  currentPosition(): number {
    const w = this.wait;
    if (!w || !this.state.value.playing) return this.pos;
    const f = w.ms > 0 ? Math.min(1, (this.clock.now() - w.start) / w.ms) : 1;
    return w.from + (w.to - w.from) * f;
  }

  // ---- loading ----

  private load(): Promise<void> {
    if (this.loadP) return this.loadP;
    if (this.done) return Promise.resolve();
    const from = this.nextFrom;
    this.loadP = this.o
      .source(from)
      .then((page) => {
        const last = this.frames[this.frames.length - 1]?.t ?? -Infinity;
        for (const f of page.frames) if (f.t >= last) this.frames.push(f);
        const tail = this.frames[this.frames.length - 1]?.t;
        const next = page.nextMs ?? (tail !== undefined ? tail + 1 : from);
        // Guard against a server that never advances.
        this.done = page.done || page.frames.length === 0 || next <= from;
        this.nextFrom = next;
        this.patch({ error: null });
      })
      .catch((e: unknown) => {
        this.done = true;
        this.patch({ error: (e as Error)?.message ?? String(e) });
      })
      .finally(() => {
        this.loadP = null;
      });
    return this.loadP;
  }

  // ---- transport ----

  play(): void {
    if (this.disposed || this.state.value.playing) return;
    if (this.state.value.ended) {
      void this.seek(0).then(() => this.play());
      return;
    }
    this.patch({ playing: true });
    this.run(this.gen);
  }

  pause(): void {
    if (!this.state.value.playing) return;
    this.pos = this.currentPosition();
    this.stopTimer();
    this.patch({ playing: false, position: this.pos });
  }

  toggle(): void {
    if (this.state.value.playing) this.pause();
    else this.play();
  }

  setSpeed(s: ReplaySpeed): void {
    this.patch({ speed: s });
    this.reschedule();
  }

  setCompressIdle(on: boolean): void {
    this.patch({ compressIdle: on });
    this.reschedule();
  }

  private reschedule(): void {
    if (!this.state.value.playing || !this.wait) return;
    this.pos = this.currentPosition();
    this.stopTimer();
    this.run(this.gen);
  }

  private stopTimer(): void {
    if (this.timer !== null) this.clock.clearTimeout(this.timer);
    this.timer = null;
    this.wait = null;
  }

  /** Jump to `ms` (clamped). Resolves when the terminal shows that point. */
  async seek(ms: number): Promise<void> {
    if (this.disposed) return;
    const g = ++this.gen;
    const wasPlaying = this.state.value.playing;
    this.stopTimer();
    const target = Math.max(0, Math.min(ms, this.o.durationMs));
    this.patch({ playing: false, ended: false, loading: true });
    while (!this.done && (this.frames.length === 0 || this.frames[this.frames.length - 1]!.t <= target)) {
      await this.load();
      if (g !== this.gen) return;
    }
    if (target < this.pos || this.idx === 0) {
      this.o.sink.reset();
      this.idx = 0;
    }
    this.writeUntil(target);
    this.pos = target;
    this.patch({ position: target, loading: false });
    if (wasPlaying) {
      this.patch({ playing: true });
      this.run(g);
    }
  }

  /** Write all frames with t <= target from idx, coalesced into large writes. */
  private writeUntil(target: number): void {
    const parts: Uint8Array[] = [];
    let size = 0;
    const flush = () => {
      if (!parts.length) return;
      this.o.sink.write(concat(parts, size));
      parts.length = 0;
      size = 0;
    };
    const cap = this.o.batchBytes ?? 256 * 1024;
    while (this.idx < this.frames.length && this.frames[this.idx]!.t <= target) {
      const f = this.frames[this.idx++]!;
      if (f.dir !== 'rx') continue;
      parts.push(f.data);
      size += f.data.length;
      if (size >= cap) flush();
    }
    flush();
  }

  private finish(): void {
    this.stopTimer();
    this.pos = Math.max(this.pos, this.o.durationMs);
    this.patch({ playing: false, ended: true, position: this.pos, loading: false });
  }

  private run(g: number): void {
    if (g !== this.gen || !this.state.value.playing || this.disposed) return;
    this.wait = null;
    const st = this.state.value;
    let burst = 0;
    for (;;) {
      if (this.idx >= this.frames.length) {
        if (this.done) {
          this.finish();
          return;
        }
        this.patch({ loading: true, position: this.pos });
        void this.load().then(() => {
          if (g !== this.gen) return;
          this.patch({ loading: false });
          this.run(g);
        });
        return;
      }
      if (!this.done && this.frames.length - this.idx < (this.o.prefetchFrames ?? 64)) void this.load();

      if (st.speed === 'max') {
        const cap = this.o.batchBytes ?? 256 * 1024;
        const parts: Uint8Array[] = [];
        let size = 0;
        while (this.idx < this.frames.length && size < cap) {
          const f = this.frames[this.idx++]!;
          this.pos = Math.max(this.pos, f.t);
          if (f.dir === 'rx') {
            parts.push(f.data);
            size += f.data.length;
          }
        }
        if (parts.length) this.o.sink.write(concat(parts, size));
        this.patch({ position: this.pos });
        this.timer = this.clock.setTimeout(() => {
          this.timer = null;
          this.run(g);
        }, 0);
        return;
      }

      const f = this.frames[this.idx]!;
      let gap = Math.max(0, f.t - this.pos);
      const cap = this.o.idleCapMs ?? 1000;
      if (st.compressIdle && gap > cap) gap = cap;
      const delay = gap / st.speed;
      if (delay < 1 && burst < 512) {
        this.idx++;
        this.pos = Math.max(this.pos, f.t);
        if (f.dir === 'rx') this.o.sink.write(f.data);
        burst++;
        continue;
      }
      this.patch({ position: this.pos });
      this.wait = { start: this.clock.now(), ms: delay, from: this.pos, to: f.t };
      this.timer = this.clock.setTimeout(() => {
        this.timer = null;
        this.wait = null;
        this.idx++;
        this.pos = Math.max(this.pos, f.t);
        if (f.dir === 'rx') this.o.sink.write(f.data);
        this.run(g);
      }, Math.max(0, delay));
      return;
    }
  }

  dispose(): void {
    this.disposed = true;
    this.gen++;
    this.stopTimer();
  }
}

function concat(parts: Uint8Array[], size: number): Uint8Array {
  if (parts.length === 1) return parts[0]!;
  const out = new Uint8Array(size);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/** FrameSource backed by GET /sessions/{id}/replay/frames. */
export function apiFrameSource(api: Pick<TerminalPlusApi, 'replayFrames'>, sessionId: string, maxBytes = 256 * 1024): FrameSource {
  return (fromMs, signal) =>
    api.replayFrames(sessionId, { from_ms: fromMs, max_bytes: maxBytes }, signal).then((r) => ({
      frames: r.frames.map((f) => ({ t: f.t_ms, dir: f.dir, data: b64ToBytes(f.data_b64) })),
      nextMs: r.next_ms,
      done: r.done,
    }));
}
