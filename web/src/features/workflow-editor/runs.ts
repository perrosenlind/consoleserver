// Live run polling and run/step presentation helpers.

import { runFinished, type Run, type StepState, type StepStatus } from './types';

export interface PollerDeps {
  getRun(id: string): Promise<Run>;
  setTimeout?: (fn: () => void, ms: number) => unknown;
  clearTimeout?: (h: unknown) => void;
}

/**
 * Polls GET /runs/{id} until the run finishes. Interval backs off from
 * `interval` to `maxInterval` while nothing changes, and resets on change.
 * Errors are reported and retried (bounded by maxErrors consecutive).
 */
export class RunPoller {
  private timer: unknown = null;
  private stopped = false;
  private delay: number;
  private errors = 0;
  private lastJson = '';

  constructor(
    private readonly deps: PollerDeps,
    readonly runId: string,
    private readonly onRun: (r: Run) => void,
    private readonly onError: (e: unknown) => void = () => {},
    readonly interval = 1000,
    readonly maxInterval = 5000,
    readonly maxErrors = 10,
  ) {
    this.delay = interval;
  }

  start(): void {
    this.stopped = false;
    void this.tick();
  }

  stop(): void {
    this.stopped = true;
    if (this.timer !== null) (this.deps.clearTimeout ?? clearTimeout)(this.timer as ReturnType<typeof setTimeout>);
    this.timer = null;
  }

  get active(): boolean {
    return !this.stopped;
  }

  /** Fetch now (e.g. after cancel). */
  async tick(): Promise<void> {
    if (this.stopped) return;
    if (this.timer !== null) (this.deps.clearTimeout ?? clearTimeout)(this.timer as ReturnType<typeof setTimeout>);
    this.timer = null;
    try {
      const r = await this.deps.getRun(this.runId);
      if (this.stopped) return;
      this.errors = 0;
      const j = JSON.stringify(r);
      if (j !== this.lastJson) {
        this.lastJson = j;
        this.delay = this.interval;
        this.onRun(r);
      } else this.delay = Math.min(this.maxInterval, Math.round(this.delay * 1.5));
      if (runFinished(r.status)) {
        this.stopped = true;
        return;
      }
    } catch (e) {
      if (this.stopped) return;
      this.errors++;
      this.onError(e);
      if (this.errors >= this.maxErrors) {
        this.stopped = true;
        return;
      }
      this.delay = Math.min(this.maxInterval, this.delay * 2);
    }
    this.timer = (this.deps.setTimeout ?? setTimeout)(() => void this.tick(), this.delay);
  }
}

export const STATUS_LABEL: Record<StepStatus | 'queued', string> = {
  queued: 'Queued',
  pending: 'Pending',
  running: 'Running',
  retry_wait: 'Retry wait',
  succeeded: 'Succeeded',
  failed: 'Failed',
  skipped: 'Skipped',
  interrupted: 'Interrupted',
  cancelled: 'Cancelled',
};

/** CSS modifier for a status (wfe-st-<x>). */
export function statusClass(s: string | undefined): string {
  switch (s) {
    case 'succeeded':
      return 'ok';
    case 'failed':
    case 'interrupted':
      return 'err';
    case 'running':
    case 'retry_wait':
      return 'run';
    case 'skipped':
    case 'cancelled':
      return 'skip';
    default:
      return 'idle';
  }
}

export function parseTime(t: string | undefined): number | null {
  if (!t || t.startsWith('0001-01-01')) return null;
  const n = Date.parse(t);
  return Number.isNaN(n) ? null : n;
}

/** Human duration between two RFC3339 times (or until now). */
export function elapsed(start: string | undefined, end: string | undefined, now = Date.now()): string {
  const a = parseTime(start);
  if (a === null) return '';
  const b = parseTime(end) ?? now;
  const ms = Math.max(0, b - a);
  if (ms < 1000) return `${ms}ms`;
  const s = Math.round(ms / 100) / 10;
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  return `${m}m${Math.round(s - m * 60)}s`;
}

/** Steps of a run in definition order with their state. */
export function runSteps(r: Run): { id: string; type: string; name?: string; state: StepState }[] {
  const def = r.definition?.steps ?? [];
  const seen = new Set<string>();
  const out = def.map((s) => {
    seen.add(s.id);
    return { id: s.id, type: s.type, name: s.name, state: r.steps?.[s.id] ?? { status: 'pending' as const } };
  });
  for (const [id, st] of Object.entries(r.steps ?? {})) if (!seen.has(id)) out.push({ id, type: '', name: undefined, state: st });
  return out;
}

/** Counts by status class for a progress summary. */
export function runProgress(r: Run): { done: number; total: number; failed: number; running: number } {
  const steps = Object.values(r.steps ?? {});
  let done = 0, failed = 0, running = 0;
  for (const s of steps) {
    if (s.status === 'succeeded' || s.status === 'skipped') done++;
    if (s.status === 'failed' || s.status === 'interrupted' || s.status === 'cancelled') {
      done++;
      if (s.status !== 'cancelled') failed++;
    }
    if (s.status === 'running' || s.status === 'retry_wait') running++;
  }
  return { done, total: steps.length, failed, running };
}
