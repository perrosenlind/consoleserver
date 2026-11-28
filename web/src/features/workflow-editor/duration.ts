// Go duration strings ("1h30m", "500ms", "1h0m0s") <-> milliseconds.

const UNIT_MS: Record<string, number> = { ns: 1e-6, us: 1e-3, 'µs': 1e-3, 'μs': 1e-3, ms: 1, s: 1000, m: 60_000, h: 3_600_000 };

/** Parses a Go duration; returns milliseconds or null when invalid. */
export function parseDuration(s: string): number | null {
  const src = s.trim();
  if (src === '0') return 0;
  const m = /^([-+]?)((?:\d+(?:\.\d*)?|\.\d+)(?:ns|us|µs|μs|ms|s|m|h))+$/.exec(src);
  if (!m) return null;
  let total = 0;
  const re = /(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|μs|ms|s|m|h)/g;
  let p: RegExpExecArray | null;
  while ((p = re.exec(src))) total += Number(p[1]) * UNIT_MS[p[2]!]!;
  return m[1] === '-' ? -total : total;
}

/** Formats milliseconds as a compact Go duration ("1h30m", "1.5s", "250ms"). */
export function formatDuration(ms: number): string {
  if (!Number.isFinite(ms)) return '';
  if (ms === 0) return '0s';
  const neg = ms < 0;
  let r = Math.abs(ms);
  let out = '';
  if (r < 1000) out = `${+r.toFixed(3)}ms`;
  else {
    const h = Math.floor(r / 3_600_000);
    r -= h * 3_600_000;
    const m = Math.floor(r / 60_000);
    r -= m * 60_000;
    const s = +(r / 1000).toFixed(3);
    if (h) out += `${h}h`;
    if (m) out += `${m}m`;
    if (s) out += `${s}s`;
  }
  return (neg ? '-' : '') + out;
}

/** Normalizes "1h0m0s" -> "1h"; leaves invalid strings untouched. */
export function normalizeDuration(s: string): string {
  const ms = parseDuration(s);
  return ms === null ? s : formatDuration(ms);
}

/** True when the value contains a ${...} template. */
export function isTemplate(v: unknown): boolean {
  return typeof v === 'string' && v.includes('${');
}

/**
 * Validates a field typed contracts.Duration (Step.timeout, Retry.backoff,
 * Definition.timeout, Schedule.jitter, macro durations): decoded with
 * time.ParseDuration, so templates and bare numbers ("30") are rejected.
 */
export function strictDurationError(v: unknown): string | null {
  if (v === undefined || v === null || v === '') return null;
  if (typeof v !== 'string') return 'must be a duration string';
  if (isTemplate(v)) return 'templates are not allowed here; use a duration like 30s';
  const ms = parseDuration(v);
  if (ms === null) return /^\s*\d+(\.\d+)?\s*$/.test(v) ? 'add a unit, e.g. 30s' : 'use a Go duration like 30s, 5m or 1h30m';
  if (ms < 0) return 'must not be negative';
  return null;
}

/** Validates a duration param value (Go duration, seconds number, or template). */
export function durationError(v: unknown): string | null {
  if (v === undefined || v === null || v === '') return null;
  if (typeof v === 'number') return v >= 0 ? null : 'must not be negative';
  if (typeof v !== 'string') return 'must be a duration';
  if (isTemplate(v)) return null;
  if (/^\d+(\.\d+)?$/.test(v.trim())) return null;
  const ms = parseDuration(v);
  if (ms === null) return 'use a Go duration like 30s, 5m or 1h30m';
  if (ms < 0) return 'must not be negative';
  return null;
}
