// Display formatting. Storage/wire is always UTC; display uses the configured
// timezone (§16) with optional millisecond precision.

/** 'browser' = the viewer's local zone. */
export type TimeZoneSetting = 'browser' | 'UTC' | string;

export function resolveTimeZone(tz: TimeZoneSetting | undefined): string | undefined {
  if (!tz || tz === 'browser') return undefined;
  try {
    new Intl.DateTimeFormat('en-GB', { timeZone: tz });
    return tz;
  } catch {
    return undefined;
  }
}

const fmtCache = new Map<string, Intl.DateTimeFormat>();

function dtf(tz: string | undefined, withDate: boolean, ms: boolean): Intl.DateTimeFormat {
  const key = `${tz ?? ''}|${withDate}|${ms}`;
  let f = fmtCache.get(key);
  if (!f) {
    f = new Intl.DateTimeFormat('en-GB', {
      timeZone: tz,
      year: withDate ? 'numeric' : undefined,
      month: withDate ? '2-digit' : undefined,
      day: withDate ? '2-digit' : undefined,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      fractionalSecondDigits: ms ? 3 : undefined,
      hourCycle: 'h23',
    });
    fmtCache.set(key, f);
  }
  return f;
}

function parts(d: Date, tz: string | undefined, withDate: boolean, ms: boolean): string {
  const p: Record<string, string> = {};
  for (const x of dtf(tz, withDate, ms).formatToParts(d)) p[x.type] = x.value;
  const time = `${p.hour}:${p.minute}:${p.second}${ms ? '.' + (p.fractionalSecond ?? '000') : ''}`;
  return withDate ? `${p.year}-${p.month}-${p.day} ${time}` : time;
}

/** Frame timestamp (unix ns) -> "HH:MM:SS[.mmm]". */
export function formatFrameTs(ns: number, tz?: TimeZoneSetting, ms = true): string {
  return parts(new Date(Math.floor(ns / 1e6)), resolveTimeZone(tz), false, ms);
}

/** RFC3339 or Date -> "YYYY-MM-DD HH:MM:SS[.mmm]". */
/** Absent, unparseable or Go's zero time.Time ("0001-01-01T00:00:00Z"). */
export function isZeroTime(v: string | Date | undefined | null): boolean {
  if (!v) return true;
  const d = typeof v === 'string' ? new Date(v) : v;
  const t = d.getTime();
  return Number.isNaN(t) || d.getUTCFullYear() <= 1;
}

export function formatDateTime(v: string | Date | undefined | null, tz?: TimeZoneSetting, ms = false): string {
  if (!v) return '—';
  const d = typeof v === 'string' ? new Date(v) : v;
  if (Number.isNaN(d.getTime()) || isZeroTime(d)) return '—';
  return parts(d, resolveTimeZone(tz), true, ms);
}

export function relativeTime(v: string | Date | undefined | null, now: number = Date.now()): string {
  if (!v) return '—';
  const t = (typeof v === 'string' ? new Date(v) : v).getTime();
  if (Number.isNaN(t) || isZeroTime(v)) return '—';
  const s = Math.round((now - t) / 1000);
  const fut = s < 0;
  const a = Math.abs(s);
  let out: string;
  if (a < 5) return 'just now';
  if (a < 60) out = `${a}s`;
  else if (a < 3600) out = `${Math.floor(a / 60)}m`;
  else if (a < 86400) out = `${Math.floor(a / 3600)}h`;
  else out = `${Math.floor(a / 86400)}d`;
  return fut ? `in ${out}` : `${out} ago`;
}

/** Parse a Go duration string ("1h2m3.5s", "250ms") into milliseconds. NaN if invalid. */
export function parseGoDuration(s: string): number {
  if (!s) return NaN;
  if (s === '0') return 0;
  const re = /(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)/g;
  const unit: Record<string, number> = { ns: 1e-6, us: 1e-3, µs: 1e-3, ms: 1, s: 1e3, m: 6e4, h: 3.6e6 };
  let total = 0;
  let consumed = 0;
  let m: RegExpExecArray | null;
  const neg = s.startsWith('-');
  const body = neg ? s.slice(1) : s;
  while ((m = re.exec(body))) {
    total += Number(m[1]) * unit[m[2]!]!;
    consumed += m[0].length;
  }
  if (consumed !== body.length) return NaN;
  return neg ? -total : total;
}

/** Compact human duration from ms: "3d 4h", "12m 5s", "250ms". */
export function formatDuration(ms: number): string {
  if (!Number.isFinite(ms)) return '—';
  if (ms < 1000) return `${Math.round(ms)}ms`;
  let s = Math.floor(ms / 1000);
  const d = Math.floor(s / 86400);
  s -= d * 86400;
  const h = Math.floor(s / 3600);
  s -= h * 3600;
  const m = Math.floor(s / 60);
  s -= m * 60;
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m ${s}s`;
  return `${s}s`;
}

export function shortId(id: string | undefined | null, n = 8): string {
  if (!id) return '—';
  const s = id.replace(/^web-/, '');
  return s.length > n ? s.slice(0, n) : s;
}

export function formatSerial(s: { baud: number; data_bits: number; parity: string; stop_bits: number; flow: string }): string {
  const p = (s.parity || 'none')[0]!.toUpperCase();
  return `${s.baud} ${s.data_bits}${p}${s.stop_bits}${s.flow && s.flow !== 'none' ? ' ' + s.flow : ''}`;
}

export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return '—';
  const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) {
    n /= 1024;
    i++;
  }
  return `${i === 0 ? n : n.toFixed(1)} ${u[i]}`;
}

export function usbId(vid?: string, pid?: string): string {
  return vid || pid ? `${vid ?? '????'}:${pid ?? '????'}` : '';
}

/** Safe filename fragment. */
export function fileSafe(s: string): string {
  return s.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^_+|_+$/g, '') || 'session';
}

/** Common IANA zones for the settings picker (plus 'browser' and 'UTC'). */
export function timeZoneOptions(): string[] {
  const intl = Intl as unknown as { supportedValuesOf?: (k: string) => string[] };
  const list = typeof intl.supportedValuesOf === 'function' ? intl.supportedValuesOf('timeZone') : [];
  return ['browser', 'UTC', ...list.filter((z) => z !== 'UTC')];
}
