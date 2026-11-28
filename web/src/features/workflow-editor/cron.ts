// Client-side schedule preview (fallback when POST /schedules/preview is not
// available, and for the mock backend). Cron: 5 fields, names, ranges, steps,
// @yearly/@monthly/@weekly/@daily/@hourly, Vixie dom/dow OR semantics, IANA
// time zones via Intl. The server's preview is authoritative.

import { parseDuration } from './duration';
import type { Schedule } from './types';
import { isZeroTime } from './types';

export interface Cron {
  minute: Set<number>;
  hour: Set<number>;
  dom: Set<number>;
  month: Set<number>;
  dow: Set<number>;
  domStar: boolean;
  dowStar: boolean;
}

const MONTHS = ['JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN', 'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC'];
const DAYS = ['SUN', 'MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT'];
const MACROS: Record<string, string> = {
  '@yearly': '0 0 1 1 *',
  '@annually': '0 0 1 1 *',
  '@monthly': '0 0 1 * *',
  '@weekly': '0 0 * * 0',
  '@daily': '0 0 * * *',
  '@midnight': '0 0 * * *',
  '@hourly': '0 * * * *',
};

function value(s: string, names: string[] | null, base: number): number {
  if (/^\d+$/.test(s)) return Number(s);
  const i = names ? names.indexOf(s.toUpperCase()) : -1;
  if (i < 0) throw new Error(`bad value "${s}"`);
  return i + base;
}

function field(f: string, lo: number, hi: number, names: string[] | null, base: number): { set: Set<number>; star: boolean } {
  const set = new Set<number>();
  let star = false;
  for (const part of f.split(',')) {
    const [range, stepS] = part.split('/');
    if (part.split('/').length > 2) throw new Error(`bad field "${f}"`);
    const step = stepS === undefined ? 1 : Number(stepS);
    if (!Number.isInteger(step) || step < 1) throw new Error(`bad step in "${f}"`);
    let a: number, b: number;
    if (range === '*' || range === '?') {
      a = lo;
      b = hi;
      if (stepS === undefined) star = true;
    } else {
      const [x, y] = range!.split('-');
      a = value(x!, names, base);
      b = y === undefined ? (stepS === undefined ? a : hi) : value(y, names, base);
    }
    if (a < lo || b > hi || a > b) throw new Error(`value out of range in "${f}" (${lo}-${hi})`);
    for (let v = a; v <= b; v += step) set.add(v);
  }
  return { set, star };
}

export function parseCron(spec: string): Cron {
  const src = MACROS[spec.trim().toLowerCase()] ?? spec.trim();
  const f = src.split(/\s+/);
  if (f.length !== 5) throw new Error('cron needs 5 fields: minute hour day-of-month month day-of-week');
  const minute = field(f[0]!, 0, 59, null, 0);
  const hour = field(f[1]!, 0, 23, null, 0);
  const dom = field(f[2]!, 1, 31, null, 0);
  const month = field(f[3]!, 1, 12, MONTHS, 1);
  const dow = field(f[4]!, 0, 7, DAYS, 0);
  if (dow.set.has(7)) {
    dow.set.delete(7);
    dow.set.add(0);
  }
  return { minute: minute.set, hour: hour.set, dom: dom.set, month: month.set, dow: dow.set, domStar: dom.star, dowStar: dow.star };
}

export function cronError(spec: string): string | null {
  try {
    parseCron(spec);
    return null;
  } catch (e) {
    return (e as Error).message;
  }
}

interface Wall {
  y: number;
  mo: number;
  d: number;
  h: number;
  mi: number;
}

/** Wall-clock fields of instant t in tz. */
export function wallClock(t: number, tz: string): Wall {
  if (tz === 'UTC' || !tz) {
    const d = new Date(t);
    return { y: d.getUTCFullYear(), mo: d.getUTCMonth() + 1, d: d.getUTCDate(), h: d.getUTCHours(), mi: d.getUTCMinutes() };
  }
  const parts = new Intl.DateTimeFormat('en-US', { timeZone: tz, hourCycle: 'h23', year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric' }).formatToParts(new Date(t));
  const g = (k: string) => Number(parts.find((p) => p.type === k)?.value);
  return { y: g('year'), mo: g('month'), d: g('day'), h: g('hour') % 24, mi: g('minute') };
}

/** Instant for a wall-clock time in tz (first occurrence; gaps move forward). */
export function fromWall(w: Wall, tz: string): number {
  const guess = Date.UTC(w.y, w.mo - 1, w.d, w.h, w.mi);
  if (tz === 'UTC' || !tz) return guess;
  const off = (t: number) => {
    const x = wallClock(t, tz);
    return Date.UTC(x.y, x.mo - 1, x.d, x.h, x.mi) - Math.floor(t / 60000) * 60000;
  };
  // try both candidate offsets; prefer the earliest instant whose wall clock matches
  const cands = [guess - off(guess - 86_400_000), guess - off(guess), guess - off(guess + 86_400_000)].sort((a, b) => a - b);
  for (const c of cands) {
    const x = wallClock(c, tz);
    if (x.y === w.y && x.mo === w.mo && x.d === w.d && x.h === w.h && x.mi === w.mi) return c;
  }
  return cands[cands.length - 1]!; // inside a DST gap: next valid instant
}

function dayMatch(c: Cron, y: number, mo: number, d: number): boolean {
  const dow = new Date(Date.UTC(y, mo - 1, d)).getUTCDay();
  const domOk = c.dom.has(d);
  const dowOk = c.dow.has(dow);
  if (c.domStar || c.dowStar) return domOk && dowOk;
  return domOk || dowOk;
}

/** Next activation strictly after `after` (ms), or null within ~5 years. */
export function cronNext(c: Cron, after: number, tz = 'UTC'): number | null {
  const start = wallClock(after, tz);
  const hours = [...c.hour].sort((a, b) => a - b);
  const mins = [...c.minute].sort((a, b) => a - b);
  for (let day = 0; day < 366 * 5; day++) {
    const dt = new Date(Date.UTC(start.y, start.mo - 1, start.d + day));
    const y = dt.getUTCFullYear(), mo = dt.getUTCMonth() + 1, d = dt.getUTCDate();
    if (!c.month.has(mo) || !dayMatch(c, y, mo, d)) continue;
    for (const h of hours)
      for (const mi of mins) {
        if (day === 0 && (h < start.h || (h === start.h && mi <= start.mi))) continue;
        const t = fromWall({ y, mo, d, h, mi }, tz);
        if (t > after) return t;
      }
  }
  return null;
}

const ms = (t: string | undefined) => (t && !isZeroTime(t) ? Date.parse(t) : NaN);

/** Next n activation times of a schedule after `from` (ISO strings). */
export function previewSchedule(s: Schedule, from: number, n = 5): string[] {
  const out: number[] = [];
  const end = ms(s.end_at);
  const startAt = ms(s.start_at);
  const tz = s.timezone || 'UTC';
  const push = (t: number) => {
    if (!Number.isNaN(end) && t > end) return false;
    out.push(t);
    return out.length < n;
  };
  if (s.kind === 'once') {
    const at = ms(s.at);
    if (!Number.isNaN(at) && at > from) push(at);
  } else if (s.kind === 'interval') {
    const every = parseDuration(s.every ?? '');
    if (!every || every < 1000) return [];
    const anchor = Number.isNaN(startAt) ? from : startAt;
    let k = anchor > from ? 0 : Math.floor((from - anchor) / every) + 1;
    for (let i = 0; i < n * 2; i++, k++) if (!push(anchor + k * every)) break;
  } else if (s.kind === 'cron') {
    let c: Cron;
    try {
      c = parseCron(s.cron ?? '');
    } catch {
      return [];
    }
    let t = Math.max(from, Number.isNaN(startAt) ? from : startAt - 1);
    for (let i = 0; i < n; i++) {
      const nx = cronNext(c, t, tz);
      if (nx === null || !push(nx)) break;
      t = nx;
    }
  }
  return out.slice(0, n).map((t) => new Date(t).toISOString());
}
