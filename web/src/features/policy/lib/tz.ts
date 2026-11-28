// Time-zone helpers for maintenance windows (wall-clock spans in an IANA zone).

export const WEEKDAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

export interface ZonedParts {
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
  second: number;
  weekday: number;
}

export function zonedParts(t: number, tz: string): ZonedParts {
  const f = new Intl.DateTimeFormat('en-US', {
    timeZone: tz || 'UTC',
    hourCycle: 'h23',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    weekday: 'short',
  });
  const p: Record<string, string> = {};
  for (const x of f.formatToParts(new Date(t))) p[x.type] = x.value;
  return {
    year: Number(p.year),
    month: Number(p.month),
    day: Number(p.day),
    hour: Number(p.hour) % 24,
    minute: Number(p.minute),
    second: Number(p.second),
    weekday: WEEKDAYS.indexOf(p.weekday ?? 'Sun'),
  };
}

/** Offset (ms) of tz at instant t: local wall clock − UTC. */
export function tzOffset(t: number, tz: string): number {
  const p = zonedParts(t, tz);
  return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second) - Math.floor(t / 1000) * 1000;
}

/** "YYYY-MM-DDTHH:MM" wall clock in tz → RFC3339 UTC. */
export function zonedToUtc(local: string, tz: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(local);
  if (!m) return '';
  const guess = Date.UTC(+m[1]!, +m[2]! - 1, +m[3]!, +m[4]!, +m[5]!);
  let t = guess - tzOffset(guess, tz);
  t = guess - tzOffset(t, tz); // second pass fixes DST edges
  return new Date(t).toISOString().replace('.000Z', 'Z');
}

/** RFC3339 → "YYYY-MM-DDTHH:MM" wall clock in tz (for datetime-local inputs). */
export function utcToZoned(iso: string, tz: string): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return '';
  const p = zonedParts(t, tz);
  const z = (n: number) => String(n).padStart(2, '0');
  return `${p.year}-${z(p.month)}-${z(p.day)}T${z(p.hour)}:${z(p.minute)}`;
}

export function hm(s: string): number {
  const m = /^(\d{1,2}):(\d{2})$/.exec(s.trim());
  if (!m) return NaN;
  const h = +m[1]!;
  const mi = +m[2]!;
  if (h > 24 || mi > 59 || (h === 24 && mi > 0)) return NaN;
  return h * 60 + mi;
}

export interface WeeklyLike {
  days: number[];
  start: string;
  end: string;
}

export function isOvernight(w: WeeklyLike): boolean {
  return hm(w.end) <= hm(w.start);
}

/** "Sat 22:00 → Sun 06:00" */
export function describeWeekly(w: WeeklyLike): string {
  const days = [...w.days].sort((a, b) => a - b);
  if (days.length === 0) return 'no days';
  return days
    .map((d) => {
      const endDay = isOvernight(w) ? WEEKDAYS[(d + 1) % 7] : WEEKDAYS[d];
      return `${WEEKDAYS[d]} ${w.start} → ${isOvernight(w) ? endDay + ' ' : ''}${w.end}`;
    })
    .join(', ');
}

/** Client-side estimate of whether a window is open at t (the server decides). */
export function windowOpenAt(w: { tz?: string; weekly?: WeeklyLike[]; one_off?: { start: string; end: string }[] }, t: number): boolean {
  for (const s of w.one_off ?? []) {
    if (Date.parse(s.start) <= t && t < Date.parse(s.end)) return true;
  }
  const p = zonedParts(t, w.tz || 'UTC');
  const nowMin = p.hour * 60 + p.minute;
  for (const s of w.weekly ?? []) {
    const a = hm(s.start);
    const b = hm(s.end);
    if (Number.isNaN(a) || Number.isNaN(b)) continue;
    if (b > a) {
      if (s.days.includes(p.weekday) && nowMin >= a && nowMin < b) return true;
    } else {
      // overnight: [start, 24:00) on day d and [00:00, end) on day d+1
      if (s.days.includes(p.weekday) && nowMin >= a) return true;
      if (s.days.includes((p.weekday + 6) % 7) && nowMin < b) return true;
    }
  }
  return false;
}
