import { describe, expect, it } from 'vitest';
import { countdown } from './lib/hooks';
import { items } from './lib/http';
import { compileGoRegex, redactPreview, testLines } from './lib/regex';
import { formatScope, parseScope, scopeLabel, validateScope } from './lib/scope';
import { checkTemplate } from './lib/template';
import { describeWeekly, hm, isOvernight, utcToZoned, windowOpenAt, zonedParts, zonedToUtc } from './lib/tz';

describe('regex', () => {
  it('maps RE2 inline flags and rejects RE2-incompatible syntax', () => {
    expect(compileGoRegex('(?i)abc').re!.flags).toContain('i');
    expect(compileGoRegex('(?is)a.b').re!.flags).toMatch(/s/);
    expect(compileGoRegex('(?P<n>x)').re).not.toBeNull();
    expect(compileGoRegex('').error).toMatch(/empty/);
    expect(compileGoRegex('x'.repeat(1025)).error).toMatch(/1024/);
    expect(compileGoRegex('(?U)a+').error).toMatch(/server tester/);
    expect(compileGoRegex('\\Aabc').error).toMatch(/server tester/);
    expect(compileGoRegex('a(?=b)').error).toMatch(/Lookaround/);
    expect(compileGoRegex('(a)\\1').error).toMatch(/Backreferences/);
    expect(compileGoRegex('(').error).toBeTruthy();
  });

  it('tests lines by regex and literal', () => {
    const r = testLines('link (up|down)', 'port1 link down\nnothing\nlink up link down');
    expect(r.results.map((x) => x.matched)).toEqual([true, false, true]);
    expect(r.results[0]!.groups).toEqual(['down']);
    expect(r.results[2]!.spans).toHaveLength(2);
    const l = testLines('PANIC', 'kernel panic\nok', { literal: true, caseInsensitive: true });
    expect(l.results[0]!.spans).toEqual([[7, 12]]);
    expect(testLines('', 'x', { literal: true }).error).toMatch(/empty/);
    expect(testLines('(', 'x').error).toBeTruthy();
    expect(testLines('x*', 'ab').results[0]!.matched).toBe(true); // zero-width matches don't loop
  });

  it('previews redaction with group 1 and merged intervals', () => {
    const r = redactPreview(
      [
        { pattern: '(?i)password (\\S+)' },
        { pattern: 'hunter\\d', replacement: '#' },
        { pattern: 'off', enabled: false },
        { pattern: '(' },
      ],
      'set password hunter2 off',
    );
    expect(r.text).toBe('set password «redacted» off');
    expect(r.count).toBe(1);
    expect(r.errors).toHaveLength(1);
  });
});

describe('tz', () => {
  it('converts wall-clock times in a zone', () => {
    expect(zonedToUtc('2026-07-01T12:00', 'Europe/Stockholm')).toBe('2026-07-01T10:00:00Z');
    expect(zonedToUtc('2026-01-01T12:00', 'Europe/Stockholm')).toBe('2026-01-01T11:00:00Z');
    expect(zonedToUtc('bad', 'UTC')).toBe('');
    expect(utcToZoned('2026-07-01T10:00:00Z', 'Europe/Stockholm')).toBe('2026-07-01T12:00');
    expect(utcToZoned('nope', 'UTC')).toBe('');
    expect(zonedParts(Date.parse('2026-01-03T00:30:00Z'), 'UTC').weekday).toBe(6);
  });

  it('describes and evaluates weekly and overnight spans', () => {
    const sat = { days: [6], start: '22:00', end: '06:00' };
    expect(isOvernight(sat)).toBe(true);
    expect(describeWeekly(sat)).toBe('Sat 22:00 → Sun 06:00');
    expect(describeWeekly({ days: [1, 3], start: '09:00', end: '10:00' })).toBe('Mon 09:00 → 10:00, Wed 09:00 → 10:00');
    expect(describeWeekly({ days: [], start: '09:00', end: '10:00' })).toBe('no days');
    expect(hm('24:00')).toBe(1440);
    expect(hm('25:00')).toBeNaN();
    const w = { tz: 'UTC', weekly: [sat] };
    expect(windowOpenAt(w, Date.parse('2026-01-03T23:00:00Z'))).toBe(true); // Sat 23:00
    expect(windowOpenAt(w, Date.parse('2026-01-04T05:00:00Z'))).toBe(true); // Sun 05:00
    expect(windowOpenAt(w, Date.parse('2026-01-04T07:00:00Z'))).toBe(false);
    expect(windowOpenAt({ tz: 'UTC', weekly: [{ days: [1], start: '09:00', end: '10:00' }] }, Date.parse('2026-01-05T09:30:00Z'))).toBe(true);
    expect(windowOpenAt({ weekly: [{ days: [1], start: 'x', end: '10:00' }] }, Date.now())).toBe(false);
    expect(windowOpenAt({ one_off: [{ start: '2026-01-01T00:00:00Z', end: '2026-01-02T00:00:00Z' }] }, Date.parse('2026-01-01T12:00:00Z'))).toBe(true);
  });
});

describe('template', () => {
  it('validates placeholders and JSON bodies', () => {
    expect(checkTemplate('{"t":"${event.message}","raw":${event.json},"d":${event.data},"m":"${event.data.match}","n":${event.data.count},"x":${event.data.none}}', { json: true }).errors).toEqual([]);
    expect(checkTemplate('{"t":"${event.bogus}"}', { json: true }).errors[0]).toMatch(/Unknown field/);
    expect(checkTemplate('{"t":"${foo}"}', { json: true }).errors[0]).toMatch(/Unknown placeholder/);
    expect(checkTemplate('"${event.message', { json: false }).errors[0]).toMatch(/Unterminated/);
    expect(checkTemplate('{"t":${event.message}}', { json: true }).errors[0]).toMatch(/not valid JSON/);
    expect(checkTemplate('${event.data.}', { json: false }).errors[0]).toMatch(/Empty/);
    expect(checkTemplate('[${event.severity}] ${event.type}', { json: false }).preview).toBe('[warning] trigger.fired');
    expect(checkTemplate('', { json: true }).preview).toContain('"ev_0000000000000042"');
  });
});

describe('scope, http, countdown', () => {
  it('parses and formats scopes', () => {
    expect(parseScope('vendor:fortinet')).toEqual({ kind: 'vendor', id: 'fortinet' });
    expect(parseScope('')).toEqual({ kind: 'global', id: '' });
    expect(parseScope('weird:1')).toEqual({ kind: 'global', id: '' });
    expect(parseScope('device')).toEqual({ kind: 'device', id: '' });
    expect(formatScope('device', ' d1 ')).toBe('device:d1');
    expect(formatScope('global', 'x')).toBe('global');
    expect(validateScope('device:', ['device'])).toMatch(/Choose/);
    expect(validateScope('device:d1', ['global'])).toMatch(/not allowed/);
    expect(validateScope('global', ['global'])).toBeNull();
    expect(scopeLabel('global')).toBe('Global');
    expect(scopeLabel('profile:p1')).toBe('Profile: p1');
    expect(scopeLabel('device:zz')).toBe('Device: zz');
  });

  it('normalizes pages and countdowns', () => {
    expect(items([1, 2])).toEqual([1, 2]);
    expect(items({ items: [3] })).toEqual([3]);
    expect(items(null)).toEqual([]);
    expect(items({} as never)).toEqual([]);
    const now = Date.parse('2026-01-01T00:00:00Z');
    expect(countdown(undefined)).toBe('—');
    expect(countdown('nope')).toBe('—');
    expect(countdown('2025-12-31T23:59:00Z', now)).toBe('expired');
    expect(countdown('2026-01-01T00:00:42Z', now)).toBe('42s');
    expect(countdown('2026-01-01T00:04:05Z', now)).toBe('4m 05s');
    expect(countdown('2026-01-01T02:03:00Z', now)).toBe('2h 03m');
  });
});
