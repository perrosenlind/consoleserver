import { describe, expect, it } from 'vitest';
import { complete, logSearch, search, terminalPlusMock } from './terminalplus';

const q = (s = '') => new URLSearchParams(s);

describe('terminal-plus mock', () => {
  const m = terminalPlusMock();

  it('serves vendors and highlight rules that compile as JS regexes', () => {
    expect(m.handle('GET', '/vendors', q())?.body).toHaveLength(3);
    const r = m.handle('GET', '/vendors/fortinet/highlight', q())!;
    const rules = (r.body as { rules: { pattern: string; flags?: string }[] }).rules;
    for (const x of rules) expect(() => new RegExp(x.pattern, x.flags)).not.toThrow();
    expect(m.handle('GET', '/vendors/nope/highlight', q())?.status).toBe(404);
  });

  it('cli search and completion', () => {
    expect(search('packet capture', 'fortinet')[0]!.command.id).toBe('fgt-sniffer');
    expect(search('bgp neighbors', 'cisco', 'ios').map((h) => h.command.id)).toEqual(['ios-bgp']);
    expect(complete('fortinet', 'get sys')).toEqual([{ text: 'system', start: 4, complete: true }]);
    expect(complete('fortinet', 'diagnose sniffer packet ')[0]).toMatchObject({ text: '<interface>', param: true });
    expect((m.handle('GET', '/cli/search', q('q=bgp&vendor=fortinet&limit=1'))?.body as { items: unknown[] }).items).toHaveLength(1);
    expect((m.handle('POST', '/cli/complete', q(), { line: 'ex' })?.body as { items: unknown[] }).items).toHaveLength(1);
    expect(m.handle('GET', '/sessions/s1/vendor', q())?.body).toMatchObject({ vendor: 'fortinet' });
  });

  it('log search honours regex, presets and scope', () => {
    const r = logSearch({ query: 'port\\d', regex: true, case_insensitive: false, session_ids: ['x'] });
    const res = (r.body as { results: { line: string; session_id: string }[] }).results;
    expect(res.map((x) => x.line)).toEqual(['port1 link up, 192.0.2.10/24', 'port2 link down']);
    expect(res[0]!.session_id).toBe('x');
    expect((logSearch({ query: '', preset: 'serial' }).body as { results: unknown[] }).results).toHaveLength(1);
    expect(logSearch({ query: '(', regex: true }).status).toBe(400);
    expect(m.handle('POST', '/logs/search', q(), { query: 'error' })?.status).toBe(200);
  });

  it('replay meta and paged frames cover the whole script', () => {
    const meta = m.handle('GET', '/sessions/s1/replay/meta', q())!.body as { duration_ms: number; bookmarks: unknown[] };
    expect(meta.duration_ms).toBeGreaterThan(50_000);
    expect(meta.bookmarks).toHaveLength(2);
    let from = 0;
    let n = 0;
    for (let i = 0; i < 100; i++) {
      const p = m.handle('GET', '/sessions/s1/replay/frames', q(`from_ms=${from}&max_bytes=64`))!.body as { frames: unknown[]; next_ms?: number; done: boolean };
      n += p.frames.length;
      if (p.done) break;
      from = p.next_ms!;
    }
    expect(n).toBeGreaterThan(20);
    expect(m.handle('GET', '/nothing', q())).toBeNull();
  });
});
