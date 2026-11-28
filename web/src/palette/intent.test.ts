import { describe, expect, it } from 'vitest';
import { describeAction, editDistance, norm, parseIntent, singular, splitClauses, tokenize, type Catalog, type IntentAction } from './intent';
import { fuzzyFilter, fuzzyMatch } from './fuzzy';

const catalog: Catalog = {
  groups: [
    { id: 'g-fgt', name: 'FortiGate' },
    { id: 'g-rack1', name: 'Lab-Rack-1' },
    { id: 'g-ha', name: 'HA-Pair-01' },
    { id: 'g-empty', name: 'Empty-Group' },
  ],
  devices: [
    { id: 'd1', name: 'FGT-LAB-A', groups: ['g-fgt', 'g-rack1', 'g-ha'], vendor: 'Fortinet', platform: 'FortiGate', hostname: 'fgt-a' },
    { id: 'd2', name: 'FGT-LAB-B', groups: ['g-fgt', 'HA-Pair-01'], vendor: 'Fortinet', platform: 'FortiGate' },
    { id: 'd3', name: 'FSW-LAB-1', groups: ['g-rack1'], vendor: 'Fortinet', platform: 'FortiSwitch' },
    { id: 'd4', name: 'CSR-EDGE-1', vendor: 'Cisco', platform: 'IOS-XE' },
  ],
  adapters: [
    { id: 'a7', name: 'CONSOLE-07', deviceId: 'd1' },
    { id: 'a8', name: 'CONSOLE-08', deviceId: 'd2' },
  ],
};

const A = { kind: 'device' as const, id: 'd1', name: 'FGT-LAB-A' };
const B = { kind: 'device' as const, id: 'd2', name: 'FGT-LAB-B' };
const SW = { kind: 'device' as const, id: 'd3', name: 'FSW-LAB-1' };

function p(text: string) {
  return parseIntent(text, catalog);
}

describe('helpers', () => {
  it('norm/singular/editDistance', () => {
    expect(norm('FGT-LAB-A')).toBe('fgtlaba');
    expect(singular('fortigates')).toBe('fortigate');
    expect(singular('switches')).toBe('switch');
    expect(singular('proxies')).toBe('proxy');
    expect(singular('glass')).toBe('glass');
    expect(singular('abs')).toBe('abs');
    expect(editDistance('fortigate', 'fortigat')).toBe(1);
    expect(editDistance('abc', 'abc')).toBe(0);
    expect(editDistance('abc', 'abcdef', 2)).toBe(3);
    expect(editDistance('aaaa', 'bbbb', 1)).toBe(2);
  });

  it('tokenize keeps hyphenated names and drops punctuation', () => {
    expect(tokenize('Open FGT-LAB-A, now!').map((t) => t.w)).toEqual(['open', 'fgt-lab-a', 'now']);
    expect(tokenize('  ...  ')).toEqual([]);
  });

  it('splitClauses protects quoted text', () => {
    expect(splitClauses('open A and B, then log; bookmark "up and down"')).toEqual([
      { text: 'open A', quoted: null },
      { text: 'B', quoted: null },
      { text: 'log', quoted: null },
      { text: 'bookmark', quoted: 'up and down' },
    ]);
    expect(splitClauses("mark 'x'")[0]!.quoted).toBe('x');
  });
});

describe('parseIntent', () => {
  it('handles the reference phrase', () => {
    const r = p('open both FortiGates in grid and start logging');
    expect(r.actions).toEqual<IntentAction[]>([
      { type: 'open', targets: [A, B], layout: { kind: 'grid' } },
      { type: 'logging', on: true, targets: 'opened' },
    ]);
    expect(r.warnings).toEqual([]);
  });

  it('opens by exact device name, multi-token name, hostname and adapter', () => {
    expect(p('open FGT-LAB-A').actions).toEqual([{ type: 'open', targets: [A] }]);
    expect(p('connect fgt lab b').actions).toEqual([{ type: 'open', targets: [B] }]);
    expect(p('open fgt-a').actions).toEqual([{ type: 'open', targets: [A] }]);
    expect(p('open console-07').actions).toEqual([{ type: 'open', targets: [{ kind: 'adapter', id: 'a7', name: 'CONSOLE-07' }] }]);
  });

  it('joins "and"-separated targets into one open', () => {
    expect(p('open FGT-LAB-A and FSW-LAB-1 side by side').actions).toEqual([
      { type: 'open', targets: [A, SW], layout: { kind: 'split', dir: 'row' } },
    ]);
  });

  it('a bare entity list opens', () => {
    expect(p('FGT-LAB-A').actions).toEqual([{ type: 'open', targets: [A] }]);
  });

  it('expands groups by id or name membership', () => {
    expect(p('open HA-Pair-01').actions).toEqual([{ type: 'open', targets: [A, B] }]);
    expect(p('open lab rack 1 in a 2x2 grid').actions).toEqual([{ type: 'open', targets: [A, SW], layout: { kind: 'grid', rows: 2, cols: 2 } }]);
  });

  it('matches by platform and vendor', () => {
    expect(p('open all fortiswitches').actions).toEqual([{ type: 'open', targets: [SW] }]);
    expect(p('open cisco').actions).toEqual([{ type: 'open', targets: [{ kind: 'device', id: 'd4', name: 'CSR-EDGE-1' }] }]);
  });

  it('tolerates small typos and unique prefixes', () => {
    expect(p('open fortigats').actions).toEqual([{ type: 'open', targets: [A, B] }]);
    expect(p('open csr-edge').actions).toEqual([{ type: 'open', targets: [{ kind: 'device', id: 'd4', name: 'CSR-EDGE-1' }] }]);
  });

  it('warns when the quantifier does not match', () => {
    const r = p('open both fortiswitches');
    expect(r.actions).toEqual([{ type: 'open', targets: [SW] }]);
    expect(r.warnings[0]).toMatch(/expected 2/);
    const r2 = p('open one fortigate');
    expect(r2.actions).toEqual([{ type: 'open', targets: [A] }]);
    expect(r2.warnings[0]).toMatch(/expected 1 target for/);
  });

  it('warns about empty groups and unknown names', () => {
    expect(p('open empty-group').warnings).toEqual(['group Empty-Group has no members']);
    const r = p('open the zebra router');
    expect(r.actions).toEqual([]);
    expect(r.warnings).toEqual(['no device, group or adapter matches "zebra router"']);
    expect(p('open').warnings).toEqual(['nothing to open in "open"']);
    expect(p('flibbertigibbet').warnings).toEqual(['did not understand "flibbertigibbet"']);
    expect(p('').actions).toEqual([]);
  });

  it('logging on/off with explicit, current and all targets', () => {
    expect(p('start logging').actions).toEqual([{ type: 'logging', on: true, targets: 'current' }]);
    expect(p('stop logging on all').actions).toEqual([{ type: 'logging', on: false, targets: 'all' }]);
    expect(p('log FGT-LAB-B').actions).toEqual([{ type: 'logging', on: true, targets: [B] }]);
    expect(p('turn off recording').actions).toEqual([{ type: 'logging', on: false, targets: 'current' }]);
  });

  it('bookmarks with quoted or trailing comment', () => {
    expect(p('bookmark "HA failover observed here"').actions).toEqual([{ type: 'bookmark', comment: 'HA failover observed here', targets: 'current' }]);
    expect(p('mark here: link flap').actions).toEqual([{ type: 'bookmark', comment: 'link flap', targets: 'current' }]);
    expect(p('bookmark').actions).toEqual([{ type: 'bookmark', comment: '', targets: 'current' }]);
    expect(p('bookmark FGT-LAB-A').actions[0]).toMatchObject({ type: 'bookmark', targets: [A] });
  });

  it('broadcast on/off/toggle', () => {
    expect(p('broadcast').actions).toEqual([{ type: 'broadcast', on: true }]);
    expect(p('stop broadcast').actions).toEqual([{ type: 'broadcast', on: false }]);
    expect(p('toggle broadcast').actions).toEqual([{ type: 'broadcast', on: 'toggle' }]);
    expect(p('broadcast to all').actions).toEqual([{ type: 'broadcast', on: true, targets: 'all' }]);
    expect(p('broadcast to both fortigates').actions).toEqual([{ type: 'broadcast', on: true, targets: [A, B] }]);
    expect(p('open ha-pair-01 in grid and broadcast').actions[1]).toEqual({ type: 'broadcast', on: true, targets: 'opened' });
  });

  it('close current, all, or named', () => {
    expect(p('close').actions).toEqual([{ type: 'close', targets: 'current' }]);
    expect(p('close all').actions).toEqual([{ type: 'close', targets: 'all' }]);
    expect(p('close FGT-LAB-A and FGT-LAB-B').actions).toEqual([{ type: 'close', targets: [A, B] }]);
  });

  it('pure layout commands', () => {
    expect(p('grid 3x2').actions).toEqual([{ type: 'layout', layout: { kind: 'grid', rows: 3, cols: 2 } }]);
    expect(p('2 by 3 grid').actions).toEqual([{ type: 'layout', layout: { kind: 'grid', rows: 2, cols: 3 } }]);
    expect(p('split vertically').actions).toEqual([{ type: 'layout', layout: { kind: 'split', dir: 'column' } }]);
    expect(p('split').actions).toEqual([{ type: 'layout', layout: { kind: 'split', dir: 'row' } }]);
    expect(p('stacked').actions).toEqual([{ type: 'layout', layout: { kind: 'split', dir: 'column' } }]);
    expect(p('tabs').actions).toEqual([{ type: 'layout', layout: { kind: 'tabs' } }]);
    expect(p('open FGT-LAB-A, in tabs').actions).toEqual([{ type: 'open', targets: [A], layout: { kind: 'tabs' } }]);
  });

  it('navigates to views', () => {
    expect(p('go to events').actions).toEqual([{ type: 'view', view: 'events' }]);
    expect(p('show usb topology').actions).toEqual([{ type: 'view', view: 'usb' }]);
    expect(p('adapters').actions).toEqual([{ type: 'view', view: 'adapters' }]);
    expect(p('open settings').actions).toEqual([{ type: 'view', view: 'settings' }]);
  });

  it('is deterministic', () => {
    const t = 'open both FortiGates in grid and start logging then bookmark "baseline"';
    expect(p(t)).toEqual(p(t));
    expect(p(t).actions.map((a) => a.type)).toEqual(['open', 'logging', 'bookmark']);
  });
});

describe('describeAction', () => {
  it('describes every action type', () => {
    expect(describeAction({ type: 'open', targets: [A, B], layout: { kind: 'grid' } })).toBe('Open FGT-LAB-A, FGT-LAB-B in grid');
    expect(describeAction({ type: 'open', targets: [], layout: { kind: 'grid', rows: 2, cols: 2 } })).toBe('Open nothing in grid 2×2');
    expect(describeAction({ type: 'close', targets: 'all' })).toBe('Close all terminals');
    expect(describeAction({ type: 'logging', on: true, targets: 'opened' })).toBe('Start logging on those terminals');
    expect(describeAction({ type: 'logging', on: false, targets: 'current' })).toBe('Stop logging on current terminal');
    expect(describeAction({ type: 'bookmark', comment: 'x', targets: 'current' })).toBe('Bookmark current terminal: “x”');
    expect(describeAction({ type: 'bookmark', comment: '', targets: 'current' })).toBe('Bookmark current terminal');
    expect(describeAction({ type: 'broadcast', on: 'toggle' })).toBe('Toggle broadcast');
    expect(describeAction({ type: 'broadcast', on: true })).toBe('Broadcast to selected panes');
    expect(describeAction({ type: 'broadcast', on: false })).toBe('Stop broadcast');
    expect(describeAction({ type: 'layout', layout: { kind: 'split', dir: 'row' } })).toBe('Layout: side by side');
    expect(describeAction({ type: 'layout', layout: { kind: 'split', dir: 'column' } })).toBe('Layout: stacked');
    expect(describeAction({ type: 'layout', layout: { kind: 'tabs' } })).toBe('Layout: tabs');
    expect(describeAction({ type: 'view', view: 'usb' })).toBe('Go to usb');
  });
});

describe('fuzzy', () => {
  it('matches subsequences and ranks word starts higher', () => {
    expect(fuzzyMatch('', 'anything')).toEqual({ score: 0, positions: [] });
    expect(fuzzyMatch('xyz', 'abc')).toBeNull();
    const m = fuzzyMatch('otl', 'Open terminal: FGT-LAB-A')!;
    expect(m.positions).toEqual([0, 5, 12]);
    const r = fuzzyFilter('fgta', ['Toggle broadcast', 'Open FGT-LAB-A', 'Open FGT-LAB-B'], (x) => x);
    expect(r[0]!.item).toBe('Open FGT-LAB-A');
    expect(r).toHaveLength(2);
    expect(fuzzyFilter('o', ['a', 'b'], (x) => x)).toEqual([]);
    expect(fuzzyFilter('open', ['open x', 'Open y'], (x) => x, 1)).toHaveLength(1);
    expect(fuzzyMatch('a b', 'a b')!.positions).toEqual([0, 2]);
  });
});
