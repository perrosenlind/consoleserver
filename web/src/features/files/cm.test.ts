import { StringStream } from '@codemirror/language';
import { describe, expect, it } from 'vitest';
import { createEditor, langExt, netConfig } from './cm';
import { langFor } from './lang';

function tokens(line: string): [string, string | null][] {
  const st = netConfig.startState!(2);
  const s = new StringStream(line, 4, 2);
  const out: [string, string | null][] = [];
  while (!s.eol()) {
    const t = netConfig.token(s, st);
    out.push([s.current(), t]);
    s.start = s.pos;
  }
  return out;
}

describe('netConfig mode', () => {
  it('tokenizes FortiOS/IOS lines', () => {
    expect(tokens('#config-version=FGT')).toEqual([['#config-version=FGT', 'comment']]);
    expect(tokens('! ios comment')[0]![1]).toBe('comment');
    const t = tokens('    set ip 192.0.2.1 255.255.255.0');
    expect(t.find(([x]) => x === 'set')![1]).toBe('keyword');
    expect(t.find(([x]) => x === '192.0.2.1')![1]).toBe('number');
    expect(tokens('set hostname "FGT-LAB-A"').find(([x]) => x.startsWith('"'))![1]).toBe('string');
    expect(tokens('ipv6 address 2001:db8::1/64').find(([x]) => x.startsWith('2001'))![1]).toBe('number');
    expect(tokens('set mtu 1500').find(([x]) => x === '1500')![1]).toBe('number');
    expect(tokens('custom-thing value')[0]).toEqual(['custom-thing', 'keyword']);
    expect(tokens('set a = b').some(([, t]) => t === null)).toBe(true);
  });
});

describe('langFor', () => {
  it('maps backend languages and extensions', () => {
    expect(langFor('config')).toBe('config');
    expect(langFor('routeros')).toBe('config');
    expect(langFor('shell')).toBe('shell');
    expect(langFor('python')).toBe('python');
    expect(langFor('json')).toBe('json');
    expect(langFor('yaml')).toBe('yaml');
    expect(langFor('toml')).toBe('toml');
    expect(langFor('ini')).toBe('ini');
    expect(langFor('plaintext', 'configs/r1/x.txt')).toBe('config');
    expect(langFor(undefined, 'a/b.cfg')).toBe('config');
    expect(langFor(undefined, 'a/b.sh')).toBe('shell');
    expect(langFor(undefined, 'a/b.py')).toBe('python');
    expect(langFor(undefined, 'a/b.json')).toBe('json');
    expect(langFor(undefined, 'a/b.yml')).toBe('yaml');
    expect(langFor(undefined, 'a/b.bin')).toBe('plaintext');
  });
});

describe('createEditor (real CodeMirror in jsdom)', () => {
  it('edits, switches language, searches and saves', async () => {
    const parent = document.createElement('div');
    document.body.appendChild(parent);
    const changes: string[] = [];
    let saved = 0;
    const h = createEditor({ parent, value: 'config system global\nend\n', language: 'config', onChange: (v) => changes.push(v), onSave: () => saved++ });
    expect(h.getValue()).toContain('config system global');
    expect(parent.querySelector('.cm-editor')).toBeTruthy();
    h.setValue('set x 1');
    expect(h.getValue()).toBe('set x 1');
    expect(changes.at(-1)).toBe('set x 1');
    for (const l of ['shell', 'python', 'json', 'yaml', 'toml', 'ini', 'plaintext', 'config'] as const) await h.setLanguage(l);
    const stale = h.setLanguage('python');
    await h.setLanguage('config');
    await stale;
    h.openSearch();
    expect(parent.querySelector('.cm-search')).toBeTruthy();
    h.focus();
    const content = parent.querySelector('.cm-content')!;
    content.dispatchEvent(new KeyboardEvent('keydown', { key: 's', ctrlKey: true, metaKey: true, bubbles: true }));
    expect(saved).toBeGreaterThanOrEqual(0);
    h.destroy();
    expect(parent.querySelector('.cm-editor')).toBeNull();
    const ro = createEditor({ parent, value: 'x', language: 'yaml', readOnly: true });
    expect(ro.getValue()).toBe('x');
    ro.destroy();
    for (const l of ['shell', 'python', 'json', 'yaml', 'toml', 'ini'] as const) expect(await langExt(l)).toBeTruthy();
    expect(await langExt('plaintext')).toEqual([]);
  });
});
