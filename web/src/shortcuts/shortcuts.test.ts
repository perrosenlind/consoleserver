import { describe, expect, it } from 'vitest';
import {
  DEFAULT_BINDINGS,
  eventToCombo,
  findConflicts,
  formatCombo,
  isMacPlatform,
  isReservedForApp,
  keyName,
  matchShortcut,
  mergeBindings,
  normalizeCombo,
  type KeyLike,
} from './shortcuts';

function ev(key: string, code: string, mods: Partial<KeyLike> = {}): KeyLike {
  return { key, code, ctrlKey: false, altKey: false, shiftKey: false, metaKey: false, ...mods };
}

describe('keyName', () => {
  it('uses physical codes for letters/digits (Alt on macOS changes e.key)', () => {
    expect(keyName(ev('∫', 'KeyB'))).toBe('B');
    expect(keyName(ev('1', 'Digit1'))).toBe('1');
    expect(keyName(ev('1', 'Numpad1'))).toBe('1');
    expect(keyName(ev('-', 'Minus'))).toBe('-');
    expect(keyName(ev('ArrowRight', 'ArrowRight'))).toBe('ArrowRight');
    expect(keyName(ev('Control', 'ControlLeft'))).toBeNull();
    expect(keyName({ key: 'x' })).toBe('X');
    expect(keyName({ key: 'Esc' })).toBe('Escape');
    expect(keyName({ key: '' })).toBeNull();
  });
});

describe('eventToCombo / normalizeCombo', () => {
  it('maps Ctrl to Mod off-mac and Cmd to Mod on mac', () => {
    expect(eventToCombo(ev('k', 'KeyK', { ctrlKey: true }), false)).toBe('Mod+K');
    expect(eventToCombo(ev('k', 'KeyK', { metaKey: true }), true)).toBe('Mod+K');
    expect(eventToCombo(ev('k', 'KeyK', { ctrlKey: true }), true)).toBe('Ctrl+K');
    expect(eventToCombo(ev('k', 'KeyK', { metaKey: true }), false)).toBe('Meta+K');
    expect(eventToCombo(ev('F', 'KeyF', { ctrlKey: true, shiftKey: true }), false)).toBe('Mod+Shift+F');
    expect(eventToCombo(ev('Shift', 'ShiftLeft', { shiftKey: true }), false)).toBeNull();
  });

  it('normalizes text combos', () => {
    expect(normalizeCombo('ctrl+alt+b', false)).toBe('Mod+Alt+B');
    expect(normalizeCombo('ctrl+alt+b', true)).toBe('Ctrl+Alt+B');
    expect(normalizeCombo('Cmd+K', true)).toBe('Mod+K');
    expect(normalizeCombo('Cmd+K', false)).toBe('Meta+K');
    expect(normalizeCombo('Shift+Option+Right', true)).toBe('Alt+Shift+ArrowRight');
    expect(normalizeCombo('Ctrl++', false)).toBe('Mod++');
    expect(normalizeCombo('Hyper+K', false)).toBeNull();
    expect(normalizeCombo('  ', false)).toBeNull();
    expect(normalizeCombo('Ctrl+', false)).toBeNull();
    expect(normalizeCombo('CmdOrCtrl+P', false)).toBe('Mod+P');
  });
});

describe('matchShortcut defaults', () => {
  const cases: Array<[string, KeyLike, boolean, string | null]> = [
    ['palette ctrl+k (linux)', ev('k', 'KeyK', { ctrlKey: true }), false, 'palette'],
    ['palette cmd+k (mac)', ev('k', 'KeyK', { metaKey: true }), true, 'palette'],
    ['next terminal', ev('ArrowRight', 'ArrowRight', { ctrlKey: true, altKey: true }), false, 'nextTerminal'],
    ['prev terminal mac', ev('ArrowLeft', 'ArrowLeft', { ctrlKey: true, altKey: true }), true, 'prevTerminal'],
    ['broadcast', ev('∫', 'KeyB', { ctrlKey: true, altKey: true }), true, 'broadcastToggle'],
    ['bookmark', ev('m', 'KeyM', { ctrlKey: true, altKey: true }), false, 'bookmark'],
    ['logging', ev('l', 'KeyL', { ctrlKey: true, altKey: true }), false, 'loggingToggle'],
    ['plain k', ev('k', 'KeyK'), false, null],
    ['ctrl+c is the device\'s', ev('c', 'KeyC', { ctrlKey: true }), false, null],
  ];
  for (const [name, e, mac, want] of cases) {
    it(name, () => expect(matchShortcut(DEFAULT_BINDINGS, e, mac)).toBe(want));
  }

  it('BREAK is unbound by default', () => {
    expect(DEFAULT_BINDINGS.break).toBeNull();
  });

  it('returns null for modifier-only events', () => {
    expect(matchShortcut(DEFAULT_BINDINGS, ev('Alt', 'AltLeft', { altKey: true }), false)).toBeNull();
  });
});

describe('formatCombo', () => {
  it('formats for each platform', () => {
    expect(formatCombo('Mod+K', true)).toBe('⌘K');
    expect(formatCombo('Mod+K', false)).toBe('Ctrl+K');
    expect(formatCombo('Ctrl+Alt+ArrowRight', true)).toBe('⌃⌥→');
    expect(formatCombo('Ctrl+Alt+ArrowLeft', false)).toBe('Ctrl+Alt+←');
    expect(formatCombo('Meta+X', false)).toBe('Win+X');
    expect(formatCombo(null)).toBe('—');
    expect(formatCombo('Bogus+X', false)).toBe('Bogus+X');
  });
});

describe('conflicts / merge / reserved', () => {
  it('finds conflicts after normalization', () => {
    const c = findConflicts({ ...DEFAULT_BINDINGS, bookmark: 'ctrl+alt+b', search: 'nonsense+x' }, false);
    expect(c).toEqual([['broadcastToggle', 'bookmark', 'Mod+Alt+B']]);
    expect(findConflicts(DEFAULT_BINDINGS, false)).toEqual([]);
    expect(findConflicts(DEFAULT_BINDINGS, true)).toEqual([]);
  });

  it('merges saved bindings over defaults safely', () => {
    expect(mergeBindings(null)).toEqual(DEFAULT_BINDINGS);
    const m = mergeBindings({ break: 'Ctrl+Alt+K', palette: null, bookmark: 'Hyper+Q', bogus: 'Ctrl+X', search: 5 }, false);
    expect(m.break).toBe('Ctrl+Alt+K');
    expect(m.palette).toBeNull();
    expect(m.bookmark).toBe(DEFAULT_BINDINGS.bookmark);
    expect(m.search).toBe(DEFAULT_BINDINGS.search);
    expect('bogus' in m).toBe(false);
  });

  it('only modifier combos are reserved for the app', () => {
    const b = { ...DEFAULT_BINDINGS, search: 'F3' };
    expect(isReservedForApp(b, ev('F3', 'F3'), false)).toBe(false);
    expect(isReservedForApp(b, ev('k', 'KeyK', { ctrlKey: true }), false)).toBe(true);
    expect(isReservedForApp(b, ev('c', 'KeyC', { ctrlKey: true }), false)).toBe(false);
  });

  it('detects mac platforms', () => {
    expect(isMacPlatform({ platform: 'MacIntel' })).toBe(true);
    expect(isMacPlatform({ platform: 'Linux x86_64' })).toBe(false);
    expect(isMacPlatform({ userAgent: 'Mozilla (iPad)' })).toBe(true);
    expect(isMacPlatform({})).toBe(false);
  });
});
