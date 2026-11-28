// Configurable keyboard shortcuts (§28). Pure: no DOM access besides the
// shape of a KeyboardEvent, so matching is unit-tested.
//
// Combo syntax: modifiers in canonical order "Mod+Ctrl+Alt+Shift+Meta+<Key>".
// "Mod" means Cmd on macOS and Ctrl elsewhere. Keys use KeyboardEvent.code
// derived names (letters/digits independent of layout and of Alt on macOS).

export type ShortcutAction =
  | 'palette'
  | 'nextTerminal'
  | 'prevTerminal'
  | 'broadcastToggle'
  | 'bookmark'
  | 'loggingToggle'
  | 'break'
  | 'search'
  | 'fullscreen'
  | 'splitRow'
  | 'splitColumn'
  | 'newTab'
  | 'closePane'
  | 'clearTerminal';

export type Bindings = Record<ShortcutAction, string | null>;

export const ACTION_LABELS: Record<ShortcutAction, string> = {
  palette: 'Command palette',
  nextTerminal: 'Next terminal',
  prevTerminal: 'Previous terminal',
  broadcastToggle: 'Toggle broadcast',
  bookmark: 'Add bookmark',
  loggingToggle: 'Toggle logging',
  break: 'Send BREAK (asks for confirmation)',
  search: 'Search in terminal',
  fullscreen: 'Fullscreen pane',
  splitRow: 'Split side by side',
  splitColumn: 'Split stacked',
  newTab: 'New tab',
  closePane: 'Close pane',
  clearTerminal: 'Clear terminal view (local only)',
};

export const DEFAULT_BINDINGS: Bindings = {
  palette: 'Mod+K',
  nextTerminal: 'Ctrl+Alt+ArrowRight',
  prevTerminal: 'Ctrl+Alt+ArrowLeft',
  broadcastToggle: 'Ctrl+Alt+B',
  bookmark: 'Ctrl+Alt+M',
  loggingToggle: 'Ctrl+Alt+L',
  break: null, // deliberately unbound: BREAK can drop devices into ROM monitor
  search: 'Ctrl+Shift+F',
  fullscreen: 'Ctrl+Alt+F',
  splitRow: 'Ctrl+Alt+\\',
  splitColumn: 'Ctrl+Alt+-',
  newTab: 'Ctrl+Alt+T',
  closePane: null,
  clearTerminal: null, // unbound by default
};

export interface KeyLike {
  key: string;
  code?: string;
  ctrlKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
  metaKey: boolean;
}

const MODS = ['Mod', 'Ctrl', 'Alt', 'Shift', 'Meta'] as const;
type Mod = (typeof MODS)[number];

const MODIFIER_KEYS = new Set(['Control', 'Alt', 'Shift', 'Meta', 'OS', 'AltGraph', 'CapsLock', 'Fn']);

const CODE_NAMES: Record<string, string> = {
  Minus: '-',
  Equal: '=',
  BracketLeft: '[',
  BracketRight: ']',
  Backslash: '\\',
  Semicolon: ';',
  Quote: "'",
  Comma: ',',
  Period: '.',
  Slash: '/',
  Backquote: '`',
  Space: 'Space',
  IntlBackslash: '\\',
};

const KEY_ALIASES: Record<string, string> = {
  ' ': 'Space',
  Esc: 'Escape',
  Left: 'ArrowLeft',
  Right: 'ArrowRight',
  Up: 'ArrowUp',
  Down: 'ArrowDown',
  Del: 'Delete',
};

export function isMacPlatform(nav: { platform?: string; userAgent?: string } | undefined = globalThis.navigator): boolean {
  const p = nav?.platform || nav?.userAgent || '';
  return /Mac|iPhone|iPad/i.test(p);
}

/** Layout-independent key name for an event. */
export function keyName(e: Pick<KeyLike, 'key' | 'code'>): string | null {
  if (MODIFIER_KEYS.has(e.key)) return null;
  const code = e.code ?? '';
  if (/^Key[A-Z]$/.test(code)) return code.slice(3);
  if (/^Digit[0-9]$/.test(code)) return code.slice(5);
  if (/^Numpad[0-9]$/.test(code)) return code.slice(6);
  if (CODE_NAMES[code]) return CODE_NAMES[code]!;
  const k = KEY_ALIASES[e.key] ?? e.key;
  if (k.length === 1) return k.toUpperCase();
  return k || null;
}

/** Canonical combo string for an event, resolving Cmd/Ctrl into Mod on the given platform. */
export function eventToCombo(e: KeyLike, mac = isMacPlatform()): string | null {
  const k = keyName(e);
  if (!k) return null;
  const mods: Mod[] = [];
  const modKey = mac ? e.metaKey : e.ctrlKey;
  if (modKey) mods.push('Mod');
  if (e.ctrlKey && mac) mods.push('Ctrl');
  if (e.altKey) mods.push('Alt');
  if (e.shiftKey) mods.push('Shift');
  if (e.metaKey && !mac) mods.push('Meta');
  return [...mods, k].join('+');
}

/** Normalize user/config combo text into canonical form for the platform. Returns null if invalid. */
export function normalizeCombo(combo: string, mac = isMacPlatform()): string | null {
  const raw = combo.trim();
  if (!raw) return null;
  // Split on '+' but allow the key itself to be '+'
  const parts = raw.endsWith('++') ? [...raw.slice(0, -2).split('+'), '+'] : raw.split('+');
  const keyPart = parts.pop()?.trim();
  if (!keyPart) return null;
  const set = new Set<Mod>();
  for (const p of parts) {
    const m = p.trim().toLowerCase();
    if (m === 'mod' || m === 'cmdorctrl') set.add('Mod');
    else if (m === 'ctrl' || m === 'control') set.add(mac ? 'Ctrl' : 'Mod');
    else if (m === 'cmd' || m === 'command' || m === 'meta' || m === 'super' || m === 'win') set.add(mac ? 'Mod' : 'Meta');
    else if (m === 'alt' || m === 'option' || m === 'opt') set.add('Alt');
    else if (m === 'shift') set.add('Shift');
    else return null;
  }
  const k = KEY_ALIASES[keyPart] ?? keyPart;
  const key = k.length === 1 ? k.toUpperCase() : k;
  return [...MODS.filter((m) => set.has(m)), key].join('+');
}

/** Human display: "⌘K" style on mac, "Ctrl+K" elsewhere. */
export function formatCombo(combo: string | null, mac = isMacPlatform()): string {
  if (!combo) return '—';
  const n = normalizeCombo(combo, mac) ?? combo;
  const parts = n.split('+');
  const key = parts.pop()!;
  const pretty: Record<string, string> = { ArrowRight: '→', ArrowLeft: '←', ArrowUp: '↑', ArrowDown: '↓' };
  const k = pretty[key] ?? key;
  if (mac) {
    const sym: Record<string, string> = { Mod: '⌘', Ctrl: '⌃', Alt: '⌥', Shift: '⇧', Meta: '⌘' };
    return parts.map((p) => sym[p] ?? p).join('') + k;
  }
  const word: Record<string, string> = { Mod: 'Ctrl', Meta: 'Win' };
  return [...parts.map((p) => word[p] ?? p), k].join('+');
}

/** Returns the action bound to this event, if any. */
export function matchShortcut(bindings: Partial<Bindings>, e: KeyLike, mac = isMacPlatform()): ShortcutAction | null {
  const c = eventToCombo(e, mac);
  if (!c) return null;
  for (const [action, combo] of Object.entries(bindings) as [ShortcutAction, string | null][]) {
    if (combo && normalizeCombo(combo, mac) === c) return action;
  }
  return null;
}

/** Pairs of actions sharing the same combo. */
export function findConflicts(bindings: Partial<Bindings>, mac = isMacPlatform()): Array<[ShortcutAction, ShortcutAction, string]> {
  const seen = new Map<string, ShortcutAction>();
  const out: Array<[ShortcutAction, ShortcutAction, string]> = [];
  for (const [action, combo] of Object.entries(bindings) as [ShortcutAction, string | null][]) {
    if (!combo) continue;
    const n = normalizeCombo(combo, mac);
    if (!n) continue;
    const prev = seen.get(n);
    if (prev) out.push([prev, action, n]);
    else seen.set(n, action);
  }
  return out;
}

/** Merge persisted bindings over defaults, dropping unknown actions and invalid combos. */
export function mergeBindings(saved: unknown, mac = isMacPlatform()): Bindings {
  const out: Bindings = { ...DEFAULT_BINDINGS };
  if (typeof saved !== 'object' || saved === null) return out;
  for (const [k, v] of Object.entries(saved as Record<string, unknown>)) {
    if (!(k in DEFAULT_BINDINGS)) continue;
    if (v === null) out[k as ShortcutAction] = null;
    else if (typeof v === 'string' && normalizeCombo(v, mac)) out[k as ShortcutAction] = v;
  }
  return out;
}

/**
 * Combos the terminal must never swallow: they're app shortcuts. Plain keys
 * (no modifier) are never treated as shortcuts so typing always reaches the device.
 */
export function isReservedForApp(bindings: Partial<Bindings>, e: KeyLike, mac = isMacPlatform()): boolean {
  if (!e.ctrlKey && !e.altKey && !e.metaKey) return false;
  return matchShortcut(bindings, e, mac) !== null;
}
