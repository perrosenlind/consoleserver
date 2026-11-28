// User preferences (per browser). Persisted in localStorage.

import { effect, signal } from '@preact/signals';
import { safeLocalStorage, type KV } from '../api/clientId';
import { mergeBindings, type Bindings } from '../shortcuts/shortcuts';
import type { TimeZoneSetting } from '../util/format';

export type Theme = 'light' | 'dark' | 'auto';

export interface Settings {
  theme: Theme;
  /** 'browser' | 'UTC' | IANA; 'server' = use system/info timezone when known. */
  timezone: TimeZoneSetting | 'server';
  timestampsMs: boolean;
  showTimestamps: boolean;
  scrollback: number;
  fontSize: number;
  bindings: Bindings;
  breakDuration: string;
  confirmBroadcastPaste: boolean;
  /** macOS: treat Option as Meta (sends ESC+key). Off by default so Option types
   *  layout characters such as | @ [ ] { } \\ $ on Nordic/German keyboards. */
  optionIsMeta: boolean;
}

export const SCROLLBACK_MIN = 100;
export const SCROLLBACK_MAX = 200_000;

export const DEFAULT_SETTINGS: Settings = {
  theme: 'auto',
  timezone: 'server',
  timestampsMs: true,
  showTimestamps: false,
  scrollback: 10_000,
  fontSize: 13,
  bindings: mergeBindings(null),
  breakDuration: '250ms',
  confirmBroadcastPaste: true,
  optionIsMeta: false,
};

const KEY = 'csd.settings';

export function clampScrollback(n: unknown): number {
  const v = typeof n === 'number' && Number.isFinite(n) ? Math.round(n) : DEFAULT_SETTINGS.scrollback;
  return Math.max(SCROLLBACK_MIN, Math.min(SCROLLBACK_MAX, v));
}

export function parseSettings(v: unknown): Settings {
  const o = (typeof v === 'object' && v !== null ? v : {}) as Record<string, unknown>;
  const s: Settings = { ...DEFAULT_SETTINGS };
  if (o.theme === 'light' || o.theme === 'dark' || o.theme === 'auto') s.theme = o.theme;
  if (typeof o.timezone === 'string' && o.timezone) s.timezone = o.timezone;
  if (typeof o.timestampsMs === 'boolean') s.timestampsMs = o.timestampsMs;
  if (typeof o.showTimestamps === 'boolean') s.showTimestamps = o.showTimestamps;
  if ('scrollback' in o) s.scrollback = clampScrollback(o.scrollback);
  if (typeof o.fontSize === 'number' && o.fontSize >= 8 && o.fontSize <= 32) s.fontSize = Math.round(o.fontSize);
  s.bindings = mergeBindings(o.bindings);
  if (typeof o.breakDuration === 'string' && /^\d+(ms|s)$/.test(o.breakDuration)) s.breakDuration = o.breakDuration;
  if (typeof o.confirmBroadcastPaste === 'boolean') s.confirmBroadcastPaste = o.confirmBroadcastPaste;
  if (typeof o.optionIsMeta === 'boolean') s.optionIsMeta = o.optionIsMeta;
  return s;
}

export function loadSettings(kv: KV | null): Settings {
  try {
    const raw = kv?.getItem(KEY);
    return parseSettings(raw ? JSON.parse(raw) : null);
  } catch {
    return parseSettings(null);
  }
}

export function saveSettings(kv: KV | null, s: Settings): void {
  try {
    kv?.setItem(KEY, JSON.stringify(s));
  } catch {
    /* quota / private mode: ignore */
  }
}

export const settings = signal<Settings>(loadSettings(safeLocalStorage()));
/** Timezone reported by the server (system/info), used when settings.timezone === 'server'. */
export const serverTimeZone = signal<string | undefined>(undefined);

export function updateSettings(patch: Partial<Settings>): void {
  settings.value = { ...settings.value, ...patch };
  saveSettings(safeLocalStorage(), settings.value);
}

export function effectiveTimeZone(s: Settings = settings.value, server = serverTimeZone.value): TimeZoneSetting {
  return s.timezone === 'server' ? (server ?? 'browser') : s.timezone;
}

// ---- theme -----------------------------------------------------------------

export interface MediaLike {
  matches: boolean;
  addEventListener?(type: 'change', fn: () => void): void;
  removeEventListener?(type: 'change', fn: () => void): void;
}

export function resolveTheme(t: Theme, prefersDark: boolean): 'light' | 'dark' {
  return t === 'auto' ? (prefersDark ? 'dark' : 'light') : t;
}

/** Keeps <html data-theme> in sync with the setting and the OS preference. Returns a disposer. */
export function bindTheme(
  root: HTMLElement,
  media: MediaLike | null = typeof matchMedia === 'function' ? matchMedia('(prefers-color-scheme: dark)') : null,
  onChange?: (resolved: 'light' | 'dark') => void,
): () => void {
  const apply = () => {
    const resolved = resolveTheme(settings.value.theme, media?.matches ?? false);
    root.dataset.theme = resolved;
    root.dataset.themeSetting = settings.value.theme;
    root.style.colorScheme = resolved;
    resolvedTheme.value = resolved;
    onChange?.(resolved);
  };
  const stop = effect(apply);
  media?.addEventListener?.('change', apply);
  return () => {
    stop();
    media?.removeEventListener?.('change', apply);
  };
}

export const resolvedTheme = signal<'light' | 'dark'>('dark');
