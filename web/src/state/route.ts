// URL sub-routes: `#/<view>/<seg>/<seg>…`. The first path segment is the view
// (state/workspace.ts `currentView`); the rest live in `subRoute` (e.g.
// `#/settings/wireless` → view `settings`, sub `wireless`; `#/network/captures/rings`
// → sub `captures/rings`). Pages bind their tabs with `useSubTab`, so a reload
// restores the exact tab. Tab switches use history.replaceState (no history spam).

import { batch, effect, signal } from '@preact/signals';
import { useCallback } from 'preact/hooks';
import { ALIAS_ROUTES } from '../views/registry';
import { currentView } from './workspace';

/** Encoded sub-route after the view, without leading/trailing slash ('' = none). */
export const subRoute = signal<string>('');

export interface ParsedHash {
  view: string;
  sub: string;
}

/** Split `#/view/a/b` into view and the (still encoded) sub-route. */
export function parseHash(hash: string): ParsedHash {
  const path = hash.replace(/^#\/?/, '');
  const i = path.indexOf('/');
  const view = i < 0 ? path : path.slice(0, i);
  const sub = i < 0 ? '' : path.slice(i + 1).replace(/\/+$/, '');
  return { view, sub };
}

/** Decoded segments of an encoded sub-route; undecodable segments become ''. */
export function splitSub(sub: string): string[] {
  if (!sub) return [];
  return sub.split('/').map((s) => {
    try {
      return decodeURIComponent(s);
    } catch {
      return '';
    }
  });
}

/** Encode segments into a sub-route string; trailing empty segments are dropped. */
export function joinSub(segments: readonly string[]): string {
  const s = [...segments];
  while (s.length && !s[s.length - 1]) s.pop();
  return s.map(encodeURIComponent).join('/');
}

export function formatHash(view: string, sub = ''): string {
  return sub ? `#/${view}/${sub}` : `#/${view}`;
}

/** Decoded segment at `index` of the current sub-route ('' if absent). Reactive in components. */
export function subSegment(index: number): string {
  return splitSub(subRoute.value)[index] ?? '';
}

/** Write the hash for the current view/sub-route (replaceState; no history entry). */
export function syncHash(): void {
  if (typeof location === 'undefined') return;
  const h = formatHash(currentView.value, subRoute.value);
  if (location.hash !== h) history.replaceState(null, '', h);
}

/** Set segment `index` (deeper segments are dropped) and update the URL. */
export function setSubSegment(index: number, value: string): void {
  const segs = splitSub(subRoute.peek()).slice(0, index);
  while (segs.length < index) segs.push('');
  segs.push(value);
  subRoute.value = joinSub(segs);
  syncHash();
}

let prevView = currentView.peek();

/** Navigate to a view + sub-route (from the hash); aliases canonicalize (`approvals` → `policy/approvals`). */
export function applyRoute(view: string, sub = ''): void {
  const alias = ALIAS_ROUTES[view];
  const v = alias?.view ?? view;
  prevView = v;
  batch(() => {
    subRoute.value = sub || alias?.sub || '';
    currentView.value = v;
  });
}

// Programmatic `currentView.value = …`: canonicalize aliases and clear the
// sub-route when the view actually changes.
effect(() => {
  const v = currentView.value;
  const alias = ALIAS_ROUTES[v];
  if (alias) {
    prevView = alias.view;
    batch(() => {
      subRoute.value = alias.sub;
      currentView.value = alias.view;
    });
    return;
  }
  if (v !== prevView) {
    prevView = v;
    subRoute.value = '';
  }
});

/** Signal-like accessor for the validated segment at `index`; assigning writes the URL. */
export function segmentRef<T extends string>(valid: readonly T[], fallback: T | (() => T), index = 0): { value: T } {
  return {
    get value(): T {
      const s = subSegment(index);
      if ((valid as readonly string[]).includes(s)) return s as T;
      return typeof fallback === 'function' ? (fallback as () => T)() : fallback;
    },
    set value(t: T) {
      if (!(valid as readonly string[]).includes(t)) return;
      setSubSegment(index, t);
    },
  };
}

/** Tab state bound to URL segment `index`: [active tab, setter]. Invalid/missing segment → fallback. */
export function useSubTab<T extends string>(valid: readonly T[], fallback: T, index = 0): [T, (t: T) => void] {
  const seg = subSegment(index);
  const tab = (valid as readonly string[]).includes(seg) ? (seg as T) : fallback;
  const key = valid.join('|');
  const set = useCallback(
    (t: T) => {
      if ((valid as readonly string[]).includes(t)) setSubSegment(index, t);
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [index, key],
  );
  return [tab, set];
}
