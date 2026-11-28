import type { RefObject } from 'preact';
import { useLayoutEffect, useState } from 'preact/hooks';

/** Observed content width of an element (null until measured / without ResizeObserver). */
export function useWidth(ref: RefObject<HTMLElement | null>, key?: unknown): number | null {
  const [w, setW] = useState<number | null>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    setW(el.getBoundingClientRect().width || null);
    const ro = new ResizeObserver((entries) => {
      const e = entries[entries.length - 1];
      if (e) setW(Math.round(e.contentRect.width) || null);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [ref, key]);
  return w;
}
