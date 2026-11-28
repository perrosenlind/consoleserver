import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { errorText } from '../../../api/client';

export interface Loaded<T> {
  data: T;
  loading: boolean;
  error: string | null;
  reload: () => Promise<void>;
  set: (v: T | ((cur: T) => T)) => void;
}

/** Load data on mount (and when deps change); keeps the last good value on error. */
export function useLoad<T>(fn: () => Promise<T>, initial: T, deps: unknown[] = []): Loaded<T> {
  const [data, setData] = useState<T>(initial);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const alive = useRef(true);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const reload = useCallback(async () => {
    setLoading(true);
    try {
      const v = await fnRef.current();
      if (alive.current) {
        setData(v);
        setError(null);
      }
    } catch (e) {
      if (alive.current) setError(errorText(e));
    } finally {
      if (alive.current) setLoading(false);
    }
  }, []);
  useEffect(() => {
    alive.current = true;
    void reload();
    return () => {
      alive.current = false;
    };
  }, deps);
  return { data, loading, error, reload, set: setData };
}

/** Current time, re-rendered every `ms`. */
export function useNow(ms = 1000): number {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(t);
  }, [ms]);
  return now;
}

/** Debounced copy of a value. */
export function useDebounced<T>(v: T, ms = 250): T {
  const [d, setD] = useState(v);
  useEffect(() => {
    const t = setTimeout(() => setD(v), ms);
    return () => clearTimeout(t);
  }, [v, ms]);
  return d;
}

/** "4m 05s" style countdown; "expired" when past. */
export function countdown(untilIso: string | undefined, now = Date.now()): string {
  if (!untilIso) return '—';
  const t = Date.parse(untilIso);
  if (Number.isNaN(t)) return '—';
  let s = Math.floor((t - now) / 1000);
  if (s <= 0) return 'expired';
  const h = Math.floor(s / 3600);
  s -= h * 3600;
  const m = Math.floor(s / 60);
  s -= m * 60;
  const ss = String(s).padStart(2, '0');
  if (h > 0) return `${h}h ${String(m).padStart(2, '0')}m`;
  if (m > 0) return `${m}m ${ss}s`;
  return `${s}s`;
}
