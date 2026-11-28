// Shared building blocks for the Operations section: data loading hook,
// status pills, meters and an accessible inline-SVG sparkline.

import type { ComponentChildren } from 'preact';
import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { errorText } from '../../api/client';
import { effectiveTimeZone } from '../../state/settings';
import { toastError } from '../../state/toasts';
import { Icon } from '../../ui/Icon';
import { formatDateTime } from '../../util/format';
import type { Level, Point } from './api';

// ---------------------------------------------------------------- loading

export interface Loaded<T> {
  data: T | null;
  err: string | null;
  loading: boolean;
  reload: () => Promise<void>;
  set: (v: T) => void;
}

/** Load once (and every intervalMs when given); errors are kept, not thrown. */
export function useLoad<T>(fn: () => Promise<T>, intervalMs = 0, deps: unknown[] = []): Loaded<T> {
  const [data, setData] = useState<T | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const alive = useRef(true);
  const reload = useCallback(async () => {
    setLoading(true);
    try {
      const v = await fnRef.current();
      if (!alive.current) return;
      setData(v);
      setErr(null);
    } catch (e) {
      if (alive.current) setErr(errorText(e));
    } finally {
      if (alive.current) setLoading(false);
    }
  }, []);
  useEffect(() => {
    alive.current = true;
    void reload();
    const t = intervalMs > 0 ? setInterval(() => void reload(), intervalMs) : undefined;
    return () => {
      alive.current = false;
      if (t) clearInterval(t);
    };
  }, deps);
  return { data, err, loading, reload, set: setData };
}

export function LoadError({ err, what }: { err: string | null; what: string }) {
  if (!err) return null;
  return (
    <div class="callout callout-err" role="alert">
      Could not load {what}: {err}
    </div>
  );
}

// ---------------------------------------------------------------- status

export type Tone = 'ok' | 'warn' | 'err' | 'off' | 'info';

const TONE_ICON: Record<Tone, string> = { ok: 'info', warn: 'warn', err: 'warn', off: 'info', info: 'info' };

/** Status with icon + label: never colour alone. */
export function Status({ tone, children, title }: { tone: Tone; children: ComponentChildren; title?: string }) {
  return (
    <span class={`ops-status ops-tone-${tone}`} title={title}>
      <Icon name={TONE_ICON[tone]} size={12} />
      {children}
    </span>
  );
}

export function toneFor(s: string | undefined | null): Tone {
  switch ((s ?? '').toLowerCase()) {
    case 'ok':
    case 'active':
    case 'running':
    case 'enabled':
    case 'healthy':
    case 'trusted':
    case 'succeeded':
    case 'committed':
    case 'up':
    case 'mounted':
      return 'ok';
    case 'degraded':
    case 'warning':
    case 'activating':
    case 'reloading':
    case 'pending_approval':
    case 'update_pending_approval':
    case 'untrusted':
    case 'unsigned':
    case 'rolled_back':
    case 'running_job':
    case 'medium':
      return 'warn';
    case 'failing':
    case 'failed':
    case 'error':
    case 'critical':
    case 'revoked':
    case 'invalid':
    case 'high':
    case 'down':
      return 'err';
    case 'info':
    case 'notice':
    case 'low':
      return 'info';
    default:
      return 'off';
  }
}

/** Threshold tone for a value; higher is worse. */
export function levelTone(v: number | null | undefined, l: Level): Tone {
  if (v === null || v === undefined || !Number.isFinite(v)) return 'off';
  if (v >= l.critical) return 'err';
  if (v >= l.warning) return 'warn';
  return 'ok';
}

export const TONE_LABEL: Record<Tone, string> = { ok: 'normal', warn: 'warning', err: 'critical', off: 'unknown', info: 'info' };

// ---------------------------------------------------------------- meter

/** Horizontal usage bar with threshold ticks; role=meter for assistive tech. */
export function Meter({ value, max = 100, label, level, tone }: { value: number | null; max?: number; label: string; level?: Level; tone?: Tone }) {
  const pct = value === null || !Number.isFinite(value) ? 0 : Math.max(0, Math.min(100, (value / max) * 100));
  const t = tone ?? (level ? levelTone(value, level) : 'info');
  return (
    <div class="ops-meter" role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={max} aria-valuenow={value ?? undefined}>
      <div class={`ops-meter-fill ops-fill-${t}`} style={{ width: `${pct}%` }} />
      {level && (
        <>
          <span class="ops-meter-tick" style={{ left: `${(level.warning / max) * 100}%` }} title={`warning ${level.warning}`} />
          <span class="ops-meter-tick crit" style={{ left: `${(level.critical / max) * 100}%` }} title={`critical ${level.critical}`} />
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- sparkline

/** Point time → epoch ms (accepts seconds, ms, or RFC3339). */
export function pointTime(t: number | string): number {
  if (typeof t === 'string') return Date.parse(t);
  return t < 1e12 ? t * 1000 : t;
}

export interface SparkGeom {
  path: string;
  xs: number[];
  ys: number[];
  min: number;
  max: number;
}

/** Pure geometry for a sparkline: fixed y domain when given (e.g. 0–100 %). */
export function sparkGeom(points: Point[], w: number, h: number, domain?: [number, number]): SparkGeom | null {
  const pts = points.map(([t, v]) => [pointTime(t), v] as const).filter(([t, v]) => Number.isFinite(t) && Number.isFinite(v));
  if (pts.length < 2) return null;
  const t0 = pts[0]![0];
  const t1 = pts[pts.length - 1]![0];
  const vals = pts.map((p) => p[1]);
  let min = domain ? domain[0] : Math.min(...vals);
  let max = domain ? domain[1] : Math.max(...vals);
  if (max === min) {
    max += 1;
    min -= 1;
  }
  const pad = 2;
  const xs = pts.map(([t]) => (t1 === t0 ? 0 : ((t - t0) / (t1 - t0)) * w));
  const ys = pts.map(([, v]) => pad + (1 - (Math.max(min, Math.min(max, v)) - min) / (max - min)) * (h - 2 * pad));
  const path = xs.map((x, i) => `${i ? 'L' : 'M'}${x.toFixed(1)},${ys[i]!.toFixed(1)}`).join('');
  return { path, xs, ys, min, max };
}

/**
 * Single-series sparkline with a crosshair + tooltip on hover/focus and a
 * table fallback. Colour comes from the accent token (light/dark aware).
 */
export function Sparkline({ points, label, unit, domain, w = 220, h = 40, threshold }: { points: Point[]; label: string; unit: string; domain?: [number, number]; w?: number; h?: number; threshold?: number }) {
  const [hover, setHover] = useState<number | null>(null);
  const g = sparkGeom(points, w, h, domain);
  if (!g) return <div class="ops-spark-empty muted small">No history yet</div>;
  const tz = effectiveTimeZone();
  const valid = points.filter(([t, v]) => Number.isFinite(pointTime(t)) && Number.isFinite(v));
  const nearest = (x: number) => {
    let best = 0;
    for (let i = 1; i < g.xs.length; i++) if (Math.abs(g.xs[i]! - x) < Math.abs(g.xs[best]! - x)) best = i;
    return best;
  };
  const onMove = (e: MouseEvent) => {
    const r = (e.currentTarget as SVGElement).getBoundingClientRect();
    const x = r.width ? ((e.clientX - r.left) / r.width) * w : 0;
    setHover(nearest(x));
  };
  const onKey = (e: KeyboardEvent) => {
    const cur = hover ?? g.xs.length - 1;
    if (e.key === 'ArrowLeft') setHover(Math.max(0, cur - 1));
    else if (e.key === 'ArrowRight') setHover(Math.min(g.xs.length - 1, cur + 1));
    else return;
    e.preventDefault();
  };
  const hp = hover !== null ? valid[hover] : undefined;
  const fmt = (v: number) => `${v.toFixed(1)}${unit}`;
  const thY = threshold !== undefined && threshold >= g.min && threshold <= g.max ? 2 + (1 - (threshold - g.min) / (g.max - g.min)) * (h - 4) : null;
  const vals = valid.map((p) => p[1]);
  const summary = `${label}: min ${fmt(Math.min(...vals))}, max ${fmt(Math.max(...vals))}, latest ${fmt(vals[vals.length - 1]!)}`;
  return (
    <div class="ops-spark">
      <svg
        viewBox={`0 0 ${w} ${h}`}
        preserveAspectRatio="none"
        width="100%"
        height={h}
        role="img"
        aria-label={summary}
        tabIndex={0}
        onMouseMove={onMove}
        onMouseLeave={() => setHover(null)}
        onFocus={() => setHover(g.xs.length - 1)}
        onBlur={() => setHover(null)}
        onKeyDown={onKey}
      >
        {thY !== null && <line class="ops-spark-th" x1={0} x2={w} y1={thY} y2={thY} />}
        <path class="ops-spark-line" d={g.path} vector-effect="non-scaling-stroke" />
        {hover !== null && (
          <>
            <line class="ops-spark-x" x1={g.xs[hover]} x2={g.xs[hover]} y1={0} y2={h} vector-effect="non-scaling-stroke" />
            <circle class="ops-spark-dot" cx={g.xs[hover]} cy={g.ys[hover]} r={3} />
          </>
        )}
      </svg>
      <div class="ops-spark-tip small mono" aria-live="polite">
        {hp ? `${formatDateTime(new Date(pointTime(hp[0])), tz)} · ${fmt(hp[1])}` : `24h · min ${fmt(Math.min(...vals))} · max ${fmt(Math.max(...vals))}`}
      </div>
    </div>
  );
}

/** Downsample a series to at most n rows for the table view. */
export function sampleRows(points: Point[], n = 24): Point[] {
  if (points.length <= n) return points;
  const step = points.length / n;
  const out: Point[] = [];
  for (let i = 0; i < n; i++) out.push(points[Math.floor(i * step)]!);
  out.push(points[points.length - 1]!);
  return out;
}

// ---------------------------------------------------------------- misc

export function FilePick({ label, accept, onFile, disabled }: { label: string; accept?: string; onFile: (f: File | null) => void; disabled?: boolean }) {
  return (
    <label class="field">
      <span>{label}</span>
      <input type="file" accept={accept} aria-label={label} disabled={disabled} onChange={(e) => onFile((e.currentTarget as HTMLInputElement).files?.[0] ?? null)} />
    </label>
  );
}

export function Empty({ children }: { children: ComponentChildren }) {
  return <p class="muted small ops-empty">{children}</p>;
}

export function When({ v }: { v: string | undefined | null }) {
  return <span class="mono nowrap">{formatDateTime(v ?? null, effectiveTimeZone())}</span>;
}

/** Like attempt(), but distinguishes a void success from a failure. */
export async function attemptOk(fn: () => Promise<unknown>, prefix?: string): Promise<boolean> {
  try {
    await fn();
    return true;
  } catch (e) {
    toastError(e, prefix);
    return false;
  }
}
