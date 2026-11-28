// GET /api/v1/health/dashboard as served by internal/app/health (Dashboard:
// {ts, agent:{cpu_percent, mem_total_bytes, mem_available_bytes, temps[],
// storage[], throttle, net[]}, agent_at, agent_error, usb:{devices, hubs,
// adapters, unstable, flapping}, services: contracts.Health[], conditions[],
// series:{resolution, points[]}, thresholds}) mapped onto the view model the
// Health tab renders. An already-normalised body ({snapshot,…}) passes through.

import type { Condition, HealthDashboard, HealthSnapshot, Level, Point, Thresholds } from './api';
import { DEFAULT_THRESHOLDS } from './api';

type Json = Record<string, unknown>;
const obj = (v: unknown): Json => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Json) : {});
const arr = (v: unknown): Json[] => (Array.isArray(v) ? v.map(obj) : []);
const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
const str = (v: unknown): string | undefined => (typeof v === 'string' && v ? v : undefined);
const MiB = 2 ** 20;

/** internal/app/health.Thresholds (JSON tags). Unknown fields are kept and sent back. */
export interface ServerThresholds {
  temp_warn_c: number;
  temp_crit_c: number;
  temp_hysteresis_c?: number;
  mem_avail_warn_mib: number;
  mem_avail_crit_mib: number;
  mem_hysteresis_mib?: number;
  disk_warn_pct: number;
  disk_crit_pct: number;
  disk_hysteresis_pct?: number;
  /** 0 disables the CPU condition. */
  cpu_warn_pct: number;
  cpu_hysteresis_pct?: number;
  sustain?: number;
  [k: string]: unknown;
}

export interface UsbSummary {
  devices: number;
  hubs: number;
  adapters: number;
  unstable: string[];
  flapping: string[];
  error?: string;
}

/** Extra fields the real backend adds to the view model. */
export interface DashboardExtra {
  server_thresholds?: ServerThresholds;
  usb_summary?: UsbSummary;
  agent_error?: string;
}

export function isServerThresholds(v: unknown): v is ServerThresholds {
  const t = obj(v);
  return typeof t.temp_warn_c === 'number' || typeof t.disk_warn_pct === 'number' || typeof t.mem_avail_warn_mib === 'number';
}

/** Display levels (percent / °C) derived from the server thresholds. */
export function levelsFrom(t: ServerThresholds, memTotalBytes?: number): Thresholds {
  const memPct = (mib: number): number => (memTotalBytes ? Math.max(0, Math.min(100, 100 - (mib * MiB * 100) / memTotalBytes)) : NaN);
  const memWarn = memPct(t.mem_avail_warn_mib);
  const memCrit = memPct(t.mem_avail_crit_mib);
  const lvl = (w: number, c: number, d: Level): Level => (Number.isFinite(w) && Number.isFinite(c) ? { warning: w, critical: c } : d);
  return {
    cpu_percent: t.cpu_warn_pct > 0 ? { warning: t.cpu_warn_pct, critical: Math.max(t.cpu_warn_pct, 100) } : { warning: 100, critical: 100 },
    mem_percent: lvl(memWarn, memCrit, DEFAULT_THRESHOLDS.mem_percent),
    temp_c: lvl(t.temp_warn_c, t.temp_crit_c, DEFAULT_THRESHOLDS.temp_c),
    storage_percent: lvl(t.disk_warn_pct, t.disk_crit_pct, DEFAULT_THRESHOLDS.storage_percent),
  };
}

export function normalizeDashboard(v: unknown): HealthDashboard & DashboardExtra {
  const d = obj(v);
  if (d.snapshot) return d as unknown as HealthDashboard; // already the view model (older contract / tests)
  const a = obj(d.agent);
  const total = num(a.mem_total_bytes);
  const avail = num(a.mem_available_bytes);
  const temps = arr(a.temps)
    .map((t) => num(t.celsius))
    .filter((x): x is number => x !== undefined);
  const th = obj(a.throttle);
  const hasAgent = Object.keys(a).length > 0;
  const snapshot: HealthSnapshot = {
    ts: str(a.ts) ?? str(d.agent_at) ?? str(d.ts),
    cpu: num(a.cpu_percent) ?? NaN,
    mem: total ? { total_bytes: total, used_bytes: avail !== undefined ? total - avail : undefined, percent: avail !== undefined ? ((total - avail) / total) * 100 : undefined } : NaN,
    temp_c: temps.length ? Math.max(...temps) : null,
    storage: arr(a.storage).map((s) => {
      const t = num(s.total_bytes);
      const f = num(s.free_bytes);
      return {
        name: str(s.path),
        total_bytes: t,
        used_bytes: t !== undefined && f !== undefined ? t - f : undefined,
        used_percent: num(s.used_pct),
        status: str(s.error) ? 'error' : undefined,
      };
    }),
    interfaces: arr(a.net).map((n) => ({
      name: String(n.name ?? ''),
      state: str(n.oper_state),
      up: n.up === true,
      mac: str(n.mac),
      addresses: Array.isArray(n.addrs) ? n.addrs.filter((x): x is string => typeof x === 'string') : [],
      speed_mbps: num(n.speed_mbps),
    })),
    usb: [],
    services: arr(d.services).map((h) => ({ name: String(h.component ?? ''), state: str(h.status), health: str(h.status), version: str(h.version) })),
    power: Object.keys(th).length
      ? {
          available: true,
          source: str(th.source),
          partial: th.partial === true,
          undervoltage: th.under_voltage === true,
          throttled: th.throttled === true,
          freq_capped: th.freq_capped === true,
          soft_temp_limit: th.soft_temp_limit === true,
          undervoltage_occurred: th.under_voltage_occurred === true,
          throttled_occurred: th.throttled_occurred === true,
          freq_capped_occurred: th.freq_capped_occurred === true,
          soft_temp_limit_occurred: th.soft_temp_limit_occurred === true,
        }
      : hasAgent
        ? { available: false, undervoltage: false, throttled: false, freq_capped: false, soft_temp_limit: false, undervoltage_occurred: false, throttled_occurred: false, freq_capped_occurred: false, soft_temp_limit_occurred: false }
        : null,
  };
  const conditions: Condition[] = arr(d.conditions)
    .filter((c) => c.active !== false)
    .map((c) => ({ id: String(c.name ?? c.id ?? ''), severity: String(c.severity ?? 'warning'), message: String(c.message ?? c.name ?? ''), since: String(c.since ?? '') }));
  const points = arr(obj(d.series).points);
  const pick = (k: string): Point[] =>
    points.flatMap((p) => {
      const t = str(p.ts);
      const val = num(p[k]);
      return t && val !== undefined ? [[t, val] as Point] : [];
    });
  const server = isServerThresholds(d.thresholds) ? (d.thresholds as ServerThresholds) : undefined;
  const u = obj(d.usb);
  return {
    snapshot,
    conditions,
    series: { cpu: pick('cpu_pct'), mem: pick('mem_used_pct'), temp: pick('temp_c') },
    thresholds: server ? levelsFrom(server, total) : DEFAULT_THRESHOLDS,
    server_thresholds: server,
    usb_summary: Object.keys(u).length
      ? {
          devices: num(u.devices) ?? 0,
          hubs: num(u.hubs) ?? 0,
          adapters: num(u.adapters) ?? 0,
          unstable: Array.isArray(u.unstable) ? u.unstable.map(String) : [],
          flapping: Array.isArray(u.flapping) ? u.flapping.map(String) : [],
          error: str(u.error),
        }
      : undefined,
    agent_error: str(d.agent_error),
  };
}

export function validateServerThresholds(t: ServerThresholds): string | null {
  const fin = (...xs: number[]) => xs.every((x) => Number.isFinite(x));
  if (!fin(t.temp_warn_c, t.temp_crit_c, t.mem_avail_warn_mib, t.mem_avail_crit_mib, t.disk_warn_pct, t.disk_crit_pct, t.cpu_warn_pct)) return 'Enter numbers';
  if (t.temp_warn_c >= t.temp_crit_c) return 'Temperature: warning must be below critical';
  if (t.temp_crit_c > 120 || t.temp_warn_c < 0) return 'Temperature: values must be between 0 and 120 °C';
  if (t.mem_avail_warn_mib <= t.mem_avail_crit_mib) return 'Memory: the warning level (available MiB) must be above the critical level';
  if (t.mem_avail_crit_mib < 0) return 'Memory: values must not be negative';
  if (t.disk_warn_pct >= t.disk_crit_pct) return 'Storage: warning must be below critical';
  if (t.disk_warn_pct < 0 || t.disk_crit_pct > 100) return 'Storage: values must be between 0 and 100 %';
  if (t.cpu_warn_pct < 0 || t.cpu_warn_pct > 100) return 'CPU: value must be between 0 (off) and 100 %';
  return null;
}
