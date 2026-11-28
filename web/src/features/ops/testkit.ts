// Test helpers for the ops feature: a fake backend whose routes also serve the
// multipart/binary transport (setOpsFetch), plus fixtures.

import { resetAll, type FakeBackend } from '../../test/fakes';
import { setOpsFetch, type HealthDashboard, type InspectResult, type PluginInfo, type PermissionSummary } from './api';

export interface OpsBackend extends FakeBackend {
  /** Raw (multipart/binary) calls seen by opsFetch. */
  raw: { method: string; path: string; query: URLSearchParams; form: FormData | null; body: unknown }[];
}

export function opsBackend(): OpsBackend {
  const be = resetAll() as OpsBackend;
  be.raw = [];
  setOpsFetch(async (input, init) => {
    const url = new URL(input, 'http://test');
    const method = init?.method ?? 'GET';
    const path = url.pathname.replace(/^\/api\/v1/, '');
    const form = init?.body instanceof FormData ? init.body : null;
    const body = form ? form : init?.body ? JSON.parse(String(init.body)) : undefined;
    be.raw.push({ method, path, query: url.searchParams, form, body });
    const r = be.routes.get(`${method} ${path}`);
    if (!r) return new Response(JSON.stringify({ error: { code: 'not_found', message: `no route ${method} ${path}` } }), { status: 404 });
    const out = r(body, url);
    if (out instanceof Response) return out;
    const env = out as { status?: number; body?: unknown };
    const isEnv = !!env && typeof env === 'object' && Object.keys(env).every((k) => k === 'status' || k === 'body') && (typeof env.status === 'number' || 'body' in env);
    const status = isEnv ? (env.status ?? 200) : 200;
    const payload = isEnv ? env.body : out;
    return new Response(payload === undefined ? null : JSON.stringify(payload), { status });
  });
  return be;
}

export function file(name = 'x.bin', content = 'data'): File {
  return new File([content], name, { type: 'application/octet-stream' });
}

const NOW = Math.floor(Date.parse('2026-11-28T10:00:00Z') / 1000);

export function dashboard(over: Partial<HealthDashboard> = {}): HealthDashboard {
  const s = (base: number): [number, number][] => Array.from({ length: 30 }, (_, i) => [NOW - (29 - i) * 300, base + (i % 5)]);
  return {
    snapshot: {
      ts: '2026-11-28T10:00:00Z',
      cpu: { percent: 23.4, load: [0.4, 0.3, 0.2] },
      mem: { used_bytes: 512 * 2 ** 20, total_bytes: 2 ** 30 },
      temp_c: 72.5,
      storage: [
        { target_id: 'local', mount_point: '/var/lib/csd', total_bytes: 100, used_bytes: 40 },
        { name: 'ssd', used_percent: 97, status: 'failing' },
      ],
      interfaces: [
        { name: 'eth0', state: 'up', addresses: ['192.0.2.10/24'], speed_mbps: 100, rx_bytes: 2048, tx_bytes: 1024 },
        { name: 'eth1', up: false },
      ],
      usb: [{ path: '1-1.2', vendor_id: '0403', product_id: '6001', manufacturer: 'FTDI', product: 'FT232R', serial: 'FT000001', speed: '12M' }],
      services: [
        { name: 'csd-agent', unit: 'csd-agent.service', active_state: 'active', sub_state: 'running', health: 'ok', since: '2026-11-27T10:00:00Z', restarts: 1 },
        { name: 'csd-app', state: 'failed' },
      ],
      power: { undervoltage: true, throttled: false, freq_capped: false, soft_temp_limit: false, undervoltage_occurred: true, throttled_occurred: true, freq_capped_occurred: false, soft_temp_limit_occurred: false },
    },
    conditions: [
      { id: 'c1', severity: 'warning', message: 'SSD nearly full', since: '2026-11-28T08:00:00Z' },
      { id: 'c2', severity: 'critical', message: 'Under-voltage now', since: '2026-11-28T09:00:00Z' },
    ],
    series: { cpu: s(20), mem: s(50), temp: s(60) },
    ...over,
  };
}

export function summary(over: Partial<PermissionSummary> = {}): PermissionSummary {
  return {
    plugin_id: 'p1',
    version: '1.0.0',
    permissions: [
      { capability: 'serial.read', risk: 'low', text: 'Read console output' },
      { capability: 'http.outbound', risk: 'high', text: 'HTTP to hooks.example' },
    ],
    limits: ['memory 32 MiB'],
    max_risk: 'high',
    text: '',
    ...over,
  };
}

export function plugin(over: Partial<PluginInfo> = {}): PluginInfo {
  return {
    id: 'p1',
    name: 'Plug One',
    version: '1.0.0',
    extension_points: ['fingerprinter'],
    status: 'enabled',
    enabled: true,
    approved: true,
    signature: { signed: true, key_id: 'k1', digest: 'ab' },
    permissions: summary({ max_risk: 'low' }),
    limits: { memory_pages: 512, call_timeout: '2s', max_instances: 1, host_call_budget: 256, kv_quota_bytes: 65536 },
    installed_at: '2026-11-01T00:00:00Z',
    updated_at: '2026-11-01T00:00:00Z',
    ...over,
  };
}

export function inspectResult(over: Partial<InspectResult> = {}): InspectResult {
  return {
    bundle_id: 'b1',
    current_version: '1.4.2',
    manifest: {
      bundle_id: 'b1',
      channel: 'stable',
      release_seq: 42,
      created_at: '2026-11-20T10:00:00Z',
      requires: { min_from_version: '1.3.0' },
      targets: [
        { type: 'core', version: '1.5.0', arch: 'linux/arm64', size: 1000, applicable: true },
        { type: 'core', version: '1.5.0', arch: 'linux/arm/v7', applicable: false },
      ],
      notes: 'notes here',
      health_gate: { timeout: '180s' },
    },
    signature: { status: 'trusted', key_id: 'KEY1' },
    impact: ['csd-app restarts'],
    ...over,
  };
}
