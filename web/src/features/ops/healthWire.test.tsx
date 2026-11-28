import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { systemInfo } from '../../state/data';
import { toasts } from '../../state/toasts';
import { DEFAULT_THRESHOLDS, setOpsFetch } from './api';
import { HealthTab } from './HealthTab';
import { isServerThresholds, levelsFrom, normalizeDashboard, validateServerThresholds, type ServerThresholds } from './healthWire';
import { dashboard, opsBackend, type OpsBackend } from './testkit';

let be: OpsBackend;
beforeEach(() => {
  be = opsBackend();
});
afterEach(() => {
  cleanup();
  setOpsFetch(null);
});

const T0 = '2026-11-28T10:00:00Z';
/** Body of GET /api/v1/health/dashboard as internal/app/health serves it (JSON tags of types.go / monitor.go / series.go). */
function realDashboard(): Record<string, unknown> {
  return {
    ts: T0,
    agent: {
      ts: T0,
      cpu_percent: 23.5,
      mem_total_bytes: 2 ** 30,
      mem_available_bytes: 412 * 2 ** 20,
      temps: [{ zone: 'thermal_zone0', type: 'cpu-thermal', celsius: 58.4 }],
      storage: [
        { path: '/var/lib/csd', total_bytes: 29 * 2 ** 30, free_bytes: 18 * 2 ** 30, used_pct: 37.9 },
        { path: '/var/lib/csd/mnt/ssd', total_bytes: 240 * 2 ** 30, free_bytes: 26 * 2 ** 30, used_pct: 89.2 },
      ],
      throttle: { raw: 327680, under_voltage: false, freq_capped: false, throttled: false, soft_temp_limit: false, under_voltage_occurred: true, freq_capped_occurred: true, throttled_occurred: false, soft_temp_limit_occurred: false },
      net: [
        { name: 'eth0', mac: '02:00:00:00:00:01', up: true, oper_state: 'up', speed_mbps: 100, addrs: ['192.0.2.10/24'], mtu: 1500 },
        { name: 'eth1', up: false, oper_state: 'down', mtu: 1500 },
      ],
    },
    agent_at: T0,
    usb: { devices: 2, hubs: 1, adapters: 1, unstable: [], flapping: [] },
    services: ['broker', 'app', 'agent'].map((c) => ({ component: c, status: 'ok', version: '1.4.1', uptime: '73h12m5s' })),
    conditions: [
      { name: 'disk', active: true, severity: 'warning', since: T0, message: '/var/lib/csd/mnt/ssd is 89 % full', value: 89.2, threshold: 85 },
      { name: 'undervoltage_occurred', active: true, severity: 'notice', since: T0, message: 'Under-voltage occurred since boot' },
    ],
    series: { resolution: '1m0s', points: Array.from({ length: 5 }, (_, i) => ({ ts: new Date(Date.parse(T0) - (4 - i) * 60_000).toISOString(), cpu_pct: 20 + i, mem_avail_mib: 400, mem_used_pct: 60, temp_c: 58, disk_used_pct: 89, samples: 6 })) },
    thresholds: { ...TH_BASE },
  };
}

const TH_BASE = { temp_warn_c: 70, temp_crit_c: 80, temp_hysteresis_c: 3, mem_avail_warn_mib: 100, mem_avail_crit_mib: 50, mem_hysteresis_mib: 10, disk_warn_pct: 85, disk_crit_pct: 95, disk_hysteresis_pct: 2, cpu_warn_pct: 90, cpu_hysteresis_pct: 5, sustain: 3, adapter_flap_window: '10m0s', notify_targets: [], notify_min_severity: 'warning' };

const TH: ServerThresholds = { temp_warn_c: 70, temp_crit_c: 80, mem_avail_warn_mib: 100, mem_avail_crit_mib: 50, disk_warn_pct: 85, disk_crit_pct: 95, cpu_warn_pct: 90, sustain: 3, notify_targets: [] };

describe('normalizeDashboard (internal/app/health Dashboard)', () => {
  it('maps agent snapshot, services, conditions, series, usb and thresholds', () => {
    const d = normalizeDashboard(realDashboard());
    expect(d.snapshot.cpu).toBeGreaterThan(0);
    expect(d.snapshot.mem).toMatchObject({ total_bytes: 2 ** 30, used_bytes: 2 ** 30 - 412 * 2 ** 20 });
    expect(typeof d.snapshot.temp_c).toBe('number');
    expect(d.snapshot.storage[1]).toMatchObject({ name: '/var/lib/csd/mnt/ssd', used_percent: 89.2, used_bytes: 214 * 2 ** 30 });
    expect(d.snapshot.interfaces[0]).toEqual({ name: 'eth0', state: 'up', up: true, mac: '02:00:00:00:00:01', addresses: ['192.0.2.10/24'], speed_mbps: 100 });
    expect(d.snapshot.services.map((s) => s.name)).toEqual(['broker', 'app', 'agent']);
    expect(d.snapshot.power).toMatchObject({ available: true, undervoltage: false, undervoltage_occurred: true, freq_capped_occurred: true });
    expect(d.conditions.map((c) => c.id)).toEqual(['disk', 'undervoltage_occurred']);
    expect(d.series.cpu).toHaveLength(5);
    expect(typeof d.series.cpu[0]![0]).toBe('string');
    expect(d.usb_summary).toEqual({ devices: 2, hubs: 1, adapters: 1, unstable: [], flapping: [], error: undefined });
    expect(d.server_thresholds!.temp_warn_c).toBe(70);
    expect(d.thresholds!.temp_c).toEqual({ warning: 70, critical: 80 });
  });

  it('passes through the power source and partial flag', () => {
    const d = normalizeDashboard({ agent: { cpu_percent: 1, throttle: { raw: 65537, under_voltage: true, under_voltage_occurred: true, source: 'hwmon', partial: true } } });
    expect(d.snapshot.power).toMatchObject({ available: true, source: 'hwmon', partial: true, undervoltage: true, undervoltage_occurred: true, throttled: false });
  });

  it('tolerates a missing agent, inactive conditions and unknown shapes; passes the view model through', () => {
    const d = normalizeDashboard({ ts: '2026-11-28T10:00:00Z', agent_error: 'agent unreachable', conditions: [{ name: 'x', active: false }, { name: 'y', severity: 'critical' }], series: { points: [{ ts: 't', cpu_pct: 'bad' }] } });
    expect(d.snapshot).toMatchObject({ ts: '2026-11-28T10:00:00Z', temp_c: null, storage: [], interfaces: [], services: [], power: null });
    expect(Number.isNaN(d.snapshot.cpu as number)).toBe(true);
    expect(d.conditions).toEqual([{ id: 'y', severity: 'critical', message: 'y', since: '' }]);
    expect(d.series.cpu).toEqual([]);
    expect(d.thresholds).toEqual(DEFAULT_THRESHOLDS);
    expect(d.agent_error).toBe('agent unreachable');
    expect(d.usb_summary).toBeUndefined();
    expect(normalizeDashboard({ agent: { cpu_percent: 5, storage: [{ path: '/x', error: 'stat failed' }] } }).snapshot).toMatchObject({ power: { available: false }, storage: [{ name: '/x', status: 'error' }] });
    const vm = dashboard();
    expect(normalizeDashboard(vm)).toBe(vm);
    expect(normalizeDashboard(null).snapshot.storage).toEqual([]);
  });

  it('derives display levels and validates server thresholds', () => {
    expect(isServerThresholds(TH)).toBe(true);
    expect(isServerThresholds(DEFAULT_THRESHOLDS)).toBe(false);
    const l = levelsFrom(TH, 1000 * 2 ** 20);
    expect(l.mem_percent).toEqual({ warning: 90, critical: 95 });
    expect(l.cpu_percent).toEqual({ warning: 90, critical: 100 });
    expect(levelsFrom({ ...TH, cpu_warn_pct: 0 }).cpu_percent).toEqual({ warning: 100, critical: 100 });
    expect(levelsFrom(TH).mem_percent).toEqual(DEFAULT_THRESHOLDS.mem_percent); // total unknown
    expect(validateServerThresholds(TH)).toBeNull();
    expect(validateServerThresholds({ ...TH, temp_warn_c: NaN })).toMatch(/numbers/);
    expect(validateServerThresholds({ ...TH, temp_warn_c: 90 })).toMatch(/Temperature: warning/);
    expect(validateServerThresholds({ ...TH, temp_crit_c: 200 })).toMatch(/0 and 120/);
    expect(validateServerThresholds({ ...TH, mem_avail_warn_mib: 10 })).toMatch(/Memory/);
    expect(validateServerThresholds({ ...TH, mem_avail_warn_mib: 10, mem_avail_crit_mib: -1 })).toMatch(/negative/);
    expect(validateServerThresholds({ ...TH, disk_warn_pct: 99 })).toMatch(/Storage: warning/);
    expect(validateServerThresholds({ ...TH, disk_warn_pct: -1 })).toMatch(/0 and 100/);
    expect(validateServerThresholds({ ...TH, cpu_warn_pct: 101 })).toMatch(/CPU/);
  });
});

describe('HealthTab against the real dashboard JSON', () => {
  it('renders (no endless "Loading…"), shows system info, USB summary and edits server thresholds', async () => {
    let th: Record<string, unknown> = { ...TH_BASE };
    be.on('GET', '/health/dashboard', () => ({ ...realDashboard(), thresholds: th }));
    be.on('PUT', '/health/thresholds', (b) => (th = { ...th, ...(b as object) }));
    systemInfo.value = { version: '1.4.1', hostname: 'csd-lab', platform: 'linux/arm64', uptime: '1h' };
    render(<HealthTab />);
    expect(await screen.findByText(/89 % full/)).toBeTruthy();
    expect(screen.queryByText('Loading…')).toBeNull();
    expect(screen.getByText(/Sampled/)).toBeTruthy();
    expect(screen.getByText('csd-lab')).toBeTruthy();
    expect(screen.getByText('USB stable')).toBeTruthy();
    expect(screen.getByText('broker')).toBeTruthy();
    expect(screen.getByLabelText(/Memory 59\.8%/)).toBeTruthy();
    fireEvent.click(screen.getByText('Thresholds'));
    const t = screen.getByLabelText('Temperature warning') as HTMLInputElement;
    expect(t.value).toBe('70');
    fireEvent.input(t, { target: { value: '95' } });
    expect(screen.getByText(/Temperature: warning must be below critical/)).toBeTruthy();
    fireEvent.input(t, { target: { value: '' } });
    expect(screen.getByText('Enter numbers')).toBeTruthy();
    fireEvent.input(t, { target: { value: '65' } });
    fireEvent.click(screen.getByText('Save thresholds'));
    await waitFor(() => expect(th.temp_warn_c).toBe(65));
    const put = be.calls.find((c) => c.method === 'PUT' && c.path === '/health/thresholds')!.body as Record<string, unknown>;
    expect(put).toMatchObject({ temp_warn_c: 65, sustain: 3, notify_min_severity: 'warning', adapter_flap_window: '10m0s' }); // unknown fields sent back
    await waitFor(() => expect(toasts.value.some((x) => x.text === 'Thresholds saved')).toBe(true));
    fireEvent.click(screen.getByText('Thresholds'));
    fireEvent.click(screen.getByText('Cancel'));
    expect(screen.queryByLabelText('Health thresholds')).toBeNull();
  });

  it('shows agent errors and USB instability', async () => {
    be.on('GET', '/health/dashboard', () => ({ ts: '2026-11-28T10:00:00Z', agent_error: 'agent unreachable', usb: { devices: 1, hubs: 0, adapters: 1, unstable: ['1-1.2'], flapping: ['a-07'], error: 'topology failed' }, services: [], conditions: [], series: { points: [] }, thresholds: TH }));
    render(<HealthTab />);
    expect(await screen.findByText(/Host agent: agent unreachable/)).toBeTruthy();
    expect(screen.getByText('1-1.2')).toBeTruthy();
    expect(screen.getByText('a-07')).toBeTruthy();
    expect(screen.getByText('topology failed')).toBeTruthy();
    be.on('PUT', '/health/thresholds', () => ({ status: 400, body: { error: { code: 'invalid_argument', message: 'nope' } } }));
    fireEvent.click(screen.getByText('Thresholds'));
    fireEvent.click(screen.getByText('Save thresholds'));
    await waitFor(() => expect(toasts.value.some((x) => x.kind === 'error')).toBe(true));
  });
});
