import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { toasts } from '../../state/toasts';
import { DEFAULT_THRESHOLDS, setOpsFetch } from './api';
import { HealthTab, POWER_FLAGS, ThresholdsEditor, cpuPercent, memPercent, powerState, storagePercent, validateThresholds } from './HealthTab';
import { Meter, Sparkline, levelTone, pointTime, sampleRows, sparkGeom, toneFor } from './ui';
import { dashboard, opsBackend, type OpsBackend } from './testkit';

let be: OpsBackend;
beforeEach(() => {
  be = opsBackend();
});
afterEach(() => {
  cleanup();
  setOpsFetch(null);
});

describe('health helpers', () => {
  it('normalizes cpu/mem/storage', () => {
    expect(cpuPercent(undefined)).toBeNull();
    expect(cpuPercent(12)).toBe(12);
    expect(cpuPercent({ percent: 5 })).toBe(5);
    expect(cpuPercent({ percent: NaN })).toBeNull();
    expect(memPercent(null)).toBeNull();
    expect(memPercent(40)).toBe(40);
    expect(memPercent({ percent: 41 })).toBe(41);
    expect(memPercent({ used_bytes: 1, total_bytes: 4 })).toBe(25);
    expect(memPercent({})).toBeNull();
    expect(storagePercent({ used_percent: 3 })).toBe(3);
    expect(storagePercent({ used_bytes: 1, total_bytes: 2 })).toBe(50);
    expect(storagePercent({})).toBeNull();
  });

  it('classifies power flags', () => {
    const p = dashboard().snapshot.power!;
    expect(powerState(p, 'undervoltage')).toEqual({ tone: 'err', text: 'active now' });
    expect(powerState(p, 'throttled')).toEqual({ tone: 'warn', text: 'occurred since boot' });
    expect(powerState(p, 'freq_capped')).toEqual({ tone: 'ok', text: 'never since boot' });
    expect(powerState({ ...p, soft_temp_limit: true }, 'soft_temp_limit').tone).toBe('warn');
    expect(POWER_FLAGS).toHaveLength(4);
  });

  it('validates thresholds', () => {
    expect(validateThresholds(DEFAULT_THRESHOLDS)).toBeNull();
    expect(validateThresholds({ ...DEFAULT_THRESHOLDS, cpu_percent: { warning: 90, critical: 80 } })).toMatch(/below critical/);
    expect(validateThresholds({ ...DEFAULT_THRESHOLDS, temp_c: { warning: NaN, critical: 80 } })).toMatch(/numbers/);
    expect(validateThresholds({ ...DEFAULT_THRESHOLDS, mem_percent: { warning: 10, critical: 120 } })).toMatch(/between/);
  });

  it('tones and levels', () => {
    expect(levelTone(null, { warning: 1, critical: 2 })).toBe('off');
    expect(levelTone(3, { warning: 1, critical: 2 })).toBe('err');
    expect(levelTone(1, { warning: 1, critical: 2 })).toBe('warn');
    expect(levelTone(0, { warning: 1, critical: 2 })).toBe('ok');
    for (const [s, t] of [
      ['active', 'ok'],
      ['degraded', 'warn'],
      ['failed', 'err'],
      ['info', 'info'],
      ['weird', 'off'],
      [undefined, 'off'],
    ] as const)
      expect(toneFor(s)).toBe(t);
  });

  it('sparkline geometry', () => {
    expect(sparkGeom([[1, 1]], 10, 10)).toBeNull();
    const g = sparkGeom(
      [
        [1, 0],
        [2, 100],
      ],
      100,
      20,
      [0, 100],
    )!;
    expect(g.xs).toEqual([0, 100]);
    expect(g.ys[0]).toBeGreaterThan(g.ys[1]!);
    const flat = sparkGeom(
      [
        ['2026-01-01T00:00:00Z', 5],
        ['2026-01-01T01:00:00Z', 5],
      ],
      10,
      10,
    )!;
    expect(flat.max - flat.min).toBe(2);
    expect(pointTime(1)).toBe(1000);
    expect(pointTime(2e12)).toBe(2e12);
    const many = Array.from({ length: 100 }, (_, i) => [i, i] as [number, number]);
    expect(sampleRows(many, 10)).toHaveLength(11);
    expect(sampleRows(many.slice(0, 3), 10)).toHaveLength(3);
  });

  it('sparkline hover and keyboard readout', () => {
    const pts = Array.from({ length: 5 }, (_, i) => [1_700_000_000 + i * 60, i * 10] as [number, number]);
    render(<Sparkline points={pts} label="CPU" unit="%" domain={[0, 100]} threshold={30} />);
    const svg = screen.getByRole('img');
    expect(svg.getAttribute('aria-label')).toMatch(/min 0.0%, max 40.0%, latest 40.0%/);
    fireEvent.focus(svg);
    expect(screen.getByText(/· 40.0%/)).toBeTruthy();
    fireEvent.keyDown(svg, { key: 'ArrowLeft' });
    expect(screen.getByText(/· 30.0%/)).toBeTruthy();
    fireEvent.keyDown(svg, { key: 'ArrowRight' });
    fireEvent.keyDown(svg, { key: 'Home' });
    fireEvent.mouseMove(svg, { clientX: 0 });
    expect(screen.getByText(/· 0.0%/)).toBeTruthy();
    fireEvent.mouseLeave(svg);
    fireEvent.blur(svg);
    expect(screen.getByText(/24h · min/)).toBeTruthy();
  });

  it('meter exposes role and value', () => {
    render(<Meter value={50} label="x" level={{ warning: 60, critical: 90 }} />);
    expect(screen.getByRole('meter').getAttribute('aria-valuenow')).toBe('50');
    cleanup();
    render(<Meter value={null} label="y" />);
    expect(screen.getByRole('meter').getAttribute('aria-valuenow')).toBeNull();
    render(<Sparkline points={[]} label="z" unit="%" />);
    expect(screen.getByText('No history yet')).toBeTruthy();
  });
});

describe('HealthTab', () => {
  it('renders the dashboard', async () => {
    be.on('GET', '/health/dashboard', () => dashboard());
    render(<HealthTab />);
    await screen.findByText('Under-voltage now');
    // critical sorts first
    const items = screen.getAllByRole('listitem');
    expect(items[0]!.textContent).toMatch(/critical/);
    expect(screen.getByLabelText(/CPU 23.4%/)).toBeTruthy();
    expect(screen.getByLabelText(/Memory 50.0%/)).toBeTruthy();
    expect(screen.getByLabelText(/Temperature 72.5°C/)).toBeTruthy();
    expect(screen.getByText('active now')).toBeTruthy();
    expect(screen.getByText('csd-agent.service')).toBeTruthy();
    expect(screen.getByText('192.0.2.10/24')).toBeTruthy();
    expect(screen.getByText('FT000001')).toBeTruthy();
    expect(screen.getByText('failing')).toBeTruthy();
    expect(screen.getByText('down')).toBeTruthy();
    expect(screen.getByText(/load 0.40/)).toBeTruthy();
    expect(screen.getAllByText('Table view')).toHaveLength(3);
  });

  it('handles minimal snapshot and errors', async () => {
    be.on('GET', '/health/dashboard', () => dashboard({ conditions: [], snapshot: { cpu: 5, mem: 10, temp_c: null, storage: [], interfaces: [], usb: [], services: [], power: null } }));
    render(<HealthTab />);
    await screen.findByText('No active conditions');
    expect(screen.getByText(/not available on this platform/)).toBeTruthy();
    expect(screen.getByText('No USB devices.')).toBeTruthy();
    be.on('GET', '/health/dashboard', () => ({ status: 503, body: { error: { code: 'unavailable', message: 'agent down' } } }));
    fireEvent.click(screen.getByText('Refresh'));
    await screen.findByText(/agent down/);
  });

  it('shows only under-voltage when the power source is partial (hwmon)', async () => {
    const power = { available: true, partial: true, source: 'hwmon', undervoltage: false, throttled: false, freq_capped: false, soft_temp_limit: false, undervoltage_occurred: true, throttled_occurred: false, freq_capped_occurred: false, soft_temp_limit_occurred: false };
    be.on('GET', '/health/dashboard', () => dashboard({ conditions: [], snapshot: { cpu: 5, mem: 10, temp_c: null, storage: [], interfaces: [], usb: [], services: [], power } }));
    render(<HealthTab />);
    await screen.findByText('Under-voltage');
    expect(screen.queryByText(/not available on this platform/)).toBeNull();
    expect(screen.getByText('occurred since boot')).toBeTruthy();
    expect(screen.queryByText('Throttled')).toBeNull();
    expect(screen.getByTestId('power-partial').textContent).toMatch(/source: hwmon/);
  });

  it('edits thresholds', async () => {
    be.on('GET', '/health/dashboard', () => dashboard());
    be.on('PUT', '/health/thresholds', (b) => b);
    render(<HealthTab />);
    await screen.findByText('Under-voltage now');
    fireEvent.click(screen.getByText('Thresholds'));
    const w = screen.getByLabelText('CPU warning') as HTMLInputElement;
    expect(w.value).toBe('85');
    fireEvent.input(w, { target: { value: '99' } });
    expect(screen.getByText(/warning must be below critical/)).toBeTruthy();
    fireEvent.input(w, { target: { value: '' } });
    expect(screen.getByText(/enter numbers/)).toBeTruthy();
    fireEvent.input(w, { target: { value: '70' } });
    fireEvent.click(screen.getByText('Save thresholds'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT' && (c.body as { cpu_percent: { warning: number } }).cpu_percent.warning === 70)).toBe(true));
    await waitFor(() => expect(screen.queryByLabelText('Health thresholds')).toBeNull());
    expect(toasts.value.some((t) => t.text === 'Thresholds saved')).toBe(true);
    fireEvent.click(screen.getByText('Thresholds'));
    fireEvent.click(screen.getByText('Cancel'));
    expect(screen.queryByLabelText('Health thresholds')).toBeNull();
  });

  it('threshold save without echo keeps local value; failure toasts', async () => {
    let saved = null as unknown;
    be.on('PUT', '/health/thresholds', () => ({ status: 204 }));
    render(<ThresholdsEditor value={DEFAULT_THRESHOLDS} onSaved={(t) => (saved = t)} onCancel={() => {}} />);
    fireEvent.click(screen.getByText('Save thresholds'));
    await waitFor(() => expect(saved).toEqual(DEFAULT_THRESHOLDS));
    be.on('PUT', '/health/thresholds', () => ({ status: 400, body: { error: { code: 'invalid_argument', message: 'bad' } } }));
    fireEvent.click(screen.getByText('Save thresholds'));
    await waitFor(() => expect(toasts.value.some((t) => t.kind === 'error')).toBe(true));
  });
});
