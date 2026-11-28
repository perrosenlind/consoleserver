import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { toasts } from '../../state/toasts';
import { answer } from '../../test/fakes';
import { DialogHost } from '../../ui/dialogs';
import { setOpsFetch } from './api';
import Operations, { OPS_TABS, opsTab, selectOpsTab } from './index';
import { SystemTab, power, restartService, serviceName } from './SystemTab';
import { opsBackend, type OpsBackend } from './testkit';

let be: OpsBackend;
beforeEach(() => {
  be = opsBackend();
  be.on('GET', '/system/info', () => ({ version: '1.4.2', hostname: 'csd-lab', platform: 'linux/arm64', uptime: '50h0m0s', model: 'Raspberry Pi 3 Model B+', boot_time: '2026-11-26T08:00:00Z' }));
  be.on('GET', '/system/services', () => ({
    items: [
      { name: 'csd-agent', unit: 'csd-agent.service', active_state: 'active', sub_state: 'running', health: 'ok', version: '1.4.2', since: '2026-11-27T00:00:00Z', restarts: 1 },
      { name: 'csd-recovery', state: 'inactive', restartable: false },
    ],
  }));
});
afterEach(() => {
  cleanup();
  setOpsFetch(null);
});
const dlg = () => within(screen.getByRole('dialog'));

describe('SystemTab', () => {
  it('shows info and services', async () => {
    render(<SystemTab />);
    await screen.findByText('csd-lab');
    expect(screen.getByText('Raspberry Pi 3 Model B+')).toBeTruthy();
    expect(screen.getByText('2d 2h')).toBeTruthy();
    expect(screen.getByText('active / running')).toBeTruthy();
    expect(screen.getAllByText('Restart')).toHaveLength(1);
    expect(serviceName({ name: 'x', unit: 'csd-app.service' })).toBe('csd-app');
  });

  it('restarts a service with confirmation', async () => {
    be.on('POST', '/system/services/csd-agent/restart', () => ({ status: 204 }));
    render(
      <>
        <SystemTab />
        <DialogHost />
      </>,
    );
    await screen.findByText('csd-lab');
    fireEvent.click(screen.getByText('Restart'));
    await screen.findByText('Restart csd-agent?');
    expect(screen.getByText(/Serial ports close/)).toBeTruthy();
    fireEvent.click(dlg().getByText('Restart'));
    await waitFor(() => expect(toasts.value.some((t) => /Restart of csd-agent requested/.test(t.text))).toBe(true));
    const p = restartService({ name: 'other' });
    await answer(false);
    expect(await p).toBe(false);
    be.on('POST', '/system/services/csd-app/restart', () => ({ status: 409, body: { error: { code: 'conflict', message: 'x' } } }));
    const p2 = restartService({ name: 'csd-app' });
    await answer(true);
    expect(await p2).toBe(false);
  });

  it('reboot needs a reason and typed confirmation', async () => {
    be.on('POST', '/system/reboot', () => ({ status: 202, body: {} }));
    render(
      <>
        <SystemTab />
        <DialogHost />
      </>,
    );
    await screen.findByText('csd-lab');
    fireEvent.click(screen.getByText('Reboot…'));
    await screen.findByText('Reboot csd-lab?');
    const btn = dlg().getByText('Reboot now') as HTMLButtonElement;
    fireEvent.input(screen.getByLabelText('confirmation text'), { target: { value: 'reboot' } });
    expect(btn.disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('Reason'), { target: { value: 'kernel update' } });
    expect(btn.disabled).toBe(false);
    fireEvent.click(btn);
    await waitFor(() => expect(be.calls.find((c) => c.path === '/system/reboot')!.body).toEqual({ reason: 'kernel update', confirm: true }));
  });

  it('shutdown warns about physical access; cancel and failure', async () => {
    render(<DialogHost />);
    const p = power('shutdown', 'h');
    await screen.findByText(/physical access/);
    fireEvent.click(dlg().getByText('Cancel'));
    expect(await p).toBe(false);
    be.on('POST', '/system/shutdown', () => ({ status: 403, body: { error: { code: 'risk_blocked', message: 'no' } } }));
    const p2 = power('shutdown', 'h');
    await answer({ reason: 'move' });
    expect(await p2).toBe(false);
    be.on('POST', '/system/shutdown', () => ({ status: 202 }));
    const p3 = power('shutdown', 'h');
    await screen.findByText('Shut down h?');
    fireEvent.input(screen.getByLabelText('Reason'), { target: { value: 'move rack' } });
    fireEvent.input(screen.getByLabelText('confirmation text'), { target: { value: 'SHUTDOWN' } });
    fireEvent.click(dlg().getByText('Shut down now'));
    expect(await p3).toBe(true);
  });

  it('errors and empty services', async () => {
    be.on('GET', '/system/services', () => ({ items: [] }));
    be.on('GET', '/system/info', () => ({ status: 500, body: { error: { code: 'internal', message: 'x' } } }));
    render(<SystemTab />);
    await screen.findByText('No services reported.');
    await screen.findByText(/Could not load system info/);
    fireEvent.click(screen.getByLabelText('Refresh services'));
  });
});

describe('Operations section', () => {
  it('renders tabs, switches and remembers the selection', async () => {
    be.on('GET', '/health/dashboard', () => ({ status: 503, body: { error: { code: 'unavailable', message: 'x' } } }));
    selectOpsTab('health');
    render(<Operations />);
    const tabs = screen.getAllByRole('tab');
    expect(tabs.map((t) => t.textContent)).toEqual(OPS_TABS.map((t) => t.label));
    expect(tabs[0]!.getAttribute('aria-selected')).toBe('true');
    fireEvent.click(screen.getByText('System'));
    expect(opsTab.value).toBe('system');
    expect(localStorage.getItem('csd.ops.tab')).toBe('system');
    await screen.findByText('csd-lab');
    fireEvent.keyDown(screen.getByRole('tablist'), { key: 'ArrowRight' });
    expect(opsTab.value).toBe('health');
    fireEvent.keyDown(screen.getByRole('tablist'), { key: 'ArrowLeft' });
    expect(opsTab.value).toBe('system');
    fireEvent.keyDown(screen.getByRole('tablist'), { key: 'Enter' });
    selectOpsTab('nope');
    expect(opsTab.value).toBe('system');
  });

  it('accepts an explicit tab prop', () => {
    be.on('GET', '/plugins', () => ({ items: [] }));
    render(<Operations tab="plugins" />);
    expect(screen.getByRole('tab', { selected: true }).textContent).toBe('Plugins');
  });
});
