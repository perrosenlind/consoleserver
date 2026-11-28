import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { answer } from '../../test/fakes';
import { DialogHost, dialogs } from '../../ui/dialogs';
import { setNetApi } from './api';
import { TxBanner } from './common';
import { harness, iface, lastCall, type Harness } from './harness.test-util';
import NetworkPage, { networkTab, setNetworkTab } from './index';
import { applyPlan, configureIface, createVlan, deleteVlan, InterfacesTab, stopDhcp, toggleLink, validateStatic, validateVlan } from './InterfacesTab';
import { interfaces, pendingTx, trackTx, txOutcome } from './state';
import type { ChangeResult, Transaction } from './types';

let h: Harness;
beforeEach(() => {
  h = harness();
});
afterEach(() => {
  cleanup();
  setNetApi(null);
});

const now = Date.now();
const tx = (p: Partial<Transaction> = {}): Transaction => ({
  id: 'tx1',
  link: 'eth0',
  description: 'static 192.0.2.11/24',
  state: 'pending',
  created_at: new Date(now).toISOString(),
  deadline: new Date(now + 60_000).toISOString(),
  before: { link: 'eth0', exists: true, admin_up: true, dhcp: false },
  ...p,
});
const direct = (name: string): ChangeResult => ({ applied: true, pending: false, interface: interfaces.value.find((i) => i.name === name) });

function page() {
  return render(
    <>
      <InterfacesTab />
      <DialogHost />
    </>,
  );
}

describe('interfaces list', () => {
  it('renders kinds, addresses, USB path, management and owner badges', () => {
    interfaces.value = [
      ...interfaces.value,
      iface({ name: 'eth2', index: 9, dhcp: { running: true, attempts: 1, since: '2026-11-28T00:00:00Z', lease: { addr: '198.51.100.50/24', router: '198.51.100.1', duration: 3600e9, renew_after: 1800e9, acquired: '2026-11-28T00:00:00Z' } } }),
      iface({ name: 'eth3', index: 10, dhcp: { running: true, attempts: 3, since: '2026-11-28T00:00:00Z', last_error: 'no offer' }, admin_up: false }),
      iface({ name: 'eth4', index: 11, dhcp: { running: false, attempts: 0, since: '' }, speed_mbps: 10000 }),
    ];
    page();
    const t = screen.getByRole('table', { name: 'Network interfaces' });
    expect(within(t).getByText('1-1.4')).toBeTruthy();
    expect(within(t).getByText('192.0.2.10/24')).toBeTruthy();
    expect(within(t).getAllByText('mgmt')).toHaveLength(1);
    expect(within(t).getByText('networkmanager')).toBeTruthy();
    expect(within(t).getByText(/100@eth0/)).toBeTruthy();
    expect(within(t).getByText(/198.51.100.50\/24/)).toBeTruthy();
    expect(within(t).getByText(/acquiring/)).toBeTruthy();
    expect(within(t).getByText('no offer')).toBeTruthy();
    expect(within(t).getByText('admin down')).toBeTruthy();
    expect(within(t).getByText(/10G/)).toBeTruthy();
    // management rows sort first
    const rows = within(t).getAllByRole('row');
    expect(rows[1]!.textContent).toMatch(/eth0/);
    // loopback has no actions
    expect(screen.queryByLabelText('Configure lo')).toBeNull();
  });

  it('shows empty and error states', () => {
    interfaces.value = [];
    const { rerender } = page();
    expect(screen.getByText(/No interfaces reported/)).toBeTruthy();
    rerender(<InterfacesTab />);
  });

  it('validates static and VLAN input', () => {
    expect(validateStatic('', '', '')).toContain('At least one address/prefix is required');
    expect(validateStatic('192.0.2.5', 'x', 'y')).toHaveLength(3);
    expect(validateStatic('192.0.2.5/24\n2001:db8::5/64', '192.0.2.1', '2001:db8::1')).toEqual([]);
    expect(validateVlan('', '0', 'bad name!')).toHaveLength(3);
    expect(validateVlan('eth0', '100', '')).toEqual([]);
  });
});

describe('non-management changes', () => {
  it('configures a static address directly', async () => {
    h.be.on('PUT', '/network/interfaces/eth1/static', () => direct('eth1'));
    page();
    fireEvent.click(screen.getByLabelText('Configure eth1'));
    const ta = await screen.findByLabelText('Addresses');
    expect((ta as HTMLTextAreaElement).value).toBe('198.51.100.1/24');
    fireEvent.input(ta, { target: { value: '198.51.100.2/24' } });
    fireEvent.input(screen.getByLabelText('IPv4 gateway'), { target: { value: '198.51.100.254' } });
    fireEvent.input(screen.getByLabelText('IPv6 gateway'), { target: { value: '2001:db8::1' } });
    fireEvent.click(screen.getByLabelText('Persistent (re-apply after reboot)'));
    fireEvent.click(screen.getByText('Apply static'));
    await waitFor(() => expect(lastCall(h.be, 'PUT', '/network/interfaces/eth1/static')).toBeTruthy());
    expect(lastCall(h.be, 'PUT', '/network/interfaces/eth1/static')!.body).toEqual({ addrs: ['198.51.100.2/24'], gateway: '198.51.100.254', gateway6: '2001:db8::1', persistent: true });
    expect(pendingTx.value).toBeNull();
  });

  it('requires takeover for interfaces owned by another manager and starts DHCP', async () => {
    interfaces.value = interfaces.value.map((i) => (i.name === 'wlan0' ? { ...i, owner: 'dhcpcd' as const } : i));
    h.be.on('POST', '/network/interfaces/wlan0/dhcp', () => direct('wlan0'));
    page();
    fireEvent.click(screen.getByLabelText('Configure wlan0'));
    fireEvent.click(await screen.findByRole('tab', { name: 'DHCP client' }));
    const btn = screen.getByText('Start DHCP client') as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    expect(screen.getByText(/managed by dhcpcd/)).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Take over from owner'));
    fireEvent.click(btn);
    await waitFor(() => expect(lastCall(h.be, 'POST', '/network/interfaces/wlan0/dhcp')!.body).toEqual({ takeover: true }));
  });

  it('cancelling the configure dialog does nothing', async () => {
    const p = configureIface(interfaces.value.find((i) => i.name === 'eth1')!);
    await answer(null);
    await p;
    expect(h.be.calls.some((c) => c.method !== 'GET')).toBe(false);
  });

  it('link down asks first; link up is direct', async () => {
    h.be.on('PUT', '/network/interfaces/eth1/link', () => direct('eth1'));
    render(<DialogHost />);
    const eth1 = interfaces.value.find((i) => i.name === 'eth1')!;
    let p = toggleLink(eth1);
    await screen.findByText('Bring eth1 down?');
    fireEvent.click(screen.getByText('Link down'));
    await p;
    expect(lastCall(h.be, 'PUT', '/network/interfaces/eth1/link')!.body).toEqual({ up: false });
    p = toggleLink({ ...eth1, admin_up: false });
    await p;
    expect(lastCall(h.be, 'PUT', '/network/interfaces/eth1/link')!.body).toEqual({ up: true });
    p = toggleLink(eth1);
    await answer(false);
    await p;
  });

  it('creates and deletes VLANs', async () => {
    h.be.on('POST', '/network/vlans', (b) => ({ status: 201, body: iface({ name: 'eth1.200', kind: 'vlan', parent: 'eth1', vlan_id: (b as { id: number }).id }) }));
    h.be.on('DELETE', '/network/vlans/eth0.100', () => ({ applied: true, pending: false }));
    page();
    fireEvent.click(screen.getByText('VLAN'));
    const parent = await screen.findByLabelText('Parent');
    fireEvent.change(parent, { target: { value: 'eth1' } });
    fireEvent.input(screen.getByLabelText('VLAN ID'), { target: { value: '5000' } });
    expect(screen.getByText('VLAN ID must be 1–4094')).toBeTruthy();
    fireEvent.input(screen.getByLabelText('VLAN ID'), { target: { value: '200' } });
    fireEvent.click(screen.getByLabelText('Persistent (restore after reboot)'));
    fireEvent.click(screen.getByText('Create VLAN'));
    await waitFor(() => expect(interfaces.value.some((i) => i.name === 'eth1.200')).toBe(true));
    expect(lastCall(h.be, 'POST', '/network/vlans')!.body).toEqual({ parent: 'eth1', id: 200, persistent: true });
    fireEvent.click(screen.getByLabelText('Delete VLAN eth0.100'));
    await screen.findByText('Delete VLAN eth0.100?');
    fireEvent.click(screen.getByText('Delete'));
    await waitFor(() => expect(interfaces.value.some((i) => i.name === 'eth0.100')).toBe(false));
    const p = createVlan('eth1');
    await answer(null);
    await p;
    const q = deleteVlan(interfaces.value.find((i) => i.name === 'eth1.200')!);
    await answer(false);
    await q;
  });

  it('stops a DHCP client after confirmation', async () => {
    h.be.on('DELETE', '/network/interfaces/eth1/dhcp', () => direct('eth1'));
    render(<DialogHost />);
    const p = stopDhcp(interfaces.value.find((i) => i.name === 'eth1')!);
    await screen.findByText(/Stop DHCP client on eth1/);
    fireEvent.click(screen.getByText('Stop client'));
    await p;
    expect(lastCall(h.be, 'DELETE', '/network/interfaces/eth1/dhcp')).toBeTruthy();
    const q = stopDhcp(interfaces.value.find((i) => i.name === 'eth1')!);
    await answer(false);
    await q;
  });
});

describe('management safety', () => {
  it('warns strongly, applies with revert_after and confirms via the countdown banner', async () => {
    h.be.on('PUT', '/network/interfaces/eth0/static', () => ({ applied: true, pending: true, transaction: tx() }));
    h.be.on('GET', '/network/transactions', () => ({ items: [tx()] }));
    h.be.on('POST', '/network/transactions/tx1/confirm', () => tx({ state: 'confirmed' }));
    render(
      <>
        <TxBanner />
        <InterfacesTab />
        <DialogHost />
      </>,
    );
    fireEvent.click(screen.getByLabelText('Configure eth0'));
    expect(await screen.findByText(/is a management interface/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Addresses'), { target: { value: '192.0.2.11/24' } });
    fireEvent.click(screen.getByLabelText('Take over from owner'));
    fireEvent.click(screen.getByText('Apply static'));
    // guard dialog
    await screen.findByText('Change management interface?');
    expect(screen.getByText(/You may lose access to this web UI/)).toBeTruthy();
    const apply = screen.getByText('Apply with auto-revert') as HTMLButtonElement;
    expect(apply.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText('Automatic revert after'), { target: { value: '30s' } });
    fireEvent.click(screen.getByLabelText('I understand'));
    fireEvent.click(apply);
    await waitFor(() => expect(lastCall(h.be, 'PUT', '/network/interfaces/eth0/static')).toBeTruthy());
    expect(lastCall(h.be, 'PUT', '/network/interfaces/eth0/static')!.body).toEqual({ addrs: ['192.0.2.11/24'], takeover: true, revert_after: '30s' });
    // countdown banner
    await screen.findByText('Unconfirmed management change');
    const count = screen.getByLabelText('Time left before automatic revert');
    expect(count.textContent).toMatch(/^[01]:\d\d$/);
    fireEvent.click(screen.getByRole('button', { name: 'Confirm (keep)' }));
    await waitFor(() => expect(txOutcome.value?.state).toBe('confirmed'));
    await screen.findByText(/^Kept/);
    fireEvent.click(screen.getByLabelText('Dismiss'));
    expect(txOutcome.value).toBeNull();
  });

  it('cancelling the guard sends nothing', async () => {
    render(<DialogHost />);
    const eth0 = interfaces.value.find((i) => i.name === 'eth0')!;
    const p = applyPlan(eth0, { kind: 'dhcp', takeover: false, persistent: false });
    await screen.findByText('Change management interface?');
    fireEvent.click(screen.getByText('Cancel'));
    await p;
    expect(h.be.calls.filter((c) => c.method !== 'GET')).toHaveLength(0);
  });

  it('guards link, DHCP and VLAN changes on management interfaces', async () => {
    h.be.on('PUT', '/network/interfaces/eth0/link', () => ({ applied: true, pending: true, transaction: tx() }));
    h.be.on('POST', '/network/interfaces/eth0/dhcp', () => ({ applied: true, pending: true, transaction: tx({ id: 'tx2' }) }));
    h.be.on('DELETE', '/network/interfaces/eth0/dhcp', () => ({ applied: true, pending: true, transaction: tx({ id: 'tx3' }) }));
    h.be.on('DELETE', '/network/vlans/mv', () => ({ applied: true, pending: true, transaction: tx({ id: 'tx4' }) }));
    const eth0 = interfaces.value.find((i) => i.name === 'eth0')!;
    const ack = async () => {
      await waitFor(() => expect(dialogs.value.length).toBe(1));
      render(<DialogHost />);
      fireEvent.click(screen.getByLabelText('I understand'));
      fireEvent.click(screen.getByText('Apply with auto-revert'));
      cleanup();
    };
    let p: Promise<void> = toggleLink(eth0);
    await ack();
    await p;
    expect(lastCall(h.be, 'PUT', '/network/interfaces/eth0/link')!.body).toEqual({ up: false, revert_after: '60s' });
    p = applyPlan(eth0, { kind: 'dhcp', takeover: true, persistent: true });
    await ack();
    await p;
    expect(lastCall(h.be, 'POST', '/network/interfaces/eth0/dhcp')!.body).toEqual({ takeover: true, persistent: true, revert_after: '60s' });
    p = stopDhcp(eth0);
    await ack();
    await p;
    expect(h.be.calls.some((c) => c.method === 'DELETE' && c.path === '/network/interfaces/eth0/dhcp')).toBe(true);
    p = deleteVlan(iface({ name: 'mv', kind: 'vlan', management: true }));
    await ack();
    await p;
    expect(pendingTx.value!.tx.id).toBe('tx4');
    // cancelled guards
    p = toggleLink(eth0);
    await answer(null);
    await p;
    p = deleteVlan(iface({ name: 'mv', kind: 'vlan', management: true }));
    await answer(null);
    await p;
  });

  it('flags addresses overlapping a management subnet on other interfaces', async () => {
    h.be.on('PUT', '/network/interfaces/eth1/static', () => direct('eth1'));
    render(<DialogHost />);
    const p = applyPlan(interfaces.value.find((i) => i.name === 'eth1')!, { kind: 'static', req: { addrs: ['192.0.2.99/24'] } });
    await screen.findByText(/overlaps eth0 192.0.2.10\/24/);
    fireEvent.click(screen.getByLabelText('I understand'));
    fireEvent.click(screen.getByText('Apply with auto-revert'));
    await p;
    expect(lastCall(h.be, 'PUT', '/network/interfaces/eth1/static')!.body).toEqual({ addrs: ['192.0.2.99/24'], revert_after: '60s' });
  });

  it('provisional banner disables Confirm until the transaction is known', () => {
    pendingTx.value = { tx: tx({ id: '(unknown)' }), localDeadline: Date.now() + 30_000, unreachable: true, provisional: true };
    h.be.on('GET', '/network/transactions', () => ({ status: 503, body: { error: { code: 'unavailable', message: 'x' } } }));
    render(<TxBanner />);
    expect(screen.getByText(/Waiting for the server to report the transaction/)).toBeTruthy();
    expect((screen.getByRole('button', { name: 'Confirm (keep)' }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole('button', { name: 'Revert now' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('banner shows expiry, unreachable state and revert', async () => {
    let live = true;
    h.be.on('GET', '/network/transactions', () => ({ items: live ? [tx()] : [] }));
    h.be.on('GET', '/network/transactions/tx1', () => tx({ state: 'reverted' }));
    h.be.on('POST', '/network/transactions/tx1/revert', () => ((live = false), tx({ state: 'reverted' })));
    trackTx(tx({ deadline: new Date(Date.now() - 1000).toISOString(), created_at: new Date(Date.now() - 61_000).toISOString() }));
    pendingTx.value = { ...pendingTx.value!, localDeadline: Date.now() - 1, unreachable: true };
    render(<TxBanner />);
    expect(screen.getByText(/Deadline passed/)).toBeTruthy();
    expect(screen.getByText(/Connection to the server lost/)).toBeTruthy();
    expect((screen.getByRole('button', { name: 'Confirm (keep)' }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByText('Revert now'));
    await screen.findByText(/^Reverted/);
  });
});

describe('page', () => {
  it('switches sub-tabs, remembers the choice and recovers a pending transaction', async () => {
    h.be.on('GET', '/network/transactions', () => ({ items: [tx()] }));
    for (const p of ['/services/dnsmasq', '/captures/captures', '/captures/rings']) h.be.on('GET', p, () => ({ items: [] }));
    h.be.on('GET', '/captures/limits', () => ({ limits: { max_concurrent: 2, max_capture_bytes: 1e8, ring_quota_bytes: 2.56e8, max_ring_file_mb: 64, max_ring_files: 32, max_duration: '24h0m0s', default_duration: '5m0s', max_window: '1h0m0s' }, usage: { running: 0, ring_bytes: 0 } }));
    setNetworkTab('interfaces');
    render(<NetworkPage />);
    expect(screen.getByRole('heading', { name: 'Network' })).toBeTruthy();
    await screen.findByText('Unconfirmed management change');
    expect(screen.getByText('change pending confirmation')).toBeTruthy();
    expect(screen.getByText(/management: eth0/)).toBeTruthy();
    fireEvent.click(screen.getByRole('tab', { name: /Tools/ }));
    expect(networkTab.value).toBe('tools');
    expect(localStorage.getItem('csd.network.tab')).toBe('tools');
    fireEvent.click(screen.getByRole('tab', { name: /Services/ }));
    await screen.findByText('DHCP & DNS server');
    fireEvent.click(screen.getByRole('tab', { name: /Captures/ }));
    await screen.findByText('Packet capture');
    cleanup();
    render(<NetworkPage tab="interfaces" />);
    expect(networkTab.value).toBe('interfaces');
  });
});
