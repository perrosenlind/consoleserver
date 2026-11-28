import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createSettingsMock, createWifiMock } from '../../../mock/settings';
import { toasts } from '../../state/toasts';
import { currentView } from '../../state/workspace';
import { answer, resetAll, type FakeBackend } from '../../test/fakes';
import { DialogHost, dialogs } from '../../ui/dialogs';
import SettingsPage, { PendingChangesBanner } from './index';
import { loadPendingChanges, pendingOnly, txnChange, txnLabel } from './pending';
import { Bars, emptyNetwork } from './Wireless';
import { apIdFor } from './wifiWire';
import {
  byPriority,
  canDelete,
  exportProfiles,
  isEnterprise,
  moveItem,
  parseImport,
  orderIds,
  prioritiesFor,
  signalBars,
  txnOf,
  validateAp,
  validateProfile,
  roamingServeUi,
  validateRoaming,
  wouldConnect,
  type ApProfile,
  type WifiProfile,
} from './wifi';

let be: FakeBackend;
let mock: ReturnType<typeof createSettingsMock>;

function wireMock() {
  mock = createSettingsMock();
  for (const m of ['GET', 'POST', 'PUT', 'DELETE', 'PATCH']) {
    be.on(m, '*', (body, url) => {
      const r = mock.handle(m, url.pathname.replace(/^\/api\/v1/, ''), body, url.searchParams);
      return r ? { status: r.status, body: r.body } : { status: 404, body: { error: { code: 'not_found', message: 'no mock route' } } };
    });
  }
}

beforeEach(() => {
  be = resetAll();
  wireMock();
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

const P = (p: Partial<WifiProfile> & { id: string; ssid: string }): WifiProfile => ({
  hidden: false,
  security: 'wpa2-psk',
  has_passphrase: true,
  autoconnect: true,
  priority: 0,
  interface: 'wlan0',
  ipv4: { method: 'auto' },
  active: false,
  is_management: false,
  csd_managed: true,
  ...p,
});

const page = () =>
  render(
    <>
      <SettingsPage initialTab="wireless" />
      <DialogHost />
    </>,
  );

const wifiState = () => (mock._state().wifi as unknown as () => ReturnType<ReturnType<typeof createWifiMock>['state']>)();

describe('wifi logic', () => {
  it('signal bars, ordering, would-connect, delete guard', () => {
    expect([undefined, -50, -60, -70, -80, -90, 10, 60, 100].map(signalBars)).toEqual([0, 4, 3, 2, 1, 0, 1, 3, 4]);
    const a = P({ id: 'a', ssid: 'A', priority: 10 });
    const b = P({ id: 'b', ssid: 'B', priority: 30, autoconnect: false });
    const c = P({ id: 'c', ssid: 'C', priority: 20 });
    const d = P({ id: 'd', ssid: 'D', priority: 5, interface: 'wlan1', active: true });
    const ord = byPriority([a, b, c, d]);
    expect(ord.map((x) => x.id)).toEqual(['b', 'c', 'a', 'd']);
    const w = wouldConnect(ord, new Set(['A', 'B', 'C']));
    expect(w.get('wlan0')).toBe('c');
    expect(w.get('wlan1')).toBe('d');
    expect(moveItem([1, 2, 3], 0, 2)).toEqual([2, 3, 1]);
    const same = [1];
    expect(moveItem(same, 0, 5)).toBe(same);
    expect(prioritiesFor(['x', 'y']).get('x')).toBe(20);
    const m = P({ id: 'm', ssid: 'M', is_management: true, active: true });
    expect(canDelete(m, [m])).toBe(false);
    expect(canDelete(m, [m, a])).toBe(true);
    expect(canDelete(a, [a])).toBe(true);
    expect(isEnterprise('wpa2-enterprise')).toBe(true);
    expect(txnOf({ transaction: { id: 't', expires_at: 'x' } })).toEqual({ id: 't', expires_at: 'x' });
    expect(txnOf(undefined)).toBeNull();
    expect(txnOf(a)).toBeNull();
  });

  it('validates profiles, AP profiles and fallback', () => {
    const base = { ...emptyNetwork('wlan0'), ssid: 'Net' };
    expect(validateProfile({ ...base, ssid: '' }, undefined, [])).toMatch(/SSID/);
    expect(validateProfile({ ...base, ssid: 'x'.repeat(33) }, undefined, [])).toMatch(/32/);
    expect(validateProfile(base, undefined, [P({ id: 'o', ssid: 'Net' })])).toMatch(/already saved/);
    expect(validateProfile({ ...base, interface: '' }, undefined, [])).toMatch(/interface/);
    expect(validateProfile({ ...base, security: 'wpa2-enterprise' }, undefined, [])).toMatch(/Enterprise/);
    expect(validateProfile(base, undefined, [])).toMatch(/passphrase is required/);
    expect(validateProfile({ ...base, passphrase: 'short' }, undefined, [])).toMatch(/8–63/);
    expect(validateProfile({ ...base, passphrase: 'longenough' }, undefined, [])).toBeNull();
    expect(validateProfile({ ...base, passphrase_ref: 's1' }, undefined, [])).toBeNull();
    expect(validateProfile({ ...base, security: 'none' }, undefined, [])).toBeNull();
    const ex = P({ id: 'e', ssid: 'Net' });
    expect(validateProfile(base, ex, [ex])).toBeNull();
    const man = { ...base, security: 'none', ipv4: { method: 'manual' as const, address: '192.0.2.5' } };
    expect(validateProfile(man, undefined, [])).toMatch(/prefix/);
    expect(validateProfile({ ...man, ipv4: { ...man.ipv4, address: '192.0.2.5/24', gateway: 'gw' } }, undefined, [])).toMatch(/Gateway/);
    expect(validateProfile({ ...man, ipv4: { ...man.ipv4, address: '192.0.2.5/24', dns: ['x'] } }, undefined, [])).toMatch(/DNS/);
    expect(validateProfile({ ...man, ipv4: { method: 'manual', address: '192.0.2.5/24', gateway: '192.0.2.1', dns: ['192.0.2.53'] } }, undefined, [])).toBeNull();

    const ap = { name: 'a', interface: 'wlan1', ssid: 's', security: 'wpa2-psk', country: 'SE' };
    expect(validateAp({ ...ap, name: '' })).toMatch(/Name/);
    expect(validateAp({ ...ap, ssid: '' })).toMatch(/SSID/);
    expect(validateAp({ ...ap, interface: '' })).toMatch(/radio/);
    expect(validateAp({ ...ap, security: 'none' })).toMatch(/WPA2 or WPA3/);
    expect(validateAp({ ...ap, country: '' })).toMatch(/Country/);
    expect(validateAp(ap)).toMatch(/passphrase is required/);
    expect(validateAp({ ...ap, passphrase: 'short' })).toMatch(/8–63/);
    expect(validateAp({ ...ap, passphrase: 'longenough' })).toBeNull();
    expect(validateAp({ ...ap, country: 'se', passphrase_ref: 'v1' })).toBeNull();
    // listed profiles: has_passphrase unknown, editing keeps the vault secret
    const apEx: ApProfile = { id: 'a1', name: 'a1', interface: 'wlan1', ssid: 's', security: 'wpa2-psk', active: false };
    expect(validateAp(ap, apEx)).toBeNull();

    const aps: ApProfile[] = [
      { id: 'a1', name: 'A', interface: 'wlan1', ssid: 's', security: 'wpa2-psk', active: false },
      { id: 'a2', name: 'Open', interface: 'wlan1', ssid: 'o', security: 'none', active: false },
    ];
    const f = { enabled: true, interface: 'wlan0', ap_profile: 'a1', address: '192.0.2.1/24', after: '2m0s', retry_interval: '5m0s', client_window: '1m0s' };
    expect(validateRoaming({ enabled: false }, aps)).toBeNull();
    expect(validateRoaming({ ...f, interface: undefined }, aps)).toMatch(/client radio/);
    expect(validateRoaming({ ...f, ap_profile: undefined }, aps)).toMatch(/Choose the access point/);
    expect(validateRoaming({ ...f, ap_profile: 'a2' }, aps)).toMatch(/passphrase/);
    expect(validateRoaming({ ...f, address: '192.0.2.1' }, aps)).toMatch(/IPv4 host/);
    expect(validateRoaming({ ...f, address: '192.0.2.1/31' }, aps)).toMatch(/IPv4 host/);
    expect(validateRoaming({ ...f, address: '192.0.2.300/24' }, aps)).toMatch(/IPv4 host/);
    expect(validateRoaming({ ...f, after: '10s' }, aps)).toMatch(/Start after/);
    expect(validateRoaming({ ...f, retry_interval: '30s' }, aps)).toMatch(/Retry/);
    expect(validateRoaming({ ...f, client_window: '11m' }, aps)).toMatch(/Client window/);
    expect(validateRoaming({ ...f, after: 'bogus' }, aps)).toMatch(/Start after/);
    expect(validateRoaming(f, aps)).toBeNull();
    expect(validateRoaming({ ...f, after: undefined, retry_interval: undefined, client_window: undefined }, aps)).toBeNull();
  });

  it('parses imports and exports without passphrases', () => {
    const rows = parseImport('ssid,security,passphrase\nSite-A,wpa2,supersecret1\n# comment\n"Quoted, Name",open\nBad,wep\n,wpa2\nShort,wpa3,abc\nHid,psk,longenough1,hidden', 'wlan0');
    expect(rows.filter((r) => r.input).map((r) => r.input!.ssid)).toEqual(['Site-A', 'Quoted, Name', 'Hid']);
    expect(rows.find((r) => r.input?.ssid === 'Site-A')!.input).toMatchObject({ security: 'wpa2-psk', passphrase: 'supersecret1', interface: 'wlan0', autoconnect: true });
    expect(rows.find((r) => r.input?.ssid === 'Hid')!.input!.hidden).toBe(true);
    expect(rows.filter((r) => r.error).map((r) => r.error)).toEqual(['unsupported security “wep”', 'missing SSID', 'passphrase must be 8–63 characters']);
    expect(parseImport('', 'w')).toEqual([]);
    expect(parseImport('[{"ssid":"J","security":"sae","hidden":true}]', 'w')[0]!.input).toMatchObject({ ssid: 'J', security: 'wpa3-sae', hidden: true });
    expect(parseImport('[bad', 'w')[0]!.error).toMatch(/invalid JSON/);
    expect(parseImport('[1', 'w')[0]!.error).toMatch(/JSON/);
    const csv = exportProfiles([P({ id: 'a', ssid: 'A,B', priority: 1, ipv4: { method: 'manual', address: '192.0.2.5/24' } }), P({ id: 'b', ssid: 'Z', priority: 9 })]);
    expect(csv.split('\n')[0]).toBe('ssid,security,hidden,autoconnect,priority,interface,ipv4');
    expect(csv.split('\n')[1]).toMatch(/^Z,/);
    expect(csv).toContain('"A,B"');
    expect(csv).not.toMatch(/passphrase/i);
    render(<Bars signal={-50} />);
    expect(screen.getByLabelText('signal 4 of 4')).toBeTruthy();
  });
});

describe('Wireless tab', () => {
  it('lists known networks by priority with management, range, last seen and would-connect', async () => {
    page();
    const list = await screen.findByLabelText('Known networks list');
    await within(list).findByText('Lab-Mgmt');
    const rows = within(list).getAllByLabelText(/^Network /);
    expect(rows.map((r) => r.getAttribute('aria-label'))).toEqual(['Network Lab-Mgmt', 'Network Site-B', 'Network Corp-8021X']);
    const mg = within(list).getByLabelText('Network Lab-Mgmt');
    expect(within(mg).getByText('MANAGEMENT')).toBeTruthy();
    expect(within(mg).getByText(/connected/)).toBeTruthy();
    expect(within(list).getByLabelText('Network Corp-8021X').textContent).toContain('external');
    await waitFor(() => expect(within(list).getByLabelText('Network Site-B').textContent).toMatch(/ago/));
    expect(screen.getByText(/highest available network in this list wins/)).toBeTruthy();
    // radios + capabilities
    const radios = screen.getByLabelText('Radios');
    await within(radios).findByText('phy1');
    expect(within(radios).getAllByText('yes').length).toBeGreaterThan(0);
    // no passphrase is ever rendered
    expect(document.body.textContent).toContain('passphrase stored');
  });

  it('renders the real agent JSON: radios by `interface`, any-device profiles, Add-network dropdown', async () => {
    be.on('GET', '/network/wifi/profiles', () => ({
      items: [
        { id: 'u-1', name: 'Lab', connection_id: 'Lab', managed: true, storage: 'csd-keyfile', ssid: 'Lab', hidden: false, security: 'wpa2-psk', has_passphrase: true, autoconnect: true, autoconnect_priority: 700, autoconnect_retries: -1, interface: 'wlan0', ipv4: { method: 'auto' }, ipv6: { method: 'auto' }, metered: 'unknown', mac_randomization: 'default', active: true, active_device: 'wlan0', is_management: true },
        { id: 'u-2', name: 'Roam', connection_id: 'Roam', managed: true, storage: 'csd-keyfile', ssid: 'Roam', hidden: false, security: 'none', has_passphrase: false, autoconnect: true, autoconnect_priority: 690, autoconnect_retries: -1, ipv4: { method: 'auto' }, ipv6: { method: 'auto' }, metered: 'unknown', mac_randomization: 'default', active: false, is_management: false },
      ],
    }));
    page();
    const list = await screen.findByLabelText('Known networks list');
    const roam = await within(list).findByLabelText('Network Roam');
    expect(roam.textContent).toContain('any');
    expect(within(list).getByLabelText('Network Lab').textContent).toContain('wlan0');
    fireEvent.click(screen.getAllByText('Add network')[0]!);
    const opts = [...(screen.getByLabelText('Interface') as HTMLSelectElement).options].map((o) => o.value);
    expect(opts).toEqual(['', 'wlan0', 'wlan1']);
    expect((screen.getByLabelText('Interface') as HTMLSelectElement).value).toBe('wlan0');
    fireEvent.click(screen.getByText('Cancel'));
    fireEvent.click(within(roam).getByLabelText('Edit Roam'));
    expect((screen.getByLabelText('Interface') as HTMLSelectElement).options[0]!.textContent).toBe('any Wi-Fi device');
  });

  it('adds an out-of-range network without warning; passphrase is write-only', async () => {
    page();
    await screen.findAllByText('Lab-Mgmt');
    fireEvent.click(screen.getAllByText('Add network')[0]!);
    fireEvent.input(screen.getByLabelText('SSID'), { target: { value: 'Far-Away' } });
    fireEvent.change(screen.getByLabelText('Interface'), { target: { value: 'wlan0' } });
    expect((screen.getByText('Save network') as HTMLButtonElement).disabled).toBe(true);
    const pw = screen.getByLabelText('New passphrase') as HTMLInputElement;
    expect(pw.type).toBe('password');
    fireEvent.input(pw, { target: { value: 'correct-horse-9' } });
    fireEvent.click(screen.getByText('Hidden SSID (probe actively)'));
    fireEvent.change(screen.getByLabelText('IPv4 method'), { target: { value: 'manual' } });
    fireEvent.input(screen.getByLabelText('IPv4 address'), { target: { value: '198.51.100.9/24' } });
    fireEvent.input(screen.getByLabelText('Gateway'), { target: { value: '198.51.100.1' } });
    fireEvent.input(screen.getByLabelText('DNS servers'), { target: { value: '198.51.100.53' } });
    fireEvent.keyDown(screen.getByLabelText('DNS servers'), { key: 'Enter' });
    fireEvent.click(screen.getByText('Save network'));
    await waitFor(() => expect(wifiState().profiles.some((p) => p.ssid === 'Far-Away')).toBe(true));
    expect(dialogs.value).toHaveLength(0); // no warning, no auto-revert
    const body = be.calls.find((c) => c.method === 'POST' && c.path === '/network/wifi/profiles')!.body;
    expect(body).toMatchObject({ ssid: 'Far-Away', hidden: true, passphrase: 'correct-horse-9', ipv4: { method: 'manual', address: '198.51.100.9/24', gateway: '198.51.100.1', dns: ['198.51.100.53'] } });
    expect(JSON.stringify(wifiState().profiles)).not.toContain('correct-horse-9');
    await waitFor(() => expect(screen.queryByLabelText('Network editor')).toBeNull());
    expect(document.body.textContent).not.toContain('correct-horse-9');
  });

  it('editing the active management network warns and runs with auto-revert; confirm keeps it', async () => {
    page();
    fireEvent.click(await screen.findByLabelText('Edit Lab-Mgmt'));
    expect(screen.getByText('This is the management network')).toBeTruthy();
    expect(screen.getByRole('radio', { name: 'Keep stored' }).getAttribute('aria-checked')).toBe('true');
    fireEvent.click(screen.getByText('Connect automatically when in range'));
    fireEvent.click(screen.getByText('Save network'));
    await screen.findByText('Management connection at risk');
    fireEvent.click(screen.getByText('Apply with auto-revert'));
    await screen.findByRole('timer');
    expect(screen.getByRole('timer').textContent).toMatch(/1m 2\ds|1m 30s|8\ds|9\ds/);
    expect(wifiState().txns.size).toBe(1);
    fireEvent.click(screen.getByText('Confirm (keep)'));
    await waitFor(() => expect(wifiState().txns.size).toBe(0));
    expect(wifiState().profiles.find((p) => p.id === 'wf-1')!.autoconnect).toBe(false);
    await waitFor(() => expect(toasts.value.some((t) => /confirmed/.test(t.text))).toBe(true));
  });

  it('connecting another network on the management radio warns; revert restores', async () => {
    page();
    const row = await screen.findByLabelText('Network Site-B');
    fireEvent.click(within(row).getByText('Connect'));
    await screen.findByText('Management connection at risk');
    fireEvent.click(screen.getByText('Apply with auto-revert'));
    await screen.findByText('Revert now');
    expect(wifiState().profiles.find((p) => p.id === 'wf-2')!.active).toBe(true);
    fireEvent.click(screen.getByText('Revert now'));
    await waitFor(() => expect(wifiState().profiles.find((p) => p.id === 'wf-1')!.active).toBe(true));
    await waitFor(() => expect(toasts.value.some((t) => /reverted/.test(t.text))).toBe(true));
  });

  it('cancelling the warning sends nothing; disconnect management also warns', async () => {
    page();
    const row = await screen.findByLabelText('Network Lab-Mgmt');
    fireEvent.click(within(row).getByText('Disconnect'));
    await screen.findByText('Management connection at risk');
    await answer(false);
    expect(be.calls.some((c) => c.path.endsWith('/disconnect'))).toBe(false);
  });

  it('reorders by drag-and-drop (management warning) and buttons; external rows are fixed', async () => {
    be.on('GET', '/network/wifi/scan', () => ({ items: [{ ssid: 'Lab-Mgmt', signal: 80, security: 'wpa2-psk' }, { ssid: 'Site-B', signal: 60, security: 'wpa3-sae' }] }));
    page();
    const up = (await screen.findByLabelText('Move Corp-8021X up')) as HTMLButtonElement;
    expect(up.disabled).toBe(true);
    const rows = () => screen.getAllByLabelText(/^Network /);
    // Site-B is in range: dragging it above the management network changes the winner
    fireEvent.dragStart(rows()[1]!);
    fireEvent.dragOver(rows()[0]!);
    fireEvent.drop(rows()[0]!);
    await screen.findByText('Management connection at risk');
    fireEvent.click(screen.getByText('Apply with auto-revert'));
    await waitFor(() => expect(be.calls.filter((c) => c.path === '/network/wifi/profiles/order').at(-1)?.body).toEqual({ ids: ['wf-2', 'wf-1'] }));
    await waitFor(() => expect(wifiState().profiles.find((p) => p.id === 'wf-2')!.autoconnect_priority).toBe(700));
    await waitFor(() => expect(rows()[0]!.getAttribute('aria-label')).toBe('Network Site-B'));
    fireEvent.click(screen.getByLabelText('Move Lab-Mgmt up'));
    await screen.findByText('Management connection at risk');
    fireEvent.click(screen.getByText('Apply with auto-revert'));
    await waitFor(() => expect(be.calls.filter((c) => c.path === '/network/wifi/profiles/order').at(-1)?.body).toEqual({ ids: ['wf-1', 'wf-2'] }));
  });

  it('adopts an external (netplan) network: the copy becomes csd-managed, the original stops autoconnecting', async () => {
    page();
    const row = await screen.findByLabelText('Network Corp-8021X');
    expect(row.textContent).toContain('external');
    fireEvent.click(within(row).getByLabelText('Adopt Corp-8021X'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'POST' && c.path === '/network/wifi/profiles/wf-3/adopt')).toBe(true));
    await waitFor(() => expect(wifiState().profiles.filter((p) => p.ssid === 'Corp-8021X').map((p) => p.managed).sort()).toEqual([false, true]));
    expect(wifiState().profiles.find((p) => p.id === 'wf-3')!.autoconnect).toBe(false);
    await waitFor(() => expect(toasts.value.some((t) => /now managed by csd/.test(t.text))).toBe(true));
    // the original stays listed (autoconnect off) but cannot be adopted twice
    await waitFor(() => expect(screen.queryByLabelText('Adopt Corp-8021X')).toBeNull());
    expect(screen.getAllByLabelText('Network Corp-8021X')).toHaveLength(2);
  });

  it('orderIds sends every csd profile exactly once', () => {
    expect(orderIds([P({ id: 'a', ssid: 'A' }), P({ id: 'x', ssid: 'X', csd_managed: false }), P({ id: 'b', ssid: 'B' }), P({ id: 'a', ssid: 'A' })])).toEqual(['a', 'b']);
  });

  it('toggles autoconnect, deletes, and blocks deleting the last management network', async () => {
    page();
    const row = await screen.findByLabelText('Network Site-B');
    fireEvent.click(within(row).getByLabelText('Autoconnect Site-B'));
    await waitFor(() => expect(wifiState().profiles.find((p) => p.id === 'wf-2')!.autoconnect).toBe(false));
    // now Lab-Mgmt is the only autoconnect network on wlan0 -> delete disabled
    await waitFor(() => expect((within(screen.getByLabelText('Network Lab-Mgmt')).getByLabelText('Delete Lab-Mgmt') as HTMLButtonElement).disabled).toBe(true));
    expect((within(screen.getByLabelText('Network Corp-8021X')).getByLabelText('Delete Corp-8021X') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(within(screen.getByLabelText('Network Site-B')).getByLabelText('Delete Site-B'));
    await screen.findByText('Forget “Site-B”?');
    await answer(true);
    await waitFor(() => expect(wifiState().profiles.some((p) => p.id === 'wf-2')).toBe(false));
    // enterprise / external profile opens read-only
    fireEvent.click(screen.getByLabelText('Edit Corp-8021X'));
    expect(screen.getByText(/Enterprise \(802.1X\) networks are shown read-only/)).toBeTruthy();
    expect(screen.queryByText('Save network')).toBeNull();
    fireEvent.click(screen.getByText('Close'));
  });

  it('scan results prefill Add network; vault secret as passphrase', async () => {
    be.on('GET', '/secrets', () => ({ items: [{ id: 'psk1', name: 'guest-psk', kind: 'wifi_psk' }] }));
    page();
    const scan = await screen.findByLabelText('Scan results');
    await within(scan).findByText('Warehouse');
    expect(within(scan).getAllByText('saved').length).toBe(1);
    fireEvent.click(within(scan).getByLabelText('Add Warehouse'));
    expect((screen.getByLabelText('SSID') as HTMLInputElement).value).toBe('Warehouse');
    expect((screen.getByLabelText('Security') as HTMLSelectElement).value).toBe('wpa3-sae');
    expect((screen.getByLabelText('Interface') as HTMLSelectElement).value).toBe('wlan1');
    fireEvent.click(screen.getByRole('radio', { name: 'Vault secret' }));
    fireEvent.change(screen.getByLabelText('Passphrase secret'), { target: { value: 'psk1' } });
    fireEvent.click(screen.getByText('Save network'));
    await waitFor(() => expect(wifiState().profiles.some((p) => p.ssid === 'Warehouse' && p.passphrase_ref === 'psk1')).toBe(true));
    fireEvent.change(screen.getByLabelText('Scan interface'), { target: { value: 'wlan1' } });
    await waitFor(() => expect(be.calls.some((c) => c.path === '/network/wifi/scan' && c.method === 'GET')).toBe(true));
    fireEvent.click(screen.getByText('Scan'));
  });

  it('bulk import and export', async () => {
    const created: Blob[] = [];
    const origCreate = URL.createObjectURL;
    URL.createObjectURL = ((b: Blob) => {
      created.push(b);
      return 'blob:x';
    }) as typeof URL.createObjectURL;
    URL.revokeObjectURL = () => {};
    try {
      page();
      await screen.findAllByText('Lab-Mgmt');
      fireEvent.click(screen.getByText('Export CSV'));
      expect(created).toHaveLength(1);
      expect(await created[0]!.text()).toContain('Lab-Mgmt,wpa2-psk');
      fireEvent.click(screen.getByText('Export JSON'));
      await waitFor(() => expect(created).toHaveLength(2));
      const ex = JSON.parse(await created[1]!.text()) as { version: number; profiles: { ssid: string }[] };
      expect(ex.version).toBe(1);
      expect(ex.profiles.map((x) => x.ssid)).toEqual(['Lab-Mgmt', 'Site-B']);
      fireEvent.click(screen.getByText('Import…'));
      fireEvent.input(screen.getByLabelText('Import list'), { target: { value: 'Site-C,wpa2,abcdefgh1\nSite-D,open\nBad,wep' } });
      expect(screen.getByText('2 valid, 1 with errors')).toBeTruthy();
      fireEvent.click(screen.getByText('Import 2'));
      await waitFor(() => expect(wifiState().profiles.some((p) => p.ssid === 'Site-D')).toBe(true));
      await waitFor(() => expect(toasts.value.some((t) => /Imported 2/.test(t.text))).toBe(true));
      const bulk = be.calls.find((c) => c.path === '/network/wifi/profiles/bulk')!.body as { profiles: Record<string, unknown>[] };
      expect(Object.keys(bulk)).toEqual(['profiles']);
      expect(bulk.profiles[0]).toEqual({ ssid: 'Site-C', security: 'wpa2-psk', ipv4: { method: 'auto' }, autoconnect: true, interface: 'wlan0', passphrase: 'abcdefgh1' });
      expect(JSON.stringify(wifiState().profiles)).not.toContain('abcdefgh1');
      fireEvent.click(screen.getByText('Import…'));
      const file = new File(['Site-E,open'], 'nets.csv', { type: 'text/csv' });
      fireEvent.change(screen.getByLabelText('Import file'), { target: { files: [file] } });
      await screen.findByText('1 valid, 0 with errors');
      fireEvent.click(within(screen.getByLabelText('Import networks')).getByText('Cancel'));
    } finally {
      URL.createObjectURL = origCreate;
    }
  });

  it('AP profiles: create, activate (one per radio), deactivate, delete, link to Network', async () => {
    page();
    const card = await screen.findByLabelText('Access point profiles');
    await within(card).findByText('rescue-ap');
    fireEvent.click(within(card).getByText('Activate'));
    await waitFor(() => expect(wifiState().aps[0]!.active).toBe(true));
    expect(screen.queryByText('Management connection at risk')).toBeNull();
    fireEvent.click(within(card).getByText('New AP profile'));
    fireEvent.input(screen.getByLabelText('AP name'), { target: { value: 'Site AP' } });
    fireEvent.input(screen.getByLabelText('AP SSID'), { target: { value: 'csd-site' } });
    fireEvent.change(screen.getByLabelText('AP radio'), { target: { value: 'wlan1' } });
    fireEvent.input(screen.getByLabelText('AP passphrase'), { target: { value: 'ap-pass-123' } });
    fireEvent.input(screen.getByLabelText('AP channel'), { target: { value: '11' } });
    expect((screen.getByText('Save AP profile') as HTMLButtonElement).disabled).toBe(true); // country required
    fireEvent.input(screen.getByLabelText('AP country'), { target: { value: 'se' } });
    fireEvent.click(screen.getByText('Save AP profile'));
    await waitFor(() => expect(wifiState().aps.some((a) => a.spec.id === 'Site-AP')).toBe(true));
    const put = be.calls.find((c) => c.method === 'PUT' && c.path === '/services/wifiap/profiles/Site-AP')!.body;
    expect(put).toEqual({ id: 'Site-AP', interface: 'wlan1', ssid: 'csd-site', security: 'wpa2', country: 'SE', channel: 11, passphrase: 'ap-pass-123' });
    expect(wifiState().apSecrets.has('Site-AP')).toBe(true);
    expect(JSON.stringify(wifiState().aps)).not.toContain('ap-pass-123');
    const row = (await within(card).findByText('Site-AP')).closest('tr')!;
    fireEvent.click(within(row).getByText('Activate'));
    await screen.findByText(/“rescue-ap” will be deactivated/);
    await answer(true);
    await waitFor(() => expect(wifiState().aps.find((a) => a.spec.id === 'rescue-ap')!.active).toBe(false));
    fireEvent.click(await within(row).findByText('Deactivate'));
    await waitFor(() => expect(wifiState().aps.find((a) => a.spec.id === 'Site-AP')!.active).toBe(false));
    fireEvent.click(screen.getByLabelText('Edit AP Site-AP'));
    expect((screen.getByLabelText('AP name') as HTMLInputElement).readOnly).toBe(true);
    fireEvent.click(screen.getByText('Save AP profile'));
    await waitFor(() => expect(be.calls.filter((c) => c.method === 'PUT' && c.path === '/services/wifiap/profiles/Site-AP')).toHaveLength(2));
    // a second "Site AP" never overwrites the first
    expect(apIdFor('Site AP', ['Site-AP'])).toBe('Site-AP-2');
    fireEvent.click(screen.getByLabelText('Delete AP Site-AP'));
    await answer(true);
    await waitFor(() => expect(wifiState().aps.some((a) => a.spec.id === 'Site-AP')).toBe(false));
    fireEvent.click(within(card).getByText('Network → Wi-Fi AP…'));
    expect(currentView.value).toBe('network');
  });

  it('fallback access point: off by default, explains retry cycle, opt-in UI, durations as Go strings', async () => {
    page();
    const card = await screen.findByLabelText('Fallback access point');
    expect(within(card).getByText(/now: disabled/)).toBeTruthy();
    expect((within(card).getByLabelText('Enable fallback access point') as HTMLInputElement).checked).toBe(false);
    fireEvent.click(within(card).getByLabelText('Enable fallback access point'));
    // serving the UI on the AP is an explicit, separate opt-in (default off)
    const serve = within(card).getByLabelText('Serve the web UI/API on the fallback AP') as HTMLInputElement;
    expect(serve.checked).toBe(false);
    expect(within(card).queryByText(/web UI will also listen on the fallback AP address/)).toBeNull();
    fireEvent.click(serve);
    expect(within(card).getByText(/web UI will also listen on the fallback AP address/)).toBeTruthy();
    expect((within(card).getByText('Save fallback') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(within(card).getByLabelText('Fallback interface'), { target: { value: 'wlan1' } });
    expect(within(card).getByText(/supports AP and client at the same time/)).toBeTruthy();
    fireEvent.change(within(card).getByLabelText('Fallback AP profile'), { target: { value: 'rescue-ap' } });
    fireEvent.input(within(card).getByLabelText('Fallback AP address'), { target: { value: '192.0.2.1/24' } });
    fireEvent.input(within(card).getByLabelText('Fallback timeout'), { target: { value: '10' } });
    expect(within(card).getByText(/Start after must be 30–3600 s/)).toBeTruthy();
    fireEvent.input(within(card).getByLabelText('Fallback timeout'), { target: { value: '180' } });
    fireEvent.input(within(card).getByLabelText('Retry interval'), { target: { value: '600' } });
    fireEvent.input(within(card).getByLabelText('Fallback AP passphrase'), { target: { value: 'short' } });
    expect(within(card).getByText(/AP passphrase must be 8–63/)).toBeTruthy();
    fireEvent.input(within(card).getByLabelText('Fallback AP passphrase'), { target: { value: 'fallback-pass-1' } });
    fireEvent.click(within(card).getByText('Save fallback'));
    await waitFor(() => expect(wifiState().roaming.fallback).toMatchObject({ enabled: true, interface: 'wlan1', ap_profile: 'rescue-ap', address: '192.0.2.1/24', after: '3m0s', retry_interval: '10m0s', client_window: '1m0s' }));
    expect(wifiState().roaming).toMatchObject({ serve_ui: true, has_ap_passphrase: true });
    const body = be.calls.find((c) => c.method === 'PUT' && c.path === '/network/wifi/roaming')!.body;
    expect(body).toEqual({
      fallback: { enabled: true, interface: 'wlan1', ap_profile: 'rescue-ap', address: '192.0.2.1/24', after: '180s', retry_interval: '600s', client_window: '1m0s', serve_ui: true },
      serve_ui: true,
      ap_passphrase: 'fallback-pass-1',
    });
    expect(document.body.textContent).not.toContain('fallback-pass-1');
  });

  it('roamingServeUi reads either place and defaults to false', () => {
    const fb = { enabled: true };
    expect(roamingServeUi({ config: { fallback: fb } })).toBe(false);
    expect(roamingServeUi({ config: { fallback: fb }, serve_ui: true })).toBe(true);
    expect(roamingServeUi({ config: { fallback: { ...fb, serve_ui: false } }, serve_ui: true })).toBe(false);
    expect(roamingServeUi({ config: { fallback: { ...fb, serve_ui: true } } })).toBe(true);
  });
});

describe('pending changes', () => {
  it('banner finds a pending network transaction on load and confirms it', async () => {
    mock.handle('POST', '/network/wifi/profiles/wf-1/disconnect', {}, new URLSearchParams());
    render(
      <>
        <PendingChangesBanner />
        <DialogHost />
      </>,
    );
    const b = await screen.findByLabelText('Pending changes');
    expect(b.textContent).toMatch(/Wi-Fi change \(wlan0\)/);
    fireEvent.click(within(b).getByText('Review…'));
    fireEvent.click(await screen.findByText('Confirm (keep)'));
    await waitFor(() => expect(wifiState().txns.size).toBe(0));
    await waitFor(() => expect(screen.queryByLabelText('Pending changes')).toBeNull());
  });

  it('listener tab shows a pending listener change on mount', async () => {
    mock.handle('PUT', '/settings/listeners', { listeners: [{ service: 'web', address: '192.0.2.11:443', tls: 'self-signed' }], confirm_within: '120s' }, new URLSearchParams());
    render(
      <>
        <SettingsPage initialTab="listeners" loc={{ host: '192.0.2.10:5173', hostname: '192.0.2.10', port: '5173', protocol: 'http:' }} />
        <DialogHost />
      </>,
    );
    const b = await screen.findByLabelText('Pending changes');
    expect(b.textContent).toMatch(/Listener configuration/);
    fireEvent.click(within(b).getByText('Review…'));
    fireEvent.click(await screen.findByText('Revert now'));
    await waitFor(() => expect(be.calls.some((c) => c.path === '/settings/listeners/revert')).toBe(true));
  });

  it('tolerates the kind field and mixed iface/wifi transactions', async () => {
    expect(txnLabel({ id: 'a', expires_at: '', kind: 'wifi' })).toBe('Wi-Fi change');
    expect(txnLabel({ id: 'a', expires_at: '', kind: 'iface' })).toBe('Interface change');
    expect(txnLabel({ id: 'a', expires_at: '', kind: 'other' })).toBe('Network change');
    expect(txnChange({ id: 'i', expires_at: '', deadline: '2999-01-01T00:00:00Z', kind: 'iface' }, 'X').expires_at).toBe('2999-01-01T00:00:00Z');
    expect(pendingOnly(null)).toEqual([]);
    expect(pendingOnly([{ id: 'a' }, { id: 'b', state: 'confirmed' }, null, { nope: 1 }]).map((t) => t.id)).toEqual(['a']);
    be.on('GET', '/settings/listeners', () => ({ status: 404 }));
    be.on('GET', '/network/transactions', () => ({
      items: [
        { id: 'tx-i', kind: 'iface', state: 'pending', deadline: '2999-01-01T00:00:00Z', interface: 'eth0', description: 'static 192.0.2.5/24' },
        { id: 'tx-w', kind: 'wifi', expires_at: '2999-01-01T00:00:00Z', interface: 'wlan0' },
        { id: 'tx-old', kind: 'iface', state: 'reverted', deadline: '2020-01-01T00:00:00Z' },
      ],
    }));
    be.on('POST', '/network/transactions/tx-i/confirm', () => ({ status: 200, body: { id: 'tx-i', state: 'confirmed' } }));
    const l = await loadPendingChanges();
    expect(l.map((p) => [p.id, p.label])).toEqual([
      ['tx-i', 'Interface change (eth0)'],
      ['tx-w', 'Wi-Fi change (wlan0)'],
    ]);
    render(
      <>
        <PendingChangesBanner />
        <DialogHost />
      </>,
    );
    const b = await screen.findByLabelText('Pending changes');
    fireEvent.click(within(b).getAllByText('Review…')[0]!);
    fireEvent.click(await screen.findByText('Confirm (keep)'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'POST' && c.path === '/network/transactions/tx-i/confirm')).toBe(true));
  });

  it('expired changes show the reverted state; helpers tolerate missing endpoints', async () => {
    const p = txnChange({ id: 't', expires_at: 'bogus' }, 'X');
    expect(Date.parse(p.expires_at) - Date.now()).toBeGreaterThan(80_000);
    be.on('GET', '/settings/listeners', () => ({ status: 500 }));
    be.on('GET', '/network/transactions', () => ({ status: 404 }));
    expect(await loadPendingChanges()).toEqual([]);
    const { followPending } = await import('./pending');
    const done = followPending({ kind: 'network', id: 't', expires_at: '2020-01-01T00:00:00Z', label: 'Old' });
    fireEvent.click(await screenAfterRender());
    expect(await done).toBe('expired');
  });
});

async function screenAfterRender(): Promise<HTMLElement> {
  render(<DialogHost />);
  await screen.findByText(/confirmation window has passed/);
  return screen.getByText('Close');
}
