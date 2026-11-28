import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { CsdEvent, USBNode } from '../api/types';
import { allPanes, emptyWorkspace, serializeWorkspace } from '../layout/model';
import { adapters, devices, groups, sessions, systemInfo } from '../state/data';
import { services, setServices } from '../state/services';
import { ApiWorkspaceStore, LocalWorkspaceStore, MemoryKV } from '../layout/store';
import { toasts } from '../state/toasts';
import { currentView, workspace } from '../state/workspace';
import { settingsOpen } from '../state/commands';
import { adapter, answer, fixtures, resetAll, session, sessionRoutes, tick, type FakeBackend } from '../test/fakes';
import { DialogHost, dialogs } from '../ui/dialogs';
import { AdaptersView, editDefaults, identifiedLabel, identify, renameAdapter, toggleBackgroundLogging, validateAdapterName } from './AdaptersView';
import { DevicesView, deleteDevice, deleteGroup, editDevice, editGroup, emptyInventory, formatLabels, inGroup, openGroup, parseLabels } from './DevicesView';
import { EventsView, filterEvents, mergeEvents, newestId, sevRank } from './EventsView';
import { HealthView, healthComponents, statusClass, systemUptimeMs } from './HealthView';
import { Placeholder, SettingsView } from './Placeholder';
import { FEATURE_NAMES, ALIAS_ROUTES, resolveViewId, VIEWS, viewById } from './registry';
import { SessionsView } from './SessionsView';
import { countNodes, hasUnstable, nodeLabel, UsbView } from './UsbView';
import { WorkspacesView } from './WorkspacesView';

let be: FakeBackend;
beforeEach(() => {
  be = resetAll();
});
afterEach(cleanup);

const patchEcho = () =>
  be.on('PATCH', '*', (b) => {
    const id = be.calls[be.calls.length - 1]!.path.split('/')[2]!;
    return { ...adapters.value.find((a) => a.id === id)!, ...(b as object) };
  });

describe('adapters', () => {
  it('validates names', () => {
    expect(validateAdapterName('', 'a', [])).toMatch(/required/);
    expect(validateAdapterName('x'.repeat(65), 'a', [])).toMatch(/64/);
    expect(validateAdapterName('bad/name', 'a', [])).toMatch(/Use letters/);
    expect(validateAdapterName('console-07', 'a9', fixtures.adapters)).toMatch(/already/);
    expect(validateAdapterName('CONSOLE-07', 'a1', fixtures.adapters)).toBeNull();
  });

  it('shows what the console identified itself as', async () => {
    be.on('GET', '/adapters/a1/identified', () => ({ vendor: 'fortinet', platform: 'fortigate', hostname: 'DC-FW01', confidence: 0.95 }));
    render(<AdaptersView />);
    await screen.findByText('fortinet · fortigate · DC-FW01');
    expect(identifiedLabel(null)).toBe('');
    expect(identifiedLabel({ confidence: 0 })).toBe('');
    expect(identifiedLabel({ vendor: 'cisco' })).toBe('cisco');
  });

  it('renders configured and new sections and opens terminals', async () => {
    sessionRoutes(be, session({ id: 's1', target: 'a1' }));
    render(<AdaptersView />);
    expect(screen.getByText(/New \/ unconfigured/)).toBeTruthy();
    expect(screen.getByText('CONSOLE-07')).toBeTruthy();
    expect(screen.getByText(/9 unstable/)).toBeTruthy();
    fireEvent.click(screen.getAllByText('Open')[0]!);
    await waitFor(() => expect(allPanes(workspace.value)[0]!.sessionId).toBe('s1'));
    expect(currentView.value).toBe('terminals');
  });

  it('assigns a device and toggles background logging with confirmation', async () => {
    patchEcho();
    render(
      <>
        <AdaptersView />
        <DialogHost />
      </>,
    );
    fireEvent.change(screen.getByLabelText('Connected device for CONSOLE-07'), { target: { value: 'd2' } });
    await waitFor(() => expect(adapters.value.find((a) => a.id === 'a1')!.device_id).toBe('d2'));
    fireEvent.click(screen.getByLabelText('Background logging CONSOLE-07'));
    await screen.findByText(/Enable background logging on CONSOLE-07/);
    fireEvent.click(screen.getByText('Enable background logging'));
    await waitFor(() => expect(adapters.value.find((a) => a.id === 'a1')!.background_logging).toBe(true));
    // disabling does not confirm
    await toggleBackgroundLogging(adapters.value.find((a) => a.id === 'a1')!);
    expect(adapters.value.find((a) => a.id === 'a1')!.background_logging).toBe(false);
    // cancel
    const p = toggleBackgroundLogging(adapters.value.find((a) => a.id === 'a1')!);
    await answer(false);
    await p;
    fireEvent.click(screen.getAllByText('Refresh')[0]!);
  });

  it('rename, configure, defaults and identify', async () => {
    patchEcho();
    be.on('POST', '/adapters/a1/identify', () => ({ status: 204 }));
    let p = renameAdapter(adapters.value[0]!);
    await answer('CONSOLE-77');
    await p;
    expect(adapters.value[0]!.name).toBe('CONSOLE-77');
    p = renameAdapter(adapters.value[2]!, true);
    await answer('CONSOLE-11');
    await p;
    expect(adapters.value[2]).toMatchObject({ name: 'CONSOLE-11', configured: true });
    p = renameAdapter(adapters.value[0]!);
    await answer(null);
    await p;
    sessions.value = [session({ id: 's1', target: 'a1' })];
    p = editDefaults(adapters.value[0]!);
    await answer({ settings: { baud: 115200, data_bits: 8, parity: 'none', stop_bits: 1, flow: 'none' }, saveAsDefault: false });
    await p;
    expect(adapters.value[0]!.settings.baud).toBe(115200);
    expect(toasts.value.at(-1)!.text).toMatch(/Saved 115200 8N1 for CONSOLE-77/);
    p = editDefaults(adapters.value[0]!);
    await answer(null);
    await p;
    await identify(adapters.value[0]!);
    expect(toasts.value.at(-1)!.text).toMatch(/Identifying/);
  });

  it('shows empty configured state', () => {
    adapters.value = [adapter({ id: 'n', name: 'new', configured: false })];
    render(<AdaptersView />);
    expect(screen.getByText('No configured adapters yet.')).toBeTruthy();
  });
});

const tree: USBNode = {
  kind: 'root',
  path: 'usb1',
  bus: 1,
  children: [
    {
      kind: 'hub',
      path: '1-1',
      bus: 1,
      product: 'Hub',
      children: [
        { kind: 'port', path: '1-1.4', bus: 1, port: 4, children: [{ kind: 'device', path: '1-1.4', bus: 1, vendor_id: '0403', product_id: '6001', serial: 'FTa1', speed: '12M', adapter_key: 'usb-serial:0403:6001:FTa1', identifiable: true }] },
        { kind: 'port', path: '1-1.2', bus: 1, port: 2, unstable: true },
        { kind: 'port', path: '1-1.3', bus: 1, children: [{ kind: 'device', path: '1-1.3', bus: 1, adapter_key: 'usb-serial:unknown' }] },
      ],
    },
  ],
};

describe('usb', () => {
  it('helpers', () => {
    expect(countNodes(tree)).toEqual({ total: 7, adapters: 2, unstable: 1 });
    expect(hasUnstable(tree)).toBe(true);
    expect(hasUnstable({ kind: 'port', path: 'x', bus: 1 })).toBe(false);
    expect(nodeLabel({ kind: 'root', path: '', bus: 2 })).toBe('USB bus 2');
    expect(nodeLabel({ kind: 'hub', path: '', bus: 1 })).toBe('USB hub');
    expect(nodeLabel({ kind: 'port', path: '', bus: 1 })).toBe('Port ?');
    expect(nodeLabel({ kind: 'device', path: '', bus: 1, manufacturer: 'FTDI' })).toBe('FTDI');
    expect(nodeLabel({ kind: 'device', path: '', bus: 1 })).toBe('USB device');
  });

  it('renders the tree bus → hub → port → adapter → device, with unstable badge', async () => {
    be.on('GET', '/usb/topology', () => tree);
    be.on('POST', '/adapters/a1/identify', () => ({ status: 204 }));
    sessionRoutes(be, session({ id: 's1', target: 'a1' }));
    render(<UsbView />);
    expect(await screen.findByText('CONSOLE-07')).toBeTruthy();
    expect(screen.getByText('FGT-LAB-A')).toBeTruthy();
    expect(screen.getAllByText(/unstable/).length).toBeGreaterThan(0);
    expect(screen.getByText('unknown adapter')).toBeTruthy();
    fireEvent.click(screen.getByTitle('Identify'));
    await waitFor(() => expect(be.calls.some((c) => c.path === '/adapters/a1/identify')).toBe(true));
    fireEvent.click(screen.getByText('Open'));
    await waitFor(() => expect(allPanes(workspace.value)[0]!.sessionId).toBe('s1'));
    fireEvent.click(screen.getAllByLabelText('Collapse')[0]!);
    expect(screen.queryByText('CONSOLE-07')).toBeNull();
    fireEvent.click(screen.getByText('Refresh'));
  });

  it('shows an error', async () => {
    render(<UsbView />);
    expect(await screen.findByText(/Could not load topology/)).toBeTruthy();
  });
});

describe('devices & groups', () => {
  it('helpers', () => {
    expect(parseLabels('a=1, b = 2\n')).toEqual({ a: '1', b: '2' });
    expect(parseLabels('oops')).toMatch(/Invalid/);
    expect(formatLabels({ a: '1', b: '2' })).toBe('a=1, b=2');
    expect(formatLabels(undefined)).toBe('');
    expect(Object.keys(emptyInventory())).toHaveLength(7);
    expect(inGroup(fixtures.devices[1]!, fixtures.groups[0]!)).toBe(true);
    expect(inGroup({ ...fixtures.devices[0]!, groups: undefined }, fixtures.groups[0]!)).toBe(false);
  });

  it('renders inventory with locked/manual indicators and filters by group', () => {
    groups.value = [...fixtures.groups, { id: 'g2', name: 'Empty' }];
    render(
      <>
        <DevicesView />
        <DialogHost />
      </>,
    );
    expect(screen.getAllByText('FG-100F')[0]!.closest('.inv')!.className).toContain('locked');
    fireEvent.click(screen.getByText('Empty'));
    expect(screen.getByText('No devices in this group.')).toBeTruthy();
    fireEvent.click(screen.getByText('All devices'));
    expect(screen.getByText('FGT-LAB-B')).toBeTruthy();
  });

  it('creates and edits a device through the form', async () => {
    be.on('POST', '/devices', (b) => ({ ...(b as object), id: 'd9' }));
    be.on('GET', '/devices', () => ({ items: [...fixtures.devices, { ...fixtures.devices[0]!, id: 'd9', name: 'NEW-1' }] }));
    render(
      <>
        <DevicesView />
        <DialogHost />
      </>,
    );
    fireEvent.click(screen.getByText('New device'));
    const save = (await screen.findByText('Save')) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('Device name'), { target: { value: 'NEW-1' } });
    fireEvent.input(screen.getByLabelText('Hostname'), { target: { value: 'new1' } });
    fireEvent.click(screen.getByLabelText('Lock Hostname'));
    fireEvent.click(screen.getByText('FortiGate', { selector: 'button.chip' }));
    fireEvent.click(screen.getByText('FortiGate', { selector: 'button.chip' }));
    fireEvent.click(screen.getByText('FortiGate', { selector: 'button.chip' }));
    fireEvent.input(screen.getByLabelText('Labels'), { target: { value: 'bad' } });
    expect(screen.getByText(/Invalid label/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Labels'), { target: { value: 'site=lab' } });
    fireEvent.submit(save.closest('form')!);
    await waitFor(() => expect(devices.value).toHaveLength(3));
    const body = be.calls.find((c) => c.method === 'POST')!.body as { inventory: { hostname: unknown }; groups: string[]; labels: unknown };
    expect(body.inventory.hostname).toEqual({ value: 'new1', source: 'manual', locked: true });
    expect(body.groups).toEqual(['g1']);
    expect(body.labels).toEqual({ site: 'lab' });
    // edit -> PATCH
    be.on('PATCH', '/devices/d1', (b) => ({ ...fixtures.devices[0]!, ...(b as object) }));
    const p = editDevice(fixtures.devices[0]);
    await answer({ name: 'FGT-LAB-A2', inventory: emptyInventory() });
    await p;
    expect(be.calls.some((c) => c.method === 'PATCH' && c.path === '/devices/d1')).toBe(true);
    const p2 = editDevice();
    await answer(null);
    await p2;
    fireEvent.click(screen.getAllByTitle('Edit')[0]!);
    await answer(null);
  });

  it('deletes devices and manages groups', async () => {
    be.on('DELETE', '/devices/d1', () => ({ status: 204 }));
    be.on('GET', '/devices', () => ({ items: [fixtures.devices[1]] }));
    let p = deleteDevice(fixtures.devices[0]!);
    expect(await screen.findByText !== undefined).toBe(true);
    await answer(true);
    await p;
    expect(devices.value).toHaveLength(1);
    p = deleteDevice({ ...fixtures.devices[0]!, id: 'dz' });
    await answer(false);
    await p;
    be.on('POST', '/groups', (b) => ({ ...(b as object), id: 'g9' }));
    be.on('PATCH', '/groups/g1', (b) => ({ ...(b as object), id: 'g1' }));
    be.on('DELETE', '/groups/g1', () => ({ status: 204 }));
    be.on('GET', '/groups', () => ({ items: [{ id: 'g9', name: 'Lab' }] }));
    p = editGroup();
    await answer('Lab');
    await p;
    expect(groups.value).toEqual([{ id: 'g9', name: 'Lab' }]);
    p = editGroup(fixtures.groups[0]);
    await answer('Renamed');
    await p;
    p = editGroup();
    await answer(null);
    await p;
    p = deleteGroup(fixtures.groups[0]!);
    await answer(true);
    await p;
    p = deleteGroup(fixtures.groups[0]!);
    await answer(false);
    await p;
    expect(be.calls.filter((c) => c.method === 'DELETE').map((c) => c.path)).toEqual(['/devices/d1', '/groups/g1']);
  });

  it('opens a group in a grid, or warns', async () => {
    let n = 0;
    be.on('POST', '/sessions', (b) => session({ id: `s${++n}`, target: (b as { target: string }).target }));
    await openGroup(fixtures.groups[0]!);
    expect(workspace.value.tabs).toHaveLength(2);
    await openGroup({ id: 'none', name: 'None' });
    expect(toasts.value.at(-1)!.text).toMatch(/No present adapters/);
  });
});

describe('events', () => {
  const ev = (id: string, p: Partial<CsdEvent> = {}): CsdEvent => ({ id, ts: `2026-01-01T00:00:0${id.slice(-1)}Z`, severity: 'info', category: 'usb', type: 'adapter.added', message: `msg ${id}`, ...p });

  it('helpers', () => {
    expect(sevRank('error')).toBe(4);
    expect(sevRank('weird')).toBe(1);
    const merged = mergeEvents([ev('e1')], [ev('e2'), ev('e1')]);
    expect(merged.map((e) => e.id)).toEqual(['e2', 'e1']);
    expect(mergeEvents(merged, [])).toBe(merged);
    expect(mergeEvents([], [ev('e1'), ev('e2'), ev('e3')], 2).map((e) => e.id)).toEqual(['e3', 'e2']);
    expect(mergeEvents([], [ev('e1', { ts: 'same' }), ev('e2', { ts: 'same' })]).map((e) => e.id)).toEqual(['e2', 'e1']);
    expect(newestId([ev('e1'), ev('e3'), ev('e2')])).toBe('e3');
    expect(newestId([])).toBeUndefined();
    const list = [ev('e1'), ev('e2', { category: 'lock', severity: 'warning', message: 'Lock taken' })];
    expect(filterEvents(list, new Set(['lock']), 'debug', '')).toHaveLength(1);
    expect(filterEvents(list, new Set(), 'warning', '')).toHaveLength(1);
    expect(filterEvents(list, new Set(), 'debug', 'taken')).toHaveLength(1);
    expect(filterEvents(list, new Set(), 'debug', 'adapter.added')).toHaveLength(2);
  });

  it('loads, filters by category and polls with since=newest', async () => {
    be.on('GET', '/events', (_b, url) => ({ items: url.searchParams.get('since') ? [ev('e3', { category: 'lock', message: 'new lock' })] : [ev('e1', { adapter_id: 'a1', source: 'WEB' }), ev('e2', { severity: 'error' })] }));
    render(<EventsView />);
    expect(await screen.findByText('msg e1')).toBeTruthy();
    expect(screen.getByText('CONSOLE-07')).toBeTruthy();
    fireEvent.click(screen.getByText('Refresh'));
    expect(await screen.findByText('new lock')).toBeTruthy();
    expect(be.calls.at(-1)!.path).toBe('/events');
    fireEvent.click(screen.getByText('lock', { selector: 'button' }));
    expect(screen.queryByText('msg e1')).toBeNull();
    fireEvent.click(screen.getByText('clear'));
    fireEvent.change(screen.getByLabelText('Minimum severity'), { target: { value: 'error' } });
    expect(screen.queryByText('msg e1')).toBeNull();
    fireEvent.input(screen.getByLabelText('Filter events'), { target: { value: 'zzz' } });
    expect(screen.getByText('No events.')).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Live refresh'));
  });

  it('shows load errors', async () => {
    render(<EventsView />);
    expect(await screen.findByText(/Could not load events/)).toBeTruthy();
  });
});

describe('health', () => {
  it('normalizes responses', () => {
    expect(healthComponents(null)).toEqual({ status: 'unknown', components: [] });
    const h = { component: 'app', status: 'ok', version: '1', uptime: '1s' };
    expect(healthComponents(h)).toEqual({ status: 'ok', components: [h] });
    expect(healthComponents({ status: 'degraded', components: [h] }).components).toHaveLength(1);
    expect(healthComponents({ status: 'ok' } as never).components).toEqual([]);
    expect(['ok', 'degraded', 'unknown', 'failing', 'down'].map(statusClass)).toEqual(['st-ok', 'st-warn', 'st-off', 'st-err', 'st-err']);
    const info = { version: '1', hostname: 'h', platform: 'linux/arm64', uptime: '1h' };
    expect(systemUptimeMs(info)).toBe(3600_000);
    expect(systemUptimeMs({ ...info, uptime_seconds: 90 })).toBe(90_000);
    expect(systemUptimeMs({ ...info, uptime_seconds: Number.NaN })).toBe(3600_000);
  });

  it('shows arch and start time when the server reports them', async () => {
    systemInfo.value = { version: '0.1', hostname: 'csd-lab', platform: 'linux', arch: 'arm64', uptime: '1h2m', uptime_seconds: 7200, started_at: '2026-01-02T03:04:05Z', timezone: 'UTC' };
    be.on('GET', '/health', () => ({ status: 'down', components: [] }));
    render(<HealthView />);
    expect(await screen.findByText('down')).toBeTruthy();
    expect(screen.getByText('linux (arm64)')).toBeTruthy();
    expect(screen.getByText('2h 0m')).toBeTruthy();
    expect(screen.getByText('Started')).toBeTruthy();
  });

  it('renders components and system info', async () => {
    systemInfo.value = { version: '0.1', hostname: 'csd-lab', platform: 'linux/arm64', uptime: '1h2m', timezone: 'UTC' };
    be.on('GET', '/health', () => ({ status: 'ok', components: [{ component: 'agent', status: 'degraded', version: '0.1', uptime: '30s', checks: { undervoltage: 'detected', db: 'ok' } }] }));
    render(<HealthView />);
    expect(await screen.findByText(/agent/, { selector: 'h2' })).toBeTruthy();
    expect(screen.getByText('detected')).toBeTruthy();
    expect(screen.getByText('csd-lab')).toBeTruthy();
    expect(screen.getByText('1h 2m')).toBeTruthy();
    fireEvent.click(screen.getByText('Refresh'));
  });

  it('shows unreachable', async () => {
    render(<HealthView />);
    expect(await screen.findByText(/Health endpoint unreachable/)).toBeTruthy();
  });
});

describe('sessions view', () => {
  it('lists sessions with mode/lock/logging and actions', async () => {
    const lease = { holder: 'web-other', source: 'WEB' as const, acquired_at: '', expires_at: '2999-01-01T00:00:00Z', ttl: '30s' };
    const s1 = session({ id: 's1', logging: true, tx_mode: 'exclusive', tx_owner: 'web-me', clients: [{ client_id: 'web-me', source: 'WEB', attached_at: '', interactive: true }], config_lock: lease });
    const s2 = session({ id: 's2', target: 'a2', title: 'B', state: 'closed' });
    sessions.value = [s1, s2];
    sessionRoutes(be, s1);
    be.on('GET', '/sessions', () => ({ items: [s1] }));
    be.on('DELETE', '/sessions/s2', () => ({ status: 204 }));
    render(
      <>
        <SessionsView />
        <DialogHost />
      </>,
    );
    expect(screen.getByText('LOG')).toBeTruthy();
    expect(screen.getByText('(you)')).toBeTruthy();
    expect(screen.getByText(/WEB other/)).toBeTruthy();
    fireEvent.click(screen.getAllByText('Show')[1]!);
    await waitFor(() => expect(allPanes(workspace.value)[0]!.sessionId).toBe('s1'));
    fireEvent.click(screen.getAllByTitle('Close session…')[0]!);
    await answer(true);
    await waitFor(() => expect(sessions.value.map((s) => s.id)).toEqual(['s1']));
    fireEvent.click(screen.getByText('Refresh'));
  });

  it('empty', () => {
    render(<SessionsView />);
    expect(screen.getByText(/No sessions/)).toBeTruthy();
  });
});

describe('workspaces view', () => {
  it('shows server-side workspaces through the API store', async () => {
    const kv = new MemoryKV();
    setServices({ store: new ApiWorkspaceStore(be.api, new LocalWorkspaceStore(kv), kv) });
    be.on('GET', '/workspaces', () => ({ items: [{ id: 'w1', name: 'Server WS', layout: JSON.parse(serializeWorkspace({ ...emptyWorkspace('Server WS'), id: 'w1' })), updated_at: '2026-01-02T03:04:05Z' }] }));
    render(<WorkspacesView />);
    expect(await screen.findByText('Server WS')).toBeTruthy();
    expect(screen.getByText(/Saved on the server/)).toBeTruthy();
    cleanup();
    be.on('GET', '/workspaces', () => ({ status: 400, body: { error: { code: 'invalid_argument', message: 'boom' } } }));
    render(<WorkspacesView />);
    await waitFor(() => expect(toasts.value.at(-1)?.text).toMatch(/Load workspaces: invalid_argument: boom/));
  });

  it('saves, overwrites, opens and deletes', async () => {
    be.on('GET', '/sessions', () => ({ items: [] }));
    render(
      <>
        <WorkspacesView />
        <DialogHost />
      </>,
    );
    expect(await screen.findByText('No saved workspaces yet.')).toBeTruthy();
    fireEvent.click(screen.getByText('Save current…'));
    await answer('HA Lab');
    expect(await screen.findByText('HA Lab')).toBeTruthy();
    fireEvent.click(screen.getByText('Save current…'));
    await answer('ha lab');
    await answer(true); // overwrite
    await waitFor(() => expect(toasts.value.filter((t) => /Saved workspace/.test(t.text))).toHaveLength(2));
    fireEvent.click(screen.getByText('Save current…'));
    await answer(null);
    workspace.value = emptyWorkspace('Other');
    fireEvent.click(screen.getByText('Open'));
    await waitFor(() => expect(workspace.value.name).toBe('ha lab'));
    expect(currentView.value).toBe('terminals');
    fireEvent.click(screen.getByTitle('Delete'));
    await answer(true);
    expect(await screen.findByText('No saved workspaces yet.')).toBeTruthy();
  });

  it('reports a corrupt saved workspace', async () => {
    await services().store.save(emptyWorkspace('X'));
    const list = await services().store.list();
    localStorage; // eslint-friendly no-op
    (services().store as unknown as { kv: { setItem(k: string, v: string): void } }).kv.setItem(`csd.workspaces.item.${list[0]!.id}`, '{bad');
    render(<WorkspacesView />);
    fireEvent.click(await screen.findByText('Open'));
    await waitFor(() => expect(toasts.value.at(-1)?.text).toMatch(/missing or corrupt/));
  });
});

describe('placeholders & registry', () => {
  it('renders later-milestone placeholders and settings', () => {
    render(<Placeholder view={{ id: 'y', label: 'Y', icon: 'info', section: 'later', milestone: 'M9' }} />);
    expect(screen.getByText(/Coming in a later milestone \(M9\)/)).toBeTruthy();
    cleanup();
    render(<Placeholder view={{ id: 'x', label: 'X', icon: 'info', section: 'later' }} />);
    expect(screen.getByText('Coming in a later milestone')).toBeTruthy();
    cleanup();
    render(<SettingsView />);
    fireEvent.click(screen.getByText(/Preferences & shortcuts/));
    expect(settingsOpen.value).toBe(true);
    settingsOpen.value = false;
    expect(viewById('nope')).toBeUndefined();
    expect(VIEWS.filter((x) => x.milestone).map((x) => x.id)).toEqual([]);
    // Captures live on the Network page, Health on Operations (one health page)
    expect(viewById('captures')!.id).toBe('network');
    expect(ALIAS_ROUTES['captures']?.sub).toBe('captures');
    expect(viewById('health')!.id).toBe('ops');
    expect(ALIAS_ROUTES['health']?.sub).toBe('health');
    expect(VIEWS.some((x) => x.section === 'later' || x.id === 'health' || x.id === 'captures')).toBe(false);
    expect(VIEWS.filter((x) => x.feature).map((x) => x.feature).sort()).toEqual([...FEATURE_NAMES].sort());
    expect(viewById('macros')!.id).toBe('workflows');
    expect(ALIAS_ROUTES['macros']?.sub).toBe('macros');
    expect(viewById('workflow-editor')!.id).toBe('workflows');
    expect(viewById('approvals')!.id).toBe('policy');
    expect(ALIAS_ROUTES['approvals']?.sub).toBe('approvals');
    expect(viewById('settings')!.feature).toBe('settings');
    expect(viewById('configs')!.feature).toBe('configs');
    expect(viewById('terminal-plus')).toBeUndefined();
    expect(viewById('workflows')!.feature).toBe('workflow-editor');
    expect(resolveViewId('approvals')).toBe('policy');
    expect(resolveViewId('files')).toBe('files');
  });
});

void tick;
void dialogs;
