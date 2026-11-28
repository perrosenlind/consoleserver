import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App, BroadcastBanner, onGlobalKey } from '../App';
import { PopoutApp } from '../PopoutApp';
import { allPanes, applyGrid, addTab, setPaneSession } from '../layout/model';
import { broadcastOn, broadcastSelection } from '../state/broadcast';
import { paletteOpen, settingsOpen } from '../state/commands';
import { backendOnline, sessions, upsertSession } from '../state/data';
import { popouts, resetPopouts, setPopoutEnv, restorablePopouts } from '../state/popouts';
import { DEFAULT_SETTINGS, settings } from '../state/settings';
import { toasts } from '../state/toasts';
import { currentView, workspace } from '../state/workspace';
import { answer, resetAll, session, sessionRoutes, streams, tick, type FakeBackend } from '../test/fakes';
import { MemoryKV } from '../layout/store';
import { DialogHost, dialogs } from '../ui/dialogs';
import { getController } from './registry';
import { ADAPTER_DND, PANE_DND, TerminalPane } from './TerminalPane';
import { chooseGrid, GridPicker, LayoutView, Workspace } from './Workspace';

let be: FakeBackend;
const S1 = session({ id: 's1', target: 'a1' });
const S2 = session({ id: 's2', target: 'a2', title: 'FGT-LAB-B' });

function withSession(id = 's1') {
  const ws = workspace.value;
  const pid = allPanes(ws)[0]!.id;
  workspace.value = setPaneSession(ws, pid, id, { kind: 'serial', target: 'a1' });
  return pid;
}

beforeEach(() => {
  be = resetAll();
  sessionRoutes(be, S1);
  sessions.value = [S1];
  resetPopouts();
});
afterEach(() => {
  cleanup();
  settings.value = { ...DEFAULT_SETTINGS };
  setPopoutEnv(null);
});

function hello(i = 0, s = S1) {
  streams[i]!.h.onHello!(s, 0, false);
  streams[i]!.h.onStatus!('open');
}

describe('empty pane', () => {
  it('offers adapters and sessions and opens into the pane', async () => {
    const pid = allPanes(workspace.value)[0]!.id;
    render(<TerminalPane paneId={pid} sessionId={null} />);
    expect(screen.getByText('Empty pane')).toBeTruthy();
    expect(screen.getByText('CONSOLE-07')).toBeTruthy();
    fireEvent.click(screen.getByText('FGT-LAB-A', { selector: 'span' }));
    await waitFor(() => expect(allPanes(workspace.value)[0]!.sessionId).toBe('s1'));
  });

  it('opens adapter from picker; split/close buttons; drops', async () => {
    const pid = allPanes(workspace.value)[0]!.id;
    render(<TerminalPane paneId={pid} sessionId={null} />);
    fireEvent.click(screen.getByText('CONSOLE-07'));
    await waitFor(() => expect(allPanes(workspace.value)[0]!.sessionId).toBe('s1'));
    cleanup();
    const p2 = allPanes(workspace.value)[0]!.id;
    render(<TerminalPane paneId={p2} sessionId={null} />);
    fireEvent.click(screen.getByTitle('Split side by side'));
    fireEvent.click(screen.getByTitle('Split stacked'));
    expect(allPanes(workspace.value)).toHaveLength(3);
    const pane = document.querySelector('.pane')!;
    const dt = (types: Record<string, string>) => ({ types: Object.keys(types), getData: (k: string) => types[k] ?? '' });
    fireEvent.dragOver(pane, { dataTransfer: dt({ [PANE_DND]: 'x' }) });
    expect(pane.className).toContain('drop');
    fireEvent.dragLeave(pane);
    const other = allPanes(workspace.value)[2]!.id;
    fireEvent.drop(pane, { dataTransfer: dt({ [PANE_DND]: other }) });
    expect(allPanes(workspace.value).map((p) => p.id).indexOf(p2)).toBe(2);
    fireEvent.drop(pane, { dataTransfer: dt({ [ADAPTER_DND]: 'a1' }) });
    await waitFor(() => expect(allPanes(workspace.value).find((p) => p.id === p2)!.sessionId).toBe('s1'));
    fireEvent.mouseDown(pane);
    fireEvent.click(screen.getByTitle('Close pane'));
    expect(allPanes(workspace.value)).toHaveLength(2);
  });
});

describe('live pane', () => {
  function renderLive() {
    const pid = withSession();
    render(
      <>
        <TerminalPane paneId={pid} sessionId="s1" />
        <DialogHost />
      </>,
    );
    return pid;
  }

  it('creates a controller, shows status/title/serial and overlays', async () => {
    const pid = renderLive();
    await waitFor(() => expect(getController(pid)).toBeTruthy());
    expect(screen.getByText('Disconnected')).toBeTruthy();
    hello();
    await tick();
    expect(screen.getAllByText(/FGT-LAB-A/).length).toBeGreaterThan(0);
    expect(screen.getByText('9600 8N1')).toBeTruthy();
    expect(screen.queryByText('Disconnected')).toBeNull();
    streams[0]!.h.onStatus!('reconnecting');
    await tick();
    expect(screen.getByText(/reconnecting, output will resume/)).toBeTruthy();
    fireEvent.click(screen.getByText('Reconnect now'));
    expect(streams[0]!.reconnects).toBe(1);
    streams[0]!.h.onStatus!('open');
    streams[0]!.h.onEvent!({ type: 'device_gone' }, 2, 0);
    await tick();
    expect(screen.getByText(/Adapter disconnected \(degraded\)/)).toBeTruthy();
    streams[0]!.h.onGap!({ lost: 4, fromSeq: 1, toSeq: 4, reason: 'resume' });
    await tick();
    expect(screen.getByText('gap 4')).toBeTruthy();
    fireEvent.click(screen.getByText(/Gap: 4 frames lost/));
    streams[0]!.h.onEvent!({ type: 'closed' }, 3, 0);
    await tick();
    expect(screen.getByText('Session closed.')).toBeTruthy();
    fireEvent.click(screen.getByText('Clear pane'));
    expect(allPanes(workspace.value)[0]!.sessionId).toBeNull();
  });

  it('toolbar: TX mode, lock menu, logging, bookmark, BREAK, DTR/RTS, timestamps, search', async () => {
    renderLive();
    hello();
    await tick();
    fireEvent.change(screen.getByLabelText('TX mode'), { target: { value: 'exclusive' } });
    await waitFor(() => expect(be.calls.some((c) => c.path === '/sessions/s1/tx-mode')).toBe(true));
    // lock: acquire
    fireEvent.click(screen.getByText('LOCK'));
    fireEvent.click(screen.getByText('Acquire lock'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'POST' && c.path === '/sessions/s1/config-lock')).toBe(true));
    const locked = { ...S1, config_lock: { holder: 'web-me', source: 'WEB' as const, acquired_at: '2026-01-01T00:00:00Z', expires_at: '2999-01-01T00:00:00Z', ttl: '30s' } };
    be.on('GET', '/sessions/s1', () => locked);
    await tick(20);
    streams[0]!.h.onHello!(locked, 0, true);
    await tick();
    fireEvent.click(screen.getByText('MINE'));
    expect(screen.getByText('you')).toBeTruthy();
    fireEvent.click(screen.getByText('Release lock'));
    // DTR/RTS enabled with lock
    fireEvent.click(screen.getByText('DTR?'));
    await waitFor(() => expect(be.calls.find((c) => c.path === '/sessions/s1/lines')?.body).toEqual({ dtr: false, rts: true }));
    fireEvent.click(await screen.findByText('RTS'));
    // logging
    fireEvent.click(screen.getByText(/LOG/, { selector: 'button' }));
    await waitFor(() => expect(be.calls.some((c) => c.path === '/sessions/s1/logging')).toBe(true));
    // bookmark
    fireEvent.click(screen.getByTitle('Bookmark…'));
    await answer('mark');
    await waitFor(() => expect(be.calls.some((c) => c.path === '/sessions/s1/bookmarks')).toBe(true));
    // break
    fireEvent.click(screen.getByTitle('Send BREAK…'));
    expect(await screen.findByText(/ROM monitor/)).toBeTruthy();
    fireEvent.click(screen.getByText('Send BREAK'));
    await waitFor(() => expect(be.calls.some((c) => c.path === '/sessions/s1/break')).toBe(true));
    // timestamps
    fireEvent.click(screen.getByTitle('Timestamps'));
    // search
    fireEvent.click(screen.getByTitle('Search'));
    const q = screen.getByLabelText('Search terminal');
    fireEvent.input(q, { target: { value: 'nomatch' } });
    fireEvent.keyDown(q, { key: 'Enter' });
    expect(await screen.findByText('no match')).toBeTruthy();
    fireEvent.click(screen.getByTitle('Regular expression'));
    fireEvent.input(q, { target: { value: '(' } });
    expect(await screen.findByText('invalid regex')).toBeTruthy();
    fireEvent.click(screen.getByTitle('Match case'));
    fireEvent.input(q, { target: { value: 'line' } });
    fireEvent.click(screen.getByTitle('Previous (Shift+Enter)'));
    fireEvent.click(screen.getByTitle('Next (Enter)'));
    fireEvent.keyDown(q, { key: 'Enter', shiftKey: true });
    fireEvent.keyDown(q, { key: 'Escape' });
    expect(screen.queryByLabelText('Search terminal')).toBeNull();
    fireEvent.click(screen.getByTitle('Search'));
    fireEvent.click(screen.getByTitle('Close search'));
  });

  it('lock held by someone else offers force release/takeover', async () => {
    renderLive();
    const other = { ...S1, config_lock: { holder: 'web-other', source: 'WEB' as const, acquired_at: '2026-01-01T00:00:00Z', expires_at: '2999-01-01T00:00:00Z', ttl: '30s' } };
    hello(0, other);
    await tick();
    fireEvent.click(screen.getByText('HELD'));
    fireEvent.click(screen.getByText('Force release…'));
    await answer(true);
    await waitFor(() => expect(be.calls.some((c) => c.path.endsWith('force-release'))).toBe(true));
    fireEvent.click(screen.getByText('HELD'));
    fireEvent.click(screen.getByText('Force takeover…'));
    await answer(true);
    await waitFor(() => expect(be.calls.some((c) => c.path.endsWith('force-takeover'))).toBe(true));
  });

  it('serial settings: requires lock, applies and saves default', async () => {
    renderLive();
    hello();
    await tick();
    fireEvent.click(screen.getByTitle('Serial settings (requires config lock)'));
    expect(await screen.findByText(/requires the/)).toBeTruthy();
    expect((screen.getByText('Apply') as HTMLButtonElement).disabled).toBe(true);
    const locked = { ...S1, config_lock: { holder: 'web-me', source: 'WEB' as const, acquired_at: '', expires_at: '2999-01-01T00:00:00Z', ttl: '30s' } };
    be.on('GET', '/sessions/s1', () => locked);
    fireEvent.click(screen.getByText('Acquire lock', { selector: 'button.btn' }));
    await tick(30);
    // the dialog reopens with the lock held: Apply is enabled now
    await waitFor(() => expect(dialogs.value).toHaveLength(1));
    while (dialogs.value.length) dialogs.value[0]!.resolve(null);
    upsertSession(locked);
    await tick();
    fireEvent.click(screen.getByTitle('Serial settings (requires config lock)'));
    const apply = (await screen.findByText('Apply')) as HTMLButtonElement;
    expect(apply.disabled).toBe(false);
    fireEvent.change(screen.getByLabelText('Baud rate'), { target: { value: '115200' } });
    fireEvent.change(screen.getByLabelText('Data bits'), { target: { value: '7' } });
    fireEvent.change(screen.getByLabelText('Parity'), { target: { value: 'even' } });
    fireEvent.change(screen.getByLabelText('Stop bits'), { target: { value: '2' } });
    fireEvent.change(screen.getByLabelText('Flow control'), { target: { value: 'rtscts' } });
    fireEvent.click(screen.getByText(/save as this adapter's default/));
    be.on('PATCH', '/adapters/a1', (b) => ({ ...(b as object), id: 'a1', name: 'CONSOLE-07' }));
    fireEvent.submit(apply.closest('form')!);
    await waitFor(() => expect(be.calls.find((c) => c.path === '/sessions/s1/settings')?.body).toEqual({ baud: 115200, data_bits: 7, parity: 'even', stop_bits: 2, flow: 'rtscts' }));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PATCH' && c.path === '/adapters/a1')).toBe(true));
    // custom baud
    fireEvent.click(screen.getByTitle('Serial settings (requires config lock)'));
    fireEvent.change(await screen.findByLabelText('Baud rate'), { target: { value: 'custom' } });
    fireEvent.input(screen.getByLabelText('Baud rate'), { target: { value: '12' } });
    expect(screen.getByText(/Baud rate must be/)).toBeTruthy();
    fireEvent.click(screen.getByText('Cancel'));
  });

  it('export dialog: buffer and log ranges', async () => {
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    URL.createObjectURL = vi.fn(() => 'blob:x');
    URL.revokeObjectURL = vi.fn();
    be.on('GET', '/sessions/s1/bookmarks', () => ({ items: [{ id: 'b1', session_id: 's1', ts: '2026-01-01T00:00:00Z', comment: 'HA', created_by: 'WEB' }] }));
    renderLive();
    hello();
    await tick();
    fireEvent.click(screen.getByTitle('Export / download log'));
    fireEvent.change(await screen.findByLabelText('Range'), { target: { value: 'bookmarks' } });
    fireEvent.change(await screen.findByLabelText('From bookmark'), { target: { value: 'b1' } });
    fireEvent.change(screen.getByLabelText('To bookmark'), { target: { value: '' } });
    fireEvent.change(screen.getByLabelText('Log format'), { target: { value: 'csl' } });
    fireEvent.change(screen.getByLabelText('Range'), { target: { value: 'custom' } });
    fireEvent.input(screen.getByLabelText('From'), { target: { value: '2026-01-02T10:00:00' } });
    fireEvent.input(screen.getByLabelText('To'), { target: { value: '2026-01-01T10:00:00' } });
    expect(screen.getByText('Invalid range')).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Range'), { target: { value: '1h' } });
    fireEvent.click(screen.getByText('Download'));
    await waitFor(() => expect(click).toHaveBeenCalledTimes(1));
    fireEvent.click(screen.getByTitle('Export / download log'));
    fireEvent.click(await screen.findByText('Terminal buffer (this browser)'));
    fireEvent.change(screen.getByLabelText('Buffer format'), { target: { value: 'ansi' } });
    fireEvent.click(screen.getByText('Download'));
    await waitFor(() => expect(click).toHaveBeenCalledTimes(2));
    fireEvent.click(screen.getByTitle('Export / download log'));
    fireEvent.click(await screen.findByText('Cancel'));
    click.mockRestore();
  });

  it('more menu, context menu, popout, fullscreen, broadcast state', async () => {
    const wins: { closed: boolean; focus(): void; close(): void }[] = [];
    setPopoutEnv({ kv: new MemoryKV(), open: () => { const w = { closed: false, focus() {}, close() { w.closed = true; } }; wins.push(w); return w; }, setInterval: () => 1, clearInterval: () => {} });
    const pid = renderLive();
    hello();
    await tick();
    fireEvent.click(screen.getByTitle('More'));
    fireEvent.click(screen.getByText(/Scrollback:/));
    await answer('2000');
    await waitFor(() => expect(settings.value.scrollback).toBe(2000));
    fireEvent.click(screen.getByTitle('More'));
    fireEvent.click(screen.getByText('Clear screen (local)'));
    fireEvent.click(screen.getByTitle('More'));
    fireEvent.click(screen.getByText('Reconnect stream'));
    fireEvent.click(screen.getByTitle('More'));
    fireEvent.click(screen.getByText('Split stacked'));
    expect(allPanes(workspace.value)).toHaveLength(2);
    // context menu
    fireEvent.contextMenu(document.querySelector('.pane-body')!);
    fireEvent.click(screen.getByText('Copy'));
    await waitFor(() => expect(toasts.value.at(-1)?.text).toBe('Nothing selected'));
    fireEvent.contextMenu(document.querySelector('.pane-body')!);
    fireEvent.click(screen.getByText('Select all'));
    fireEvent.contextMenu(document.querySelector('.pane-body')!);
    fireEvent.click(screen.getByText('Search…'));
    expect(screen.getByLabelText('Search terminal')).toBeTruthy();
    fireEvent.contextMenu(document.querySelector('.pane-body')!);
    fireEvent.click(screen.getByText('Paste'));
    await answer(null);
    // fullscreen
    (HTMLElement.prototype as unknown as { requestFullscreen: () => Promise<void> }).requestFullscreen = vi.fn(() => Promise.reject(new Error('no')));
    fireEvent.click(screen.getByTitle('Fullscreen'));
    await waitFor(() => expect(toasts.value.at(-1)?.text).toBe('Fullscreen not available'));
    // broadcast checkbox
    fireEvent.click(screen.getByLabelText('Include in broadcast'));
    expect(broadcastSelection.value.has(pid)).toBe(true);
    broadcastOn.value = true;
    await tick();
    expect(screen.getByText('BCAST')).toBeTruthy();
    expect(screen.getByText(/BROADCAST → 1 session/)).toBeTruthy();
    // pop out
    fireEvent.click(screen.getByTitle('Pop out into a new window'));
    await tick();
    expect(popouts.value.has('s1')).toBe(true);
    expect(screen.getByText(/open in a separate window/)).toBeTruthy();
    fireEvent.click(screen.getByText('Focus window'));
    fireEvent.click(screen.getByText('Bring back here'));
    await tick();
    expect(wins[0]!.closed).toBe(true);
  });

  it('popout blocked warns; close session from menu', async () => {
    setPopoutEnv({ kv: new MemoryKV(), open: () => null, setInterval: () => 1, clearInterval: () => {} });
    renderLive();
    hello();
    await tick();
    fireEvent.click(screen.getByTitle('Pop out into a new window'));
    expect(toasts.value.at(-1)?.text).toMatch(/blocked/);
    fireEvent.click(screen.getByTitle('More'));
    fireEvent.click(screen.getByText('Close session…'));
    await answer(true);
    await waitFor(() => expect(allPanes(workspace.value)[0]!.sessionId).toBeNull());
  });

  it('read-only badge and owner label for exclusive owned by another client', async () => {
    renderLive();
    hello(0, { ...S1, tx_mode: 'exclusive', tx_owner: 'web-zzzzzzzz9' });
    await tick();
    expect(screen.getByText('RO')).toBeTruthy();
    expect(screen.getByText('zzzzzzzz')).toBeTruthy();
  });
});

describe('workspace & tabs', () => {
  it('renders tabs, switches, renames, closes, adds and applies grids', async () => {
    workspace.value = addTab(workspace.value, 'Second');
    render(
      <>
        <Workspace />
        <DialogHost />
      </>,
    );
    expect(screen.getByText('Second')).toBeTruthy();
    fireEvent.click(screen.getByText('Terminal'));
    expect(workspace.value.activeTab).toBe(workspace.value.tabs[0]!.id);
    fireEvent.dblClick(screen.getByText('Second'));
    await answer('Renamed');
    expect(await screen.findByText('Renamed')).toBeTruthy();
    fireEvent.click(screen.getByText('2×2'));
    expect(allPanes(workspace.value).length).toBeGreaterThanOrEqual(4);
    fireEvent.click(screen.getByTitle('New tab'));
    expect(workspace.value.tabs).toHaveLength(3);
    fireEvent.click(screen.getByLabelText('Close tab Renamed'));
    expect(workspace.value.tabs).toHaveLength(2);
    fireEvent(screen.getAllByRole('tab')[0]!, new MouseEvent('auxclick', { button: 1, bubbles: true }));
    expect(workspace.value.tabs).toHaveLength(1);
    fireEvent.click(screen.getByText('Select all'));
    expect(broadcastSelection.value.size).toBe(allPanes(workspace.value).length);
    fireEvent.click(screen.getByText('Unselect all'));
    expect(broadcastSelection.value.size).toBe(0);
    // grid picker
    fireEvent.click(screen.getByTitle('Grid layout…'));
    fireEvent.click(await screen.findByLabelText('3 by 2'));
    await waitFor(() => expect(allPanes(workspace.value)).toHaveLength(6));
    broadcastOn.value = true;
    await tick();
    expect(screen.getByText('BROADCAST')).toBeTruthy();
  });

  it('drag tabs to reorder', () => {
    workspace.value = addTab(workspace.value, 'Second');
    render(<Workspace />);
    const tabs = screen.getAllByRole('tab');
    const data: Record<string, string> = {};
    const dt = { types: ['application/x-csd-tab'], setData: (k: string, v: string) => (data[k] = v), getData: (k: string) => data[k] ?? '' };
    fireEvent.dragStart(tabs[1]!, { dataTransfer: dt });
    fireEvent.dragOver(tabs[0]!, { dataTransfer: dt });
    fireEvent.drop(tabs[0]!, { dataTransfer: dt });
    expect(workspace.value.tabs[0]!.title).toBe('Second');
    fireEvent.dragLeave(tabs[0]!);
  });

  it('split dividers resize with pointer and equalize on double click', async () => {
    workspace.value = applyGrid(workspace.value, workspace.value.activeTab, 1, 2);
    render(<Workspace />);
    const div = document.querySelector('.divider')!;
    fireEvent.pointerDown(div, { clientX: 100 });
    fireEvent.pointerMove(window, { clientX: 150 });
    fireEvent.pointerUp(window);
    await tick();
    fireEvent.dblClick(div);
    const root = workspace.value.tabs[0]!.root;
    expect(root.type === 'split' && root.sizes).toEqual([0.5, 0.5]);
  });

  it('offers to restore pop-outs', async () => {
    restorablePopouts.value = ['s1'];
    setPopoutEnv({ kv: new MemoryKV(), open: () => ({ closed: false, focus() {}, close() {} }), setInterval: () => 1, clearInterval: () => {} });
    render(<Workspace />);
    fireEvent.click(screen.getByText('Reopen pop-outs'));
    expect(popouts.value.has('s1')).toBe(true);
    restorablePopouts.value = ['s1'];
    await tick();
    fireEvent.click(screen.getByText('Dismiss'));
    expect(restorablePopouts.value).toEqual([]);
  });

  it('GridPicker hover/cancel and chooseGrid cancel', async () => {
    const close = vi.fn();
    render(<GridPicker close={close} />);
    fireEvent.mouseEnter(screen.getByLabelText('2 by 3'));
    expect(screen.getByText('2 × 3')).toBeTruthy();
    fireEvent.focus(screen.getByLabelText('1 by 1'));
    fireEvent.mouseLeave(document.querySelector('.grid-picker')!);
    fireEvent.click(screen.getByText('Cancel'));
    expect(close).toHaveBeenCalledWith(null);
    const p = chooseGrid();
    await answer(null);
    await p;
    render(<LayoutView node={{ type: 'pane', id: 'x', sessionId: null }} />);
  });
});

describe('app shell', () => {
  beforeEach(() => {
    be.on('GET', '/adapters', () => ({ items: [] }));
  });

  it('renders sidebar, navigates views, topbar controls and broadcast banner', async () => {
    render(<App />);
    expect(screen.getByText('Adapters / Ports')).toBeTruthy();
    fireEvent.click(screen.getByText('Events'));
    expect(currentView.value).toBe('events');
    expect(location.hash).toBe('#/events');
    for (const label of ['Adapters / Ports', 'Devices & Groups', 'Sessions', 'Workspaces', 'USB Topology', 'Workflows', 'Network', 'Files', 'Operations & Health', 'Policy & Automation', 'Config Management', 'Settings', 'Terminals']) {
      fireEvent.click(screen.getAllByText(label)[0]!);
    }
    fireEvent.click(screen.getByLabelText('Open command palette'));
    expect(paletteOpen.value).toBe(true);
    paletteOpen.value = false;
    fireEvent.click(screen.getByText('Broadcast'));
    expect(await screen.findByText('BROADCAST INPUT IS ON')).toBeTruthy();
    expect(screen.getByText(/No panes selected yet/)).toBeTruthy();
    fireEvent.click(screen.getByText('Turn off'));
    expect(broadcastOn.value).toBe(false);
    fireEvent.click(screen.getByTitle(/Theme: auto/));
    expect(settings.value.theme).toBe('light');
    fireEvent.click(screen.getByTitle('Preferences & shortcuts'));
    expect(settingsOpen.value).toBe(true);
    settingsOpen.value = false;
    backendOnline.value = false;
    expect(await screen.findByText('API offline')).toBeTruthy();
    location.hash = '#/usb';
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    expect(currentView.value).toBe('usb');
    // #/approvals deep-links the Policy page's Approvals tab and highlights Policy in the nav
    currentView.value = 'risk-somewhere-else';
    location.hash = '#/approvals';
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    expect(currentView.value).toBe('policy');
    await waitFor(() => expect(location.hash).toBe('#/policy/approvals'));
    expect(await screen.findByText('Policy & Automation', { selector: 'h1' })).toBeTruthy();
    expect(screen.getByRole('tab', { name: /Approvals/ }).getAttribute('aria-selected')).toBe('true');
    expect(screen.getByText('Policy & Automation', { selector: '.nav-item span' }).closest('button')!.getAttribute('aria-current')).toBe('page');
    // one health page (Operations → Health) and captures on the Network page; no "Coming later" section
    location.hash = '#/health';
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    expect(currentView.value).toBe('ops');
    await waitFor(() => expect(screen.getByText('Operations & Health', { selector: '.nav-item span' }).closest('button')!.getAttribute('aria-current')).toBe('page'));
    location.hash = '#/captures';
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    await waitFor(() => expect(screen.getByText('Network', { selector: '.nav-item span' }).closest('button')!.getAttribute('aria-current')).toBe('page'));
    expect(screen.queryByText('Coming later')).toBeNull();
    // the top-bar approval badge opens the same place
    currentView.value = 'usb';
    fireEvent.click(await screen.findByLabelText(/pending approval/));
    expect(currentView.value).toBe('policy');
    await tick(20);
    currentView.value = 'unknown-view';
    await tick();
    expect(screen.getByText(/Coming in a later milestone/)).toBeTruthy();
  });

  it('shows the pending auto-revert banner on every view (e.g. after reloading on a new listener address)', async () => {
    be.on('GET', '/settings/listeners', () => ({ listeners: [], pending: { id: 'tx1', revert_at: '2999-01-01T00:00:00Z', confirm_url: 'https://192.0.2.10/' } }));
    currentView.value = 'usb';
    render(<App />);
    expect(await screen.findByRole('alert', { name: 'Pending changes' })).toBeTruthy();
    expect(screen.getByText(/Listener configuration/)).toBeTruthy();
    currentView.value = 'terminals';
    await tick(10);
    expect(await screen.findByRole('alert', { name: 'Pending changes' })).toBeTruthy();
  });

  it('global shortcuts are routed, but not while dialogs/settings are open', () => {
    const ev = (o: KeyboardEventInit) => new KeyboardEvent('keydown', { cancelable: true, ...o });
    const isMac = /Mac/.test(navigator.platform);
    const k = ev({ key: 'k', code: 'KeyK', ctrlKey: !isMac, metaKey: isMac });
    onGlobalKey(k);
    expect(paletteOpen.value).toBe(true);
    expect(k.defaultPrevented).toBe(true);
    onGlobalKey(ev({ key: 'b', code: 'KeyB', ctrlKey: true, altKey: true })); // palette open: ignored
    expect(broadcastOn.value).toBe(false);
    paletteOpen.value = false;
    onGlobalKey(ev({ key: 'b', code: 'KeyB', ctrlKey: true, altKey: true }));
    expect(broadcastOn.value).toBe(true);
    onGlobalKey(ev({ key: 'x', code: 'KeyX' }));
    settingsOpen.value = true;
    onGlobalKey(ev({ key: 'b', code: 'KeyB', ctrlKey: true, altKey: true }));
    expect(broadcastOn.value).toBe(true);
    settingsOpen.value = false;
  });

  it('banner with selection count', () => {
    broadcastOn.value = true;
    broadcastSelection.value = new Set(['a', 'b']);
    render(<BroadcastBanner />);
    expect(screen.getByText('2')).toBeTruthy();
  });

  it('pop-out app renders a standalone terminal and handles its shortcuts', async () => {
    render(<PopoutApp sessionId="s1" />);
    await waitFor(() => expect(getController('popout')).toBeTruthy());
    streams[0]!.h.onHello!(S1, 0, false);
    streams[0]!.h.onStatus!('open');
    await tick();
    expect(document.title).toMatch(/FGT-LAB-A/);
    expect(screen.queryByLabelText('Include in broadcast')).toBeNull();
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'l', code: 'KeyL', ctrlKey: true, altKey: true }));
    await waitFor(() => expect(be.calls.some((c) => c.path === '/sessions/s1/logging')).toBe(true));
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'x', code: 'KeyX' }));
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'm', code: 'KeyM', ctrlKey: true, altKey: true }));
    await answer(null);
    window.dispatchEvent(new Event('pagehide'));
  });
});

void S2;
