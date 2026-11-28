import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryKV } from '../layout/store';
import { allPanes, emptyWorkspace, panes } from '../layout/model';
import { answer, fixtures, resetAll, session, sessionRoutes, tick, type FakeBackend } from '../test/fakes';
import {
  broadcastCount,
  broadcastOn,
  broadcastSelection,
  canWrite,
  planInput,
  pruneSelection,
  selectPanes,
  setSelected,
  toggleBroadcast,
} from './broadcast';
import {
  adapterForDevice,
  adapters,
  backendOnline,
  buildCatalog,
  loadError,
  refreshAll,
  removeSession,
  sessionLabel,
  sessions,
  systemInfo,
  upsertAdapter,
  upsertSession,
} from './data';
import {
  bindTheme,
  clampScrollback,
  DEFAULT_SETTINGS,
  effectiveTimeZone,
  loadSettings,
  parseSettings,
  resolvedTheme,
  resolveTheme,
  saveSettings,
  serverTimeZone,
  settings,
  updateSettings,
} from './settings';
import { attempt, dismissToast, MAX_TOASTS, toast, toastError, toasts } from './toasts';
import { ApiError } from '../api/client';
import {
  activeSessionId,
  applyLayout,
  currentView,
  deviceTarget,
  ensureSession,
  flushWorkspace,
  initWorkspace,
  initWorkspaceFrom,
  openAdapter,
  openMany,
  openTarget,
  SAVE_DEBOUNCE_MS,
  setWorkspace,
  targetForAdapter,
  updateWorkspace,
  workspace,
} from './workspace';
import { services, setServices, api } from './services';
import { executeIntent, paletteOpen, resolveTargets, runShortcut, sessionsFor, broadcastSummary, settingsOpen } from './commands';
import { parseIntent } from '../palette/intent';
import { dialogs } from '../ui/dialogs';

let be: FakeBackend;
beforeEach(() => {
  be = resetAll();
});
afterEach(() => {
  vi.useRealTimers();
  settings.value = { ...DEFAULT_SETTINGS };
});

describe('settings', () => {
  it('parses and clamps', () => {
    expect(parseSettings(null)).toEqual(DEFAULT_SETTINGS);
    const s = parseSettings({ theme: 'dark', timezone: 'UTC', timestampsMs: false, showTimestamps: true, scrollback: 10, fontSize: 14, breakDuration: '500ms', confirmBroadcastPaste: false, bindings: { break: 'Ctrl+Alt+K' } });
    expect(s).toMatchObject({ theme: 'dark', timezone: 'UTC', timestampsMs: false, showTimestamps: true, scrollback: 100, fontSize: 14, breakDuration: '500ms', confirmBroadcastPaste: false });
    expect(s.bindings.break).toBe('Ctrl+Alt+K');
    expect(parseSettings({ theme: 'neon', fontSize: 99, breakDuration: 'forever' })).toMatchObject({ theme: 'auto', fontSize: 13, breakDuration: '250ms' });
    expect(clampScrollback('x')).toBe(10_000);
    expect(clampScrollback(1e9)).toBe(200_000);
  });

  it('loads/saves via KV and tolerates broken storage', () => {
    const kv = new MemoryKV();
    saveSettings(kv, { ...DEFAULT_SETTINGS, theme: 'light' });
    expect(loadSettings(kv).theme).toBe('light');
    kv.setItem('csd.settings', '{oops');
    expect(loadSettings(kv)).toEqual(DEFAULT_SETTINGS);
    expect(loadSettings(null)).toEqual(DEFAULT_SETTINGS);
    const bad = { getItem: () => null, setItem: () => { throw new Error('quota'); }, removeItem: () => {} };
    expect(() => saveSettings(bad, DEFAULT_SETTINGS)).not.toThrow();
  });

  it('updateSettings persists to localStorage', () => {
    updateSettings({ fontSize: 15 });
    expect(settings.value.fontSize).toBe(15);
    expect(JSON.parse(localStorage.getItem('csd.settings')!).fontSize).toBe(15);
  });

  it('effective timezone prefers server zone when set to server', () => {
    expect(effectiveTimeZone({ ...DEFAULT_SETTINGS, timezone: 'server' }, 'Europe/Stockholm')).toBe('Europe/Stockholm');
    expect(effectiveTimeZone({ ...DEFAULT_SETTINGS, timezone: 'server' }, undefined)).toBe('browser');
    expect(effectiveTimeZone({ ...DEFAULT_SETTINGS, timezone: 'UTC' }, 'X')).toBe('UTC');
    serverTimeZone.value = 'UTC';
    settings.value = { ...DEFAULT_SETTINGS };
    expect(effectiveTimeZone()).toBe('UTC');
    serverTimeZone.value = undefined;
  });

  it('theme: resolves and binds to <html>, following OS changes in auto', () => {
    expect(resolveTheme('auto', true)).toBe('dark');
    expect(resolveTheme('auto', false)).toBe('light');
    expect(resolveTheme('light', true)).toBe('light');
    const listeners: (() => void)[] = [];
    const media = { matches: false, addEventListener: (_: 'change', f: () => void) => listeners.push(f), removeEventListener: vi.fn() };
    const root = document.createElement('html');
    const seen: string[] = [];
    const stop = bindTheme(root, media, (r) => seen.push(r));
    expect(root.dataset.theme).toBe('light');
    media.matches = true;
    listeners[0]!();
    expect(root.dataset.theme).toBe('dark');
    expect(resolvedTheme.value).toBe('dark');
    settings.value = { ...settings.value, theme: 'light' };
    expect(root.dataset.theme).toBe('light');
    expect(root.dataset.themeSetting).toBe('light');
    stop();
    expect(media.removeEventListener).toHaveBeenCalled();
    settings.value = { ...settings.value, theme: 'dark' };
    expect(root.dataset.theme).toBe('light'); // unbound
    expect(seen.length).toBeGreaterThanOrEqual(3);
    const stop2 = bindTheme(document.createElement('html'), null);
    stop2();
  });
});

describe('toasts', () => {
  it('adds, bounds, auto-dismisses and formats errors', () => {
    vi.useFakeTimers();
    for (let i = 0; i < 7; i++) toast(`t${i}`);
    expect(toasts.value).toHaveLength(MAX_TOASTS);
    vi.advanceTimersByTime(4001);
    expect(toasts.value).toHaveLength(0);
    const id = toast('keep', 'info', 0);
    dismissToast(id);
    expect(toasts.value).toHaveLength(0);
    toastError(new ApiError(202, { code: 'approval_required', message: 'needs ok' }), 'Send');
    expect(toasts.value[0]).toMatchObject({ kind: 'warning', text: 'Send: Queued for approval: needs ok' });
    toastError(new Error('boom'));
    expect(toasts.value[1]).toMatchObject({ kind: 'error', text: 'boom' });
  });

  it('attempt returns value or undefined', async () => {
    expect(await attempt(async () => 5)).toBe(5);
    expect(await attempt(async () => Promise.reject(new Error('x')), 'P')).toBeUndefined();
    expect(toasts.value[0]!.text).toBe('P: x');
  });
});

describe('data', () => {
  it('refreshAll loads everything and records server timezone', async () => {
    be.on('GET', '/adapters', () => ({ items: fixtures.adapters }));
    be.on('GET', '/devices', () => ({ items: fixtures.devices }));
    be.on('GET', '/groups', () => ({ items: fixtures.groups }));
    be.on('GET', '/sessions', () => ({ items: [session({ id: 's1' })] }));
    be.on('GET', '/system/info', () => ({ version: '1', hostname: 'h', platform: 'p', uptime: '1s', timezone: 'Europe/Stockholm' }));
    await refreshAll();
    expect(sessions.value).toHaveLength(1);
    expect(systemInfo.value?.hostname).toBe('h');
    expect(serverTimeZone.value).toBe('Europe/Stockholm');
    expect(backendOnline.value).toBe(true);
    expect(loadError.value).toBeNull();
    serverTimeZone.value = undefined;
  });

  it('refreshAll marks offline when everything fails', async () => {
    await refreshAll();
    expect(backendOnline.value).toBe(false);
    expect(loadError.value).toMatch(/no route/);
  });

  it('upserts, removes and labels', () => {
    upsertSession(session({ id: 's1' }));
    upsertSession(session({ id: 's1', title: 'X' }));
    expect(sessions.value).toEqual([expect.objectContaining({ title: 'X' })]);
    removeSession('s1');
    expect(sessions.value).toEqual([]);
    upsertAdapter({ ...fixtures.adapters[0]!, name: 'R' });
    upsertAdapter({ ...fixtures.adapters[0]!, id: 'new' });
    expect(adapters.value.find((a) => a.id === 'a1')!.name).toBe('R');
    expect(adapters.value.some((a) => a.id === 'new')).toBe(true);
    expect(sessionLabel(undefined)).toEqual({ title: 'No session' });
    expect(sessionLabel(session({ id: 's', title: '' }))).toEqual({ title: 'FGT-LAB-A', adapter: 'R', device: 'FGT-LAB-A' });
    expect(sessionLabel(session({ id: 's', title: '', kind: 'ssh', target: 'h' }))).toEqual({ title: 'h', adapter: undefined, device: undefined });
  });

  it('adapterForDevice prefers configured adapters; catalog maps inventory', () => {
    expect(adapterForDevice('d1')?.id).toBe('a1');
    expect(adapterForDevice('nope')).toBeUndefined();
    expect(adapterForDevice('d9', [{ ...fixtures.adapters[2]!, device_id: 'd9' }])?.id).toBe('a3');
    const c = buildCatalog();
    expect(c.devices[0]).toMatchObject({ id: 'd1', vendor: 'Fortinet', platform: 'FortiGate' });
    expect(c.adapters[0]).toMatchObject({ id: 'a1', deviceId: 'd1' });
  });
});

describe('broadcast', () => {
  const s = (id: string, p = {}) => session({ id, ...p });
  const base = {
    sourcePaneId: 'p1',
    on: true,
    selected: new Set(['p1', 'p2', 'p3', 'p4', 'p5']),
    paneSession: (p: string) => ({ p1: 's1', p2: 's2', p3: null, p4: 's1', p5: 's5' })[p],
    session: (id: string) => (id === 's5' ? s(id, { tx_mode: 'readonly' }) : s(id)),
    clientId: 'me',
  };

  it('fans out to selected writable sessions, skipping duplicates/empty/read-only', () => {
    const plan = planInput(base);
    expect(plan.broadcasting).toBe(true);
    expect(plan.panes).toEqual(['p1', 'p2']);
    expect(plan.skipped).toEqual([
      { paneId: 'p3', reason: 'no-session' },
      { paneId: 'p4', reason: 'duplicate' },
      { paneId: 'p5', reason: 'not-writable' },
    ]);
  });

  it('stays local when off or source unselected', () => {
    expect(planInput({ ...base, on: false }).panes).toEqual(['p1']);
    expect(planInput({ ...base, sourcePaneId: 'p9' })).toEqual({ broadcasting: false, panes: ['p9'], skipped: [] });
    expect(planInput({ ...base, selected: new Set(['p1']) }).broadcasting).toBe(false);
  });

  it('canWrite honours TX mode', () => {
    expect(canWrite(undefined, 'me')).toBe(false);
    expect(canWrite(s('x', { state: 'closed' }), 'me')).toBe(false);
    expect(canWrite(s('x', { tx_mode: 'exclusive', tx_owner: 'me' }), 'me')).toBe(true);
    expect(canWrite(s('x', { tx_mode: 'exclusive', tx_owner: 'other' }), 'me')).toBe(false);
    expect(canWrite(s('x'), 'me')).toBe(true);
  });

  it('selection helpers', () => {
    setSelected('a', true);
    setSelected('b', true);
    setSelected('a', false);
    expect([...broadcastSelection.value]).toEqual(['b']);
    selectPanes(['c'], false);
    expect(broadcastCount.value).toBe(2);
    pruneSelection(new Set(['c']));
    expect([...broadcastSelection.value]).toEqual(['c']);
    const before = broadcastSelection.value;
    pruneSelection(new Set(['c']));
    expect(broadcastSelection.value).toBe(before);
    expect(toggleBroadcast()).toBe(true);
    expect(toggleBroadcast(false)).toBe(false);
    expect(broadcastOn.value).toBe(false);
  });
});

describe('services', () => {
  it('lazily creates defaults and can be overridden', () => {
    const cur = services();
    setServices({ store: cur.store });
    expect(api()).toBe(cur.api);
  });
});

describe('workspace', () => {
  const s1 = session({ id: 's1', target: 'a1', title: 'FGT-LAB-A' });

  it('openTarget reuses an existing session and places it', async () => {
    sessions.value = [s1];
    const s = await openAdapter('a1');
    expect(s.id).toBe('s1');
    expect(be.calls.filter((c) => c.method === 'POST')).toHaveLength(0);
    expect(allPanes(workspace.value)[0]!.sessionId).toBe('s1');
    expect(allPanes(workspace.value)[0]!.target).toEqual({ kind: 'serial', target: 'a1', title: 'FGT-LAB-A' });
    expect(activeSessionId.value).toBe('s1');
  });

  it('opens new sessions, in new tab or a given pane', async () => {
    sessionRoutes(be, s1);
    currentView.value = 'adapters';
    await openTarget(targetForAdapter('a1'), 'newTab');
    expect(workspace.value.tabs).toHaveLength(2);
    expect(currentView.value).toBe('terminals');
    const pid = allPanes(workspace.value)[0]!.id;
    await openTarget(targetForAdapter('a1'), { paneId: pid });
    expect(allPanes(workspace.value)[0]!.sessionId).toBe('s1');
    expect(targetForAdapter('zz')).toEqual({ kind: 'serial', target: 'zz', title: 'zz' });
    expect(deviceTarget('d1')?.target).toBe('a1');
    expect(deviceTarget('nope')).toBeNull();
  });

  it('openMany arranges grid / split / tabs', async () => {
    let n = 0;
    be.on('POST', '/sessions', (b) => session({ id: `s${++n}`, target: (b as { target: string }).target }));
    const ts = [targetForAdapter('a1'), targetForAdapter('a2'), targetForAdapter('a3')];
    await openMany(ts, { kind: 'grid' });
    let tab = workspace.value.tabs[1]!;
    expect(panes(tab.root).map((p) => p.sessionId)).toEqual(['s1', 's2', 's3', null]);
    sessions.value = [];
    await openMany(ts.slice(0, 2), { kind: 'split', dir: 'column' });
    tab = workspace.value.tabs[2]!;
    expect(tab.root.type === 'split' && tab.root.dir).toBe('column');
    sessions.value = [];
    await openMany(ts.slice(0, 2), { kind: 'split', dir: 'row' });
    sessions.value = [];
    await openMany(ts.slice(0, 2), { kind: 'grid', rows: 2, cols: 1 });
    sessions.value = [];
    await openMany(ts.slice(0, 2), { kind: 'tabs' });
    expect(workspace.value.tabs).toHaveLength(7);
    expect(await openMany([], { kind: 'grid' })).toEqual([]);
  });

  it('applyLayout to the current tab', () => {
    applyLayout({ kind: 'grid' });
    expect(allPanes(workspace.value)).toHaveLength(4);
    applyLayout({ kind: 'grid', rows: 1, cols: 2 });
    expect(allPanes(workspace.value)).toHaveLength(2);
    applyLayout({ kind: 'split', dir: 'row' });
    expect(allPanes(workspace.value)).toHaveLength(3);
    applyLayout({ kind: 'tabs' });
    expect(workspace.value.tabs).toHaveLength(2);
    workspace.value = { ...workspace.value, activePane: null };
    applyLayout({ kind: 'split', dir: 'row' });
  });

  it('debounces persistence and flushes', async () => {
    vi.useFakeTimers();
    const save = vi.spyOn(services().store, 'saveCurrent');
    updateWorkspace((w) => ({ ...w, name: 'A' }));
    updateWorkspace((w) => ({ ...w, name: 'B' }));
    expect(save).not.toHaveBeenCalled();
    vi.advanceTimersByTime(SAVE_DEBOUNCE_MS);
    expect(save).toHaveBeenCalledTimes(1);
    setWorkspace(workspace.value); // same object: no-op
    updateWorkspace((w) => ({ ...w, name: 'C' }));
    await flushWorkspace();
    expect(save).toHaveBeenCalledTimes(2);
    setWorkspace({ ...workspace.value }, false);
    vi.advanceTimersByTime(SAVE_DEBOUNCE_MS);
    expect(save).toHaveBeenCalledTimes(2);
  });

  it('initWorkspace restores layout and reopens stale sessions from targets', async () => {
    let ws = emptyWorkspace('Lab');
    const p = allPanes(ws)[0]!;
    ws = { ...ws, tabs: [{ ...ws.tabs[0]!, root: { ...p, sessionId: 'gone', target: { kind: 'serial', target: 'a1' } } }] };
    await services().store.saveCurrent(ws);
    be.on('GET', '/sessions', () => ({ items: [] }));
    be.on('POST', '/sessions', () => session({ id: 'fresh' }));
    await initWorkspace();
    expect(workspace.value.name).toBe('Lab');
    expect(allPanes(workspace.value)[0]!.sessionId).toBe('fresh');
  });

  it('initWorkspaceFrom keeps layout when offline and leaves pane empty if reopen fails', async () => {
    const ws = emptyWorkspace('Off');
    await initWorkspaceFrom(ws);
    expect(workspace.value.name).toBe('Off');
    be.on('GET', '/sessions', () => ({ items: [] }));
    const p = allPanes(ws)[0]!;
    const w2 = { ...ws, tabs: [{ ...ws.tabs[0]!, root: { ...p, sessionId: 'gone', target: { kind: 'serial' as const, target: 'a1' } } }] };
    await initWorkspaceFrom(w2);
    expect(allPanes(workspace.value)[0]!.sessionId).toBeNull();
    // nothing stale
    be.on('GET', '/sessions', () => ({ items: [] }));
    await initWorkspaceFrom(null);
  });

  it('ensureSession posts when none exists', async () => {
    sessionRoutes(be, s1);
    const s = await ensureSession({ kind: 'serial', target: 'a1' });
    expect(s.id).toBe('s1');
    expect(sessions.value).toHaveLength(1);
  });
});

describe('commands', () => {
  const s1 = session({ id: 's1', target: 'a1' });
  const s2 = session({ id: 's2', target: 'a2', title: 'FGT-LAB-B' });

  function multiBackend() {
    be.on('POST', '/sessions', (b) => ((b as { target: string }).target === 'a1' ? s1 : s2));
    for (const s of [s1, s2]) {
      be.on('PUT', `/sessions/${s.id}/logging`, () => ({ status: 204 }));
      be.on('GET', `/sessions/${s.id}`, () => ({ ...s, logging: true }));
      be.on('POST', `/sessions/${s.id}/bookmarks`, () => ({ id: 'b', session_id: s.id, ts: 'x', created_by: 'WEB' }));
    }
  }

  it('resolveTargets maps devices to adapters and reports missing', () => {
    const r = resolveTargets([
      { kind: 'device', id: 'd1', name: 'FGT-LAB-A' },
      { kind: 'device', id: 'dx', name: 'Ghost' },
      { kind: 'adapter', id: 'a3', name: 'ttyUSB4' },
    ]);
    expect(r.targets.map((t) => t.target)).toEqual(['a1', 'a3']);
    expect(r.missing).toEqual(['Ghost']);
  });

  it('executes the reference intent end to end', async () => {
    multiBackend();
    const { actions } = parseIntent('open both FortiGates in grid and start logging', buildCatalog());
    expect(await executeIntent(actions)).toBe(2);
    const tab = workspace.value.tabs[1]!;
    expect(panes(tab.root).map((p) => p.sessionId)).toEqual(['s1', 's2']);
    expect(be.calls.filter((c) => c.method === 'PUT' && c.path.endsWith('/logging')).map((c) => c.path)).toEqual(['/sessions/s1/logging', '/sessions/s2/logging']);
  });

  it('bookmark, broadcast, close, layout and view intents', async () => {
    multiBackend();
    await executeIntent(parseIntent('open both FortiGates in grid', buildCatalog()).actions);
    await executeIntent([{ type: 'bookmark', comment: 'baseline', targets: 'all' }]);
    expect(be.calls.filter((c) => c.path.endsWith('/bookmarks'))).toHaveLength(2);
    await executeIntent([{ type: 'broadcast', on: true, targets: 'all' }]);
    expect(broadcastOn.value).toBe(true);
    expect(broadcastSelection.value.size).toBe(2);
    await executeIntent([{ type: 'broadcast', on: 'toggle' }]);
    expect(broadcastOn.value).toBe(false);
    await executeIntent([{ type: 'close', targets: [{ kind: 'device', id: 'd1', name: 'FGT-LAB-A' }] }]);
    expect(allPanes(workspace.value).some((p) => p.sessionId === 's1')).toBe(false);
    await executeIntent([{ type: 'layout', layout: { kind: 'tabs' } }]);
    await executeIntent([{ type: 'view', view: 'events' }]);
    expect(currentView.value).toBe('events');
    await executeIntent([{ type: 'view', view: 'settings' }]);
    expect(settingsOpen.value).toBe(true);
    settingsOpen.value = false;
    expect(await executeIntent([{ type: 'open', targets: [{ kind: 'device', id: 'zz', name: 'Ghost' }] }])).toBe(0);
  });

  it('sessionsFor current/opened/all', () => {
    sessions.value = [s1];
    expect(sessionsFor('current', [])).toEqual([]);
    expect(sessionsFor('opened', ['x'])).toEqual(['x']);
    expect(sessionsFor([{ kind: 'adapter', id: 'a1', name: 'C' }], [])).toEqual(['s1']);
  });

  it('runs shortcuts', async () => {
    sessionRoutes(be, s1);
    expect(runShortcut('palette')).toBe(true);
    expect(paletteOpen.value).toBe(true);
    runShortcut('palette');
    runShortcut('bookmark'); // no active session -> toast
    runShortcut('loggingToggle');
    expect(toasts.value.map((t) => t.text)).toContain('No active terminal');
    await openAdapter('a1');
    runShortcut('splitRow');
    runShortcut('splitColumn');
    expect(allPanes(workspace.value)).toHaveLength(3);
    runShortcut('nextTerminal');
    runShortcut('prevTerminal');
    runShortcut('newTab');
    expect(workspace.value.tabs).toHaveLength(2);
    runShortcut('closePane');
    runShortcut('search');
    runShortcut('fullscreen');
    runShortcut('broadcastToggle');
    expect(toasts.value.some((t) => /no panes are selected/.test(t.text))).toBe(true);
    expect(broadcastSummary()).toBe('BROADCAST ON → 0 panes');
    toggleBroadcast(false);
    expect(broadcastSummary()).toBe('Broadcast off');
    // active session: logging / bookmark / break
    updateWorkspace((w) => ({ ...w, activeTab: w.tabs[0]!.id, activePane: allPanes(w).find((p) => p.sessionId === 's1')!.id }));
    runShortcut('loggingToggle');
    await tick();
    expect(be.calls.some((c) => c.path === '/sessions/s1/logging')).toBe(true);
    runShortcut('bookmark');
    await answer('note');
    await tick();
    expect(be.calls.some((c) => c.path === '/sessions/s1/bookmarks')).toBe(true);
    runShortcut('break');
    await answer(false);
    expect(dialogs.value).toHaveLength(0);
  });
});
