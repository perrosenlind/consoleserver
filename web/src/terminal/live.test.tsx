import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { BaudDetectResult, SerialSettings } from '../api/types';
import { allPanes, setPaneSession } from '../layout/model';
import { adapters, sessions } from '../state/data';
import { toasts } from '../state/toasts';
import { workspace } from '../state/workspace';
import { adapter, answer, fixtures, resetAll, session, sessionRoutes, streams, tick, type FakeBackend } from '../test/fakes';
import { DialogHost } from '../ui/dialogs';
import { AdaptersView } from '../views/AdaptersView';
import { SessionsView } from '../views/SessionsView';
import { applyNow, BaudDetectForm, describeLive, detectBaudFlow, saveAdapterSettings } from './adapterSettings';
import { hiddenControls, HIDE_ORDER, type HeaderControl } from './headerLayout';
import { identityOf, tabLabel } from './identity';
import { TerminalPane } from './TerminalPane';

let be: FakeBackend;
const S1 = session({ id: 's1', target: 'a1' });
const NEW: SerialSettings = { baud: 115200, data_bits: 8, parity: 'none', stop_bits: 1, flow: 'none' };

beforeEach(() => {
  be = resetAll();
  sessionRoutes(be, S1);
  sessions.value = [S1];
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const calls = (m: string, p: string) => be.calls.filter((c) => c.method === m && c.path === p);

describe('describeLive', () => {
  it('covers applied, not applied, no session and legacy responses', () => {
    expect(describeLive(undefined, 'X', NEW).retry).toBe(false);
    expect(describeLive({ applied: true, session_id: 's1' }, 'X', NEW).text).toMatch(/Applied to the open session/);
    expect(describeLive({ applied: false, reason: 'no open session' }, 'X', NEW)).toMatchObject({ retry: false, kind: 'success' });
    const d = describeLive({ applied: false, session_id: 's1', reason: 'config lock held by web-9' }, 'X', NEW);
    expect(d).toMatchObject({ retry: true, kind: 'warning' });
    expect(d.text).toMatch(/not applied.*config lock held by web-9/);
    expect(describeLive({ applied: false, session_id: 's1' }, 'X', NEW).text).toMatch(/unknown reason/);
  });
});

describe('saveAdapterSettings', () => {
  it('reports a live apply', async () => {
    be.on('PATCH', '/adapters/a1', (b) => ({ ...fixtures.adapters[0]!, ...(b as object), live: { applied: true, session_id: 's1' } }));
    const a = await saveAdapterSettings(adapters.value[0]!, NEW);
    expect(a?.settings.baud).toBe(115200);
    expect((a as unknown as { live?: unknown }).live).toBeUndefined();
    expect(adapters.value[0]!.settings.baud).toBe(115200);
    expect(toasts.value.at(-1)!.text).toMatch(/Applied to the open session/);
  });

  it('returns undefined and toasts on failure', async () => {
    expect(await saveAdapterSettings(adapters.value[0]!, NEW)).toBeUndefined();
    expect(toasts.value.at(-1)!.kind).toBe('error');
  });

  it('offers "Apply now" when the lock was held, and applies through the lock flow', async () => {
    be.on('PATCH', '/adapters/a1', (b) => ({ ...fixtures.adapters[0]!, ...(b as object), live: { applied: false, session_id: 's1', reason: 'config lock held by web-9' } }));
    render(<DialogHost />);
    const p = saveAdapterSettings(adapters.value[0]!, NEW);
    await waitFor(() => expect(screen.getByText('Saved as default; not applied')).toBeTruthy());
    expect(toasts.value.at(-1)!.text).toMatch(/not applied to the open session: config lock held by web-9/);
    fireEvent.click(screen.getByText('Apply now'));
    await p;
    await waitFor(() => expect(calls('PUT', '/sessions/s1/settings')).toHaveLength(1));
    expect(calls('PUT', '/sessions/s1/settings')[0]!.body).toMatchObject({ baud: 115200 });
    expect(calls('POST', '/sessions/s1/config-lock')).toHaveLength(1);
    expect(calls('DELETE', '/sessions/s1/config-lock')).toHaveLength(1);
  });

  it('does not apply when the user declines', async () => {
    be.on('PATCH', '/adapters/a1', (b) => ({ ...fixtures.adapters[0]!, ...(b as object), live: { applied: false, session_id: 's1', reason: 'x' } }));
    render(<DialogHost />);
    const p = saveAdapterSettings(adapters.value[0]!, NEW);
    await answer(false);
    await p;
    expect(calls('PUT', '/sessions/s1/settings')).toHaveLength(0);
  });
});

describe('applyNow', () => {
  it('refuses to force a foreign lock', async () => {
    be.on('GET', '/sessions/s1', () => ({ ...S1, config_lock: { holder: 'web-other', source: 'WEB', acquired_at: '2026-01-01T00:00:00Z', expires_at: '2999-01-01T00:00:00Z', ttl: '30s' } }));
    expect(await applyNow('s1', NEW)).toBe(false);
    expect(toasts.value.at(-1)!.text).toMatch(/held by another client/);
    expect(calls('PUT', '/sessions/s1/settings')).toHaveLength(0);
  });

  it('keeps a lock it did not take, and fails on unknown session', async () => {
    const { api } = await import('../state/services');
    be.on('GET', '/sessions/s1', () => ({ ...S1, config_lock: { holder: api().clientId, source: 'WEB', acquired_at: '2026-01-01T00:00:00Z', expires_at: '2999-01-01T00:00:00Z', ttl: '30s' } }));
    expect(await applyNow('s1', NEW)).toBe(true);
    expect(calls('POST', '/sessions/s1/config-lock')).toHaveLength(0);
    expect(calls('DELETE', '/sessions/s1/config-lock')).toHaveLength(0);
    expect(await applyNow('missing', NEW)).toBe(false);
  });
});

const RESULT: BaudDetectResult = {
  candidates: [
    { baud: 115200, score: 0.93, bytes: 120, preview: 'FortiSwitch login:', probed: false },
    { baud: 9600, score: 0.1, bytes: 40, preview: '~~x', probed: false },
  ],
  recommended: NEW,
  original: { ...NEW, baud: 9600 },
  restored: true,
  applied: false,
};

describe('baud detect', () => {
  it('runs passively by default, ranks candidates and accepts one', async () => {
    const run = vi.fn().mockResolvedValue(RESULT);
    const close = vi.fn();
    render(<BaudDetectForm name="CONSOLE-07" run={run} close={close} />);
    fireEvent.click(screen.getByText('Detect'));
    await waitFor(() => expect(screen.getByText('FortiSwitch login:')).toBeTruthy());
    expect(run).toHaveBeenCalledWith(false);
    expect(screen.getByText('best')).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Accept 9600'));
    expect(close).toHaveBeenCalledWith({ ...RESULT.original, baud: 9600 });
    fireEvent.click(screen.getByText('Close'));
    expect(close).toHaveBeenLastCalledWith(null);
  });

  it('only probes when the box is ticked; shows errors and no-match', async () => {
    const run = vi.fn().mockRejectedValueOnce(new Error('no open serial session')).mockResolvedValueOnce({ ...RESULT, candidates: [], recommended: undefined, reason: 'silent' });
    render(<BaudDetectForm name="X" run={run} close={() => {}} />);
    fireEvent.click(screen.getByLabelText('send one CR'));
    fireEvent.click(screen.getByText('Detect'));
    await waitFor(() => expect(screen.getByText('no open serial session')).toBeTruthy());
    expect(run).toHaveBeenCalledWith(true);
    fireEvent.click(screen.getByText('Detect'));
    await waitFor(() => expect(screen.getByText(/No confident match \(silent\)/)).toBeTruthy());
  });

  it('flow: detect then accept saves the baud as default (and applies live)', async () => {
    be.on('POST', '/adapters/a1/baud-detect', () => RESULT);
    be.on('PATCH', '/adapters/a1', (b) => ({ ...fixtures.adapters[0]!, ...(b as object), live: { applied: true, session_id: 's1' } }));
    render(<DialogHost />);
    const p = detectBaudFlow(adapters.value[0]!);
    await waitFor(() => expect(screen.getByText('Detect')).toBeTruthy());
    fireEvent.click(screen.getByText('Detect'));
    await waitFor(() => fireEvent.click(screen.getByLabelText('Accept 115200')));
    await p;
    expect(calls('POST', '/adapters/a1/baud-detect')[0]!.body).toMatchObject({ allow_probe: false });
    expect(calls('PATCH', '/adapters/a1')[0]!.body).toMatchObject({ settings: { baud: 115200 } });
  });

  it('flow: closing saves nothing', async () => {
    render(<DialogHost />);
    const p = detectBaudFlow(adapters.value[0]!);
    await waitFor(() => fireEvent.click(screen.getByText('Close')));
    await p;
    expect(calls('PATCH', '/adapters/a1')).toHaveLength(0);
  });

  it('is exposed in the Adapters view', async () => {
    be.on('POST', '/adapters/a1/baud-detect', () => RESULT);
    render(
      <>
        <AdaptersView />
        <DialogHost />
      </>,
    );
    fireEvent.click(screen.getByLabelText('Detect baud CONSOLE-07'));
    await waitFor(() => expect(screen.getByText(/Auto-detect baud — CONSOLE-07/)).toBeTruthy());
  });
});

describe('live settings display', () => {
  it('Adapters view flags a live speed that differs from the default', () => {
    sessions.value = [{ ...S1, settings: { ...NEW, baud: 9600 } }];
    adapters.value = [adapter({ id: 'a1', name: 'CONSOLE-07', settings: NEW })];
    render(<AdaptersView />);
    expect(screen.getByText(/live:/).textContent).toContain('9600 8N1');
  });

  it('Sessions view shows the live baud', () => {
    sessions.value = [{ ...S1, settings: NEW }];
    render(<SessionsView />);
    expect(screen.getByTitle('Live port settings').textContent).toContain('115200 8N1');
  });

  it('pane header follows a settings_changed event immediately', async () => {
    const pid = allPanes(workspace.value)[0]!.id;
    workspace.value = setPaneSession(workspace.value, pid, 's1', { kind: 'serial', target: 'a1' });
    render(<TerminalPane paneId={pid} sessionId="s1" />);
    await waitFor(() => expect(streams[0]).toBeTruthy());
    streams[0]!.h.onHello!({ ...S1, settings: { ...NEW, baud: 9600 } }, 0, false);
    streams[0]!.h.onStatus!('open');
    await tick();
    expect(screen.getByText('9600 8N1')).toBeTruthy();
    streams[0]!.h.onEvent!({ type: 'settings_changed', data: { settings: NEW } }, 1, Date.now());
    await waitFor(() => expect(screen.getByText('115200 8N1')).toBeTruthy());
  });
});

describe('identity', () => {
  const ads = new Map(fixtures.adapters.map((a) => [a.id, a]));
  const devs = new Map(fixtures.devices.map((d) => [d.id, d]));
  it('prefers device name, then fingerprinted hostname, with a detailed tooltip', () => {
    const s = { ...S1, settings: NEW };
    const i = identityOf(s, ads, devs, { vendor: 'fortinet', platform: 'FortiOS' });
    expect(i.text).toBe('CONSOLE-07 · FGT-LAB-A');
    expect(i.tooltip).toMatch(/Adapter: CONSOLE-07/);
    expect(i.tooltip).toMatch(/Device: FGT-LAB-A/);
    expect(i.tooltip).toMatch(/Vendor\/platform: fortinet \/ FortiOS/);
    expect(i.tooltip).toMatch(/Serial \(live\): 115200 8N1/);
    const noDev = new Map<string, never>();
    const h = identityOf({ ...S1, title: 'CONSOLE-07' }, ads, noDev, { hostname: 'DC-FW01' });
    expect(h.text).toBe('CONSOLE-07 · DC-FW01');
    expect(h.tooltip).toMatch(/Hostname: DC-FW01/);
    expect(identityOf({ ...S1, title: 'CONSOLE-07' }, ads, noDev).text).toBe('CONSOLE-07');
    expect(identityOf({ ...S1, title: 'lab' }, ads, noDev).text).toBe('CONSOLE-07 · lab');
    expect(identityOf({ ...S1, kind: 'ssh', target: 'h1' }, ads, devs).primary).toBe('FGT-LAB-A');
    expect(identityOf(null, ads, devs).text).toBe('No session');
    expect(identityOf({ ...S1, settings: undefined }, ads, noDev).tooltip).toMatch(/Serial \(default\)/);
  });

  it('shows the live hostname and last seen time in the tooltip, even next to a user-given device name', () => {
    const seen = '2026-03-04T05:06:07Z';
    const i = identityOf(S1, ads, devs, { vendor: 'fortinet', hostname: 'DC-FW02', last_seen: seen });
    expect(i.text).toBe('CONSOLE-07 · FGT-LAB-A'); // the device name wins in the header
    expect(i.tooltip).toMatch(/Device: FGT-LAB-A/);
    expect(i.tooltip).toMatch(/Hostname: DC-FW02/);
    expect(i.tooltip).toContain(`Last seen: ${new Date(seen).toLocaleString()}`);
    expect(identityOf(S1, ads, devs, { hostname: 'FGT-LAB-A', last_seen: 'not a date' }).tooltip).not.toMatch(/Last seen/);
  });

  it('follows a device rename and the live vendor map in tab labels', () => {
    const sess = new Map([['s1', S1]]);
    const renamed = new Map([...devs].map(([k, d]) => [k, { ...d, name: 'DC-FW02' }]));
    expect(tabLabel('Terminal', [{ sessionId: 's1' }], sess, ads, renamed).text).toBe('CONSOLE-07 · DC-FW02');
    const noDev = new Map<string, never>();
    const t = tabLabel('Terminal', [{ sessionId: 's1' }], sess, ads, noDev, { s1: { hostname: 'DC-FW03' } });
    expect(t.text).toBe('CONSOLE-07 · DC-FW03');
    expect(t.tooltip).toMatch(/Hostname: DC-FW03/);
  });

  it('labels tabs by identity unless renamed', () => {
    const sess = new Map([
      ['s1', S1],
      ['s2', session({ id: 's2', target: 'a2', title: 'x' })],
    ]);
    const panes = [{ sessionId: 's1' }, { sessionId: 's2' }, { sessionId: null }];
    expect(tabLabel('Terminal', panes, sess, ads, devs).text).toBe('CONSOLE-07 · FGT-LAB-A +1');
    expect(tabLabel('Terminal', [{ sessionId: 's1' }], sess, ads, devs).text).toBe('CONSOLE-07 · FGT-LAB-A');
    expect(tabLabel('Racks', panes, sess, ads, devs).text).toBe('Racks');
    expect(tabLabel('Terminal', [{ sessionId: null }], sess, ads, devs)).toEqual({ text: 'Terminal', tooltip: '' });
  });
});

describe('responsive header', () => {
  const present: HeaderControl[] = [...HIDE_ORDER];
  it('hides nothing without a width or when wide, then hides in priority order', () => {
    expect(hiddenControls({ width: null, titleChars: 20, present }).size).toBe(0);
    expect(hiddenControls({ width: 0, titleChars: 20, present }).size).toBe(0);
    expect(hiddenControls({ width: 2000, titleChars: 20, present }).size).toBe(0);
    const narrow = [...hiddenControls({ width: 600, titleChars: 20, present })];
    expect(narrow.length).toBeGreaterThan(0);
    expect(narrow).toEqual(HIDE_ORDER.slice(0, narrow.length));
    expect(hiddenControls({ width: 100, titleChars: 20, present }).size).toBe(HIDE_ORDER.length);
  });
  it('ignores absent controls and gives standalone more room', () => {
    const h = hiddenControls({ width: 500, titleChars: 10, present: ['timestamps', 'fullscreen'] });
    expect([...h].every((c) => c === 'timestamps' || c === 'fullscreen')).toBe(true);
    const a = hiddenControls({ width: 640, titleChars: 10, present }).size;
    const b = hiddenControls({ width: 640, titleChars: 10, present, standalone: true }).size;
    expect(b).toBeLessThanOrEqual(a);
  });

  it('narrow pane keeps the full adapter name and moves controls into the overflow menu', async () => {
    const cbs: ResizeObserverCallback[] = [];
    const fire = (width: number) => cbs.forEach((c) => c([{ contentRect: { width } } as ResizeObserverEntry], {} as ResizeObserver));
    vi.stubGlobal(
      'ResizeObserver',
      class {
        constructor(c: ResizeObserverCallback) {
          cbs.push(c);
        }
        observe() {}
        disconnect() {}
        unobserve() {}
      },
    );
    const pid = allPanes(workspace.value)[0]!.id;
    workspace.value = setPaneSession(workspace.value, pid, 's1', { kind: 'serial', target: 'a1' });
    render(<TerminalPane paneId={pid} sessionId="s1" />);
    await waitFor(() => expect(streams[0]).toBeTruthy());
    streams[0]!.h.onHello!({ ...S1, settings: NEW }, 0, false);
    streams[0]!.h.onStatus!('open');
    await tick();
    // wide: everything inline
    fire(1600);
    await waitFor(() => expect(screen.getByTitle('Timestamps')).toBeTruthy());
    expect(screen.getByTitle('Send BREAK…')).toBeTruthy();
    // ~750px pane in a 2x2 grid minus chrome, tighter still
    fire(480);
    await waitFor(() => expect(screen.queryByTitle('Timestamps')).toBeNull());
    expect(screen.queryByTitle('Search')).toBeNull();
    expect(screen.queryByTitle('Export / download log')).toBeNull();
    // identity stays visible in full, with the device name and a tooltip
    const title = document.querySelector('.pane-title') as HTMLElement;
    expect(title.textContent).toContain('CONSOLE-07');
    expect(title.textContent).toContain('FGT-LAB-A');
    expect(title.title).toMatch(/Adapter: CONSOLE-07/);
    // always kept
    expect(screen.getByTitle('TX mode')).toBeTruthy();
    expect(screen.getByText('LOG')).toBeTruthy();
    expect(screen.getByText('LOCK')).toBeTruthy();
    // hidden controls are reachable from the overflow menu
    fireEvent.click(screen.getByTitle('More'));
    expect(screen.getByText('Timestamps')).toBeTruthy();
    expect(screen.getByText('Search')).toBeTruthy();
    expect(screen.getByText('Export / download log…')).toBeTruthy();
    expect(screen.getByText('Auto-detect baud…')).toBeTruthy();
  });
});
