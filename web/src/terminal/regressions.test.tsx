// Regressions found on the Pi: stale config lock, logging toggle, live serial
// settings in the pane header.
import { cleanup, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Session } from '../api/types';
import { allPanes, setPaneSession } from '../layout/model';
import { adapters, sessions } from '../state/data';
import { toasts } from '../state/toasts';
import { workspace } from '../state/workspace';
import { adapter, fakeCreateTerminal, FakeStream, fixtures, resetAll, session, sessionRoutes, streams, type FakeBackend } from '../test/fakes';
import { LEASE_REFRESH_MS, TermController, type ControllerDeps } from './controller';
import * as act from './sessionActions';
import { TerminalPane } from './TerminalPane';

let be: FakeBackend;
beforeEach(() => {
  be = resetAll();
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

const PAST = '2020-01-01T00:00:00Z';
const lease = (holder: string, expires_at = PAST) => ({ holder, source: 'WEB' as const, acquired_at: PAST, expires_at, ttl: '30s' });

describe('config lock lease', () => {
  it('a lease held by this client is not aged out while the stream is connected', () => {
    const s = session({ id: 's1', config_lock: lease('web-me') });
    expect(act.lockState(s, 'web-me', Date.now(), true)).toBe('mine');
    expect(act.lockState(s, 'web-me', Date.now(), false)).toBe('none');
    expect(act.lockState(session({ id: 's1', config_lock: lease('other') }), 'web-me', Date.now(), true)).toBe('none');
    expect(act.lockState(session({ id: 's1', config_lock: lease('other', '2999-01-01T00:00:00Z') }), 'web-me', Date.now(), true)).toBe('other');
    expect(act.lockState(session({ id: 's1' }), 'web-me', Date.now(), true)).toBe('none');
  });

  it('the controller refetches the session while a lock exists and after reconnecting', async () => {
    vi.useFakeTimers();
    let stream!: FakeStream;
    const refetch = vi.fn(async (id: string) => session({ id, config_lock: lease('web-me', '2999-01-01T00:00:00Z') }));
    const deps: ControllerDeps = {
      openStream: (sid, h) => (stream = new FakeStream(sid, h)) as never,
      onInput: () => {},
      createTerminal: fakeCreateTerminal,
      refetchSession: refetch,
    };
    const c = new TermController('p1', 's1', deps);
    stream.h.onHello!(session({ id: 's1' }), 0, false);
    await vi.advanceTimersByTimeAsync(LEASE_REFRESH_MS * 2);
    expect(refetch).not.toHaveBeenCalled(); // no lock, no polling
    stream.h.onHello!(session({ id: 's1', config_lock: lease('web-me') }), 0, false);
    await vi.advanceTimersByTimeAsync(LEASE_REFRESH_MS + 10);
    expect(refetch).toHaveBeenCalledTimes(1);
    expect(c.session.value!.config_lock!.expires_at).toBe('2999-01-01T00:00:00Z');
    await vi.advanceTimersByTimeAsync(LEASE_REFRESH_MS + 10);
    expect(refetch).toHaveBeenCalledTimes(2);
    stream.h.onStatus!('reconnecting');
    stream.h.onStatus!('open');
    await vi.advanceTimersByTimeAsync(200);
    expect(refetch).toHaveBeenCalledTimes(3);
    c.dispose();
    await vi.advanceTimersByTimeAsync(LEASE_REFRESH_MS * 2);
    expect(refetch).toHaveBeenCalledTimes(3);
  });

  it('pane shows MINE (DTR/RTS enabled) with a stale cached expires_at while connected', async () => {
    const s = session({ id: 's1', config_lock: lease('web-me') });
    sessionRoutes(be, s);
    sessions.value = [s];
    const pid = allPanes(workspace.value)[0]!.id;
    workspace.value = setPaneSession(workspace.value, pid, 's1', { kind: 'serial', target: 'a1' });
    render(<TerminalPane paneId={pid} sessionId="s1" />);
    streams[0]!.h.onHello!(s, 0, false);
    streams[0]!.h.onStatus!('open');
    expect(await screen.findByText('MINE')).toBeTruthy();
    expect((screen.getByText(/^DTR/).closest('button') as HTMLButtonElement).disabled).toBe(false);
    streams[0]!.h.onStatus!('reconnecting');
    expect(await screen.findByText('LOCK')).toBeTruthy();
  });
});

describe('logging toggle reports the server state', () => {
  const routes = (cur: Session) => {
    be.on('PUT', '/sessions/s1/logging', () => cur);
    be.on('GET', '/sessions/s1', () => cur);
  };

  it('stop while the broker keeps logging explains why', async () => {
    adapters.value = [adapter({ id: 'a1', name: 'CONSOLE-07', background_logging: true }), ...fixtures.adapters.slice(1)];
    const s = session({ id: 's1', target: 'a1', logging: true });
    routes({ ...s, logging: true });
    await act.setLogging(s, false);
    expect(toasts.value.at(-1)).toMatchObject({ kind: 'warning', text: expect.stringMatching(/Logging continues on .*background logging is enabled on the adapter/) });
    expect(sessions.value.find((x) => x.id === 's1')!.logging).toBe(true);

    adapters.value = fixtures.adapters.map((a) => ({ ...a, background_logging: false }));
    routes({ ...s, logging: true, clients: [{ client_id: 'web-me', source: 'WEB', attached_at: PAST, interactive: true }] });
    await act.setLogging(s, false);
    expect(toasts.value.at(-1)!.text).toMatch(/automatic while interactive clients are attached/);
    routes({ ...s, kind: 'ssh', logging: true });
    await act.setLogging({ ...s, kind: 'ssh' }, false);
    expect(toasts.value.at(-1)!.text).toMatch(/the server kept it on/);
  });

  it('success toasts come from the returned state; 204 falls back to GET; start can fail', async () => {
    const s = session({ id: 's1', logging: false });
    routes({ ...s, logging: true });
    await act.setLogging(s, true);
    expect(toasts.value.at(-1)).toMatchObject({ kind: 'success', text: 'Logging started on FGT-LAB-A' });
    be.on('PUT', '/sessions/s1/logging', () => ({ status: 204 }));
    be.on('GET', '/sessions/s1', () => ({ ...s, logging: false }));
    await act.setLogging(s, true);
    expect(toasts.value.at(-1)!.text).toBe('Logging did not start on FGT-LAB-A');
    be.on('GET', '/sessions/s1', () => ({ status: 500 }));
    await act.setLogging({ ...s, logging: true }, false);
    expect(toasts.value.at(-1)!.text).toBe('Logging stopped on FGT-LAB-A'); // nothing better known
    be.on('PUT', '/sessions/s1/logging', () => ({ status: 409, body: { error: { code: 'locked', message: 'no' } } }));
    const n = toasts.value.length;
    await act.setLogging(s, true);
    expect(toasts.value.length).toBe(n + 1);
    expect(toasts.value.at(-1)!.kind).toBe('error');
  });
});

describe('live serial settings', () => {
  it('pane header shows session.settings (not the adapter default) and updates after Apply', async () => {
    const s = session({ id: 's1', target: 'a1', settings: { baud: 115200, data_bits: 8, parity: 'none', stop_bits: 1, flow: 'none' } });
    sessionRoutes(be, s);
    sessions.value = [s];
    const pid = allPanes(workspace.value)[0]!.id;
    workspace.value = setPaneSession(workspace.value, pid, 's1', { kind: 'serial', target: 'a1' });
    render(<TerminalPane paneId={pid} sessionId="s1" />);
    streams[0]!.h.onHello!(s, 0, false);
    expect(await screen.findByTitle('Live port settings')).toBeTruthy();
    expect(screen.getByTitle('Live port settings').textContent).toMatch(/115200/);
    const { getController } = await import('./registry');
    const ok = await act.applySettings(s, { baud: 19200, data_bits: 7, parity: 'even', stop_bits: 1, flow: 'none' }, getController(pid));
    expect(ok).toBe(true);
    await waitFor(() => expect(screen.getByTitle('Live port settings').textContent).toMatch(/19200/));
  });

  it('falls back to the adapter default when unknown; 204 replies merge locally; errors return false', async () => {
    const s = session({ id: 's1', target: 'a1' });
    sessionRoutes(be, s);
    sessions.value = [s];
    const pid = allPanes(workspace.value)[0]!.id;
    workspace.value = setPaneSession(workspace.value, pid, 's1', { kind: 'serial', target: 'a1' });
    render(<TerminalPane paneId={pid} sessionId="s1" />);
    streams[0]!.h.onHello!(s, 0, false);
    expect(await screen.findByTitle('Adapter default (live settings unknown)')).toBeTruthy();
    be.on('PUT', '/sessions/s1/settings', () => ({ status: 204 }));
    expect(await act.applySettings(s, { baud: 57600, data_bits: 8, parity: 'none', stop_bits: 1, flow: 'none' })).toBe(true);
    expect(sessions.value.find((x) => x.id === 's1')!.settings!.baud).toBe(57600);
    be.on('PUT', '/sessions/s1/settings', () => ({ status: 409, body: { error: { code: 'locked', message: 'lock required' } } }));
    expect(await act.applySettings(s, { baud: 9600, data_bits: 8, parity: 'none', stop_bits: 1, flow: 'none' })).toBe(false);
  });
});
