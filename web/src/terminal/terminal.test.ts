import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { allPanes, applyGrid } from '../layout/model';
import { broadcastOn, broadcastSelection } from '../state/broadcast';
import { sessions } from '../state/data';
import { settings, DEFAULT_SETTINGS } from '../state/settings';
import { toasts } from '../state/toasts';
import { workspace } from '../state/workspace';
import { answer, fakeCreateTerminal, FakeStream, lastTerm, resetAll, session, sessionRoutes, streams, tick, type FakeBackend } from '../test/fakes';
import { dialogs } from '../ui/dialogs';
import { textToBytes } from '../util/base64';
import { copyText, downloadText, downloadUrl, readClipboard } from './clipboard';
import { MAX_PANE_EVENTS, TermController, type ControllerDeps } from './controller';
import {
  applyThemeToTerminals,
  controllerDeps,
  controllerForSession,
  cssTermTheme,
  currentPlan,
  disposeController,
  ensureController,
  getController,
  listControllers,
  reconcileControllers,
  routeInput,
  tsFormatter,
} from './registry';
import { LineTimestamps, type MarkerLike } from './timestamps';
import * as act from './sessionActions';
import { computeRange } from './ExportDialog';
import { validateSerial } from './SerialSettingsDialog';

let be: FakeBackend;
beforeEach(() => {
  be = resetAll();
});
afterEach(() => {
  settings.value = { ...DEFAULT_SETTINGS };
  vi.useRealTimers();
});

const dec = (d: string | Uint8Array) => (typeof d === 'string' ? d : new TextDecoder().decode(d));

describe('LineTimestamps', () => {
  const marker = (line: number): MarkerLike & { disposed: boolean } => ({
    line,
    disposed: false,
    get isDisposed() {
      return this.disposed;
    },
    dispose() {
      this.disposed = true;
    },
  });

  it('records each line once and returns visible timestamps', () => {
    const t = new LineTimestamps(100);
    t.record(0, 2, 111, marker);
    t.record(2, 3, 222, marker); // line 2 already marked
    expect(t.size).toBe(4);
    expect(t.visible(1, 4)).toEqual([111, 111, 222, undefined]);
    expect(t.visible(10, 2)).toEqual([undefined, undefined]);
    t.record(5, 5, 333, () => undefined);
    expect(t.size).toBe(4);
  });

  it('is bounded and drops disposed markers', () => {
    const t = new LineTimestamps(3);
    const ms: ReturnType<typeof marker>[] = [];
    t.record(0, 4, 1, (l) => {
      const m = marker(l);
      ms.push(m);
      return m;
    });
    expect(t.size).toBe(3);
    expect(ms[0]!.disposed).toBe(true);
    ms[2]!.disposed = true;
    t.record(5, 5, 2, marker);
    expect(t.visible(0, 10).filter((x) => x !== undefined)).toEqual([1, 1, 2]);
    t.clear();
    expect(t.size).toBe(0);
  });
});

function makeCtl(over: Partial<ControllerDeps> = {}) {
  const inputs: Uint8Array[] = [];
  let stream!: FakeStream;
  const deps: ControllerDeps = {
    openStream: (sid, h) => {
      stream = new FakeStream(sid, h);
      return stream as never;
    },
    onInput: (_p, d) => inputs.push(d),
    createTerminal: fakeCreateTerminal,
    refetchSession: async (id) => session({ id, tx_mode: 'exclusive' }),
    ...over,
  };
  const c = new TermController('p1', 's1', deps);
  return { c, inputs, stream: () => stream, term: lastTerm! };
}

describe('TermController', () => {
  it('writes only RX, routes input, resizes on hello', () => {
    const { c, inputs, stream, term } = makeCtl();
    expect(stream().started).toBe(true);
    stream().h.onHello!(session({ id: 's1', state: 'degraded' }), 0, false);
    expect(c.lines.value).toBeNull(); // unknown until the server reports it
    expect(c.session.value?.id).toBe('s1');
    expect(c.degraded.value).toBe(true);
    expect(stream().resized).toEqual([[80, 4]]);
    stream().h.onData!({ dir: 'rx', seq: 1, ts: 1e15, data: textToBytes('hello\r\n') });
    stream().h.onData!({ dir: 'tx', seq: 2, ts: 1e15, data: textToBytes('typed') });
    expect(term.written.map(dec)).toEqual(['hello\r\n']);
    expect(c.timestamps.size).toBe(2);
    term.emit.data!('ls\r');
    term.emit.binary!('\xff\x00');
    expect(inputs.map((x) => Array.from(x))).toEqual([[108, 115, 13], [255, 0]]);
    term.emit.resize!({ cols: 100, rows: 30 });
    expect(stream().resized[1]).toEqual([100, 30]);
    stream().h.onStatus!('open');
    expect(c.status.value).toBe('open');
    expect(c.sendRaw(textToBytes('x'))).toBe(true);
  });

  it('seeds DTR/RTS from Session.lines when present', () => {
    const { c, stream } = makeCtl();
    stream().h.onHello!(session({ id: 's1' }), 0, false);
    expect(c.lines.value).toBeNull();
    stream().h.onHello!(session({ id: 's1', lines: { dtr: false, rts: true } }), 0, false);
    expect(c.lines.value).toEqual({ dtr: false, rts: true });
    stream().h.onHello!(session({ id: 's1', lines: { dtr: 'x' } as never }), 0, false);
    expect(c.lines.value).toEqual({ dtr: false, rts: true });
    c.dispose();
  });

  it('handles events, gaps and notices', async () => {
    vi.useFakeTimers();
    const onSession = vi.fn();
    const { c, stream } = makeCtl({ onSession });
    const ev = (type: string, extra = {}) => stream().h.onEvent!({ type: type as never, ...extra }, 1, 1);
    stream().h.onGap!({ lost: 3, fromSeq: 5, toSeq: 7, reason: 'resume' });
    expect(c.gapTotal.value).toBe(3);
    expect(c.notice.value?.text).toMatch(/3 frames lost/);
    stream().h.onGap!({ lost: 0, fromSeq: 9, toSeq: 2, reason: 'reset' });
    expect(c.notice.value?.text).toMatch(/restarted/);
    stream().h.onGap!({ lost: 1, fromSeq: 5, toSeq: 5, reason: 'server' });
    expect(c.notice.value?.text).toMatch(/1 frame lost \(seq 5\)$/);
    // Defensive: empty / inverted gaps are ignored (device regression
    // "Gap: some frames lost (seq 6248–6247)").
    c.notice.value = null;
    stream().h.onGap!({ lost: 0, fromSeq: 6248, toSeq: 6247, reason: 'server' });
    stream().h.onGap!({ lost: 2, fromSeq: 9, toSeq: 3, reason: 'server' });
    stream().h.onGap!({ lost: 2, fromSeq: 9, reason: 'server' });
    stream().h.onGap!({ lost: Number.NaN, reason: 'resume' });
    expect(c.notice.value).toBeNull();
    expect(c.gapTotal.value).toBe(4);
    stream().h.onGap!({ lost: 5, reason: 'server' }); // count without range
    expect(c.notice.peek()?.text).toBe('Gap: 5 frames lost');
    expect(c.gapTotal.value).toBe(9);
    ev('device_gone');
    expect(c.degraded.value).toBe(true);
    ev('device_back');
    expect(c.degraded.value).toBe(false);
    ev('lines_changed', { data: { dtr: true, rts: false } });
    expect(c.lines.value).toEqual({ dtr: true, rts: false });
    ev('lines_changed', { data: {} });
    ev('break');
    expect(c.notice.peek()?.text).toBe('BREAK sent');
    ev('log_overflow');
    ev('gap');
    ev('attach');
    ev('lock_changed');
    await vi.advanceTimersByTimeAsync(200);
    expect(onSession).toHaveBeenCalledWith(expect.objectContaining({ tx_mode: 'exclusive' }));
    ev('closed');
    expect(c.closed.value).toBe(true);
    for (let i = 0; i < MAX_PANE_EVENTS + 5; i++) ev('attach');
    expect(c.events.value).toHaveLength(MAX_PANE_EVENTS);
    c.flash({ kind: 'info', text: 'x' }, 100);
    vi.advanceTimersByTime(101);
    expect(c.notice.value).toBeNull();
    c.flash({ kind: 'info', text: 'y' }, 0);
    c.clearNotice();
    expect(c.notice.value).toBeNull();
    c.dispose();
    c.scheduleRefetch();
  });

  it('copy/paste keys, key filter, clipboard helpers', async () => {
    const copy = vi.fn();
    const paste = vi.fn(async () => 'pasted');
    const keyFilter = vi.fn(() => false);
    const { c, term } = makeCtl({ copy, paste, keyFilter });
    const k = (key: string, mods: Partial<KeyboardEvent> = {}, type = 'keydown') => term.keyHandler!({ type, key, ctrlKey: false, shiftKey: false, altKey: false, metaKey: false, preventDefault() {}, ...mods } as KeyboardEvent);
    expect(k('a', {}, 'keyup')).toBe(true);
    term.selection = 'sel';
    expect(k('C', { ctrlKey: true, shiftKey: true })).toBe(false);
    expect(copy).toHaveBeenCalledWith('sel');
    expect(k('V', { ctrlKey: true, shiftKey: true })).toBe(false);
    await tick();
    expect(term.pasted).toEqual(['pasted']);
    expect(k('k', { ctrlKey: true })).toBe(false);
    expect(await c.copySelection()).toBe(true);
    term.selection = '';
    expect(await c.copySelection()).toBe(false);
    const { term: t2 } = makeCtl();
    expect(t2.keyHandler!({ type: 'keydown', key: 'a', ctrlKey: false, shiftKey: false, altKey: false, metaKey: false } as KeyboardEvent)).toBe(true);
  });

  it('features: search, export, timestamps gutter, options, attach/detach', () => {
    const { c, term, stream } = makeCtl();
    expect(c.findNext('')).toBe(false);
    expect(c.findNext('two')).toBe(true);
    expect(c.findNext('(', { regex: true })).toBe(false);
    expect(c.findPrevious('one')).toBe(true);
    expect(c.findPrevious('')).toBe(false);
    c.clearSearch();
    expect(c.bufferContents('text')).toBe('line one\nline two\n');
    expect(c.bufferContents('ansi')).toContain('ANSI');
    stream().h.onData!({ dir: 'rx', seq: 1, ts: Date.UTC(2026, 0, 1, 1, 2, 3) * 1e6, data: textToBytes('x') });
    c.setTimestampDisplay(true, (ns) => `T${Math.floor(ns / 1e9) % 60}`);
    c.renderGutter();
    expect(c.gutter.children).toHaveLength(4);
    expect(c.gutter.children[0]!.textContent).toBe('T3');
    expect(c.el.classList.contains('with-gutter')).toBe(true);
    term.emit.render!();
    term.emit.scroll!();
    c.setTimestampDisplay(false, String);
    c.renderGutter();
    expect(c.gutter.children).toHaveLength(0);
    c.setScrollback(500);
    c.setFontSize(15);
    c.setTheme({ background: '#000' });
    expect(term.options).toMatchObject({ scrollback: 500, fontSize: 15, theme: { background: '#000' } });
    const host = document.createElement('div');
    document.body.appendChild(host);
    c.attach(host);
    c.attach(host);
    expect(host.contains(c.el)).toBe(true);
    c.fit();
    c.focus();
    c.clear();
    c.reconnect();
    expect(stream().reconnects).toBe(1);
    c.updateSession(session({ id: 's1', state: 'closed' }));
    expect(c.closed.value).toBe(true);
    c.detach();
    expect(host.contains(c.el)).toBe(false);
    c.dispose();
    c.dispose();
    expect(c.isDisposed).toBe(true);
    expect(term.disposed).toBe(true);
    expect(stream().stopped).toBe(true);
    c.attach(host);
    expect(host.children).toHaveLength(0);
  });
});

describe('registry & input routing', () => {
  function setupGrid() {
    const ss = [session({ id: 's1' }), session({ id: 's2', target: 'a2' }), session({ id: 's3', target: 'a3', tx_mode: 'readonly' })];
    sessions.value = ss;
    let ws = applyGrid(workspace.value, workspace.value.activeTab, 2, 2);
    const ps = allPanes(ws);
    ws = { ...ws, tabs: [{ ...ws.tabs[0]!, root: ws.tabs[0]!.root }] };
    const ids = ps.map((p) => p.id);
    workspace.value = ws;
    const cs = ss.map((s, i) => ensureController(ids[i]!, s.id));
    cs.forEach((c, i) => c.updateSession(ss[i]!));
    return { ids, cs };
  }

  it('creates, reuses, looks up and disposes controllers', () => {
    const { ids, cs } = setupGrid();
    expect(ensureController(ids[0]!, 's1')).toBe(cs[0]);
    expect(getController(ids[1]!)).toBe(cs[1]);
    expect(controllerForSession('s2')).toBe(cs[1]);
    expect(controllerForSession('nope')).toBeUndefined();
    expect(listControllers()).toHaveLength(3);
    const replaced = ensureController(ids[0]!, 'other');
    expect(cs[0]!.isDisposed).toBe(true);
    expect(replaced.sessionId).toBe('other');
    reconcileControllers(new Map([[ids[1]!, 's2']]));
    expect(listControllers()).toEqual([cs[1]]);
    disposeController(ids[1]!);
    disposeController('missing');
    expect(listControllers()).toHaveLength(0);
  });

  it('routes typed input locally, or to all selected writable sessions when broadcasting', () => {
    const { ids } = setupGrid();
    routeInput(ids[0]!, textToBytes('a'));
    expect(streams.map((s) => s.sent.length)).toEqual([1, 0, 0]);
    broadcastSelection.value = new Set(ids);
    broadcastOn.value = true;
    const plan = currentPlan(ids[0]!);
    expect(plan.panes).toEqual([ids[0], ids[1]]);
    expect(plan.skipped.map((s) => s.reason).sort()).toEqual(['no-session', 'not-writable']);
    routeInput(ids[0]!, textToBytes('b'));
    expect(streams.map((s) => s.sent.length)).toEqual([2, 1, 0]);
    // one broadcast id per fan-out, shared by every target; none for local input
    expect(streams[0]!.bids[0]).toBeUndefined();
    const bid = streams[0]!.bids[1];
    expect(bid).toMatch(/^bc/);
    expect(streams[1]!.bids[0]).toBe(bid);
    routeInput(ids[0]!, textToBytes('d'));
    expect(streams[0]!.bids[2]).not.toBe(bid);
    streams[1]!.connected = false;
    routeInput(ids[0]!, textToBytes('c'));
    expect(toasts.value.at(-1)?.text).toMatch(/not delivered to 1/);
  });

  it('warns when not connected', () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + 60_000);
    const { ids } = setupGrid();
    streams[0]!.connected = false;
    routeInput(ids[0]!, textToBytes('a'));
    expect(toasts.value.at(-1)?.text).toMatch(/Not connected/);
  });

  it('controllerDeps wires copy/paste/theme/session refetch', async () => {
    const s = session({ id: 's1' });
    sessionRoutes(be, s);
    const d = controllerDeps('p1');
    expect(await d.refetchSession!('s1')).toMatchObject({ id: 's1' });
    d.onSession!(s);
    expect(sessions.value).toHaveLength(1);
    expect(d.theme!().background).toBeTruthy();
    expect(d.keyFilter!(new KeyboardEvent('keydown', { key: 'k', code: 'KeyK', ctrlKey: true }))).toBe(false);
    expect(d.keyFilter!(new KeyboardEvent('keydown', { key: 'a', code: 'KeyA' }))).toBe(true);
    // paste with no clipboard -> in-app paste dialog
    const p = d.paste!();
    await answer('typed text');
    expect(await p).toBe('typed text');
    const p2 = d.paste!();
    await answer(null);
    expect(await p2).toBeNull();
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: vi.fn().mockRejectedValue(new Error('no')) } });
    await d.copy!('x');
    expect(toasts.value.at(-1)?.text).toBe('Copy failed');
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined });
  });

  it('confirms multi-line paste while broadcasting', async () => {
    const { ids } = setupGrid();
    broadcastSelection.value = new Set(ids);
    broadcastOn.value = true;
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { readText: async () => 'a\nb' } });
    const p = controllerDeps(ids[0]!).paste!();
    await answer(false);
    expect(await p).toBeNull();
    const p2 = controllerDeps(ids[0]!).paste!();
    await answer(true);
    expect(await p2).toBe('a\nb');
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined });
  });

  it('theme and timestamp formatter', () => {
    document.documentElement.style.setProperty('--term-bg', '#123456');
    expect(cssTermTheme().background).toBe('#123456');
    setupGrid();
    applyThemeToTerminals();
    expect(lastTerm!.options.theme?.background).toBe('#123456');
    settings.value = { ...settings.value, timezone: 'UTC', timestampsMs: false };
    expect(tsFormatter()(Date.UTC(2026, 0, 1, 1, 2, 3) * 1e6)).toBe('01:02:03');
  });
});

describe('clipboard', () => {
  it('copy via API, fallback to execCommand, read', async () => {
    const writeText = vi.fn(async () => {});
    expect(await copyText('a', { clipboard: { writeText } } as unknown as Navigator)).toBe(true);
    (document as unknown as { execCommand: (c: string) => boolean }).execCommand = vi.fn(() => true);
    expect(await copyText('b', {} as Navigator)).toBe(true);
    (document as unknown as { execCommand: () => boolean }).execCommand = () => {
      throw new Error('x');
    };
    expect(await copyText('c', {} as Navigator)).toBe(false);
    expect(await copyText('d', {} as Navigator, undefined)).toBe(false);
    expect(await readClipboard({ clipboard: { readText: async () => 'r' } } as unknown as Navigator)).toBe('r');
    expect(await readClipboard({ clipboard: { readText: async () => Promise.reject(new Error('denied')) } } as unknown as Navigator)).toBeNull();
    expect(await readClipboard({} as Navigator)).toBeNull();
  });

  it('downloads', () => {
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    URL.createObjectURL = vi.fn(() => 'blob:x');
    URL.revokeObjectURL = vi.fn();
    downloadText('a.txt', 'hi');
    downloadUrl('b.log', '/api/v1/x');
    expect(click).toHaveBeenCalledTimes(2);
    click.mockRestore();
  });
});

describe('session actions', () => {
  const S = session({ id: 's1' });
  beforeEach(() => sessionRoutes(be, S));

  it('lock state and owner labels', () => {
    expect(act.lockState(null)).toBe('none');
    const lease = { holder: 'web-me', source: 'WEB' as const, acquired_at: '', expires_at: '2999-01-01T00:00:00Z', ttl: '30s' };
    expect(act.lockState({ ...S, config_lock: lease })).toBe('mine');
    expect(act.lockState({ ...S, config_lock: { ...lease, holder: 'x' } })).toBe('other');
    expect(act.lockState({ ...S, config_lock: { ...lease, expires_at: '2000-01-01T00:00:00Z' } })).toBe('none');
    expect(act.txOwnerLabel(S)).toBe('');
    expect(act.txOwnerLabel({ ...S, tx_mode: 'exclusive' })).toBe('unowned');
    expect(act.txOwnerLabel({ ...S, tx_mode: 'exclusive', tx_owner: 'web-me' })).toBe('you');
    expect(act.txOwnerLabel({ ...S, tx_mode: 'exclusive', tx_owner: 'web-abcdef123456', clients: [{ client_id: 'web-abcdef123456', source: 'WEB', attached_at: '', interactive: true }] })).toBe('WEB abcdef12');
    expect(act.txOwnerLabel({ ...S, tx_mode: 'exclusive', tx_owner: 'mcp-1' })).toBe('mcp-1');
  });

  it('tx mode with confirmations', async () => {
    await act.setTxMode(S, 'shared');
    expect(be.calls.some((c) => c.path.endsWith('tx-mode'))).toBe(false);
    await act.setTxMode(S, 'exclusive');
    expect(be.calls.find((c) => c.path.endsWith('tx-mode'))!.body).toEqual({ mode: 'exclusive', owner: 'web-me' });
    const p = act.setTxMode({ ...S, tx_mode: 'exclusive', tx_owner: 'other' }, 'exclusive');
    await answer(false);
    await p;
    const p2 = act.setTxMode(S, 'readonly');
    await answer(false);
    await p2;
    const p3 = act.setTxMode(S, 'readonly');
    await answer(true);
    await p3;
    expect(be.calls.filter((c) => c.path.endsWith('tx-mode'))).toHaveLength(2);
  });

  it('locks: acquire/release/force with confirmation', async () => {
    expect(await act.acquireLock(S)).toBe(true);
    be.on('POST', '/sessions/s1/config-lock', () => ({ status: 409, body: { error: { code: 'locked', message: 'held' } } }));
    expect(await act.acquireLock(S)).toBe(false);
    await act.releaseLock(S);
    let p = act.forceReleaseLock(S);
    await answer(false);
    await p;
    p = act.forceReleaseLock(S);
    await answer(true);
    await p;
    p = act.forceTakeoverLock(S);
    await answer(false);
    await p;
    p = act.forceTakeoverLock(S);
    await answer(true);
    await p;
    expect(be.calls.filter((c) => c.path.includes('force-')).map((c) => c.path)).toEqual(['/sessions/s1/config-lock/force-release', '/sessions/s1/config-lock/force-takeover']);
  });

  it('BREAK always confirms unless skipped; lines; logging; bookmark; close', async () => {
    const c = makeCtl().c;
    let p = act.sendBreak(S, c);
    await answer(false);
    await p;
    expect(be.calls.some((x) => x.path.endsWith('/break'))).toBe(false);
    p = act.sendBreak(S, c);
    await answer(true);
    await p;
    expect(be.calls.find((x) => x.path.endsWith('/break'))!.body).toEqual({ duration: '250ms' });
    await act.sendBreak(S, undefined, true);
    await act.setLines(S, { dtr: false, rts: true }, c);
    expect(c.lines.value).toEqual({ dtr: false, rts: true });
    await act.setLogging(S, true, c);
    expect(toasts.value.some((t) => t.text === 'Logging started on FGT-LAB-A')).toBe(true);
    await act.addBookmark(S, c, 'given');
    p = act.addBookmark(S, c);
    await answer(null);
    await p;
    p = act.addBookmark(S, c);
    await answer('');
    await p;
    expect(be.calls.filter((x) => x.path.endsWith('/bookmarks')).map((x) => x.body)).toEqual([{ comment: 'given' }, { comment: '' }]);
    let pc = act.closeSession({ ...S, target: 'a2' });
    await answer(false);
    expect(await pc).toBe(false);
    pc = act.closeSession(S);
    await answer(true);
    expect(await pc).toBe(true);
  });

  it('exports', () => {
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    URL.createObjectURL = vi.fn(() => 'blob:x');
    URL.revokeObjectURL = vi.fn();
    const c = makeCtl().c;
    act.exportBuffer(S, c, 'text');
    act.exportBuffer(S, c, 'ansi');
    act.downloadLog(S, { format: 'csl' });
    act.downloadLog(S, { format: 'raw' });
    act.downloadLog(S);
    expect(click).toHaveBeenCalledTimes(5);
    click.mockRestore();
    expect(dialogs.value).toHaveLength(0);
  });
});

describe('export range & serial validation', () => {
  const now = new Date('2026-01-02T12:00:00Z');
  const bm = (id: string, ts: string) => ({ id, ts, session_id: 's', created_by: 'WEB' as const });
  it('computes ranges', () => {
    expect(computeRange('all', now)).toEqual({});
    expect(computeRange('15m', now)).toEqual({ from: '2026-01-02T11:45:00.000Z' });
    expect(computeRange('1h', now)).toEqual({ from: '2026-01-02T11:00:00.000Z' });
    expect(computeRange('24h', now)).toEqual({ from: '2026-01-01T12:00:00.000Z' });
    expect(computeRange('bookmarks', now)).toBeNull();
    expect(computeRange('bookmarks', now, { fromBookmark: bm('a', '2026-01-02T10:00:00Z') })).toEqual({ from: '2026-01-02T10:00:00Z' });
    expect(computeRange('bookmarks', now, { toBookmark: bm('b', '2026-01-02T09:00:00Z') })).toEqual({ to: '2026-01-02T09:00:00Z' });
    expect(computeRange('bookmarks', now, { fromBookmark: bm('a', '2026-01-02T10:00:00Z'), toBookmark: bm('b', '2026-01-02T09:00:00Z') })).toEqual({
      from: '2026-01-02T09:00:00Z',
      to: '2026-01-02T10:00:00Z',
    });
    expect(computeRange('custom', now, { customFrom: '2026-01-02T10:00:00Z', customTo: '2026-01-02T11:00:00Z' })).toEqual({
      from: '2026-01-02T10:00:00.000Z',
      to: '2026-01-02T11:00:00.000Z',
    });
    expect(computeRange('custom', now, { customFrom: 'nope' })).toBeNull();
    expect(computeRange('custom', now, { customFrom: '2026-01-02T11:00:00Z', customTo: '2026-01-02T10:00:00Z' })).toBeNull();
    expect(computeRange('custom', now)).toEqual({});
  });

  it('validates serial settings', () => {
    const ok = { baud: 9600, data_bits: 8, parity: 'none' as const, stop_bits: 1, flow: 'none' as const };
    expect(validateSerial(ok)).toBeNull();
    expect(validateSerial({ ...ok, baud: 10 })).toMatch(/Baud/);
    expect(validateSerial({ ...ok, data_bits: 9 })).toMatch(/Data/);
    expect(validateSerial({ ...ok, stop_bits: 3 })).toMatch(/Stop/);
    expect(validateSerial({ ...ok, parity: 'x' as never })).toMatch(/parity/);
    expect(validateSerial({ ...ok, flow: 'x' as never })).toMatch(/flow/);
  });
});
