import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { stripAnsi } from '../features/terminal-plus/highlight/highlighter';
import { clearRuleCache } from '../features/terminal-plus/vendor';
import { allPanes, setPaneSession } from '../layout/model';
import { sessions } from '../state/data';
import { workspace } from '../state/workspace';
import { fakeCreateTerminal, FakeStream, lastTerm, resetAll, session, sessionRoutes, streams, tick, type FakeBackend } from '../test/fakes';
import { DialogHost, dialogs } from '../ui/dialogs';
import { textToBytes } from '../util/base64';
import { TermController, type ControllerDeps } from './controller';
import { liveVendors } from './identity';
import { attachPlus, VENDOR_POLL_MS, openCliLibrary, openLogExport, openLogSearch, openReplay, PlusOverlay, plusPrefs, setPlusPrefs } from './plus';
import { getController } from './registry';
import { loadPlus, TerminalPane } from './TerminalPane';

let be: FakeBackend;
const S1 = session({ id: 's1', target: 'a1' });
const dec = (d: string | Uint8Array) => (typeof d === 'string' ? d : new TextDecoder().decode(d));

beforeEach(() => {
  be = resetAll();
  clearRuleCache();
  setPlusPrefs({ highlight: true, assist: true });
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

function makeCtl(over: Partial<ControllerDeps> = {}) {
  let stream!: FakeStream;
  const inputs: Uint8Array[] = [];
  const deps: ControllerDeps = {
    openStream: (sid, h) => {
      stream = new FakeStream(sid, h);
      return stream as never;
    },
    onInput: (_p, d) => inputs.push(d),
    createTerminal: fakeCreateTerminal,
    ...over,
  };
  const c = new TermController('p1', 's1', deps);
  return { c, stream: () => stream, term: lastTerm!, inputs };
}

describe('controller hooks for terminal-plus', () => {
  it('routes RX through an RX writer, taps input and consults the key hook', () => {
    const { c, stream, term, inputs } = makeCtl();
    const disposed = vi.fn();
    c.setRxWriter((t) => ({ write: (d, cb) => t.write(`<${dec(d)}>`, cb), flush: () => t.write('|'), dispose: disposed }));
    stream().h.onData!({ dir: 'rx', seq: 1, ts: 1e15, data: textToBytes('hi') });
    expect(term.written.map(dec)).toEqual(['<hi>']);
    const tapped: string[] = [];
    const off = c.addInputTap((d) => tapped.push(d));
    term.emit.data!('ls');
    off();
    term.emit.data!('x');
    expect(tapped).toEqual(['ls']);
    expect(inputs).toHaveLength(2);
    c.setKeyHook((e) => e.key !== 'Tab');
    expect(term.keyHandler!(new KeyboardEvent('keydown', { key: 'Tab' }))).toBe(false);
    expect(term.keyHandler!(new KeyboardEvent('keydown', { key: 'a' }))).toBe(true);
    c.setRxWriter(null); // flushes + disposes the old one
    expect(disposed).toHaveBeenCalledTimes(1);
    expect(term.written.map(dec).at(-1)).toBe('|');
    stream().h.onData!({ dir: 'rx', seq: 2, ts: 1e15, data: textToBytes('raw') });
    expect(dec(term.written.at(-1)!)).toBe('raw');
    let target: { readonly cols: number } | null = null;
    c.setRxWriter((t) => ((target = t), { write: () => {}, flush: () => {}, dispose: disposed }));
    expect(target!.cols).toBe(term.cols); // the highlighter needs the live width for in-place redraws
    c.dispose();
    expect(disposed).toHaveBeenCalledTimes(2);
  });
});

describe('attachPlus', () => {
  it('loads the session vendor, applies its highlight rules and feeds the command assist', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    be.on('GET', '/sessions/s1/vendor', () => ({ session_id: 's1', vendor: 'fortinet', platform: 'fortigate', confidence: 0.9, source: 'fingerprint' }));
    be.on('GET', '/vendors/fortinet/highlight', () => ({ vendor: 'fortinet', rules: [{ class: 'error', pattern: 'Command fail' }] }));
    be.on('POST', '/cli/complete', (b) => ({ items: [{ text: 'system', start: 4, complete: true, echo: b }] }));
    const { c, stream, term } = makeCtl();
    const sent: string[] = [];
    const p = attachPlus(c, { send: (t) => sent.push(t), sessionKind: 'serial' });
    expect(p.assist.active.value).toBe(true); // enabled in beforeEach (default is off)
    await vi.waitFor(() => expect(p.vendor.value?.vendor).toBe('fortinet'));
    await vi.advanceTimersByTimeAsync(0);
    stream().h.onData!({ dir: 'rx', seq: 1, ts: 1e15, data: textToBytes('Command fail\r\n') });
    await vi.advanceTimersByTimeAsync(20);
    expect(term.written.map(dec).join('')).toMatch(/\x1b\[[0-9;]*mCommand fail\x1b\[/);
    // typing goes through the tap into the line model; Tab accepts the suggestion
    term.emit.data!('get sys');
    await vi.advanceTimersByTimeAsync(200);
    expect(be.calls.find((x) => x.path === '/cli/complete')!.body).toEqual({ line: 'get sys', vendor: 'fortinet', platform: 'fortigate' });
    expect(p.assist.open.value).toBe(true);
    expect(term.keyHandler!(new KeyboardEvent('keydown', { key: 'Tab', cancelable: true }))).toBe(false);
    expect(sent).toEqual(['tem ']);
    // toggles persist per browser
    p.setHighlight(false);
    p.setAssist(false);
    expect(plusPrefs.value).toEqual({ highlight: false, assist: false });
    expect(p.highlighter.enabled).toBe(false);
    expect(JSON.parse(localStorage.getItem('csd.termplus')!)).toEqual({ highlight: false, assist: false });
    p.dispose();
    p.dispose();
    term.emit.data!('x');
    expect(term.keyHandler!(new KeyboardEvent('keydown', { key: 'Tab' }))).toBe(true);
    c.dispose();
  });

  it('re-reads the vendor while visible: a renamed device updates hostname, a new vendor reloads rules', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
    let v: Record<string, unknown> = { session_id: 's1', vendor: 'fortinet', platform: 'fortigate', hostname: 'DC-FW01', last_seen: '2026-03-04T05:06:07Z' };
    let fail = false;
    be.on('GET', '/sessions/s1/vendor', () => {
      if (fail) throw new Error('boom');
      return v;
    });
    be.on('GET', '/vendors/fortinet/highlight', () => ({ vendor: 'fortinet', rules: [{ class: 'error', pattern: 'fortirule' }] }));
    be.on('GET', '/vendors/cisco/highlight', () => ({ vendor: 'cisco', rules: [{ class: 'error', pattern: 'ciscorule' }] }));
    const { c } = makeCtl();
    const p = attachPlus(c, { send: () => {} });
    await vi.waitFor(() => expect(p.vendor.value?.hostname).toBe('DC-FW01'));
    expect(liveVendors.value['s1']?.hostname).toBe('DC-FW01');
    const polls = () => be.calls.filter((x) => x.path === '/sessions/s1/vendor').length;
    const n0 = polls();
    // hidden pane: no request
    const vis = vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('hidden');
    await vi.advanceTimersByTimeAsync(VENDOR_POLL_MS);
    expect(polls()).toBe(n0);
    vis.mockReturnValue('visible');
    // same vendor, new hostname: shown live, rules untouched
    v = { ...v, hostname: 'DC-FW02' };
    const hl = vi.spyOn(p.highlighter, 'setRules');
    await vi.advanceTimersByTimeAsync(VENDOR_POLL_MS);
    await vi.waitFor(() => expect(p.vendor.value?.hostname).toBe('DC-FW02'));
    expect(liveVendors.value['s1']?.hostname).toBe('DC-FW02');
    expect(hl).not.toHaveBeenCalled();
    // errors keep the last value
    fail = true;
    await vi.advanceTimersByTimeAsync(VENDOR_POLL_MS);
    expect(p.vendor.value?.hostname).toBe('DC-FW02');
    fail = false;
    // a different vendor reloads highlight rules
    v = { session_id: 's1', vendor: 'cisco', hostname: 'SW-LAB-A' };
    await vi.advanceTimersByTimeAsync(VENDOR_POLL_MS);
    await vi.waitFor(() => expect(p.vendor.value?.vendor).toBe('cisco'));
    await vi.waitFor(() => expect(hl).toHaveBeenCalled());
    // equipment no longer identified
    v = { session_id: 's1' };
    await vi.advanceTimersByTimeAsync(VENDOR_POLL_MS);
    await vi.waitFor(() => expect(p.vendor.value).toBeNull());
    expect(liveVendors.value['s1']).toBeUndefined();
    p.dispose();
    const n1 = polls();
    await vi.advanceTimersByTimeAsync(VENDOR_POLL_MS * 2);
    expect(polls()).toBe(n1);
    vis.mockRestore();
    c.dispose();
  });

  it('command assist is off by default; reconnects and gaps invalidate the line model', () => {
    localStorage.removeItem('csd.termplus');
    plusPrefs.value = { highlight: true, assist: false };
    const { c, stream, term } = makeCtl();
    const p = attachPlus(c, { send: () => {} });
    expect(p.assist.active.value).toBe(false);
    term.emit.data!('show');
    expect(p.assist.tracker.value).toMatchObject({ line: 'show', known: true });
    stream().h.onStatus!('open');
    stream().h.onStatus!('reconnecting');
    expect(p.assist.tracker.value.known).toBe(false);
    term.emit.data!('\r');
    expect(p.assist.tracker.value.known).toBe(true);
    stream().h.onGap!({ lost: 2, fromSeq: 1, toSeq: 3, reason: 'resume' });
    expect(p.assist.tracker.value.known).toBe(false);
    p.dispose();
    c.dispose();
  });

  it('RX through the highlighter: split UTF-8, held-back tails keep timestamps, off = unchanged', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const { c, stream, term } = makeCtl();
    const p = attachPlus(c, { send: () => {} });
    const e = new TextEncoder().encode('caf\u00e9\r\n');
    stream().h.onData!({ dir: 'rx', seq: 1, ts: 1e15, data: e.slice(0, 4) });
    stream().h.onData!({ dir: 'rx', seq: 2, ts: 1e15, data: e.slice(4) });
    await vi.advanceTimersByTimeAsync(20);
    expect(term.written.map(dec).join('')).toContain('caf\u00e9');
    // a partial line (no newline) is held back, then flushed; the write callback still records a timestamp
    const rec = vi.spyOn(c.timestamps, 'record');
    stream().h.onData!({ dir: 'rx', seq: 3, ts: 2e15, data: textToBytes('FGT # ') });
    expect(rec).toHaveBeenCalledTimes(1); // the write callback fires even though the tail is held back
    await vi.advanceTimersByTimeAsync(20);
    expect(stripAnsi(term.written.map(dec).join(''))).toContain('FGT # ');
    p.setHighlight(false);
    const raw = textToBytes('error 192.0.2.1\r\n');
    stream().h.onData!({ dir: 'rx', seq: 4, ts: 3e15, data: raw });
    await vi.advanceTimersByTimeAsync(20);
    expect(term.written.at(-1)).toBe(raw);
    p.dispose();
    c.dispose();
  });

  it('falls back to generic rules without a vendor and stops when disposed early', async () => {
    const { c, stream, term } = makeCtl();
    const p = attachPlus(c, { send: () => {} });
    p.dispose(); // before the vendor lookup resolves
    await tick(5);
    expect(p.vendor.value).toBeNull();
    stream().h.onData!({ dir: 'rx', seq: 1, ts: 1e15, data: textToBytes('plain\r\n') });
    expect(dec(term.written.at(-1)!)).toBe('plain\r\n');
    c.dispose();
  });

  it('PlusOverlay renders the suggestion popup', async () => {
    be.on('POST', '/cli/complete', () => ({ items: [{ text: 'show', start: 0, description: 'display' }] }));
    const { c, term } = makeCtl();
    const p = attachPlus(c, { send: () => {} });
    render(<PlusOverlay plus={p} ctl={c} host={null} />);
    term.emit.data!('sh');
    await waitFor(() => expect(screen.getByRole('listbox', { name: 'Command suggestions' })).toBeTruthy());
    p.dispose();
    c.dispose();
  });
});

describe('plus dialogs', () => {
  it('CLI library inserts/sends through the assist; replay, log search and export open', async () => {
    be.on('GET', '/cli/search', () => ({ items: [{ command: { id: 'c1', template: 'get system status', risk: 'none' }, score: 1 }] }));
    const { c } = makeCtl();
    const sent: string[] = [];
    const p = attachPlus(c, { send: (t) => sent.push(t) });
    render(<DialogHost />);
    const done = openCliLibrary(p, { send: () => {} });
    fireEvent.input(await screen.findByLabelText('Search commands by task'), { target: { value: 'status' } });
    await waitFor(() => expect(screen.getAllByText('Send').length).toBeGreaterThan(0), { timeout: 2000 });
    fireEvent.click(screen.getAllByText('Send')[0]!);
    await done;
    expect(sent.join('')).toContain('get system status\r');
    // replay / log search / export dialogs
    be.on('GET', '/sessions/s1/replay/meta', () => ({ start: '2026-01-02T03:04:05Z', end: '2026-01-02T03:05:05Z', duration_ms: 60000, bookmarks: [] }));
    be.on('GET', '/sessions/s1/replay/frames', () => ({ frames: [], done: true }));
    void openReplay(S1);
    await waitFor(() => expect(dialogs.value).toHaveLength(1));
    dialogs.value.at(-1)!.resolve(undefined);
    void openLogSearch(S1);
    expect(await screen.findByLabelText('Search logs')).toBeTruthy();
    fireEvent.click(screen.getByText('Close'));
    await waitFor(() => expect(dialogs.value).toHaveLength(0));
    void openLogSearch();
    await waitFor(() => expect(dialogs.value).toHaveLength(1));
    dialogs.value.at(-1)!.resolve(undefined);
    const dl = vi.fn();
    const ex = openLogExport(S1, dl);
    await waitFor(() => expect(dialogs.value).toHaveLength(1));
    dialogs.value.at(-1)!.resolve('/api/v1/sessions/s1/log?format=asciicast');
    expect(await ex).toBe('/api/v1/sessions/s1/log?format=asciicast');
    expect(dl).toHaveBeenCalledWith('/api/v1/sessions/s1/log?format=asciicast');
    p.dispose();
    c.dispose();
  });
});

describe('TerminalPane wiring', () => {
  it('lazy-loads terminal-plus per pane and exposes its tools', async () => {
    sessionRoutes(be, S1);
    sessions.value = [S1];
    const ws = workspace.value;
    const pid = allPanes(ws)[0]!.id;
    workspace.value = setPaneSession(ws, pid, 's1', { kind: 'serial', target: 'a1' });
    await loadPlus();
    render(
      <>
        <TerminalPane paneId={pid} sessionId="s1" />
        <DialogHost />
      </>,
    );
    streams[0]!.h.onHello!(S1, 0, false);
    expect(await screen.findByTitle('CLI library (vendor commands)')).toBeTruthy();
    fireEvent.click(screen.getByTitle('More'));
    expect(screen.getByText('Replay session log…')).toBeTruthy();
    expect(screen.getByText(/Vendor highlighting/)).toBeTruthy();
    fireEvent.click(screen.getByText(/Command assist/));
    expect(plusPrefs.value.assist).toBe(false);
    fireEvent.click(screen.getByTitle('More'));
    fireEvent.click(screen.getByText(/Vendor highlighting/));
    expect(plusPrefs.value.highlight).toBe(false);
    fireEvent.click(screen.getByTitle('More'));
    fireEvent.click(screen.getByText('Search logs…'));
    expect(await screen.findByLabelText('Search logs')).toBeTruthy();
    dialogs.value.at(-1)!.resolve(undefined);
    fireEvent.click(screen.getByTitle('CLI library (vendor commands)'));
    await waitFor(() => expect(dialogs.value).toHaveLength(1));
    dialogs.value.at(-1)!.resolve(undefined);
    expect(getController(pid)).toBeTruthy();
    cleanup();
  });
});
