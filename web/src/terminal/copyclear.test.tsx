import { fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { allPanes, setPaneSession } from '../layout/model';
import { runShortcut } from '../state/commands';
import { sessions } from '../state/data';
import { DEFAULT_SETTINGS, settings } from '../state/settings';
import { toasts } from '../state/toasts';
import { workspace } from '../state/workspace';
import { DEFAULT_BINDINGS, matchShortcut } from '../shortcuts/shortcuts';
import { fakeCreateTerminal, FakeStream, lastTerm, resetAll, session, sessionRoutes, streams, tick, type FakeBackend, type FakeTerm } from '../test/fakes';
import { copyText } from './clipboard';
import { stripAnsi, TermController, type ControllerDeps } from './controller';
import { hiddenControls, HIDE_ORDER } from './headerLayout';
import { getController } from './registry';
import { copyPaneContent } from './sessionActions';
import { TerminalPane } from './TerminalPane';

let be: FakeBackend;
const S1 = session({ id: 's1', target: 'a1' });

beforeEach(() => {
  be = resetAll();
  sessionRoutes(be, S1);
  sessions.value = [S1];
});
afterEach(() => {
  settings.value = { ...DEFAULT_SETTINGS };
  vi.unstubAllGlobals();
});

function makeCtl() {
  const deps: ControllerDeps = {
    openStream: (sid, h) => new FakeStream(sid, h) as never,
    onInput: () => {},
    createTerminal: fakeCreateTerminal,
  };
  const c = new TermController('p1', 's1', deps);
  return { c, term: lastTerm as FakeTerm };
}

describe('stripAnsi', () => {
  it.each([
    ['\x1b[1;31mred\x1b[0m', 'red'],
    ['\x1b]0;title\x07after', 'after'],
    ['\x1b]8;;http://x\x1b\\link', 'link'],
    ['a\x1bcb', 'ab'],
    ['\x1b(Bascii', 'ascii'],
    ['plain', 'plain'],
  ])('%j -> %j', (inp, out) => expect(stripAnsi(inp)).toBe(out));
});

describe('copy content', () => {
  it('copies the selection when there is one', () => {
    const { c, term } = makeCtl();
    term.selection = 'show version  \r\n\x1b[32mFortiSwitch\x1b[0m   ';
    expect(c.copyContent()).toEqual({ text: 'show version\nFortiSwitch', lines: 2, selection: true });
    c.dispose();
  });

  it('copies the whole buffer (scrollback + screen) as trimmed plain text otherwise', () => {
    const { c, term } = makeCtl();
    term.lines = ['banner   ', '\x1b[1mswitch login:\x1b[0m ', '', '   '];
    expect(c.copyContent()).toEqual({ text: 'banner\nswitch login:', lines: 2, selection: false });
    term.lines = ['', '  '];
    expect(c.copyContent()).toBeNull();
    c.dispose();
  });

  it('toasts the line count, nothing-to-copy and failure', async () => {
    const { c, term } = makeCtl();
    const copy = vi.fn(async () => true);
    expect(await copyPaneContent(c, copy)).toBe(true);
    expect(copy).toHaveBeenCalledWith('line one\nline two');
    expect(toasts.value.at(-1)?.text).toBe('Copied 2 lines');
    term.selection = 'one';
    await copyPaneContent(c, copy);
    expect(toasts.value.at(-1)?.text).toBe('Copied 1 line (selection)');
    expect(await copyPaneContent(c, async () => false)).toBe(false);
    expect(toasts.value.at(-1)?.text).toMatch(/Copy failed/);
    term.selection = '';
    term.lines = [];
    expect(await copyPaneContent(c, copy)).toBe(false);
    expect(toasts.value.at(-1)?.text).toBe('Nothing to copy');
    c.dispose();
  });

  it('falls back to execCommand when the Clipboard API is missing or rejects', async () => {
    const exec = vi.fn(() => true);
    (document as unknown as { execCommand: typeof exec }).execCommand = exec;
    const rejecting = { clipboard: { writeText: () => Promise.reject(new Error('insecure context')) } } as unknown as Navigator;
    expect(await copyText('a', rejecting)).toBe(true);
    expect(await copyText('b', {} as Navigator)).toBe(true);
    expect(exec).toHaveBeenCalledWith('copy');
    expect(document.querySelector('textarea')).toBeNull(); // helper removed
    exec.mockReturnValue(false);
    expect(await copyText('c', {} as Navigator)).toBe(false);
  });

  it('Cmd+Shift+C copies the selection too (macOS)', () => {
    const copy = vi.fn();
    const c = new TermController('p1', 's1', { openStream: (sid, h) => new FakeStream(sid, h) as never, onInput: () => {}, createTerminal: fakeCreateTerminal, copy });
    const term = lastTerm as FakeTerm;
    term.selection = 'sel';
    const e = new KeyboardEvent('keydown', { key: 'C', metaKey: true, shiftKey: true });
    expect(term.keyHandler!(e)).toBe(false);
    expect(copy).toHaveBeenCalledWith('sel');
    c.dispose();
  });
});

describe('clear console', () => {
  it('ranks copy/clear above timestamps, search and export in the responsive header', () => {
    const idx = (c: (typeof HIDE_ORDER)[number]) => HIDE_ORDER.indexOf(c);
    for (const low of ['timestamps', 'search', 'export'] as const) {
      expect(idx('copy')).toBeGreaterThan(idx(low));
      expect(idx('clear')).toBeGreaterThan(idx(low));
    }
    const h = hiddenControls({ width: 640, titleChars: 20, present: ['timestamps', 'search', 'export', 'copy', 'clear'] });
    if (h.has('copy') || h.has('clear')) expect(h.has('timestamps') && h.has('search') && h.has('export')).toBe(true);
  });

  it('clearTerminal shortcut is unbound by default and clears the active pane', async () => {
    expect(DEFAULT_BINDINGS.clearTerminal).toBeNull();
    expect(runShortcut('clearTerminal')).toBe(true);
    expect(toasts.value.at(-1)?.text).toBe('No active terminal');
    const bindings = { ...DEFAULT_BINDINGS, clearTerminal: 'Ctrl+Alt+K' };
    expect(matchShortcut(bindings, { key: 'k', code: 'KeyK', ctrlKey: true, altKey: true, shiftKey: false, metaKey: false }, false)).toBe('clearTerminal');
  });

  it('pane toolbar has accessible Copy and Clear buttons', async () => {
    const pid = allPanes(workspace.value)[0]!.id;
    workspace.value = { ...setPaneSession(workspace.value, pid, 's1', { kind: 'serial', target: 'a1' }), activePane: pid };
    settings.value = { ...settings.value, bindings: { ...settings.value.bindings, clearTerminal: 'Ctrl+Alt+K' } };
    render(<TerminalPane paneId={pid} sessionId="s1" />);
    await waitFor(() => expect(streams[0]).toBeTruthy());
    streams[0]!.h.onHello!(S1, 0, false);
    await tick();
    const clear = screen.getByRole('button', { name: 'Clear console view' });
    expect(clear.title).toMatch(/Sends nothing to the device and does not delete the server log/);
    expect(clear.title).toMatch(/Ctrl\+Alt\+K/);
    const term = lastTerm as FakeTerm;
    const cleared = vi.spyOn(term, 'clear');
    fireEvent.click(clear);
    expect(cleared).toHaveBeenCalledTimes(1);
    runShortcut('clearTerminal');
    expect(cleared).toHaveBeenCalledTimes(2);

    const copyBtn = screen.getByRole('button', { name: 'Copy content' });
    expect(copyBtn.title).toMatch(/Ctrl\/⌘\+Shift\+C/);
    const writeText = vi.fn(async () => {});
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } });
    fireEvent.click(copyBtn);
    await waitFor(() => expect(writeText).toHaveBeenCalledWith('line one\nline two'));
    await waitFor(() => expect(toasts.value.at(-1)?.text).toBe('Copied 2 lines'));
    expect(getController(pid)).toBeTruthy();
  });
});
