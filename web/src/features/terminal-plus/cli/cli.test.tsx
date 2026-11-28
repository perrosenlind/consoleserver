import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { CliCompletion, CliSearchHit } from '../api';
import { CliAssistModel } from './assist';
import { CliAssist, cursorAnchor } from './CliAssist';
import { CliLibraryPanel, RiskBadge } from './CliLibraryPanel';
import { insertionFor, LineTracker } from './lineTracker';
import { fillTemplate, templateParams, validParamValue } from './template';

afterEach(() => cleanup());

const BS = '\x7f';

describe('LineTracker', () => {
  const feed = (...d: string[]) => {
    const t = new LineTracker();
    for (const x of d) t.feed(x);
    return t.value;
  };

  it('tracks typed characters and Enter', () => {
    expect(feed('sh', 'ow')).toEqual({ line: 'show', cursor: 4, known: true });
    const t = new LineTracker();
    t.feed('get system status\r');
    expect(t.value).toEqual({ line: '', cursor: 0, known: true });
    expect(t.history).toEqual(['get system status']);
    t.feed('\r\n');
    expect(t.history).toHaveLength(1);
  });

  it('handles backspace (DEL and BS) including at line start', () => {
    expect(feed('shox', BS, 'w')).toMatchObject({ line: 'show', cursor: 4 });
    expect(feed('ab\b\b\b')).toMatchObject({ line: '', cursor: 0, known: true });
  });

  it('Ctrl-U kills to line start, Ctrl-K to end, Ctrl-W the previous word', () => {
    expect(feed('show interface', '\x15')).toEqual({ line: '', cursor: 0, known: true });
    expect(feed('show interface', '\x1b[D\x1b[D', '\x15')).toMatchObject({ line: 'ce', cursor: 0 });
    expect(feed('show interface', '\x01', '\x0b')).toMatchObject({ line: '', cursor: 0 });
    expect(feed('show ip  ', '\x17')).toMatchObject({ line: 'show ', cursor: 5 });
  });

  it('cursor movement with arrows, Home/End, Ctrl-A/E/B/F and Delete', () => {
    expect(feed('shw', '\x1b[D', 'o')).toMatchObject({ line: 'show', cursor: 3 });
    expect(feed('abc', '\x01', 'x')).toMatchObject({ line: 'xabc', cursor: 1 });
    expect(feed('abc', '\x01', '\x05', 'd')).toMatchObject({ line: 'abcd', cursor: 4 });
    expect(feed('abc', '\x02\x02', '\x06', 'X')).toMatchObject({ line: 'abXc' });
    expect(feed('abc', '\x1b[H', '\x1b[3~')).toMatchObject({ line: 'bc', cursor: 0 });
    expect(feed('abc', '\x1b[H', '\x1b[F', '\x1b[C')).toMatchObject({ cursor: 3 });
    expect(feed('abc', '\x1bOD')).toMatchObject({ cursor: 2, known: true }); // application-mode arrow (SS3)
    expect(feed('abc', '\x1b[1;5D')).toMatchObject({ known: false }); // Ctrl+Left: word motion, not modelled
  });

  it('history recall, Tab and unknown controls make the line unknown until Enter', () => {
    expect(feed('sh', '\x1b[A')).toMatchObject({ known: false });
    expect(feed('sh', '\t')).toMatchObject({ known: false });
    expect(feed('sh', '\x12')).toMatchObject({ known: false });
    expect(feed('sh', '\x1bx')).toMatchObject({ known: false });
    expect(feed('sh', '\t', '\r')).toEqual({ line: '', cursor: 0, known: true });
    const t = new LineTracker();
    t.feed('x\t\r');
    expect(t.history).toEqual([]); // unknown lines are not recorded
  });

  it('Ctrl-C / Ctrl-Z discard the line; ? does not change it', () => {
    expect(feed('conf t', '\x03')).toEqual({ line: '', cursor: 0, known: true });
    expect(feed('end', '\x1a')).toEqual({ line: '', cursor: 0, known: true });
    expect(feed('show ', '?')).toMatchObject({ line: 'show ', cursor: 5 });
  });

  it('escape sequences split across feeds', () => {
    expect(feed('ab', '\x1b', '[', 'D', 'X')).toMatchObject({ line: 'aXb' });
  });

  it('reset/invalidate and bounded history', () => {
    const t = new LineTracker();
    t.feed('abc');
    t.invalidate();
    expect(t.value.known).toBe(false);
    t.reset();
    expect(t.value).toEqual({ line: '', cursor: 0, known: true });
    for (let i = 0; i < 205; i++) t.feed(`c${i}\r`);
    expect(t.history).toHaveLength(200);
    expect(t.history[0]).toBe('c5');
  });

  it('insertionFor sends the suffix or erases and retypes', () => {
    expect(insertionFor({ line: 'show int', cursor: 8, known: true }, 5, 'interface')).toBe('erface');
    expect(insertionFor({ line: 'show Int', cursor: 8, known: true }, 5, 'interface')).toBe(`${BS.repeat(3)}interface`);
    expect(insertionFor({ line: 'sh', cursor: 2, known: true }, 0, 'show', { erase: '\b' })).toBe('ow');
    expect(insertionFor({ line: 'sh', cursor: 2, known: true }, 9, 'x')).toBe('x');
  });
});

describe('template', () => {
  it('extracts params with defaults, fills values, reports missing', () => {
    const tpl = "diagnose sniffer packet {interface} '{filter}' {verbosity=4} {interface}";
    expect(templateParams(tpl)).toEqual([{ name: 'interface' }, { name: 'filter' }, { name: 'verbosity', def: '4' }]);
    expect(fillTemplate(tpl, { interface: 'port1' })).toEqual({ text: "diagnose sniffer packet port1 '{filter}' 4 port1", missing: ['filter'] });
    expect(fillTemplate(tpl, { interface: 'any', filter: 'host 192.0.2.1', verbosity: '6' }).missing).toEqual([]);
    expect(validParamValue('host 192.0.2.1')).toBe(true);
    expect(validParamValue('x\nreboot')).toBe(false);
  });
});

function fakeTimers() {
  const pending: { fn: () => void; ms: number }[] = [];
  return {
    pending,
    setTimeout: (fn: () => void, ms: number) => (pending.push({ fn, ms }), pending.length),
    clearTimeout: (h: unknown) => {
      const e = pending[(h as number) - 1];
      if (e) e.fn = () => {};
    },
    fire() {
      const all = pending.splice(0);
      all.forEach((p) => p.fn());
    },
  };
}

const COMPLETIONS: CliCompletion[] = [
  { text: 'interface', start: 5, complete: true, description: 'Interfaces' },
  { text: 'ip', start: 5, complete: true },
  { text: '<name>', start: 5, param: true },
];

function makeModel(over: Partial<ConstructorParameters<typeof CliAssistModel>[0]> = {}) {
  const t = fakeTimers();
  const sent: string[] = [];
  const cliComplete = vi.fn(async (_q: { line: string }) => COMPLETIONS);
  const m = new CliAssistModel({
    api: { cliComplete },
    send: (d) => sent.push(d),
    vendor: { vendor: 'fortinet', platform: 'fortigate' },
    setTimeout: t.setTimeout,
    clearTimeout: t.clearTimeout,
    ...over,
  });
  return { m, t, sent, cliComplete };
}

const key = (k: string, o: Partial<KeyboardEventInit> = {}) => new KeyboardEvent('keydown', { key: k, cancelable: true, ...o });

describe('CliAssistModel', () => {
  it('debounces lookups and passes vendor/platform/line', async () => {
    const { m, t, cliComplete } = makeModel();
    m.onInput('s');
    m.onInput('how i');
    expect(cliComplete).not.toHaveBeenCalled();
    t.fire();
    await vi.waitFor(() => expect(m.open.value).toBe(true));
    expect(cliComplete).toHaveBeenCalledTimes(1);
    expect(cliComplete.mock.calls[0]![0]).toEqual({ vendor: 'fortinet', platform: 'fortigate', line: 'show i' });
  });

  it('Tab inserts the selected item (suffix + space), arrows navigate, Esc dismisses', async () => {
    const { m, t, sent } = makeModel();
    m.onInput('show int');
    t.fire();
    await vi.waitFor(() => expect(m.open.value).toBe(true));
    const down = key('ArrowDown');
    expect(m.handleKey(down)).toBe(false);
    expect(down.defaultPrevented).toBe(true);
    expect(m.selected.value).toBe(1);
    m.handleKey(key('ArrowUp'));
    m.handleKey(key('ArrowUp'));
    expect(m.selected.value).toBe(2); // wraps
    m.handleKey(key('ArrowDown'));
    expect(m.handleKey(key('Tab'))).toBe(false);
    expect(sent).toEqual(['erface ']);
    expect(m.tracker.value.line).toBe('show interface ');
    // next token lookup is scheduled
    t.fire();
    await vi.waitFor(() => expect(m.open.value).toBe(true));
    expect(m.handleKey(key('Escape'))).toBe(false);
    expect(m.open.value).toBe(false);
    // Enter / other keys go to the device
    expect(m.handleKey(key('Enter'))).toBe(true);
    expect(m.handleKey(new KeyboardEvent('keyup', { key: 'Tab' }))).toBe(true);
  });

  it('keys pass through when the popup is closed; Ctrl+Space forces a lookup', async () => {
    const { m, cliComplete } = makeModel();
    expect(m.handleKey(key('Tab'))).toBe(true);
    m.onInput('sh');
    const cs = key(' ', { ctrlKey: true });
    expect(m.handleKey(cs)).toBe(false);
    expect(cs.defaultPrevented).toBe(true);
    await vi.waitFor(() => expect(m.open.value).toBe(true));
    expect(cliComplete).toHaveBeenCalledTimes(1);
    expect(m.handleKey(key('ArrowDown', { ctrlKey: true }))).toBe(true);
  });

  it('accepting a param placeholder sends nothing and closes', async () => {
    const { m, t, sent } = makeModel();
    m.onInput('show ');
    t.fire();
    await vi.waitFor(() => expect(m.open.value).toBe(true));
    expect(m.accept(2)).toBe('');
    expect(sent).toEqual([]);
    expect(m.open.value).toBe(false);
    expect(m.accept(99)).toBe('');
  });

  it('no lookup for empty or unknown lines; stale responses are dropped', async () => {
    let resolveFirst: (v: CliCompletion[]) => void = () => {};
    const calls: string[] = [];
    const { m, t } = makeModel({
      api: {
        cliComplete: (q: { line: string }) => {
          calls.push(q.line);
          return calls.length === 1 ? new Promise<CliCompletion[]>((r) => (resolveFirst = r)) : Promise.resolve([{ text: 'two', start: 0 }]);
        },
      },
    });
    m.onInput('   ');
    expect(t.pending).toHaveLength(0);
    m.onInput('a');
    t.fire();
    m.onInput('b');
    t.fire();
    await vi.waitFor(() => expect(m.items.value[0]?.text).toBe('two'));
    resolveFirst([{ text: 'one', start: 0 }]);
    await Promise.resolve();
    expect(m.items.value[0]?.text).toBe('two');
    m.onInput('\t');
    expect(m.open.value).toBe(false);
  });

  it('is disabled for shell sessions unless a vendor is set, and by the user toggle', async () => {
    const { m, t } = makeModel({ sessionKind: 'shell', vendor: null });
    expect(m.enabled.value).toBe(false);
    m.onInput('ls');
    expect(t.pending).toHaveLength(0);
    m.setVendor({ vendor: 'cisco' });
    expect(m.enabled.value).toBe(true);
    m.active.value = false;
    expect(m.enabled.value).toBe(false);
    expect(m.handleKey(key(' ', { ctrlKey: true }))).toBe(true);
    const ssh = makeModel({ sessionKind: 'ssh', vendor: null });
    expect(ssh.m.enabled.value).toBe(true);
  });

  it('records lookup errors and typeText submits with CR', async () => {
    const { m, t, sent } = makeModel({ api: { cliComplete: () => Promise.reject(new Error('boom')) } });
    m.onInput('x');
    t.fire();
    await vi.waitFor(() => expect(m.error.value).toBe('boom'));
    m.typeText('show version', true);
    expect(sent.at(-1)).toBe('show version\r');
    expect(m.tracker.value.line).toBe('');
    m.dispose();
    await m.fetch();
  });
});

describe('<CliAssist/>', () => {
  it('renders suggestions, highlights selection, inserts on click', async () => {
    const { m, t, sent } = makeModel();
    render(<CliAssist model={m} anchor={{ left: 10, top: 20 }} />);
    m.onInput('show int');
    t.fire();
    const opt = await screen.findByText('interface');
    expect(screen.getAllByRole('option')[0]!.getAttribute('aria-selected')).toBe('true');
    expect(screen.getByText('Interfaces')).toBeTruthy();
    expect(screen.getByText('fortinet')).toBeTruthy();
    const box = screen.getByRole('listbox');
    expect(box.style.left).toBe('10px');
    fireEvent.mouseEnter(screen.getAllByRole('option')[1]!);
    expect(m.selected.value).toBe(1);
    fireEvent.click(opt);
    expect(sent).toEqual(['erface ']);
    await waitFor(() => expect(screen.queryByRole('listbox')).toBeNull());
  });

  it('cursorAnchor maps the cursor cell to pixels', () => {
    const term = { cols: 80, rows: 24, buffer: { active: { cursorX: 10, cursorY: 2 } } };
    expect(cursorAnchor({ clientWidth: 800, clientHeight: 480 }, term)).toEqual({ left: 100, top: 60, lineHeight: 20 });
    expect(cursorAnchor(null, term)).toBeNull();
    expect(cursorAnchor({ clientWidth: 0, clientHeight: 0 }, term)).toBeNull();
  });
});

const HITS: CliSearchHit[] = [
  { command: { id: 'c1', template: 'diagnose sniffer packet {interface} {filter=none} 4', description: 'Packet capture', risk: 'low', mode: 'exec', tags: ['capture'] }, score: 0.5 },
  { command: { id: 'c2', template: 'execute reboot', description: 'Reboot the unit', risk: 'high' }, score: 0.9 },
];

describe('<CliLibraryPanel/>', () => {
  function setup(over: Partial<Parameters<typeof CliLibraryPanel>[0]> = {}) {
    const cliSearch = vi.fn(async () => HITS);
    const onInsert = vi.fn();
    const onSend = vi.fn();
    const confirm = vi.fn(async () => true);
    render(<CliLibraryPanel api={{ cliSearch }} vendor="fortinet" platform="fortigate" onInsert={onInsert} onSend={onSend} confirm={confirm} debounceMs={0} {...over} />);
    return { cliSearch, onInsert, onSend, confirm };
  }

  it('searches by task with vendor/platform and sorts by score', async () => {
    const { cliSearch } = setup();
    fireEvent.input(screen.getByLabelText('Search commands by task'), { target: { value: 'packet capture' } });
    await screen.findAllByText('execute reboot');
    expect(cliSearch).toHaveBeenCalledWith({ q: 'packet capture', vendor: 'fortinet', platform: 'fortigate', limit: 25 }, expect.anything());
    const rows = screen.getAllByRole('button', { expanded: true });
    expect(rows[0]!.textContent).toContain('execute reboot'); // highest score first & opened
    expect(screen.getByText('fortinet · fortigate')).toBeTruthy();
  });

  it('fill-in form, Insert, and Send with confirmation for high risk', async () => {
    const { onInsert, onSend, confirm } = setup({ initialQuery: 'capture' });
    await screen.findAllByText('execute reboot');
    // high-risk command is open first: Send asks for confirmation
    fireEvent.click(screen.getByText('Send'));
    await waitFor(() => expect(onSend).toHaveBeenCalledWith('execute reboot'));
    expect(confirm).toHaveBeenCalledOnce();
    // open the template command
    fireEvent.click(screen.getByText('diagnose sniffer packet {interface} {filter=none} 4'));
    const insert = screen.getByText('Insert') as HTMLButtonElement;
    expect(insert.disabled).toBe(true); // {interface} missing
    fireEvent.input(screen.getByLabelText('interface'), { target: { value: 'port1' } });
    expect(screen.getByLabelText('Command preview').textContent).toBe('diagnose sniffer packet port1 none 4');
    fireEvent.click(screen.getByText('Insert'));
    expect(onInsert).toHaveBeenCalledWith('diagnose sniffer packet port1 none 4');
    fireEvent.click(screen.getByText('Send'));
    await waitFor(() => expect(onSend).toHaveBeenCalledWith('diagnose sniffer packet port1 none 4'));
    expect(confirm).toHaveBeenCalledOnce(); // low risk: no confirmation
    fireEvent.input(screen.getByLabelText('interface'), { target: { value: 'a\x1bb' } });
    expect(screen.getByText(/must not contain line breaks/)).toBeTruthy();
  });

  it('declined confirmation does not send; errors and empty results are shown', async () => {
    const confirm = vi.fn(async () => false);
    const { onSend } = setup({ confirm, initialQuery: 'reboot' });
    await screen.findAllByText('execute reboot');
    fireEvent.click(screen.getByText('Send'));
    await waitFor(() => expect(confirm).toHaveBeenCalled());
    expect(onSend).not.toHaveBeenCalled();
    cleanup();
    setup({ api: { cliSearch: async () => [] }, initialQuery: 'nothing' });
    await screen.findByText('No commands found.');
    cleanup();
    setup({ api: { cliSearch: async () => Promise.reject(new Error('offline')) }, initialQuery: 'x' });
    await screen.findByText('offline');
  });

  it('disabled sessions block Insert/Send; close button', async () => {
    const onClose = vi.fn();
    setup({ disabled: true, initialQuery: 'reboot', onClose });
    await screen.findAllByText('execute reboot');
    expect((screen.getByText('Send') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByLabelText('Close'));
    expect(onClose).toHaveBeenCalled();
    fireEvent.input(screen.getByLabelText('Search commands by task'), { target: { value: '' } });
    await waitFor(() => expect(screen.queryAllByText('execute reboot')).toHaveLength(0));
  });

  it('RiskBadge styles by level', () => {
    const { container } = render(
      <div>
        <RiskBadge risk="critical" />
        <RiskBadge risk="medium" />
        <RiskBadge />
      </div>,
    );
    expect(container.querySelector('.badge-err')?.textContent).toBe('critical');
    expect(container.querySelector('.badge-warn')?.textContent).toBe('medium');
    expect(container.querySelectorAll('.badge')).toHaveLength(2);
  });
});
