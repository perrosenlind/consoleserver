import { describe, expect, it, vi } from 'vitest';
import type { HighlightRule } from '../api';
import { applySgr, compileRules, createHighlighter, GENERIC_RULES, plainSgr, stripAnsi } from './highlighter';

const RULES: HighlightRule[] = [
  { class: 'prompt', pattern: '^[\\w-]+ [#$] ?$' },
  { class: 'error', pattern: '\\berror\\b', flags: 'i' },
  { class: 'ip', pattern: '\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b' },
  { class: 'mac', pattern: '\\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\\b', flags: 'i' },
  { class: 'interface', pattern: '\\bport\\d+\\b' },
  { class: 'keyword', pattern: '\\bup\\b' },
];

const IP = (s: string) => `\x1b[35m${s}\x1b[39m`;
const ERR = (s: string) => `\x1b[91;1m${s}\x1b[39;22m`;
const IFACE = (s: string) => `\x1b[36m${s}\x1b[39m`;

/** Run chunks through a highlighter and flush at the end. */
function run(chunks: (string | Uint8Array)[], rules = RULES): string {
  const h = createHighlighter(rules);
  let out = '';
  for (const c of chunks) out += h.process(c);
  return out + h.flush(true);
}

/** Every split of `s` into two chunks must give the same result as one chunk. */
function allSplits(s: string, rules = RULES): void {
  const whole = run([s], rules);
  for (let i = 1; i < s.length; i++) expect(run([s.slice(0, i), s.slice(i)], rules), `split at ${i}`).toBe(whole);
}

describe('highlighter', () => {
  it('colours matches in plain text and restores attributes', () => {
    expect(run(['link 192.0.2.1 error\r\n'])).toBe(`link ${IP('192.0.2.1')} ${ERR('error')}\r\n`);
  });

  it('preserves printable text exactly (stripAnsi(out) === stripAnsi(in))', () => {
    const input = 'port1 up mac 00:11:22:aa:bb:cc\r\n\x1b[1mBold 198.51.100.7\x1b[0m\r\nFGT # ';
    expect(stripAnsi(run([input]))).toBe(stripAnsi(input));
  });

  it('never splits or alters device escape sequences', () => {
    const input = 'a\x1b[31m192.0.2.1\x1b[0m b\x1b]0;title 192.0.2.9\x07c\x1b(B\x1b[2K\x1b[?25l';
    const out = run([input]);
    for (const seq of ['\x1b[31m', '\x1b[0m', '\x1b]0;title 192.0.2.9\x07', '\x1b(B', '\x1b[2K', '\x1b[?25l']) expect(out).toContain(seq);
    // OSC payload is not printable text: no highlight inside the title
    expect(out).not.toContain(`title ${IP('192.0.2.9')}`);
  });

  it('does not recolour text the device already coloured (fg/bg/inverse)', () => {
    expect(run(['\x1b[32m192.0.2.1\x1b[0m'])).toBe('\x1b[32m192.0.2.1\x1b[0m');
    expect(run(['\x1b[38;5;200merror\x1b[39m error'])).toBe(`\x1b[38;5;200merror\x1b[39m ${ERR('error')}`);
    expect(run(['\x1b[44merror\x1b[49m'])).toBe('\x1b[44merror\x1b[49m');
    expect(run(['\x1b[7merror\x1b[27m'])).toBe('\x1b[7merror\x1b[27m');
  });

  it('keeps device bold/dim when restoring after a bold highlight', () => {
    // device bold on: our bold is not added, nothing to restore but fg
    expect(run(['\x1b[1merror\x1b[0m'])).toBe('\x1b[1m\x1b[91merror\x1b[39m\x1b[0m');
    // device dim on: closing 22 would kill dim, so dim is re-applied
    expect(run(['\x1b[2merror\x1b[0m'])).toBe('\x1b[2m\x1b[91;1merror\x1b[39;22;2m\x1b[0m');
  });

  it('highlights across an SGR boundary inside a match piecewise', () => {
    const out = run(['192.0\x1b[1m.2.1\x1b[22m\r\n']);
    expect(out).toBe(`${IP('192.0')}\x1b[1m${IP('.2.1')}\x1b[22m\r\n`);
  });

  it('finds matches split across chunk boundaries (every split point)', () => {
    allSplits('rx 192.0.2.10 port12 error\r\n');
    allSplits('\x1b[1mhdr\x1b[0m 00:11:22:aa:bb:cc\r\n');
    allSplits('a\x1b[31mred\x1b[0m 198.51.100.200\r\nFGT-A # ');
    allSplits('x\x1b]0;t\x07 error\x1b[K\r\n');
  });

  it('handles escape sequences split byte by byte', () => {
    const s = 'error \x1b[31mred\x1b[0m 192.0.2.1\r\n';
    expect(run([...s])).toBe(run([s]));
  });

  it('handles UTF-8 split across Uint8Array chunks', () => {
    const bytes = new TextEncoder().encode('ångström error\r\n');
    const out = run([bytes.subarray(0, 1), bytes.subarray(1, 9), bytes.subarray(9)]);
    expect(out).toBe(`ångström ${ERR('error')}\r\n`);
  });

  it('uses line context: ^ anchors only match at real line starts', () => {
    const h = createHighlighter(RULES);
    // prompt alone on a line matches
    expect(h.process('\r\nFGT-A # ') + h.flush()).toContain('\x1b[32;1mFGT-A # \x1b[39;22m');
    // prompt-looking text after a cursor movement (mid-line) does not
    expect(run(['xx\x1b[5Gab # '])).not.toContain('\x1b[32');
    // a timer flush mid-line keeps context: "rror" alone is not "error"
    const h2 = createHighlighter(RULES);
    let o = h2.process('e');
    o += h2.flush();
    o += h2.process('rror\r\n');
    expect(o).toBe('error\r\n');
  });

  it('holds back only the unterminated tail', () => {
    const h = createHighlighter(RULES);
    expect(h.process('line one\r\nline tw')).toBe('line one\r\n');
    expect(h.hasPending).toBe(true);
    expect(h.flush()).toBe('line tw');
    expect(h.hasPending).toBe(false);
  });

  it('backspace echo breaks context but passes through', () => {
    expect(run(['erra\b \bor\r\n'])).toBe('erra\b \bor\r\n');
  });

  it('passes everything through when disabled, flushing held text first', () => {
    const h = createHighlighter(RULES);
    expect(h.process('a 192.0.2.1')).toBe('');
    h.setEnabled(false);
    expect(h.enabled).toBe(false);
    // text received while enabled is still highlighted; new input is verbatim
    expect(h.process(' error\r\n')).toBe(`a ${IP('192.0.2.1')} error\r\n`);
    h.setEnabled(true);
    expect(h.process('error\r\n')).toBe(`${ERR('error')}\r\n`);
    // mid-line after re-enable: ^-anchored rules do not fire until a newline
    h.setEnabled(false);
    h.setEnabled(true);
    expect(h.process('FGT-A # \r\n')).toBe('FGT-A # \r\n');
  });

  it('caps the held-back line', () => {
    const h = createHighlighter(RULES);
    const out = h.process('x'.repeat(5000));
    expect(out.length).toBe(5000);
  });

  it('caps runaway escape sequences', () => {
    const h = createHighlighter(RULES);
    const out = h.process('\x1b]' + 'y'.repeat(5000)) + h.flush(true);
    expect(out.length).toBe(5002);
  });

  it('handles aborted CSI, ESC c reset and lone ESC sequences', () => {
    expect(run(['\x1b[3\x1b[31merror\x1b[0m'])).toBe('\x1b[3\x1b[31merror\x1b[0m');
    expect(run(['\x1b[31m\x1bcerror\r\n'])).toBe(`\x1b[31m\x1bc${ERR('error')}\r\n`);
    expect(run(['\x1b7error\x1b8'])).toBe(`\x1b7${ERR('error')}\x1b8`);
    expect(run(['\x1bP1$r\x1b\\error'])).toBe(`\x1bP1$r\x1b\\${ERR('error')}`);
  });

  it('resolves overlapping matches by position then rule order', () => {
    const rules: HighlightRule[] = [
      { class: 'error', pattern: 'port1 down' },
      { class: 'interface', pattern: 'port1' },
    ];
    expect(run(['port1 down\r\n'], rules)).toBe(`${ERR('port1 down')}\r\n`);
    expect(run(['x port1\r\n'], rules)).toBe(`x ${IFACE('port1')}\r\n`);
  });

  it('setRules replaces rules; invalid rules are reported', () => {
    const h = createHighlighter([{ class: 'error', pattern: '(' }, { class: 'nope', pattern: 'x' }, { class: 'ip', pattern: 'a*' }]);
    expect(h.errors.map((e) => e.index)).toEqual([0, 1, 2]);
    h.setRules(RULES);
    expect(h.errors).toEqual([]);
    expect(h.process('error\r\n')).toBe(`${ERR('error')}\r\n`);
  });

  it('compileRules strips g/y and adds g', () => {
    const { compiled } = compileRules([{ class: 'ip', pattern: 'x', flags: 'iy' }]);
    expect(compiled[0]!.re.flags).toBe('gi');
  });

  it('reset clears parser and SGR state', () => {
    const h = createHighlighter(RULES);
    h.process('\x1b[31mabc');
    h.reset();
    expect(h.hasPending).toBe(false);
    expect(h.process('error\r\n')).toBe(`${ERR('error')}\r\n`);
  });

  it('generic rules highlight common console output', () => {
    const out = run(['Router(config)# \r\n% Invalid input detected\r\nGi0/1 192.0.2.1/24 aa:bb:cc:dd:ee:ff up\r\nWarning: timeout\r\n'], GENERIC_RULES);
    expect(stripAnsi(out)).toBe('Router(config)# \r\n% Invalid input detected\r\nGi0/1 192.0.2.1/24 aa:bb:cc:dd:ee:ff up\r\nWarning: timeout\r\n');
    expect(out).toContain('\x1b[32;1mRouter(config)#\x1b[39;22m');
    expect(out).toContain(ERR('% Invalid input detected'));
    expect(out).toContain('\x1b[35;1m192.0.2.1/24\x1b[39;22m');
    expect(out).toContain('\x1b[34maa:bb:cc:dd:ee:ff\x1b[39m');
    expect(out).toContain(IFACE('Gi0/1'));
    expect(out).toContain('\x1b[33;1mWarning\x1b[39;22m');
    // not an IP: version strings
    expect(run(['v7.2.10.1234\r\n'], GENERIC_RULES)).toBe('v7.2.10.1234\r\n');
  });
});

describe('applySgr', () => {
  it('tracks fg/bg/bold/dim/underline/inverse including extended colours', () => {
    const st = plainSgr();
    applySgr(st, '1;4;38;5;12;48;2;1;2;3');
    expect(st).toMatchObject({ bold: true, underline: true, fg: '38;5;12', bg: true });
    applySgr(st, '22;24;39;49;7');
    expect(st).toMatchObject({ bold: false, underline: false, fg: null, bg: false, inverse: true });
    applySgr(st, '38:2::1:2:3;4:0;48:5:1');
    expect(st).toMatchObject({ fg: '38:2::1:2:3', underline: false, bg: true });
    applySgr(st, '');
    expect(st).toEqual(plainSgr());
    applySgr(st, '97;2;27;21');
    expect(st).toMatchObject({ fg: '97', dim: true, inverse: false, underline: true });
    applySgr(st, '0');
    expect(st).toEqual(plainSgr());
  });
});

describe('attach() writer', () => {
  function fakeTerm() {
    const writes: string[] = [];
    return { writes, write: vi.fn((d: string | Uint8Array, cb?: () => void) => (writes.push(typeof d === 'string' ? d : new TextDecoder().decode(d)), cb?.())) };
  }

  it('writes processed output and flushes the held tail on a timer', () => {
    vi.useFakeTimers();
    try {
      const h = createHighlighter(RULES, { flushMs: 10 });
      const t = fakeTerm();
      const w = h.attach(t);
      const cb = vi.fn();
      w.write('ok\r\nFGT-A # ', cb);
      expect(t.writes).toEqual(['ok\r\n']);
      expect(cb).toHaveBeenCalledOnce();
      vi.advanceTimersByTime(10);
      expect(t.writes[1]).toBe('\x1b[32;1mFGT-A # \x1b[39;22m');
      w.write('x');
      w.flush();
      expect(t.writes.at(-1)).toBe('x');
      w.dispose();
      w.write('ignored');
      expect(t.writes.at(-1)).toBe('x');
    } finally {
      vi.useRealTimers();
    }
  });

  it('passes raw bytes through untouched when disabled', () => {
    const h = createHighlighter(RULES, { enabled: false });
    const t = fakeTerm();
    const w = h.attach(t);
    const bytes = new TextEncoder().encode('error');
    w.write(bytes);
    expect(t.write.mock.calls[0]![0]).toBe(bytes);
  });
});

describe('performance', () => {
  it('sustains far more than 115200 baud on ANSI-interleaved output', () => {
    const line = (i: number) =>
      `\x1b[1m${i}\x1b[0m port${i % 48} 192.0.2.${i % 255} 00:11:22:33:44:${(i % 256).toString(16).padStart(2, '0')} link up error=${i % 7} \x1b[33mwarn\x1b[0m\r\n`;
    let data = '';
    for (let i = 0; data.length < 1_000_000; i++) data += line(i);
    const bytes = new TextEncoder().encode(data);
    const h = createHighlighter(GENERIC_RULES);
    const CHUNK = 512; // typical frame size at 115200
    const t0 = performance.now();
    let outLen = 0;
    for (let i = 0; i < bytes.length; i += CHUNK) outLen += h.process(bytes.subarray(i, i + CHUNK)).length;
    outLen += h.flush(true).length;
    const ms = performance.now() - t0;
    const bytesPerSec = bytes.length / (ms / 1000);
    // 115200 baud 8N1 = 11520 B/s. Require 50x headroom even on slow CI.
    console.info(`[bench] highlighter: ${(bytes.length / 1e6).toFixed(2)} MB in ${ms.toFixed(0)} ms = ${(bytesPerSec / 1e6).toFixed(2)} MB/s (${Math.round(bytesPerSec / 11520)}x 115200 baud)`);
    expect(outLen).toBeGreaterThan(bytes.length);
    expect(bytesPerSec).toBeGreaterThan(11520 * 50);
  });
});

describe('split frames on slow links (in-place line redraw)', () => {
  /** What each line finally shows: a redraw rewrites the whole line after a CR. */
  function screenLines(out: string): string[] {
    return out.split('\r\n').map((l) => {
      const i = l.lastIndexOf('\r');
      return i < 0 ? l : l.slice(i + 1);
    });
  }
  function fakeTerm(cols?: number) {
    const writes: string[] = [];
    return { writes, cols, write: (d: string | Uint8Array, cb?: () => void) => (writes.push(typeof d === 'string' ? d : new TextDecoder().decode(d)), cb?.()) };
  }
  /** Feed chunks through attach() with `gapMs` between them (fake timers), return everything written. */
  function stream(chunks: string[], gapMs: number, opts: { cols?: number; flushMs?: number } = {}): string {
    vi.useFakeTimers();
    try {
      const h = createHighlighter(GENERIC_RULES, opts.flushMs ? { flushMs: opts.flushMs } : {});
      const t = fakeTerm(opts.cols);
      const w = h.attach(t);
      for (const c of chunks) {
        w.write(c);
        vi.advanceTimersByTime(gapMs);
      }
      w.flush();
      return t.writes.join('');
    } finally {
      vi.useRealTimers();
    }
  }
  const chunk = (s: string, n: number) => Array.from({ length: Math.ceil(s.length / n) }, (_, i) => s.slice(i * n, i * n + n));
  const ROUTE = '\r\nC       192.0.2.0/24 is directly connected, port1, 23:42:48\r\n';
  const whole = (s: string) => run([s], GENERIC_RULES);

  it('coalesces 16 ms FTDI packets of one line inside the default hold (no redraw needed)', () => {
    const out = stream(chunk(ROUTE, 15), 16);
    expect(out).toBe(whole(ROUTE));
  });

  it('without a known width, a tail written early stays as written (old behaviour, no CR redraw)', () => {
    const out = stream(chunk(ROUTE, 15), 40);
    expect(out).not.toBe(whole(ROUTE));
    expect(out.split('\r\n')[1]).not.toContain('\r');
  });

  it('redraws the line so packets slower than the hold end up coloured like the whole line', () => {
    const out = stream(chunk(ROUTE, 15), 40, { cols: 120 });
    expect(screenLines(out)).toEqual(screenLines(whole(ROUTE)));
    expect(stripAnsi(screenLines(out)[1]!)).toBe(ROUTE.slice(2, -2));
  });

  it('colours a split prompt and a command typed one key at a time', () => {
    const typed = 'delete 198.51.100.1';
    const out = stream(['\r\nFW-A (nei', 'ghbor) # ', ...typed.split(''), '\r\n'], 150, { cols: 80 });
    const want = whole(`\r\nFW-A (neighbor) # ${typed}\r\n`);
    expect(screenLines(out)).toEqual(screenLines(want));
    expect(screenLines(out)[1]).toContain('\x1b[35m198.51.100.1\x1b[39m');
    expect(screenLines(out)[1]).toMatch(/^\x1b\[32;1mFW-A \(neighbor\) #/);
  });

  it('colours every prompt of a held-down Enter with FortiOS CR CR LF line ends', () => {
    const data = '\r\r\nFW-A # '.repeat(20);
    for (const n of [1, 3, 5, 7, 10, 15])
      for (const gap of [5, 16, 25, 40]) {
        const out = stream(chunk(data, n), gap, { cols: 80 });
        const lines = out.split(/\r?\r\n/).slice(1).map((l) => l.slice(l.lastIndexOf('\r') + 1));
        expect(lines, `chunk ${n} gap ${gap}`).toEqual(Array(20).fill('\x1b[32;1mFW-A #\x1b[39;22m '));
      }
  });

  it('writes only the continuation when the written part keeps its colours', () => {
    const out = stream(['\r\nhello ', 'world\r\n'], 40, { cols: 80 });
    expect(out).toBe('\r\nhello world\r\n');
  });

  it('resets device attributes before a redraw when they are still active', () => {
    const out = stream(['\r10.0.0.1\x1b[4m', ' x\x1b[0m\r\n'], 40, { cols: 80 });
    expect(out).toContain('\x1b[0m\r\x1b[35m10.0.0.1\x1b[39m\x1b[4m x\x1b[0m');
  });

  it.each([
    ['the line started after a bare LF (column unknown)', ['x\n10.0.0', '.1 y\r\n']],
    ['the line holds a non-ASCII character', ['\r\nä 10.0.0', '.1 y\r\n']],
    ['the line is as wide as the terminal', ['\r\n' + 'a'.repeat(70) + ' 10.0.0', '.1 y\r\n']],
    ['the cursor moved inside the line', ['\r\nab\x1b[2D10.0.0', '.1 y\r\n']],
    ['a backspace was echoed', ['\r\nab\b10.0.0', '.1 y\r\n']],
    ['a BEL or other raw control was written', ['\r\nab\x0710.0.0', '.1 y\r\n']],
    ['the device set colours before the line started', ['\x1b[31m\r\n\x1b[0m10.0.0', '.1 y\r\n']],
  ])('never redraws when %s', (_why, chunks) => {
    const out = stream(chunks, 40, { cols: 80 });
    for (const line of out.split('\r\n').slice(1)) expect(line).not.toContain('\r');
  });

  it('treats RIS and CR LF as column 0', () => {
    for (const pre of ['\x1bc', '\r\n']) {
      const out = stream([pre + '10.0.0', '.1 y\r\n'], 40, { cols: 80 });
      expect(out).toContain('\r\x1b[35m10.0.0.1\x1b[39m y');
    }
  });

  it('stops redrawing once a line holds too many device attribute changes', () => {
    const sgr = '\x1b[1m\x1b[22m'.repeat(130);
    const out = stream(['\r\n' + sgr + '10.0.0', '.1 y\r\n'], 40, { cols: 80 });
    expect(out.split('\r\n')[1]).not.toContain('\r');
  });

  it('takes the width from the cols option when the target has none', () => {
    const h = createHighlighter(GENERIC_RULES, { cols: () => 80 });
    let out = h.process('\r\n10.0.0') + h.flush();
    out += h.process('.1 y\r\n');
    expect(out).toContain('\r\x1b[35m10.0.0.1\x1b[39m y');
  });

  it('drops the line record on reset() and after toggling highlighting', () => {
    const h = createHighlighter(GENERIC_RULES, { cols: () => 80 });
    h.process('\r\n10.0.0');
    h.flush();
    h.setEnabled(false);
    h.setEnabled(true);
    expect(h.process('.1 y\r\n')).not.toContain('\r\x1b');
    h.process('\r\n10.0.0');
    h.flush();
    h.reset();
    expect(h.process('.1 y\r\n')).not.toContain('\r\x1b');
  });
});
