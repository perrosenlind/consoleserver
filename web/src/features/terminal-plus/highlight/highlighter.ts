// Vendor syntax highlighting for RX terminal output (§11, §23).
//
// The highlighter is a streaming transformer that sits between the session
// stream and xterm.write(). It:
//   - parses the byte stream into printable text, C0/C1 controls and escape
//     sequences (CSI/OSC/DCS/...), keeping parser state across chunks, so an
//     escape sequence split over two frames is never broken;
//   - matches rules against printable text only, with the already-written part
//     of the current line as regex context (so ^, \b and lookbehind behave),
//     and holds back the unterminated tail of a line until it is terminated, a
//     later chunk arrives, or flush() is called (the attached writer flushes on
//     a short timer), so a match split over a chunk boundary is still found;
//   - wraps each match in SGR using the 16-colour palette (so it follows the
//     xterm theme / Light-Dark) and restores the device's own SGR state after;
//   - never recolours text the device already coloured (fg, bg or inverse set).

import type { HighlightRule } from '../api';

/** Palette index (0-15) based style; palette colours follow the terminal theme. */
export interface HighlightStyle {
  fg?: number;
  bold?: boolean;
  underline?: boolean;
}

export const DEFAULT_STYLES: Readonly<Record<string, HighlightStyle>> = {
  prompt: { fg: 2, bold: true },
  error: { fg: 9, bold: true },
  warning: { fg: 3 },
  interface: { fg: 6 },
  ip: { fg: 5 },
  mac: { fg: 4 },
  keyword: { bold: true },
  success: { fg: 2 },
};

const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';

/** Vendor-neutral fallback rules (used until /vendors/{id}/highlight is known). */
export const GENERIC_RULES: HighlightRule[] = [
  { class: 'prompt', pattern: '^[\\w.\\-]+(?:\\s?\\([^)\\r\\n]*\\))?\\s?[#>$](?=\\s|$)' },
  { class: 'error', pattern: '\\b(?:error|errors|failed|failure|fatal|panic|crash(?:ed)?|denied|invalid|unreachable|down)\\b|^%\\s.*', flags: 'i' },
  { class: 'warning', pattern: '\\b(?:warn(?:ing)?|deprecated|timeout|timed out|retrying)\\b', flags: 'i' },
  { class: 'ip', pattern: `(?<![\\w.])${OCTET}(?:\\.${OCTET}){3}(?:/\\d{1,2})?(?![\\w.]*\\d)` },
  { class: 'mac', pattern: '\\b(?:[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}|[0-9a-f]{4}\\.[0-9a-f]{4}\\.[0-9a-f]{4})\\b', flags: 'i' },
  {
    class: 'interface',
    pattern: '\\b(?:GigabitEthernet|TenGigabitEthernet|FastEthernet|Ethernet|Port-channel|Vlan|Loopback|Gi|Te|Fa|Eth|Po|Lo|ge-|xe-|et-|port)\\d+(?:[/.:]\\d+)*\\b',
    flags: 'i',
  },
  { class: 'keyword', pattern: '\\b(?:up|enabled|established|connected|active)\\b', flags: 'i' },
];

export interface CompiledRule {
  cls: string;
  re: RegExp;
  style: HighlightStyle;
}

export interface RuleError {
  index: number;
  rule: HighlightRule;
  message: string;
}

/** Compile rules; invalid or style-less rules are dropped and reported. */
export function compileRules(rules: readonly HighlightRule[], styles: Readonly<Record<string, HighlightStyle>> = DEFAULT_STYLES): { compiled: CompiledRule[]; errors: RuleError[] } {
  const compiled: CompiledRule[] = [];
  const errors: RuleError[] = [];
  rules.forEach((rule, index) => {
    const style = styles[rule.class];
    if (!style) {
      errors.push({ index, rule, message: `no style for class "${rule.class}"` });
      return;
    }
    const flags = [...new Set(((rule.flags ?? '') + 'g').replace(/[gy]/g, '') + 'g')].join('');
    try {
      const re = new RegExp(rule.pattern, flags);
      if (re.test('')) {
        errors.push({ index, rule, message: 'pattern matches the empty string' });
        return;
      }
      compiled.push({ cls: rule.class, re, style });
    } catch (e) {
      errors.push({ index, rule, message: (e as Error).message });
    }
  });
  return { compiled, errors };
}

// ---- SGR state -------------------------------------------------------------

export interface SgrState {
  /** Raw SGR params of the device's current foreground (e.g. "31", "38;5;12"), null = default. */
  fg: string | null;
  bg: boolean;
  bold: boolean;
  dim: boolean;
  underline: boolean;
  inverse: boolean;
}

export function plainSgr(): SgrState {
  return { fg: null, bg: false, bold: false, dim: false, underline: false, inverse: false };
}

/** Apply the params of one `CSI ... m` to the state. */
export function applySgr(st: SgrState, params: string): void {
  if (params === '') {
    Object.assign(st, plainSgr());
    return;
  }
  const p = params.split(';');
  for (let i = 0; i < p.length; i++) {
    const part = p[i]!;
    if (part.includes(':')) {
      const head = part.split(':')[0];
      if (head === '38') st.fg = part;
      else if (head === '48') st.bg = true;
      else if (head === '4') st.underline = part !== '4:0';
      continue;
    }
    const n = part === '' ? 0 : Number(part);
    if (n === 0) Object.assign(st, plainSgr());
    else if (n === 1) st.bold = true;
    else if (n === 2) st.dim = true;
    else if (n === 22) st.bold = st.dim = false;
    else if (n === 4 || n === 21) st.underline = true;
    else if (n === 24) st.underline = false;
    else if (n === 7) st.inverse = true;
    else if (n === 27) st.inverse = false;
    else if ((n >= 30 && n <= 37) || (n >= 90 && n <= 97)) st.fg = String(n);
    else if (n === 39) st.fg = null;
    else if ((n >= 40 && n <= 47) || (n >= 100 && n <= 107)) st.bg = true;
    else if (n === 49) st.bg = false;
    else if (n === 38 || n === 48) {
      const mode = p[i + 1];
      const take = mode === '5' ? 2 : mode === '2' ? 4 : 0;
      if (n === 38) st.fg = p.slice(i, i + 1 + take).join(';');
      else st.bg = true;
      i += take;
    }
  }
}

function fgCode(idx: number): string {
  return String(idx < 8 ? 30 + idx : 90 + (idx - 8));
}

// ---- tokenizer -------------------------------------------------------------

type Tok = { t: 'text'; s: string } | { t: 'sgr'; s: string; p: string } | { t: 'raw'; s: string };

const enum P {
  Ground,
  Esc,
  EscInter,
  Csi,
  Str,
  StrEsc,
}

/** Context sentinel: "not at the start of a line, but nothing usable before". */
const SENTINEL = '\u0000';
const MAX_CTX = 512;
const MAX_PENDING = 2048;
const MAX_ESC = 4096;
const MAX_SPANS = 2000;
const CTRL = /[\x00-\x08\x0a-\x1f\x7f-\x9f]/g;

export interface HighlighterOptions {
  styles?: Readonly<Record<string, HighlightStyle>>;
  enabled?: boolean;
  /** Delay before a held-back line tail is written (attach()). Default 12 ms. */
  flushMs?: number;
  setTimeout?: (fn: () => void, ms: number) => unknown;
  clearTimeout?: (h: unknown) => void;
}

export interface WriteTarget {
  write(data: string | Uint8Array, cb?: () => void): void;
}

export interface HighlightWriter {
  /** Drop-in for term.write(rxBytes, cb). */
  write(data: string | Uint8Array, cb?: () => void): void;
  /** Write any held-back tail now. */
  flush(): void;
  dispose(): void;
}

export interface Highlighter {
  readonly enabled: boolean;
  readonly errors: RuleError[];
  /** True when a line tail or partial escape sequence is held back. */
  readonly hasPending: boolean;
  setEnabled(on: boolean): void;
  setRules(rules: readonly HighlightRule[]): void;
  /** Transform one RX chunk; returns what may be written now. */
  process(data: string | Uint8Array): string;
  /** Emit the held-back line tail (and, with `all`, any incomplete escape bytes). */
  flush(all?: boolean): string;
  reset(): void;
  /** Wrap a terminal so RX writes go through this highlighter. */
  attach(term: WriteTarget): HighlightWriter;
}

class HighlighterImpl implements Highlighter {
  errors: RuleError[] = [];
  private rules: CompiledRule[] = [];
  private on: boolean;
  private readonly styles: Readonly<Record<string, HighlightStyle>>;
  private decoder = new TextDecoder('utf-8');
  private ps: P = P.Ground;
  private esc = '';
  private pend: Tok[] = [];
  private pendLen = 0;
  private ctx = '';
  private st = plainSgr();
  private out = '';

  constructor(
    rules: readonly HighlightRule[],
    private readonly opts: HighlighterOptions,
  ) {
    this.styles = opts.styles ?? DEFAULT_STYLES;
    this.on = opts.enabled ?? true;
    this.setRules(rules);
  }

  get enabled(): boolean {
    return this.on;
  }

  get hasPending(): boolean {
    return this.pend.length > 0 || this.ps !== P.Ground;
  }

  setEnabled(on: boolean): void {
    if (on && !this.on) {
      // Output passed through untracked while disabled: line position and
      // device attributes are unknown, so start from a neutral mid-line state.
      this.reset();
      this.ctx = SENTINEL;
    }
    this.on = on;
  }

  setRules(rules: readonly HighlightRule[]): void {
    const { compiled, errors } = compileRules(rules, this.styles);
    this.rules = compiled;
    this.errors = errors;
  }

  reset(): void {
    this.decoder = new TextDecoder('utf-8');
    this.ps = P.Ground;
    this.esc = '';
    this.pend = [];
    this.pendLen = 0;
    this.ctx = '';
    this.st = plainSgr();
    this.out = '';
  }

  process(data: string | Uint8Array): string {
    const s = typeof data === 'string' ? data : this.decoder.decode(data, { stream: true });
    if (!this.on) {
      // Disabled: still pass through anything we were holding, then the input verbatim.
      const held = this.flush(true);
      return held + s;
    }
    this.out = '';
    this.feed(s);
    if (this.pendLen > MAX_PENDING) this.emitPending();
    const o = this.out;
    this.out = '';
    return o;
  }

  flush(all = false): string {
    this.out = '';
    this.emitPending();
    if (all && this.ps !== P.Ground) {
      this.out += this.esc;
      this.esc = '';
      this.ps = P.Ground;
    }
    const o = this.out;
    this.out = '';
    return o;
  }

  attach(term: WriteTarget): HighlightWriter {
    const setT = this.opts.setTimeout ?? ((fn: () => void, ms: number) => setTimeout(fn, ms));
    const clrT = this.opts.clearTimeout ?? ((h: unknown) => clearTimeout(h as ReturnType<typeof setTimeout>));
    const delay = this.opts.flushMs ?? 12;
    let timer: unknown = null;
    let disposed = false;
    const flushNow = () => {
      if (timer !== null) clrT(timer);
      timer = null;
      const o = this.flush();
      if (o) term.write(o);
    };
    return {
      write: (data, cb) => {
        if (disposed) return;
        if (!this.on && !this.hasPending) {
          term.write(data, cb);
          return;
        }
        const o = this.process(data);
        term.write(o, cb);
        if (this.hasPending && this.pend.length && timer === null) timer = setT(flushNow, delay);
      },
      flush: flushNow,
      dispose: () => {
        if (timer !== null) clrT(timer);
        timer = null;
        disposed = true;
      },
    };
  }

  // ---- internals ----

  private feed(s: string): void {
    let i = 0;
    const n = s.length;
    while (i < n) {
      if (this.ps === P.Ground) {
        CTRL.lastIndex = i;
        const m = CTRL.exec(s);
        const end = m ? m.index : n;
        if (end > i) this.pushText(s.slice(i, end));
        if (!m) return;
        i = end + 1;
        this.control(s.charCodeAt(end), s[end]!);
        continue;
      }
      const c = s.charCodeAt(i);
      const ch = s[i]!;
      i++;
      this.esc += ch;
      if (this.esc.length > MAX_ESC) {
        this.pushRaw(this.esc);
        this.esc = '';
        this.ps = P.Ground;
        continue;
      }
      switch (this.ps) {
        case P.Esc:
          if (ch === '[') this.ps = P.Csi;
          else if (ch === ']' || ch === 'P' || ch === 'X' || ch === '^' || ch === '_') this.ps = P.Str;
          else if (c >= 0x20 && c <= 0x2f) this.ps = P.EscInter;
          else this.endEsc();
          break;
        case P.EscInter:
          if (c < 0x20 || c > 0x2f) this.endEsc();
          break;
        case P.Csi:
          if (c >= 0x40 && c <= 0x7e) this.endCsi(ch);
          else if (c === 0x1b) {
            // aborted sequence: emit what we had, restart
            this.pushRaw(this.esc.slice(0, -1));
            this.esc = '\x1b';
            this.ps = P.Esc;
          }
          break;
        case P.Str:
          if (c === 0x07 || c === 0x9c) this.endEsc();
          else if (c === 0x1b) this.ps = P.StrEsc;
          break;
        case P.StrEsc:
          if (ch === '\\') this.endEsc();
          else this.ps = c === 0x1b ? P.StrEsc : P.Str;
          break;
      }
    }
  }

  private control(code: number, ch: string): void {
    if (code === 0x1b) {
      this.esc = ch;
      this.ps = P.Esc;
      return;
    }
    if (code === 0x0a || code === 0x0d || code === 0x0b || code === 0x0c) {
      this.emitPending();
      this.out += ch;
      this.ctx = '';
      return;
    }
    if (code === 0x08 || code === 0x7f) {
      this.breakLine(ch);
      return;
    }
    // BEL, SO/SI, NUL, C1 ...: no cursor/attribute effect we care about
    this.pushRaw(ch);
  }

  private endCsi(final: string): void {
    const seq = this.esc;
    this.esc = '';
    this.ps = P.Ground;
    const body = seq.slice(2, -1);
    if (final === 'm' && !/^[<=>?]/.test(body) && !/[\x20-\x2f]/.test(body)) {
      this.pend.push({ t: 'sgr', s: seq, p: body });
      return;
    }
    // Cursor motion / erase / mode changes: the line context is no longer reliable.
    this.breakLine(seq);
  }

  private endEsc(): void {
    const seq = this.esc;
    this.esc = '';
    this.ps = P.Ground;
    // ESC c (RIS) resets attributes; ESC 7/8 save/restore cursor
    if (seq === '\x1bc') {
      this.emitPending();
      this.out += seq;
      this.st = plainSgr();
      this.ctx = '';
      return;
    }
    this.pushRaw(seq);
  }

  private breakLine(s: string): void {
    this.emitPending();
    this.out += s;
    this.ctx = SENTINEL;
  }

  private pushText(s: string): void {
    const last = this.pend[this.pend.length - 1];
    if (last && last.t === 'text') last.s += s;
    else this.pend.push({ t: 'text', s });
    this.pendLen += s.length;
  }

  private pushRaw(s: string): void {
    this.pend.push({ t: 'raw', s });
  }

  private emitPending(): void {
    const toks = this.pend;
    if (!toks.length) return;
    this.pend = [];
    this.pendLen = 0;
    let plain = '';
    for (const t of toks) if (t.t === 'text') plain += t.s;
    const spans = plain && this.rules.length ? this.match(plain) : [];
    let out = '';
    let pos = 0;
    let si = 0;
    for (const t of toks) {
      if (t.t !== 'text') {
        out += t.s;
        if (t.t === 'sgr') applySgr(this.st, t.p);
        continue;
      }
      const s = t.s;
      let local = 0;
      while (local < s.length) {
        const abs = pos + local;
        while (si < spans.length && spans[si]!.e <= abs) si++;
        const sp = spans[si];
        if (sp && sp.s <= abs) {
          const end = Math.min(sp.e - pos, s.length);
          out += this.styled(s.slice(local, end), sp.style);
          local = end;
        } else {
          const next = sp ? Math.min(sp.s - pos, s.length) : s.length;
          out += s.slice(local, next);
          local = next;
        }
      }
      pos += s.length;
    }
    this.out += out;
    const ctx = this.ctx + plain;
    this.ctx = ctx.length > MAX_CTX ? SENTINEL + ctx.slice(-MAX_CTX) : ctx;
  }

  private match(plain: string): { s: number; e: number; r: number; style: HighlightStyle }[] {
    const hay = this.ctx + plain;
    const off = this.ctx.length;
    const spans: { s: number; e: number; r: number; style: HighlightStyle }[] = [];
    for (let r = 0; r < this.rules.length; r++) {
      const { re, style } = this.rules[r]!;
      re.lastIndex = off;
      let m: RegExpExecArray | null;
      while ((m = re.exec(hay)) !== null) {
        const len = m[0].length;
        if (len === 0) {
          re.lastIndex++;
          continue;
        }
        spans.push({ s: m.index - off, e: m.index - off + len, r, style });
        if (spans.length >= MAX_SPANS) break;
      }
    }
    if (spans.length < 2) return spans;
    spans.sort((a, b) => a.s - b.s || a.r - b.r || b.e - a.e);
    const keep: typeof spans = [];
    let end = -1;
    for (const sp of spans) {
      if (sp.s >= end) {
        keep.push(sp);
        end = sp.e;
      }
    }
    return keep;
  }

  private styled(text: string, style: HighlightStyle): string {
    const st = this.st;
    if (st.fg !== null || st.bg || st.inverse) return text; // the device coloured this itself
    const open: string[] = [];
    const close: string[] = [];
    if (style.fg !== undefined) {
      open.push(fgCode(style.fg));
      close.push('39');
    }
    if (style.bold && !st.bold) {
      open.push('1');
      close.push(st.dim ? '22;2' : '22');
    }
    if (style.underline && !st.underline) {
      open.push('4');
      close.push('24');
    }
    if (!open.length) return text;
    return `\x1b[${open.join(';')}m${text}\x1b[${close.join(';')}m`;
  }
}

/** Create a streaming RX highlighter for the given vendor rules. */
export function createHighlighter(rules: readonly HighlightRule[] = GENERIC_RULES, opts: HighlighterOptions = {}): Highlighter {
  return new HighlighterImpl(rules, opts);
}

/** Strip everything but printable text (test/debug helper). */
export function stripAnsi(s: string): string {
  return s.replace(/\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]|\x1b[ -/][0-~]/g, '');
}
