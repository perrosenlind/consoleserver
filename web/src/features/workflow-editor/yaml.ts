// Small YAML subset reader/writer for the source view (no dependency).
//
// Writer: block mappings/sequences, conservative quoting (anything that could
// resolve to a non-string, or contains YAML indicators, is double-quoted),
// literal block scalars for multi-line strings. Output is accepted by
// gopkg.in/yaml.v3 (the server's docdecode).
//
// Reader: block mappings and sequences (incl. compact "- key: v"), flow
// collections ({a: 1, b: [x, y]}, may span lines), plain/single/double-quoted
// scalars, literal/folded block scalars with chomping indicators, comments
// and a leading "---". Anchors, aliases, tags and complex keys are rejected.

export class YamlError extends Error {
  constructor(
    message: string,
    readonly line: number,
  ) {
    super(`line ${line}: ${message}`);
    this.name = 'YamlError';
  }
}

// ---------------------------------------------------------------- writer

const RESERVED = /^(?:~|null|Null|NULL|true|True|TRUE|false|False|FALSE|y|Y|yes|Yes|YES|n|N|no|No|NO|on|On|ON|off|Off|OFF)$/;
const NUMBERISH = /^[-+.]?(?:[0-9]|\.(?:inf|Inf|INF|nan|NaN|NAN)$)/;
const PLAIN_OK = /^[A-Za-z0-9_$/(][^\t\n\r"'`#]*$/;

export function needsQuote(s: string): boolean {
  if (s === '' || s !== s.trim()) return true;
  if (RESERVED.test(s) || NUMBERISH.test(s)) return true;
  if (!PLAIN_OK.test(s)) return true;
  if (s.includes(': ') || s.endsWith(':') || s.includes(' #')) return true;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f\u0085\u2028\u2029\ufeff]/.test(s)) return true;
  return false;
}

export function quote(s: string): string {
  // JSON escapes are a subset of YAML double-quoted escapes.
  return JSON.stringify(s).replace(/[\u0085\u2028\u2029\ufeff]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
}

function scalar(v: unknown): string {
  if (v === null || v === undefined) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') {
    if (Number.isNaN(v)) return '.nan';
    if (!Number.isFinite(v)) return v > 0 ? '.inf' : '-.inf';
    return String(v);
  }
  const s = String(v);
  return needsQuote(s) ? quote(s) : s;
}

function blockLiteral(s: string, indent: string): string | null {
  if (!s.includes('\n') || s.includes('\r')) return null;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u0008\u000b-\u001f\u007f\u0085\u2028\u2029\ufeff]/.test(s)) return null;
  const body = s.replace(/\n+$/, '');
  const trailing = s.length - body.length;
  if (body.trim() === '') return null;
  const lines = body.split('\n');
  const first = lines.find((l) => l !== '')!;
  // a leading space would need an indentation indicator; whitespace-only lines are ambiguous
  if (first.startsWith(' ') || first.startsWith('\t') || lines.some((l) => l !== '' && l.trim() === '')) return null;
  const chomp = trailing === 0 ? '-' : trailing === 1 ? '' : '+';
  let out = '|' + chomp + '\n' + lines.map((l) => (l === '' ? '' : indent + l)).join('\n');
  if (trailing > 1) out += '\n'.repeat(trailing - 1);
  return out;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function emit(v: unknown, indent: number): string[] {
  const pad = ' '.repeat(indent);
  if (Array.isArray(v)) {
    if (v.length === 0) return [pad + '[]'];
    const out: string[] = [];
    for (const item of v) {
      if ((Array.isArray(item) && item.length) || (isPlainObject(item) && Object.keys(item).length)) {
        const child = emit(item, indent + 2);
        out.push(pad + '- ' + child[0]!.slice(indent + 2), ...child.slice(1));
      } else {
        out.push(pad + '- ' + inline(item, indent + 2));
      }
    }
    return out;
  }
  if (isPlainObject(v)) {
    const keys = Object.keys(v).filter((k) => v[k] !== undefined);
    if (keys.length === 0) return [pad + '{}'];
    const out: string[] = [];
    for (const k of keys) {
      const val = v[k];
      const key = scalar(k);
      if ((Array.isArray(val) && val.length) || (isPlainObject(val) && Object.keys(val).some((x) => val[x] !== undefined))) {
        out.push(pad + key + ':');
        // sequences inside mappings are indented for readability
        out.push(...emit(val, indent + 2));
      } else {
        out.push(pad + key + ': ' + inline(val, indent + 2));
      }
    }
    return out;
  }
  return [pad + inline(v, indent + 2)];
}

function inline(v: unknown, childIndent: number): string {
  if (Array.isArray(v)) return '[]';
  if (isPlainObject(v)) return '{}';
  if (typeof v === 'string') {
    const b = blockLiteral(v, ' '.repeat(childIndent));
    if (b !== null) return b;
  }
  return scalar(v);
}

/** Serializes a JSON-compatible value as block YAML (ends with a newline). */
export function stringify(v: unknown): string {
  const lines = emit(v, 0);
  return lines.join('\n') + '\n';
}

// ---------------------------------------------------------------- reader

interface Line {
  no: number;
  indent: number;
  text: string; // content without indentation (comments not stripped)
  raw: string;
  /** For lines synthesized from "- rest": indent of the dash. */
  parent?: number;
}

function stripComment(s: string): string {
  let q: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (q) {
      if (q === '"' && c === '\\') i++;
      else if (c === q) {
        if (q === "'" && s[i + 1] === "'") i++;
        else q = null;
      }
    } else if (c === '"' || c === "'") {
      // quotes only start a scalar at a token boundary
      const prev = i === 0 ? ' ' : s[i - 1]!;
      if (/[\s[{,:-]/.test(prev)) q = c;
    } else if (c === '#' && (i === 0 || /\s/.test(s[i - 1]!))) {
      return s.slice(0, i).trimEnd();
    }
  }
  return s.trimEnd();
}

const NULLS = new Set(['', '~', 'null', 'Null', 'NULL']);

export function resolvePlain(s: string): unknown {
  if (NULLS.has(s)) return null;
  if (/^(?:true|True|TRUE)$/.test(s)) return true;
  if (/^(?:false|False|FALSE)$/.test(s)) return false;
  if (/^[-+]?[0-9]+$/.test(s)) return Number(s);
  if (/^0x[0-9a-fA-F]+$/.test(s)) return parseInt(s.slice(2), 16);
  if (/^0o[0-7]+$/.test(s)) return parseInt(s.slice(2), 8);
  if (/^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?$/.test(s)) return Number(s);
  if (/^[-+]?\.(?:inf|Inf|INF)$/.test(s)) return s.startsWith('-') ? -Infinity : Infinity;
  if (/^\.(?:nan|NaN|NAN)$/.test(s)) return NaN;
  return s;
}

function unescapeDouble(body: string, line: number): string {
  let out = '';
  for (let i = 0; i < body.length; i++) {
    const c = body[i]!;
    if (c !== '\\') {
      out += c;
      continue;
    }
    const e = body[++i];
    const hex = (n: number) => {
      const h = body.slice(i + 1, i + 1 + n);
      if (!/^[0-9a-fA-F]+$/.test(h) || h.length !== n) throw new YamlError('bad escape', line);
      i += n;
      return String.fromCodePoint(parseInt(h, 16));
    };
    switch (e) {
      case 'n': out += '\n'; break;
      case 't': case '\t': out += '\t'; break;
      case 'r': out += '\r'; break;
      case '0': out += '\0'; break;
      case 'a': out += '\x07'; break;
      case 'b': out += '\b'; break;
      case 'e': out += '\x1b'; break;
      case 'f': out += '\f'; break;
      case 'v': out += '\v'; break;
      case ' ': out += ' '; break;
      case '/': out += '/'; break;
      case '"': out += '"'; break;
      case '\\': out += '\\'; break;
      case 'N': out += '\u0085'; break;
      case '_': out += ' '; break;
      case 'L': out += '\u2028'; break;
      case 'P': out += '\u2029'; break;
      case 'x': out += hex(2); break;
      case 'u': out += hex(4); break;
      case 'U': out += hex(8); break;
      default:
        throw new YamlError(`bad escape \\${e ?? ''}`, line);
    }
  }
  return out;
}

/** Reads a quoted scalar starting at s[0]; returns value and the rest. */
function readQuoted(s: string, line: number): [string, string] {
  const q = s[0]!;
  for (let i = 1; i < s.length; i++) {
    const c = s[i]!;
    if (q === '"' && c === '\\') {
      i++;
      continue;
    }
    if (c === q) {
      if (q === "'" && s[i + 1] === "'") {
        i++;
        continue;
      }
      const body = s.slice(1, i);
      const v = q === '"' ? unescapeDouble(body, line) : body.replace(/''/g, "'");
      return [v, s.slice(i + 1)];
    }
  }
  throw new YamlError('unterminated quoted string', line);
}

function checkUnsupported(s: string, line: number) {
  if (/^[&*!]/.test(s)) throw new YamlError('anchors, aliases and tags are not supported', line);
  if (s.startsWith('? ')) throw new YamlError('complex keys are not supported', line);
}

/** Parses a flow collection or scalar from s; returns [value, rest]. */
function parseFlow(s: string, line: number): [unknown, string] {
  s = s.trimStart();
  const c = s[0];
  if (c === '[') {
    const arr: unknown[] = [];
    s = s.slice(1).trimStart();
    if (s[0] === ']') return [arr, s.slice(1)];
    for (;;) {
      const [v, rest] = parseFlow(s, line);
      s = rest.trimStart();
      if (s.startsWith(':') && (s[1] === ' ' || s[1] === undefined)) throw new YamlError('mappings inside flow sequences are not supported', line);
      arr.push(v);
      if (s[0] === ',') {
        s = s.slice(1).trimStart();
        if (s[0] === ']') return [arr, s.slice(1)];
        continue;
      }
      if (s[0] === ']') return [arr, s.slice(1)];
      throw new YamlError('expected , or ] in flow sequence', line);
    }
  }
  if (c === '{') {
    const obj: Record<string, unknown> = {};
    s = s.slice(1).trimStart();
    if (s[0] === '}') return [obj, s.slice(1)];
    for (;;) {
      const [k, rest] = parseFlow(s, line);
      s = rest.trimStart();
      let v: unknown = null;
      if (s[0] === ':') {
        ;[v, s] = parseFlow(s.slice(1), line);
        s = s.trimStart();
      }
      if (typeof k === 'object' && k !== null) throw new YamlError('complex keys are not supported', line);
      obj[String(k)] = v;
      if (s[0] === ',') {
        s = s.slice(1).trimStart();
        if (s[0] === '}') return [obj, s.slice(1)];
        continue;
      }
      if (s[0] === '}') return [obj, s.slice(1)];
      throw new YamlError('expected , or } in flow mapping', line);
    }
  }
  if (c === '"' || c === "'") return readQuoted(s, line);
  checkUnsupported(s, line);
  // plain scalar in flow context: ends at , ] } or ": "
  let i = 0;
  while (i < s.length) {
    const ch = s[i]!;
    if (ch === ',' || ch === ']' || ch === '}') break;
    if (ch === ':' && (s[i + 1] === ' ' || s[i + 1] === undefined || s[i + 1] === ',' || s[i + 1] === '}' || s[i + 1] === ']')) break;
    i++;
  }
  return [resolvePlain(s.slice(0, i).trim()), s.slice(i)];
}

/** Finds "key: " in a block line; returns [key, rest] or null. */
function splitKey(text: string, line: number): [string, string] | null {
  if (text.startsWith('"') || text.startsWith("'")) {
    const [k, rest] = readQuoted(text, line);
    const r = rest.trimStart();
    if (r === ':' || r.startsWith(': ')) return [k, r.slice(1).trim()];
    return null;
  }
  if (/^[[{]/.test(text)) return null;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === ':' && (i === text.length - 1 || text[i + 1] === ' ' || text[i + 1] === '\t')) {
      return [text.slice(0, i).trimEnd(), text.slice(i + 1).trim()];
    }
    if (text[i] === ' ' && text[i + 1] === '#') return null;
  }
  return null;
}

function isSeqItem(text: string): boolean {
  return text === '-' || text.startsWith('- ') || text.startsWith('-\t');
}

/** Open bracket depth of s, ignoring quoted text. */
export function flowDepth(s: string): number {
  let d = 0;
  let q: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (q) {
      if (q === '"' && c === '\\') i++;
      else if (c === q) q = null;
    } else if (c === '"' || c === "'") q = c;
    else if (c === '#' && (i === 0 || /\s/.test(s[i - 1]!))) break;
    else if (c === '[' || c === '{') d++;
    else if (c === ']' || c === '}') d--;
  }
  return d;
}

class Reader {
  private i = 0;
  constructor(private readonly lines: Line[]) {}

  private peek(): Line | undefined {
    while (this.i < this.lines.length) {
      const l = this.lines[this.i]!;
      const t = l.text.trim();
      if (t === '' || t.startsWith('#')) {
        this.i++;
        continue;
      }
      return l;
    }
    return undefined;
  }

  done(): boolean {
    return this.peek() === undefined;
  }

  current(): Line | undefined {
    return this.peek();
  }

  parseBlock(minIndent: number): unknown {
    const l = this.peek();
    if (!l || l.indent < minIndent) return null;
    const text = stripComment(l.text);
    checkUnsupported(text, l.no);
    if (isSeqItem(text)) return this.parseSeq(l.indent);
    if (splitKey(text, l.no)) return this.parseMap(l.indent);
    this.i++;
    return this.valueOf(text, l, l.parent ?? l.indent - 1);
  }

  /** Parses an inline value that starts on line l (after "key:" or "- "). */
  private valueOf(rest: string, l: Line, parentIndent: number): unknown {
    if (rest.startsWith('|') || rest.startsWith('>')) return this.blockScalar(rest, l, parentIndent);
    if (rest.startsWith('[') || rest.startsWith('{')) {
      let src = rest;
      // a flow collection may continue on following lines
      while (flowDepth(src) > 0 && this.i < this.lines.length && src.length < 1 << 20) {
        src += ' ' + stripComment(this.lines[this.i]!.text.trim());
        this.i++;
      }
      const [v, tail] = parseFlow(src, l.no);
      if (stripComment(tail).trim() !== '') throw new YamlError('unexpected text after flow collection', l.no);
      return v;
    }
    if (rest.startsWith('"') || rest.startsWith("'")) {
      let src = rest;
      for (;;) {
        try {
          const [v, tail] = readQuoted(src, l.no);
          if (stripComment(tail).trim() !== '') throw new YamlError('unexpected text after quoted scalar', l.no);
          return v;
        } catch (e) {
          const next = this.lines[this.i];
          if (!(e instanceof YamlError) || !e.message.includes('unterminated') || !next) throw e;
          this.i++;
          const t = next.text.trim();
          src += t === '' ? '\n' : (src.endsWith('\n') ? '' : ' ') + t;
        }
      }
    }
    checkUnsupported(rest, l.no);
    // plain scalar, possibly continued on more-indented lines
    let s = rest;
    for (;;) {
      const n = this.lines[this.i];
      if (!n) break;
      const t = n.text.trim();
      if (t === '') {
        // blank line inside a multi-line plain scalar folds to \n
        const after = this.lines.slice(this.i).find((x) => x.text.trim() !== '');
        if (!after || after.indent <= parentIndent || after.text.trim().startsWith('#')) break;
        this.i++;
        s += '\n';
        continue;
      }
      if (n.indent <= parentIndent || t.startsWith('#')) break;
      const st = stripComment(t);
      if (splitKey(st, n.no) || isSeqItem(st)) break;
      this.i++;
      s += (s.endsWith('\n') ? '' : ' ') + st;
    }
    return resolvePlain(s.trim());
  }

  private blockScalar(header: string, l: Line, parentIndent: number): string {
    const m = /^([|>])([-+]?)([1-9]?)([-+]?)\s*(?:#.*)?$/.exec(header);
    if (!m) throw new YamlError('bad block scalar header', l.no);
    const folded = m[1] === '>';
    const chomp = m[2] || m[4] || '';
    let ind = m[3] ? Math.max(parentIndent, 0) + Number(m[3]) : -1;
    const body: string[] = [];
    while (this.i < this.lines.length) {
      const n = this.lines[this.i]!;
      const isBlank = n.raw.trim() === '';
      if (!isBlank) {
        if (ind < 0) {
          if (n.indent <= parentIndent) break;
          ind = n.indent;
        }
        if (n.indent < ind) break;
      }
      body.push(isBlank ? '' : n.raw.slice(ind));
      this.i++;
    }
    // trailing blank lines belong to chomping
    let end = body.length;
    while (end > 0 && body[end - 1] === '') end--;
    const content = body.slice(0, end);
    const trailingBlank = body.length - end;
    let text: string;
    if (folded) {
      text = '';
      for (let k = 0; k < content.length; k++) {
        const cur = content[k]!;
        if (k === 0) text = cur;
        else {
          const prev = content[k - 1]!;
          const moreIndented = cur.startsWith(' ') || prev.startsWith(' ');
          if (cur === '') text += '\n';
          else if (prev === '' || moreIndented) text += (prev === '' ? '' : '\n') + cur;
          else text += ' ' + cur;
        }
      }
    } else text = content.join('\n');
    if (content.length === 0) return chomp === '+' ? '\n'.repeat(trailingBlank) : '';
    if (chomp === '-') return text;
    if (chomp === '+') return text + '\n' + '\n'.repeat(trailingBlank);
    return text + '\n';
  }

  private parseMap(indent: number): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (;;) {
      const l = this.peek();
      if (!l || l.indent !== indent) {
        if (l && l.indent > indent) throw new YamlError('bad indentation', l.no);
        break;
      }
      const text = stripComment(l.text);
      if (isSeqItem(text)) throw new YamlError('sequence item where a mapping key was expected', l.no);
      const kv = splitKey(text, l.no);
      if (!kv) throw new YamlError(`expected "key: value", got ${JSON.stringify(text.slice(0, 40))}`, l.no);
      const [key, rest] = kv;
      if (!/^["']/.test(text)) checkUnsupported(key, l.no);
      if (Object.prototype.hasOwnProperty.call(out, key)) throw new YamlError(`duplicate key ${JSON.stringify(key)}`, l.no);
      this.i++;
      let v: unknown;
      if (rest === '') {
        const n = this.peek();
        if (n && n.indent > indent) v = this.parseBlock(indent + 1);
        else if (n && n.indent === indent && isSeqItem(stripComment(n.text))) v = this.parseSeq(indent);
        else v = null;
      } else {
        v = this.valueOf(rest, l, indent);
      }
      out[key] = v;
    }
    return out;
  }

  private parseSeq(indent: number): unknown[] {
    const out: unknown[] = [];
    for (;;) {
      const l = this.peek();
      if (!l || l.indent !== indent) {
        if (l && l.indent > indent) throw new YamlError('bad indentation', l.no);
        break;
      }
      const text = stripComment(l.text);
      if (!isSeqItem(text)) break;
      const rest = l.text.slice(1);
      const restTrim = rest.trimStart();
      if (stripComment(restTrim) === '') {
        this.i++;
        const n = this.peek();
        out.push(n && n.indent > indent ? this.parseBlock(indent + 1) : null);
        continue;
      }
      // re-read the remainder as a line indented past the dash
      const offset = 1 + (rest.length - restTrim.length);
      this.lines[this.i] = { no: l.no, indent: indent + offset, text: restTrim, raw: ' '.repeat(indent + offset) + restTrim, parent: indent };
      out.push(this.parseBlock(indent + 1));
    }
    return out;
  }
}

function toLines(src: string): Line[] {
  const raw = src.replace(/\r\n?/g, '\n').replace(/^\ufeff/, '').split('\n');
  const out: Line[] = [];
  let started = false;
  for (let i = 0; i < raw.length; i++) {
    const r = raw[i]!;
    if (!started && (r.trim() === '---' || r.startsWith('--- '))) {
      started = true;
      const rest = r.slice(3).trim();
      if (rest && !rest.startsWith('#')) out.push({ no: i + 1, indent: 0, text: rest, raw: rest });
      continue;
    }
    if (r === '...' || (started && r.trim() === '---' && out.length)) break;
    if (/^\s*\t/.test(r) && r.trim() !== '') {
      const lead = /^[ \t]*/.exec(r)![0];
      if (lead.includes('\t')) throw new YamlError('tabs are not allowed for indentation', i + 1);
    }
    if (!started && out.length === 0 && r.startsWith('%')) throw new YamlError('directives are not supported', i + 1);
    const indent = r.length - r.trimStart().length;
    out.push({ no: i + 1, indent, text: r.slice(indent), raw: r });
  }
  return out;
}

/** Parses a YAML document (the supported subset) into JSON-compatible values. */
export function parse(src: string): unknown {
  const r = new Reader(toLines(src));
  if (r.done()) return null;
  const v = r.parseBlock(0);
  if (!r.done()) {
    const l = r.current()!;
    throw new YamlError(`unexpected content ${JSON.stringify(l.text.slice(0, 40))}`, l.no);
  }
  return v;
}
