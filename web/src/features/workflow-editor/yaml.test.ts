import { describe, expect, it } from 'vitest';
import { flowDepth, needsQuote, parse, resolvePlain, stringify, YamlError } from './yaml';

describe('yaml stringify', () => {
  it('quotes ambiguous strings', () => {
    for (const s of ['', ' a', 'true', 'no', 'null', '~', '12', '1m', '-1', '.5', 'a: b', 'a #b', 'x:', '#c', '- x', '*a', '&a', '!t', '{a}', '[a]', '"q', "'q", 'a\tb', '@x', '%x', '`x', '?x', '|x', '>x', 'a\u2028b'])
      expect(needsQuote(s), s).toBe(true);
    for (const s of ['abc', 'send_expect', '${inputs.device}', 'show system status', '/var/lib', 'a:b', 'x-y', '(y/n)']) expect(needsQuote(s), s).toBe(false);
  });

  it('emits block structures', () => {
    const y = stringify({ id: 'wf', steps: [{ id: 'a', type: 'wait', params: { duration: '1s' } }, { id: 'b', depends_on: ['a'] }], empty: {}, list: [], n: null, f: 1.5, t: true });
    expect(y).toBe(
      [
        'id: wf',
        'steps:',
        '  - id: a',
        '    type: wait',
        '    params:',
        '      duration: "1s"',
        '  - id: b',
        '    depends_on:',
        '      - a',
        'empty: {}',
        'list: []',
        '"n": null',
        'f: 1.5',
        't: true',
        '',
      ].join('\n'),
    );
  });

  it('emits literal blocks for multi-line strings', () => {
    expect(stringify({ a: 'x\ny\n' })).toBe('a: |\n  x\n  y\n');
    expect(stringify({ a: 'x\ny' })).toBe('a: |-\n  x\n  y\n');
    expect(stringify({ a: 'x\n\ny\n\n' })).toBe('a: |+\n  x\n\n  y\n\n');
    expect(stringify({ a: ' x\ny' })).toBe('a: " x\\ny"\n');
    expect(stringify(['a\nb'])).toBe('- |-\n  a\n  b\n');
  });

  it('emits nested sequences and special numbers', () => {
    expect(stringify([[1, 2], [], { a: 1 }])).toBe('- - 1\n  - 2\n- []\n- a: 1\n');
    expect(stringify([NaN, Infinity, -Infinity, undefined])).toBe('- .nan\n- .inf\n- -.inf\n- null\n');
    expect(stringify('x')).toBe('x\n');
    expect(stringify({ a: undefined, b: 1 })).toBe('b: 1\n');
  });
});

describe('yaml parse', () => {
  it('resolves plain scalars', () => {
    expect(resolvePlain('~')).toBeNull();
    expect(resolvePlain('True')).toBe(true);
    expect(resolvePlain('FALSE')).toBe(false);
    expect(resolvePlain('-12')).toBe(-12);
    expect(resolvePlain('0x1f')).toBe(31);
    expect(resolvePlain('0o17')).toBe(15);
    expect(resolvePlain('1e3')).toBe(1000);
    expect(resolvePlain('-.inf')).toBe(-Infinity);
    expect(resolvePlain('.NaN')).toBeNaN();
    expect(resolvePlain('yes')).toBe('yes');
    expect(resolvePlain('1m')).toBe('1m');
  });

  it('parses the doc example style (flow maps, comments, quotes)', () => {
    const src = `---
# workflow
id: fortigate-recover   # trailing comment
name: "Recover #1"
inputs:
- name: device
  type: device
  required: true
- { name: boot_timeout, type: timeout, default: 6m }
steps:
  - id: console
    type: send_expect
    params: { device: "\${inputs.device}", text: 'it''s', expect: '\\(y/n\\)' }
    depends_on: [a, "b"]
  - id: multi
    type: wait
    params: {
      duration: 1s,
      extra: [1, 2,
        3]
    }
empty:
`;
    expect(parse(src)).toEqual({
      id: 'fortigate-recover',
      name: 'Recover #1',
      inputs: [
        { name: 'device', type: 'device', required: true },
        { name: 'boot_timeout', type: 'timeout', default: '6m' },
      ],
      steps: [
        { id: 'console', type: 'send_expect', params: { device: '${inputs.device}', text: "it's", expect: '\\(y/n\\)' }, depends_on: ['a', 'b'] },
        { id: 'multi', type: 'wait', params: { duration: '1s', extra: [1, 2, 3] } },
      ],
      empty: null,
    });
  });

  it('parses block scalars', () => {
    expect(parse('a: |\n  x\n   y\n\nb: 1\n')).toEqual({ a: 'x\n y\n', b: 1 });
    expect(parse('a: |-\n  x\n  y\n')).toEqual({ a: 'x\ny' });
    expect(parse('a: |+\n  x\n\n\nb: 2')).toEqual({ a: 'x\n\n\n', b: 2 });
    expect(parse('a: >\n  one\n  two\n\n  three\n')).toEqual({ a: 'one two\nthree\n' });
    expect(parse('a: |2\n   x\n')).toEqual({ a: ' x\n' });
    expect(parse('a: |\nb: 1')).toEqual({ a: '', b: 1 });
    expect(parse('- |\n  x\n- y')).toEqual(['x\n', 'y']);
    expect(() => parse('a: |x\n  y')).toThrow(YamlError);
  });

  it('parses multi-line plain and quoted scalars', () => {
    expect(parse('a: one\n  two\n\n  three\nb: 1')).toEqual({ a: 'one two\nthree', b: 1 });
    expect(parse('a: "one\n  two"\n')).toEqual({ a: 'one two' });
    expect(parse('a: "\\x41\\u00e9\\U0001F600\\t\\n\\\\\\"\\/\\ \\0\\a\\b\\e\\f\\v\\N\\_\\L\\P\\r"')).toEqual({ a: 'Aé😀\t\n\\"/ \0\x07\b\x1b\f\v\u0085\u00a0\u2028\u2029\r' });
  });

  it('handles nested sequences and seq at same indent as key', () => {
    expect(parse('a:\n- 1\n- - 2\n  - 3\n-\n  b: c\n-\n')).toEqual({ a: [1, [2, 3], { b: 'c' }, null] });
    expect(parse('"quoted key": 1\n\'k\': 2')).toEqual({ 'quoted key': 1, k: 2 });
    expect(parse('')).toBeNull();
    expect(parse('# only comment\n')).toBeNull();
    expect(parse('hello')).toBe('hello');
    expect(parse('a: 1\n...\nignored: 2')).toEqual({ a: 1 });
    expect(parse('--- {a: 1}')).toEqual({ a: 1 });
    expect(parse('a: {}\nb: []\nc: {x: , y}\nd: [a, ]')).toEqual({ a: {}, b: [], c: { x: null, y: null }, d: ['a'] });
  });

  it('rejects unsupported or malformed input', () => {
    const bad = ['a: &x 1', 'a: *x', 'a: !!str 1', '? a', 'a: 1\na: 2', '\ta: 1', '%YAML 1.2\na: 1', 'a: "x', 'a: [1, 2', 'a: {b: 1} c', 'a: [b: 1]', 'a: "\\q"', 'a: "\\x4"', 'a: 1\n  b: 2', 'a: 1\n- b', '- a\nb: 1', 'a: "x" y', 'a: {b c d e'];
    for (const b of bad) expect(() => parse(b), b).toThrow(YamlError);
  });

  it('flowDepth ignores quotes and comments', () => {
    expect(flowDepth('[a, "]", \'[\'')).toBe(1);
    expect(flowDepth('{a: [1]} # {')).toBe(0);
    expect(flowDepth('"\\"["')).toBe(0);
  });
});

describe('yaml round-trip', () => {
  it('round-trips a full workflow definition', () => {
    const def = {
      id: 'recover',
      name: 'Recover and verify',
      description: 'line one\nline two\n',
      inputs: [
        { name: 'device', type: 'device', required: true },
        { name: 'count', type: 'integer', default: 4, min: 1, max: 10, enum: [1, 4] },
        { name: 'pattern', type: 'text', pattern: '^[a-z]+: \\d+$' },
      ],
      vars: { a: '1', b: 2, c: false, d: null, e: ['x'], f: { g: 'h' } },
      steps: [
        { id: 'send', type: 'send_expect', params: { device: '${inputs.device}', text: 'execute reboot', expect: '\\(y/n\\)', timeout: 30 }, retry: { max: 3, backoff: '10s', factor: 2 } },
        { id: 'cond', type: 'condition', depends_on: ['send'], params: { expression: "steps.send.outputs.match != ''", then: ['ok'], else: [] } },
        { id: 'ok', type: 'notify', depends_on: ['cond'], params: { message: 'done: ${steps.send.outputs.output}' }, on_failure: 'goto', goto: 'fail' },
      ],
      ui: { positions: { send: { x: 0, y: 0 }, cond: { x: 240, y: -12.5 } } },
    };
    expect(parse(stringify(def))).toEqual(def);
  });

  it('fuzz: random JSON values survive stringify -> parse', () => {
    let seed = 42;
    const rnd = () => {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      return seed / 0x7fffffff;
    };
    const alphabet = ['a', 'Z', '0', '9', ' ', ':', '#', '-', '\n', '"', "'", '\\', '{', '}', '[', ']', ',', '$', '{', '|', '>', '\t', 'é', '*', '&', '!', '%', '@', '?', '~', '.'];
    const str = () => {
      const n = Math.floor(rnd() * 8);
      let s = '';
      for (let i = 0; i < n; i++) s += alphabet[Math.floor(rnd() * alphabet.length)];
      const r = rnd();
      if (r < 0.05) return 'true';
      if (r < 0.1) return '123';
      if (r < 0.15) return 'null';
      return s;
    };
    const val = (d: number): unknown => {
      const r = rnd();
      if (d > 3 || r < 0.35) return str();
      if (r < 0.45) return Math.floor(rnd() * 2000) - 1000;
      if (r < 0.5) return Math.round(rnd() * 1000) / 8;
      if (r < 0.55) return rnd() < 0.5;
      if (r < 0.6) return null;
      if (r < 0.8) return Array.from({ length: Math.floor(rnd() * 4) }, () => val(d + 1));
      const o: Record<string, unknown> = {};
      for (let i = 0; i < Math.floor(rnd() * 4); i++) o[str() || 'k'] = val(d + 1);
      return o;
    };
    for (let i = 0; i < 1500; i++) {
      const v = { root: val(0), list: [val(1), val(1)] };
      const y = stringify(v);
      let back: unknown;
      try {
        back = parse(y);
      } catch (e) {
        throw new Error(`iteration ${i}: ${(e as Error).message}\n${y}`);
      }
      expect(back, y).toEqual(v);
    }
  });
});
