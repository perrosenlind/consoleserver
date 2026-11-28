import { describe, expect, it, vi } from 'vitest';
import type { HighlightRule } from '../api';
import { compileRules, createHighlighter, DEFAULT_STYLES, GENERIC_RULES, stripAnsi, type HighlightStyle } from './highlighter';

// ---- load vendor-profiles/*.yaml highlight rules (one-line flow mappings) ----

const FILES = import.meta.glob('../../../../../vendor-profiles/**/highlight.yaml', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;
const COMMON_FILE = Object.values(import.meta.glob('../../../../../vendor-profiles/common.yaml', { query: '?raw', import: 'default', eager: true }) as Record<string, string>)[0]!;

function parseRules(file: string, text: string): HighlightRule[] {
  const rules: HighlightRule[] = [];
  let lines = 0;
  for (const line of text.split('\n')) {
    if (!/^\s*- \{class:/.test(line)) continue;
    lines++;
    const m = /^\s*- \{class: (\w+), pattern: '((?:[^']|'')*)'(?:, flags: (\w+))?(?:, group: (\d+))?\}\s*$/.exec(line);
    if (!m) throw new Error(`${file}: cannot parse rule line: ${line}`);
    const rule: HighlightRule = { class: m[1]!, pattern: m[2]!.replace(/''/g, "'") };
    if (m[3]) rule.flags = m[3];
    if (m[4]) rule.group = Number(m[4]);
    rules.push(rule);
  }
  expect(rules.length, file).toBe(lines);
  return rules;
}

const COMMON = parseRules('common.yaml', COMMON_FILE);
const BY_VENDOR = new Map<string, HighlightRule[]>(
  Object.entries(FILES).map(([path, text]) => {
    const v = /vendor-profiles\/([^/]+)\/highlight\.yaml$/.exec(path)![1]!;
    return [v, parseRules(path, text)];
  }),
);
const VENDORS = [...BY_VENDOR.keys()].sort();
/** Vendor rule set as the server serves it: vendor rules, then common. */
function vendorRules(v: string): HighlightRule[] {
  return [...BY_VENDOR.get(v)!, ...COMMON];
}

// ---- helpers: label each span with its class instead of a colour ----

const CLASSES = [...new Set([...Object.keys(DEFAULT_STYLES), ...COMMON.map((r) => r.class)])].sort();
const LABEL_STYLES: Record<string, HighlightStyle> = Object.fromEntries(CLASSES.map((c, i) => [c, { fg: i % 16, bold: i >= 16 }]));
const LABELS = new Map(CLASSES.map((c, i) => [`${i % 16 < 8 ? 30 + (i % 16) : 90 + (i % 16) - 8}${i >= 16 ? ';1' : ''}`, c]));

/** Highlight text; return "class:text" spans for the coloured parts (printable text only). */
function spans(rules: readonly HighlightRule[], text: string, chunks?: string[]): string[] {
  const h = createHighlighter(rules, { styles: LABEL_STYLES });
  let out = '';
  for (const c of chunks ?? [text]) out += h.process(c);
  out += h.flush(true);
  expect(stripAnsi(out)).toBe(stripAnsi(text));
  const res: string[] = [];
  const re = /\x1b\[([\d;]+)m([^\x1b]*)\x1b\[(?:39|39;22)m/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(out))) res.push(`${LABELS.get(m[1]!) ?? `?${m[1]}`}:${m[2]}`);
  return res;
}
const line = (rules: readonly HighlightRule[], s: string) => spans(rules, s + '\r\n');

describe('rule sets', () => {
  it('GENERIC_RULES is exactly the highlight section of common.yaml', () => {
    expect(GENERIC_RULES).toEqual(COMMON);
  });

  it('every shipped rule compiles in JavaScript, has a style, matches no empty string', () => {
    for (const v of VENDORS) {
      const { errors } = compileRules(vendorRules(v));
      expect(errors, v).toEqual([]);
    }
    expect(compileRules(GENERIC_RULES).errors).toEqual([]);
  });

  it('no rule uses lookaround, backreferences or inline flags (RE2 portability)', () => {
    for (const v of VENDORS) {
      for (const r of vendorRules(v)) expect(r.pattern, `${v}: ${r.pattern}`).not.toMatch(/\(\?[=!<]|\\[1-9]|\(\?[a-z]+[:)]|\(\?P</);
    }
  });

  it('rules stay fast on adversarial input (no catastrophic backtracking)', () => {
    const inputs = [
      'a'.repeat(3000),
      '1,'.repeat(1500),
      '1-'.repeat(1500),
      '1,2-'.repeat(700),
      '9'.repeat(3000),
      'ab '.repeat(1000),
      'config ' + 'a '.repeat(1500) + '!',
      'set ' + 'k-'.repeat(1500) + '!',
      'FGT ' + '(x) '.repeat(700),
      'user@host ' + '> '.repeat(1000),
      ':'.repeat(3000),
      'a:'.repeat(1500),
      '1.'.repeat(1500),
      'ff:'.repeat(1000),
      '"'.repeat(3000),
      '192.0.2.'.repeat(400),
      '{ '.repeat(1500),
      '; '.repeat(1500),
    ];
    for (const v of ['fortinet', 'cisco', 'juniper', 'arista', 'aruba', 'huawei', 'mikrotik', 'paloalto', 'dell', 'extreme']) {
      const { compiled } = compileRules(vendorRules(v));
      for (const rule of compiled) {
        for (const input of inputs) {
          const t0 = performance.now();
          rule.re.lastIndex = 0;
          for (let n = 0; n < 5 && rule.re.exec(input); n++);
          const ms = performance.now() - t0;
          expect(ms, `${v} ${rule.re.source.slice(0, 60)} on ${input.slice(0, 12)}…`).toBeLessThan(100);
        }
      }
    }
  });
});

describe('FortiOS config blocks', () => {
  const R = vendorRules('fortinet');
  const sample = [
    'S124EF0000000001 # config switch interface',
    'S124EF0000000001 (interface) # edit "port19"',
    'S124EF0000000001 (port19) # set allowed-vlans 4093',
    'S124EF0000000001 (port19) # set native-vlan 4094',
    'S124EF0000000001 (port19) # set allowed-vlans 1,200-201,4088-4094',
    'S124EF0000000001 (port19) # set stp-state disabled',
    'S124EF0000000001 (port19) # next',
    'S124EF0000000001 (interface) # end',
    'S124EF0000000001 # ',
  ];

  it('colours verbs, config path, quoted names, keys, numbers, ranges and values', () => {
    expect(line(R, sample[0]!)).toEqual(['prompt:S124EF0000000001 #', 'keyword:config', 'section:switch interface']);
    expect(line(R, sample[1]!)).toEqual(['prompt:S124EF0000000001 (interface) #', 'keyword:edit', 'string:"port19"']);
    expect(line(R, sample[2]!)).toEqual(['prompt:S124EF0000000001 (port19) #', 'keyword:set', 'key:allowed-vlans', 'number:4093']);
    expect(line(R, sample[3]!)).toEqual(['prompt:S124EF0000000001 (port19) #', 'keyword:set', 'key:native-vlan', 'number:4094']);
    expect(line(R, sample[4]!)).toEqual(['prompt:S124EF0000000001 (port19) #', 'keyword:set', 'key:allowed-vlans', 'range:1,200-201,4088-4094']);
    expect(line(R, sample[5]!)).toEqual(['prompt:S124EF0000000001 (port19) #', 'keyword:set', 'key:stp-state', 'disabled:disabled']);
    expect(line(R, sample[6]!)).toEqual(['prompt:S124EF0000000001 (port19) #', 'keyword:next']);
    expect(line(R, sample[7]!)).toEqual(['prompt:S124EF0000000001 (interface) #', 'keyword:end']);
  });

  it('works for the generic fallback too (unknown vendor)', () => {
    expect(line(GENERIC_RULES, sample[0]!)).toEqual(['prompt:S124EF0000000001 #', 'keyword:config', 'section:switch interface']);
    expect(line(GENERIC_RULES, sample[1]!)).toEqual(['prompt:S124EF0000000001 (interface) #', 'keyword:edit', 'string:"port19"']);
    expect(line(GENERIC_RULES, sample[4]!)).toEqual(['prompt:S124EF0000000001 (port19) #', 'keyword:set', 'key:allowed-vlans', 'range:1,200-201,4088-4094']);
    expect(line(GENERIC_RULES, sample[5]!)).toEqual(['prompt:S124EF0000000001 (port19) #', 'keyword:set', 'key:stp-state', 'disabled:disabled']);
    // device output without the typed prompt (show full-configuration)
    expect(line(GENERIC_RULES, '    set allowed-vlans 1,200-201,4088-4094')).toEqual(['keyword:set', 'key:allowed-vlans', 'range:1,200-201,4088-4094']);
    expect(line(GENERIC_RULES, 'config switch interface')).toEqual(['keyword:config', 'section:switch interface']);
    expect(line(GENERIC_RULES, '    edit "port19"')).toEqual(['keyword:edit', 'string:"port19"']);
    expect(line(GENERIC_RULES, '    set native-vlan 4094')).toEqual(['keyword:set', 'key:native-vlan', 'number:4094']);
    expect(line(GENERIC_RULES, '    next')).toEqual(['keyword:next']);
    expect(line(GENERIC_RULES, 'end')).toEqual(['keyword:end']);
  });

  it('flags login and command errors', () => {
    expect(line(R, 'S124EF0000000001 login: admin')).toEqual(['prompt:S124EF0000000001 login: ']);
    expect(line(R, 'Login incorrect')).toEqual(['error:Login incorrect']);
    expect(line(GENERIC_RULES, 'Login incorrect')).toEqual(['error:Login incorrect']);
    expect(line(R, 'Command fail. Return code -651')).toEqual(['error:Command fail. Return code -651']);
    expect(line(GENERIC_RULES, 'Command fail. Return code 1')).toEqual(['error:Command fail. Return code 1']);
    expect(line(R, 'Unknown action 0')).toEqual(['error:Unknown action 0']);
    expect(line(R, 'command parse error before \'xyz\'')[0]).toBe("error:command parse error before 'xyz'");
  });

  it('colours get/diagnose output: key labels, values, addresses', () => {
    expect(line(R, 'DC-FW01 # get system status')).toEqual(['prompt:DC-FW01 #', 'keyword:get', 'section:system status']);
    expect(line(R, 'Serial-Number: FGT60F0000000001')).toEqual(['key:Serial-Number']);
    expect(line(R, 'Hostname: DC-FW01')).toEqual(['key:Hostname']);
    expect(line(R, 'IP: 192.0.2.10/24 mac 00:11:22:aa:bb:cc')).toEqual(['key:IP', 'cidr:192.0.2.10/24', 'mac:00:11:22:aa:bb:cc']);
    expect(line(R, 'port19  up  1000 full')).toContain('interface:port19');
  });

  it('typed-echo split into chunks gives the same result as one chunk', () => {
    const l = sample[4]! + '\r\n';
    const whole = spans(R, l);
    for (let i = 1; i < l.length; i++) expect(spans(R, l, [l.slice(0, i), l.slice(i)]), `split ${i}`).toEqual(whole);
    for (let i = 1; i < l.length; i += 5) expect(spans(GENERIC_RULES, l, [l.slice(0, i), l.slice(i)]), `generic split ${i}`).toEqual(spans(GENERIC_RULES, l));
  });

  it('keeps coloured text when the line was already flushed in pieces (echo), key and value still match', () => {
    // prompt flushed first (timer), the typed command arrives later: group rules see the context
    const h = createHighlighter(R, { styles: LABEL_STYLES });
    let out = h.process('S124EF0000000001 (port19) # ');
    out += h.flush();
    out += h.process('set stp-state disabled\r\n');
    const plain = stripAnsi(out);
    expect(plain).toBe('S124EF0000000001 (port19) # set stp-state disabled\r\n');
    const got = [...out.matchAll(/\x1b\[([\d;]+)m([^\x1b]*)\x1b\[(?:39|39;22)m/g)].map((m) => `${LABELS.get(m[1]!)}:${m[2]}`);
    expect(got).toEqual(['prompt:S124EF0000000001 (port19) #', 'keyword:set', 'key:stp-state', 'disabled:disabled']);
  });
});

describe('Cisco / Arista / Aruba', () => {
  const R = vendorRules('cisco');
  it('colours IOS config and errors', () => {
    expect(line(R, 'Router(config)#interface GigabitEthernet0/1')).toEqual(['prompt:Router(config)#', 'keyword:interface', 'interface:GigabitEthernet0/1']);
    expect(line(R, ' description "uplink to DC-SW01"')).toEqual(['keyword:description', 'string:"uplink to DC-SW01"']);
    expect(line(R, ' ip address 192.0.2.1 255.255.255.0')).toEqual(['keyword:ip', 'ip:192.0.2.1', 'ip:255.255.255.0']);
    expect(line(R, ' switchport trunk allowed vlan 1,200-201,4088-4094')).toEqual(['keyword:switchport', 'range:1,200-201,4088-4094']);
    expect(line(R, ' no shutdown')).toEqual(['keyword:no shutdown']);
    expect(line(R, 'router ospf 1')).toEqual(['keyword:router', 'section:ospf 1']);
    expect(line(R, '! last changed')).toEqual(['comment:! last changed']);
    expect(line(R, '% Invalid input detected at \'^\' marker.')).toEqual(["error:% Invalid input detected at '^' marker."]);
    expect(line(R, 'GigabitEthernet0/1 is up, line protocol is down')).toEqual(['interface:GigabitEthernet0/1', 'enabled:up', 'disabled:down']);
    expect(line(R, 'Gi0/2 is administratively down')).toEqual(['interface:Gi0/2', 'disabled:administratively down']);
    expect(line(R, '%LINK-3-UPDOWN: Interface Gi0/1, changed state to down')[0]).toBe('warning:%LINK-3-UPDOWN');
  });
  it('generic fallback handles Cisco-style syntax', () => {
    expect(line(GENERIC_RULES, 'Switch(config-if)# shutdown')).toEqual(['prompt:Switch(config-if)#', 'keyword:shutdown']);
    expect(line(GENERIC_RULES, '! comment')).toEqual(['comment:! comment']);
    expect(line(GENERIC_RULES, 'interface Gi0/1')).toEqual(['keyword:interface', 'interface:Gi0/1']);
    expect(line(GENERIC_RULES, '% Invalid input detected at the ^ marker.')[0]).toBe('error:% Invalid input detected at the ^ marker.');
  });
  it('Arista and Aruba rule sets cover their syntax', () => {
    const A = vendorRules('arista');
    expect(line(A, 'switch(config-if-Et1)#switchport mode trunk')).toEqual(['prompt:switch(config-if-Et1)#', 'keyword:switchport']);
    expect(line(A, 'Ethernet1 is up')).toEqual(['interface:Ethernet1', 'enabled:up']);
    const U = vendorRules('aruba');
    expect(line(U, 'switch(config)# vlan 200')).toEqual(['prompt:switch(config)#', 'keyword:vlan', 'number:200']);
    expect(line(U, 'Invalid input: foo')).toEqual(['error:Invalid input: foo']);
  });
});

describe('Junos', () => {
  const R = vendorRules('juniper');
  it('colours set-style commands and hierarchical config', () => {
    expect(line(R, 'user@DC-SW01# set interfaces ge-0/0/1 unit 0 family inet address 192.0.2.1/24')).toEqual([
      'prompt:user@DC-SW01# ',
      'keyword:set',
      'section:interfaces',
      'interface:ge-0/0/1',
      'number:0',
      'cidr:192.0.2.1/24',
    ]);
    expect(line(R, 'user@DC-SW01> show vlans')).toEqual(['prompt:user@DC-SW01> ', 'keyword:show', 'section:vlans']);
    expect(line(R, '    ge-0/0/1 {')).toEqual(['interface:ge-0/0/1']);
    expect(line(R, '    unit 0 {')).toEqual(['section:unit', 'number:0']);
    expect(line(R, '        description "uplink";')).toEqual(['key:description', 'string:"uplink"']);
    expect(line(R, '## Last changed: 2026-01-01')).toEqual(['comment:## Last changed: 2026-01-01']);
    expect(line(R, 'error: configuration check-out failed')).toEqual(['error:error: configuration check-out failed']);
  });
  it('generic fallback handles Junos set-style', () => {
    expect(line(GENERIC_RULES, 'user@host# set vlans v200 vlan-id 200')).toEqual(['prompt:user@host#', 'keyword:set', 'key:vlans', 'number:200']);
    expect(line(GENERIC_RULES, 'user@host> show interfaces terse')[0]).toBe('prompt:user@host>');
  });
});

describe('values and addresses (generic)', () => {
  const G = GENERIC_RULES;
  it('numbers, ranges, addresses', () => {
    expect(line(G, 'MTU 1500 bytes, BW 1000 Kbit')).toEqual(['number:1500', 'number:1000']);
    expect(line(G, 'vlans 10-20 and 1,2,3')).toEqual(['range:10-20', 'range:1,2,3']);
    expect(line(G, 'gw 192.0.2.1, peer 198.51.100.7/31.')).toEqual(['ip:192.0.2.1', 'cidr:198.51.100.7/31']);
    expect(line(G, 'addr 2001:db8::1/64 and fe80::1')).toEqual(['ipv6:2001:db8::1/64', 'ipv6:fe80::1']);
    expect(line(G, 'mac 00:11:22:aa:bb:cc 0011.22aa.bbcc')).toEqual(['mac:00:11:22:aa:bb:cc', 'mac:0011.22aa.bbcc']);
  });
  it('does not colour versions, times, dates or hex-ish words as addresses/numbers', () => {
    expect(line(G, 'v7.2.10.1234 build 2024-01-02 12:30:01')).toEqual([]);
    expect(line(G, 'build 7.2.10 and 1.2.3.4.5')).toEqual([]);
  });
  it('enabled / disabled / error / warning', () => {
    expect(line(G, 'set status enable')).toEqual(['keyword:set', 'key:status', 'enabled:enable']);
    expect(line(G, 'set status disable')).toEqual(['keyword:set', 'key:status', 'disabled:disable']);
    expect(line(G, 'link is down')).toEqual(['disabled:down']);
    expect(line(G, 'Warning: low memory')).toEqual(['warning:Warning']);
    expect(line(G, 'ERROR: failed to open')).toEqual(['error:ERROR', 'error:failed']);
    expect(line(G, 'Permission denied')).toEqual(['error:Permission denied']);
  });
  it('comment lines', () => {
    expect(line(G, '#config-version=FGT60F-7.2.10-FW-build1706-240101:opmode=0')).toEqual(['comment:#config-version=FGT60F-7.2.10-FW-build1706-240101:opmode=0']);
  });
});

describe('ANSI preservation and device colours', () => {
  const R = vendorRules('fortinet');
  it('printable text is unchanged; device colours and escape sequences survive', () => {
    const input = '\x1b[1mS124EF0000000001 # \x1b[0mset allowed-vlans 1,200\x1b[31m 4093\x1b[0m\r\n\x1b]0;DC-FW01\x07\x1b[2K';
    const out = createHighlighter(R).process(input);
    expect(stripAnsi(out)).toBe(stripAnsi(input));
    for (const seq of ['\x1b[31m 4093\x1b[0m', '\x1b]0;DC-FW01\x07', '\x1b[2K']) expect(out).toContain(seq);
  });
  it('never recolours text the device coloured', () => {
    const out = createHighlighter(R, { styles: LABEL_STYLES }).process('\x1b[32mset allowed-vlans 4093\x1b[0m\r\n');
    expect(out).toBe('\x1b[32mset allowed-vlans 4093\x1b[0m\r\n');
  });
  it('group rules do not colour across an SGR boundary the device set mid-line', () => {
    const got = spans(R, 'set allowed-vlans \x1b[33m4093\x1b[0m 5\r\n');
    expect(got).toEqual(['keyword:set', 'key:allowed-vlans', 'number:5']);
  });
});

describe('attach(): timer-flushed line tails (echo, slow consoles)', () => {
  const R = vendorRules('fortinet');
  const decode = (out: string) => [...out.matchAll(/\x1b\[([\d;]+)m([^\x1b]*)\x1b\[(?:39|39;22)m/g)].map((m) => `${LABELS.get(m[1]!)}:${m[2]}`);

  /** Feed `chunks` through attach() with `gapMs` between writes; returns everything written. */
  async function feed(rules: readonly HighlightRule[], chunks: string[], gapMs: number): Promise<string> {
    vi.useFakeTimers();
    try {
      const writes: string[] = [];
      const w = createHighlighter(rules, { styles: LABEL_STYLES }).attach({ write: (d) => void writes.push(String(d)) });
      for (const c of chunks) {
        w.write(c);
        await vi.advanceTimersByTimeAsync(gapMs);
      }
      await vi.advanceTimersByTimeAsync(200);
      w.dispose();
      return writes.join('');
    } finally {
      vi.useRealTimers();
    }
  }

  it('typed echo, one character per flush, leaves no stray half-coloured tokens', async () => {
    const typed = 'set native-vlan 4094\r\n';
    const out = await feed(R, ['S124EF0000000001 (port19) # ', ...typed], 30);
    expect(stripAnsi(out)).toBe('S124EF0000000001 (port19) # ' + typed);
    // the prompt shows immediately; nothing inside the typed text may be coloured part-way
    expect(decode(out)).toEqual(['prompt:S124EF0000000001 (port19) #']);
  });

  it('a slow stream split into small frames yields spans that are whole tokens, never fragments', async () => {
    const block = 'config switch interface\r\n    edit "port19"\r\n        set allowed-vlans 1,200-201,4088-4094\r\n        set stp-state disabled\r\n    next\r\nend\r\n';
    const frames = block.match(/[\s\S]{1,9}/g)!;
    // frames 5 ms apart: closer than the debounce, so tails are merged and lines are matched whole
    const out = await feed(R, frames, 5);
    expect(stripAnsi(out)).toBe(block);
    expect(decode(out)).toEqual(spans(R, block));
  });

  it('frames slower than the debounce may lose colour but never produce fragments', async () => {
    const block = 'set allowed-vlans 1,200-201,4088-4094\r\n';
    const out = await feed(R, block.match(/[\s\S]{1,7}/g)!, 40);
    expect(stripAnsi(out)).toBe(block);
    for (const s of decode(out)) expect(['keyword:set', 'key:allowed-vlans', 'range:1,200-201,4088-4094', 'number:1', 'number:200']).toContain(s);
  });
});

describe('compileRules: group handling', () => {
  it('rejects a group above the capture count and a non-integer group', () => {
    const { compiled, errors } = compileRules([
      { class: 'key', pattern: 'set (\\w+)', group: 2 },
      { class: 'key', pattern: 'set (\\w+)', group: 1.5 },
      { class: 'key', pattern: 'set (\\w+)', group: 1 },
    ]);
    expect(errors.map((e) => e.index)).toEqual([0, 1]);
    expect(compiled).toHaveLength(1);
    expect(compiled[0]!.group).toBe(1);
  });

  it('an optional group that does not participate yields no span and no hang', () => {
    const h = createHighlighter([{ class: 'key', pattern: '(a)?b', group: 1 }], { styles: LABEL_STYLES });
    expect(h.process('b b b\r\n') + h.flush(true)).toBe('b b b\r\n');
  });

  it('adjacent group matches share their separator (1 2 3)', () => {
    expect(line(GENERIC_RULES, 'x 1 2 3')).toEqual(['number:1', 'number:2', 'number:3']);
  });
});

describe('performance with full vendor rule sets', () => {
  it('FortiOS config, Cisco and Junos streams stay >=50x 115200 baud (512-byte frames)', () => {
    const forti = (i: number) => `    edit "port${i % 48}"\r\n        set allowed-vlans 1,200-201,4088-4094\r\n        set native-vlan ${4000 + (i % 90)}\r\n        set stp-state disabled\r\n        set ip 192.0.2.${i % 255} 255.255.255.0\r\n    next\r\n`;
    const cisco = (i: number) => `interface GigabitEthernet0/${i % 48}\r\n description "uplink ${i}"\r\n switchport trunk allowed vlan 1,200-201,4088-4094\r\n ip address 198.51.100.${i % 255} 255.255.255.0\r\n no shutdown\r\n!\r\n`;
    const junos = (i: number) => `    ge-0/0/${i % 48} {\r\n        unit 0 {\r\n            family inet {\r\n                address 192.0.2.${i % 255}/24;\r\n            }\r\n        }\r\n    }\r\n`;
    for (const [v, gen] of [['fortinet', forti], ['cisco', cisco], ['juniper', junos]] as const) {
      let data = '';
      for (let i = 0; data.length < 600_000; i++) data += gen(i);
      const bytes = new TextEncoder().encode(data);
      const h = createHighlighter(vendorRules(v));
      const t0 = performance.now();
      let outLen = 0;
      for (let i = 0; i < bytes.length; i += 512) outLen += h.process(bytes.subarray(i, i + 512)).length;
      outLen += h.flush(true).length;
      const bps = bytes.length / ((performance.now() - t0) / 1000);
      console.info(`[bench] ${v}: ${(bps / 1e6).toFixed(2)} MB/s (${Math.round(bps / 11520)}x 115200 baud)`);
      expect(outLen).toBeGreaterThan(bytes.length);
      expect(bps).toBeGreaterThan(11520 * 50);
    }
  });
});

describe('every vendor yields classes on a representative line', () => {
  it('prompt, error and address classes exist for each vendor', () => {
    for (const v of VENDORS) {
      const classes = new Set(vendorRules(v).map((r) => r.class));
      for (const c of ['prompt', 'error', 'keyword', 'interface', 'ip', 'string', 'number', 'comment']) expect(classes.has(c), `${v} ${c}`).toBe(true);
    }
  });
});
