// Dev-only fake endpoints for terminal-plus (vendor highlight rules, CLI
// library/autocomplete, session vendor, log search, replay). Pure request ->
// response function so mock/plugin.ts can mount it with one line:
//
//   const tp = terminalPlusMock();
//   ... in the /api/v1 middleware, before the 404:
//   const r = tp.handle(method, path, query, body); if (r) return send(res, r.status, r.body);
//
// Fixtures use RFC 5737 addresses and fake serials only.

export interface MockReply {
  status: number;
  body?: unknown;
}

type Json = Record<string, unknown>;

const VENDORS = [
  { id: 'fortinet', name: 'Fortinet', platforms: ['fortigate', 'fortiswitch'] },
  { id: 'cisco', name: 'Cisco', platforms: ['ios', 'nxos'] },
  { id: 'juniper', name: 'Juniper', platforms: ['junos'] },
];

const HIGHLIGHT: Record<string, { class: string; pattern: string; flags?: string }[]> = {
  fortinet: [
    { class: 'prompt', pattern: '^[\\w.-]+(?: \\([\\w-]+\\))? [#$] ?$' },
    { class: 'error', pattern: '\\b(?:Command fail|error|failed|Unknown action)\\b.*', flags: 'i' },
    { class: 'warning', pattern: '\\b(?:warning|attention)\\b', flags: 'i' },
    { class: 'interface', pattern: '\\b(?:port\\d+|wan\\d?|lan|internal\\d*|mgmt\\d?|ha\\d?|x\\d+)\\b' },
    { class: 'ip', pattern: '\\b(?:\\d{1,3}\\.){3}\\d{1,3}(?:/\\d{1,2})?\\b' },
    { class: 'mac', pattern: '\\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\\b', flags: 'i' },
    { class: 'keyword', pattern: '\\b(?:config|edit|set|unset|next|end|show|get|diagnose|execute)\\b' },
  ],
  cisco: [
    { class: 'prompt', pattern: '^[\\w.-]+(?:\\([\\w-]+\\))?[#>]' },
    { class: 'error', pattern: '^%.*|\\b(?:down|err-disabled)\\b', flags: 'i' },
    { class: 'interface', pattern: '\\b(?:Gi|Te|Fa|Eth|Po|Vlan|Lo)[\\w/.]*\\d\\b' },
    { class: 'ip', pattern: '\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b' },
    { class: 'mac', pattern: '\\b[0-9a-f]{4}\\.[0-9a-f]{4}\\.[0-9a-f]{4}\\b', flags: 'i' },
  ],
};

const COMMANDS = [
  { id: 'fgt-sniffer', template: "diagnose sniffer packet {interface=any} '{filter}' {verbosity=4} {count=100}", description: 'Packet capture on an interface', tags: ['packet capture', 'sniffer', 'debug'], mode: 'exec', risk: 'low', platforms: ['fortigate'], vendor: 'fortinet' },
  { id: 'fgt-bgp-sum', template: 'get router info bgp summary', description: 'BGP neighbors and state', tags: ['bgp', 'neighbors', 'routing'], mode: 'exec', risk: 'none', platforms: ['fortigate'], vendor: 'fortinet' },
  { id: 'fgt-bgp-nei', template: 'get router info bgp neighbors {neighbor}', description: 'Details for one BGP neighbor', tags: ['bgp', 'neighbors'], mode: 'exec', risk: 'none', platforms: ['fortigate'], vendor: 'fortinet' },
  { id: 'fgt-if-err', template: 'diagnose hardware deviceinfo nic {interface}', description: 'Interface counters and errors', tags: ['interface errors', 'nic'], mode: 'exec', risk: 'none', platforms: ['fortigate'], vendor: 'fortinet' },
  { id: 'fgt-reboot', template: 'execute reboot', description: 'Reboot the unit', tags: ['reboot'], mode: 'exec', risk: 'high', platforms: ['fortigate'], vendor: 'fortinet' },
  { id: 'fgt-factory', template: 'execute factoryreset', description: 'Erase configuration and reboot', tags: ['reset'], mode: 'exec', risk: 'critical', platforms: ['fortigate'], vendor: 'fortinet' },
  { id: 'ios-bgp', template: 'show ip bgp summary', description: 'BGP neighbors and state', tags: ['bgp', 'neighbors'], mode: 'exec', risk: 'none', platforms: ['ios'], vendor: 'cisco' },
  { id: 'ios-cap', template: 'monitor capture {name} interface {interface} both', description: 'Embedded packet capture', tags: ['packet capture'], mode: 'exec', risk: 'medium', platforms: ['ios'], vendor: 'cisco' },
  { id: 'ios-if', template: 'show interfaces {interface} counters errors', description: 'Interface errors', tags: ['interface errors'], mode: 'exec', risk: 'none', platforms: ['ios'], vendor: 'cisco' },
];

/** Tiny command tree for /cli/complete. */
const TREE: Record<string, Record<string, string[]>> = {
  fortinet: {
    '': ['config', 'diagnose', 'execute', 'get', 'show'],
    get: ['system', 'router', 'hardware'],
    'get system': ['status', 'performance', 'interface'],
    'get router': ['info'],
    'get router info': ['bgp', 'routing-table', 'ospf'],
    diagnose: ['sniffer', 'debug', 'hardware', 'sys'],
    'diagnose sniffer': ['packet'],
    'diagnose sniffer packet': ['<interface>'],
    execute: ['ping', 'reboot', 'traceroute', 'factoryreset'],
    show: ['system', 'firewall', 'router'],
  },
  cisco: {
    '': ['configure', 'show', 'ping', 'traceroute'],
    show: ['interfaces', 'ip', 'running-config', 'version'],
    'show ip': ['bgp', 'interface', 'route'],
  },
};

export function complete(vendor: string, line: string): { text: string; start: number; param?: boolean; complete?: boolean; description?: string }[] {
  const tree = TREE[vendor] ?? TREE.fortinet!;
  const m = /^(.*?)(\S*)$/.exec(line)!;
  const ctx = m[1]!.trim().replace(/\s+/g, ' ');
  const frag = m[2]!;
  const words = tree[ctx] ?? [];
  return words
    .filter((w) => w.startsWith('<') || w.startsWith(frag))
    .map((w) => (w.startsWith('<') ? { text: w, start: line.length - frag.length, param: true, description: 'parameter' } : { text: w, start: line.length - frag.length, complete: true }));
}

export function search(q: string, vendor?: string, platform?: string, limit = 20) {
  const terms = q.toLowerCase().split(/\s+/).filter(Boolean);
  return COMMANDS.filter((c) => (!vendor || c.vendor === vendor) && (!platform || c.platforms.includes(platform)))
    .map((c) => {
      const hay = [c.template, c.description, ...c.tags].join(' ').toLowerCase();
      const hits = terms.filter((t) => hay.includes(t)).length;
      return { command: { id: c.id, template: c.template, description: c.description, tags: c.tags, mode: c.mode, risk: c.risk, platforms: c.platforms }, score: terms.length ? hits / terms.length : 0 };
    })
    .filter((h) => h.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, limit);
}

const LOG_LINES = [
  'FGT-LAB-A # get system status',
  'Version: FortiGate-100F v7.2.8,build1639',
  'Serial-Number: FT000001',
  'port1 link up, 192.0.2.10/24',
  'port2 link down',
  'kernel: watchdog: BUG: soft lockup - CPU#1 stuck',
  'arp: 198.51.100.7 is at 00:09:0f:aa:bb:01',
  'error: BGP neighbor 203.0.113.2 Down - hold timer expired',
];

const PRESET_RE: Record<string, RegExp> = {
  ip: /\b(?:\d{1,3}\.){3}\d{1,3}\b/,
  mac: /\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b/i,
  interface: /\bport\d+\b/,
  error: /\b(?:error|fail|bug|lockup|crash|panic)\b/i,
  serial: /Serial-Number:\s*\S+/,
};

export function logSearch(b: Json, now = Date.now()) {
  const q = typeof b.query === 'string' ? b.query : '';
  let re: RegExp | null = null;
  try {
    if (q) re = new RegExp(b.regex ? q : q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), b.case_insensitive ? 'i' : '');
  } catch {
    return { status: 400, body: { error: { code: 'invalid_argument', message: 'invalid regex' } } };
  }
  const preset = typeof b.preset === 'string' ? PRESET_RE[b.preset] : undefined;
  const sids = Array.isArray(b.session_ids) && b.session_ids.length ? (b.session_ids as string[]) : ['s-mock-1'];
  const results = [];
  for (const sid of sids) {
    for (let i = 0; i < LOG_LINES.length; i++) {
      const line = LOG_LINES[i]!;
      if (re && !re.test(line)) continue;
      if (preset && !preset.test(line)) continue;
      results.push({
        ts: new Date(now - (LOG_LINES.length - i) * 61_000).toISOString(),
        session_id: sid,
        adapter_id: 'a1',
        line,
        before: LOG_LINES.slice(Math.max(0, i - 2), i),
        after: LOG_LINES.slice(i + 1, i + 3),
      });
    }
  }
  return { status: 200, body: { results, cursor: null } };
}

const REPLAY_START = Date.parse('2026-01-02T03:04:05Z');

function replayScript(): { t_ms: number; dir: 'rx' | 'tx'; text: string }[] {
  const out: { t_ms: number; dir: 'rx' | 'tx'; text: string }[] = [];
  let t = 0;
  const rx = (s: string, dt = 40) => out.push({ t_ms: (t += dt), dir: 'rx', text: s });
  rx('\r\nFortiGate-100F login: ', 0);
  for (const c of 'admin') out.push({ t_ms: (t += 180), dir: 'tx', text: c }), rx(c, 5);
  rx('\r\nPassword: ', 300);
  rx('\r\nWelcome!\r\n\r\nFGT-LAB-A # ', 900);
  t += 4000;
  for (const c of 'get system status') rx(c, 120);
  rx('\r\n', 200);
  for (const l of LOG_LINES.slice(1, 4)) rx(l + '\r\n', 15);
  rx('FGT-LAB-A # ', 30);
  t += 45_000; // idle gap
  rx('\r\n\x1b[33m' + LOG_LINES[5] + '\x1b[0m\r\nFGT-LAB-A # ');
  rx('\r\n' + LOG_LINES[7] + '\r\nFGT-LAB-A # ', 8000);
  return out;
}

export function terminalPlusMock() {
  const script = replayScript();
  const dur = script.at(-1)!.t_ms;
  return {
    handle(method: string, path: string, query: URLSearchParams, body: Json = {}): MockReply | null {
      if (method === 'GET' && path === '/vendors') return { status: 200, body: VENDORS };
      let m = /^\/vendors\/([^/]+)\/highlight$/.exec(path);
      if (method === 'GET' && m) {
        const v = decodeURIComponent(m[1]!);
        return HIGHLIGHT[v] ? { status: 200, body: { vendor: v, rules: HIGHLIGHT[v] } } : { status: 404, body: { error: { code: 'not_found', message: 'unknown vendor' } } };
      }
      if (method === 'GET' && path === '/cli/search') {
        return { status: 200, body: { items: search(query.get('q') ?? '', query.get('vendor') || undefined, query.get('platform') || undefined, Number(query.get('limit')) || 20) } };
      }
      if (method === 'POST' && path === '/cli/complete') return { status: 200, body: { items: complete(String(body.vendor || 'fortinet'), String(body.line ?? '')) } };
      m = /^\/sessions\/([^/]+)\/vendor$/.exec(path);
      if (method === 'GET' && m) return { status: 200, body: { vendor: 'fortinet', platform: 'fortigate', confidence: 0.97, source: 'fingerprint' } };
      if (method === 'POST' && path === '/logs/search') return logSearch(body);
      m = /^\/sessions\/([^/]+)\/replay\/meta$/.exec(path);
      if (method === 'GET' && m) {
        return {
          status: 200,
          body: {
            start: new Date(REPLAY_START).toISOString(),
            end: new Date(REPLAY_START + dur).toISOString(),
            duration_ms: dur,
            size: script.reduce((n, f) => n + f.text.length, 0),
            bookmarks: [
              { id: 'bm-login', ts: new Date(REPLAY_START + 2000).toISOString(), comment: 'logged in' },
              { id: 'bm-lockup', t_ms: dur - 8000, comment: 'soft lockup observed here' },
            ],
          },
        };
      }
      m = /^\/sessions\/([^/]+)\/replay\/frames$/.exec(path);
      if (method === 'GET' && m) {
        const from = Number(query.get('from_ms')) || 0;
        const maxBytes = Math.max(64, Number(query.get('max_bytes')) || 65536);
        const frames = [];
        let size = 0;
        let i = script.findIndex((f) => f.t_ms >= from);
        if (i < 0) i = script.length;
        for (; i < script.length && size < maxBytes; i++) {
          const f = script[i]!;
          size += f.text.length;
          frames.push({ t_ms: f.t_ms, dir: f.dir, data_b64: Buffer.from(f.text, 'utf8').toString('base64') });
        }
        const done = i >= script.length;
        return { status: 200, body: { frames, next_ms: done ? undefined : script[i]!.t_ms, done } };
      }
      return null;
    },
  };
}
