// Dev-only fake of the network / services / captures API (agent netsvc proxied by
// csd-app). Register it in vite.config.ts (mock mode) BEFORE the main mock, whose
// middleware answers every other /api/v1 path with 404:
//   plugins.push(networkMock(), mockBackend())
// RFC 5737 / RFC 3849 addresses only.

import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Plugin } from 'vite';

type Json = Record<string, unknown>;

export interface MockReply {
  status: number;
  body?: unknown;
  text?: string;
  /** NDJSON lines emitted with `delayMs` between them. */
  stream?: { lines: unknown[]; delayMs: number };
}

const now = () => new Date().toISOString();
const ok = (body?: unknown, status = 200): MockReply => ({ status, body });
const fail = (status: number, code: string, message: string, details?: Json): MockReply => ({ status, body: { error: { code, message, details } } });

interface Iface {
  name: string;
  index: number;
  kind: string;
  mac?: string;
  mtu: number;
  admin_up: boolean;
  oper_state: string;
  addrs: string[];
  speed_mbps?: number;
  driver?: string;
  usb_path?: string;
  parent?: string;
  vlan_id?: number;
  management: boolean;
  owner?: string;
  dhcp?: Json;
}

interface Tx {
  id: string;
  link: string;
  description: string;
  state: 'pending' | 'confirmed' | 'reverted';
  created_at: string;
  deadline: string;
  before: Json;
  timer?: ReturnType<typeof setTimeout>;
  restore?: () => void;
}

function goDur(s: unknown, def: number): number {
  if (typeof s !== 'string' || !s) return def;
  let ms = 0;
  for (const m of s.matchAll(/(\d+(?:\.\d+)?)(ms|s|m|h)/g)) ms += Number(m[1]) * { ms: 1, s: 1000, m: 60_000, h: 3_600_000 }[m[2] as 'ms' | 's' | 'm' | 'h'];
  return ms || def;
}

let seq = 0;
const nid = (p: string) => `${p}${(++seq).toString(36)}`;

export class NetMockState {
  ifaces: Iface[] = [
    { name: 'lo', index: 1, kind: 'loopback', mtu: 65536, admin_up: true, oper_state: 'unknown', addrs: ['127.0.0.1/8', '::1/128'], management: false },
    { name: 'eth0', index: 2, kind: 'ethernet', mac: '02:00:00:00:00:01', mtu: 1500, admin_up: true, oper_state: 'up', addrs: ['192.0.2.10/24', '2001:db8::10/64'], speed_mbps: 1000, driver: 'lan78xx', management: true, owner: 'networkmanager' },
    { name: 'wlan0', index: 3, kind: 'wifi', mac: '02:00:00:00:00:02', mtu: 1500, admin_up: true, oper_state: 'down', addrs: [], driver: 'brcmfmac', management: false },
    { name: 'eth1', index: 4, kind: 'usb-ethernet', mac: '02:00:00:00:00:03', mtu: 1500, admin_up: true, oper_state: 'up', addrs: ['198.51.100.1/24'], speed_mbps: 100, driver: 'ax88179_178a', usb_path: '1-1.4', management: false, owner: 'csd' },
    { name: 'eth0.100', index: 5, kind: 'vlan', mac: '02:00:00:00:00:01', mtu: 1500, admin_up: true, oper_state: 'up', addrs: ['203.0.113.1/24'], parent: 'eth0', vlan_id: 100, management: false, owner: 'csd' },
  ];
  tx: Tx | null = null;
  txDone: Tx[] = [];
  dnsmasq = new Map<string, Json>();
  nat: Json[] = [];
  aps = new Map<string, Json>();
  saps = new Map<string, Json>();
  ntp: Json = { servers: [{ host: '0.pool.ntp.example', pool: true, iburst: true }], serve_interfaces: [], persistent: true };
  timezone = 'Europe/Stockholm';
  receivers = new Map<string, Json>();
  messages: Json[] = [];
  msgSeq = 0;
  captures = new Map<string, Json>();
  rings = new Map<string, Json>();
  files = new Map<string, { size: number; mod_time: string }>([['boot-20261128T080000Z.pcap', { size: 48213, mod_time: '2026-11-28T08:05:00Z' }]]);
  limits = { max_concurrent: 2, max_capture_bytes: 100e6, ring_quota_bytes: 256e6, max_ring_file_mb: 64, max_ring_files: 32, max_duration: '24h0m0s', default_duration: '5m0s', max_window: '1h0m0s' };
  /** ms per simulated second for tool streams. */
  speed = 300;

  constructor() {
    this.dnsmasq.set('lab', {
      spec: { id: 'lab', interface: 'eth1', dhcp: { enabled: true, subnet: '198.51.100.0/24', range_start: '198.51.100.100', range_end: '198.51.100.199', gateway: '198.51.100.1', dns_servers: ['198.51.100.1'], lease_time: '12h0m0s' }, dns: { enabled: true, records: [{ name: 'fortimanager.lab', addrs: ['198.51.100.10'] }], upstreams: ['192.0.2.53'] }, persistent: false },
      paths: { config: '/run/csd/dnsmasq/lab.conf', leases: '/var/lib/csd/dnsmasq/lab.leases', pid: '' },
      process: { state: 'running', pid: 812, restarts: 0, started_at: now() },
    });
    this.receivers.set('lab-syslog', { config: { id: 'lab-syslog', interfaces: ['eth1'], port: 5514, udp: true, tcp: false, persistent: true }, state: 'running', listen: ['udp 198.51.100.1:5514'], stats: this.rstats() });
  }

  rstats(): Json {
    return { received: 0, dropped: 0, oversize: 0, errors: 0, tcp_conns: 0, tcp_rejected: 0 };
  }

  iface(n: string) {
    return this.ifaces.find((i) => i.name === n);
  }

  running(): number {
    return [...this.captures.values()].filter((c) => c.state === 'running').length + [...this.rings.values()].filter((r) => r.state === 'armed' || r.state === 'triggered').length;
  }
  ringBytes(): number {
    return [...this.rings.values()].filter((r) => r.state === 'armed' || r.state === 'triggered').reduce((a, r) => a + Number(r.quota_bytes), 0);
  }

  /** Applies a change, opening a transaction when it touches a management interface. */
  change(i: Iface, description: string, revertAfter: unknown, apply: () => void): MockReply {
    if (!i.management) {
      apply();
      return ok({ applied: true, pending: false, interface: i });
    }
    if (this.tx) return fail(409, 'conflict', `management transaction ${this.tx.id} pending`, { transaction_id: this.tx.id });
    const snap = JSON.parse(JSON.stringify(i)) as Iface;
    const ms = Math.min(600_000, Math.max(10_000, goDur(revertAfter, 60_000)));
    const t: Tx = {
      id: nid('tx-'),
      link: i.name,
      description,
      state: 'pending',
      created_at: now(),
      deadline: new Date(Date.now() + ms).toISOString(),
      before: { link: i.name, exists: true, admin_up: snap.admin_up, addrs: snap.addrs, dhcp: !!snap.dhcp },
      restore: () => Object.assign(i, snap),
    };
    t.timer = setTimeout(() => this.finish('reverted'), ms);
    (t.timer as { unref?: () => void }).unref?.();
    this.tx = t;
    apply();
    return ok({ applied: true, pending: true, transaction: this.pub(t), interface: i });
  }

  pub(t: Tx): Json {
    const { timer: _t, restore: _r, ...p } = t;
    return p;
  }

  finish(state: 'confirmed' | 'reverted'): Json | undefined {
    const t = this.tx;
    if (!t) return undefined;
    clearTimeout(t.timer);
    if (state === 'reverted') t.restore?.();
    t.state = state;
    this.tx = null;
    this.txDone.push(t);
    return this.pub(t);
  }

  syslogTick(): void {
    const r = [...this.receivers.values()].find((x) => x.state === 'running');
    if (!r) return;
    const cfg = r.config as Json;
    const sev = [6, 6, 6, 5, 4, 3][Math.floor(Math.random() * 6)]!;
    this.messages.push({
      seq: ++this.msgSeq,
      received: now(),
      receiver: cfg.id,
      transport: 'udp',
      remote: `198.51.100.${20 + Math.floor(Math.random() * 5)}:514`,
      local: '198.51.100.1:5514',
      format: 'rfc3164',
      facility: 23,
      severity: sev,
      hostname: `FGT-LAB-${'AB'[Math.floor(Math.random() * 2)]}`,
      app: 'kernel',
      message: sev <= 4 ? 'interface port3 link down' : `traffic log srcip=198.51.100.${100 + Math.floor(Math.random() * 50)} action=accept`,
    });
    if (this.messages.length > 512) this.messages.shift();
    const st = r.stats as Json;
    st.received = Number(st.received) + 1;
  }

  captureTick(): void {
    for (const c of this.captures.values()) {
      if (c.state !== 'running') continue;
      c.bytes = Number(c.bytes) + 4000 + Math.floor(Math.random() * 20000);
      const spec = c.spec as Json;
      const max = Number(spec.max_bytes || this.limits.max_capture_bytes);
      const dur = goDur(spec.duration, 0);
      if (Number(c.bytes) >= max) this.endCapture(c, 'size_limit');
      else if (dur && Date.now() - Date.parse(String(c.started_at)) >= dur) this.endCapture(c, 'duration');
    }
  }

  endCapture(c: Json, reason: string): void {
    c.state = reason === 'stopped' ? 'stopped' : 'completed';
    c.stop_reason = reason;
    c.ended_at = now();
    this.files.set(String(c.file), { size: Number(c.bytes), mod_time: now() });
  }

  handle(m: string, path: string, q: URLSearchParams, b: Json): MockReply | undefined {
    const seg = path.split('/').filter(Boolean).map(decodeURIComponent);
    if (seg[0] === 'network') return this.network(m, seg.slice(1), q, b);
    if (seg[0] === 'services') return this.services(m, seg.slice(1), q, b);
    // /pcap/* (captures, rings, files, limits, validate-filter) and /captures/convert
    if (seg[0] === 'pcap' || (seg[0] === 'captures' && seg[1] === 'convert')) return this.pcap(m, seg.slice(1), b);
    return undefined;
  }

  network(m: string, s: string[], q: URLSearchParams, b: Json): MockReply {
    if (s[0] === 'interfaces') {
      if (s.length === 1) return ok({ items: this.ifaces });
      const i = this.iface(s[1]!);
      if (!i) return fail(404, 'not_found', `interface ${s[1]} not found`);
      if (s.length === 2) return ok(i);
      const takeoverNeeded = () => i.owner && i.owner !== 'csd' && !b.takeover;
      if (s[2] === 'static' && m === 'PUT') {
        if (takeoverNeeded()) return fail(409, 'conflict', `${i.name} is managed by ${i.owner}; set takeover`);
        const addrs = (b.addrs as string[]) ?? [];
        if (!addrs.length) return fail(400, 'invalid_argument', 'addrs required');
        return this.change(i, `static ${addrs.join(', ')}`, b.revert_after, () => {
          i.addrs = addrs;
          i.dhcp = undefined;
          if (b.takeover) i.owner = 'csd';
        });
      }
      if (s[2] === 'dhcp' && m === 'POST') {
        if (takeoverNeeded()) return fail(409, 'conflict', `${i.name} is managed by ${i.owner}; set takeover`);
        return this.change(i, 'start DHCP client', b.revert_after, () => {
          const ip = `198.51.100.${150 + i.index}/24`;
          i.addrs = [ip];
          i.dhcp = { running: true, attempts: 1, since: now(), lease: { addr: ip, router: '198.51.100.1', server: '198.51.100.1', duration: 43200e9, renew_after: 21600e9, acquired: now() } };
          if (b.takeover) i.owner = 'csd';
        });
      }
      if (s[2] === 'dhcp' && m === 'DELETE') {
        if (!(i.dhcp as Json | undefined)?.running) return fail(409, 'conflict', 'DHCP client not running');
        return this.change(i, 'stop DHCP client', q.get('revert_after'), () => {
          i.dhcp = { running: false, attempts: 0, since: now() };
          i.addrs = [];
        });
      }
      if (s[2] === 'link' && m === 'PUT') {
        const up = !!b.up;
        return this.change(i, `link ${up ? 'up' : 'down'}`, b.revert_after, () => {
          i.admin_up = up;
          i.oper_state = up ? 'up' : 'down';
        });
      }
    }
    if (s[0] === 'vlans') {
      if (m === 'POST') {
        const parent = this.iface(String(b.parent));
        const id = Number(b.id);
        if (!parent) return fail(400, 'invalid_argument', 'parent not found');
        if (!(id >= 1 && id <= 4094)) return fail(400, 'invalid_argument', 'id must be 1..4094');
        const name = String(b.name || `${parent.name}.${id}`);
        if (this.iface(name)) return fail(409, 'conflict', `${name} exists`);
        const v: Iface = { name, index: this.ifaces.length + 1, kind: 'vlan', mac: parent.mac, mtu: parent.mtu, admin_up: true, oper_state: 'up', addrs: [], parent: parent.name, vlan_id: id, management: false, owner: 'csd' };
        this.ifaces.push(v);
        return ok(v, 201);
      }
      if (m === 'DELETE') {
        const i = this.iface(s[1] ?? '');
        if (!i || i.kind !== 'vlan') return fail(404, 'not_found', 'vlan not found');
        return this.change(i, 'delete VLAN', q.get('revert_after'), () => (this.ifaces = this.ifaces.filter((x) => x !== i)));
      }
    }
    if (s[0] === 'transactions') {
      if (s.length === 1) return ok({ items: this.tx ? [this.pub(this.tx)] : [] });
      const id = s[1]!;
      if (s[2] === 'confirm' || s[2] === 'revert') {
        if (this.tx?.id !== id) return fail(409, 'conflict', 'transaction not pending');
        return ok(this.finish(s[2] === 'confirm' ? 'confirmed' : 'reverted'));
      }
      const t = this.tx?.id === id ? this.tx : this.txDone.find((x) => x.id === id);
      return t ? ok(this.pub(t)) : fail(404, 'not_found', 'transaction not found');
    }
    if (s[0] === 'tools') return this.tools(m, s[1] ?? '', q, b);
    return fail(404, 'not_found', `mock: no route ${m} /network/${s.join('/')}`);
  }

  tools(m: string, tool: string, q: URLSearchParams, b: Json): MockReply {
    if (tool === 'neighbors') {
      const all = [
        { link: 'eth0', ip: '192.0.2.1', mac: '02:00:5e:00:00:01', state: 'reachable' },
        { link: 'eth0', ip: '192.0.2.53', mac: '02:00:5e:00:00:35', state: 'stale' },
        { link: 'eth1', ip: '198.51.100.20', mac: '02:09:0f:00:00:20', state: 'reachable' },
        { link: 'eth1', ip: '198.51.100.21', state: 'failed' },
        { link: 'eth0', ip: '2001:db8::1', mac: '02:00:5e:00:00:01', state: 'reachable' },
      ];
      const f = q.get('iface');
      return ok({ items: f ? all.filter((n) => n.link === f) : all });
    }
    if (m !== 'POST') return fail(404, 'not_found', 'no such tool');
    const host = String(b.host ?? b.name ?? '');
    if (!host) return fail(400, 'invalid_argument', 'host required');
    const addr = /^[\d.]+$/.test(host) ? host : '198.51.100.20';
    const lines: unknown[] = [];
    if (tool === 'ping') {
      const n = Math.min(100, Number(b.count ?? 4));
      const rtts: number[] = [];
      for (let i = 1; i <= n; i++) {
        if (host.endsWith('.99') || Math.random() < 0.1) lines.push({ type: 'timeout', seq: i });
        else {
          const r = 0.4 + Math.random() * 3;
          rtts.push(r);
          lines.push({ type: 'reply', seq: i, from: addr, bytes: Number(b.size ?? 56) + 8, rtt_ms: r });
        }
      }
      lines.push({ type: 'summary', host, addr, sent: n, received: rtts.length, loss_pct: Math.round(((n - rtts.length) / n) * 100), min_ms: Math.min(...rtts, 0), avg_ms: rtts.reduce((a, x) => a + x, 0) / (rtts.length || 1), max_ms: Math.max(...rtts, 0) });
      return { status: 200, stream: { lines, delayMs: this.speed } };
    }
    if (tool === 'traceroute') {
      const hops = ['192.0.2.1', '203.0.113.1', '', '198.51.100.254', addr];
      hops.forEach((h, i) => lines.push(h ? { type: 'hop', ttl: i + 1, addr: h, rtt_ms: 1 + i * 2.3 } : { type: 'hop', ttl: i + 1, timeout: true }));
      lines.push({ type: 'summary', host, hops: hops.length, reached: true, header: `traceroute to ${host} (${addr}), 30 hops max` });
      return { status: 200, stream: { lines, delayMs: this.speed } };
    }
    if (tool === 'dns') {
      const nx = host.startsWith('nx');
      if (!nx) lines.push({ type: 'record', section: 'answer', name: host.endsWith('.') ? host : host + '.', rr_type: String(b.type ?? 'A'), ttl: 300, data: '198.51.100.10' });
      lines.push({ type: 'summary', name: host, qtype: String(b.type ?? 'A'), server: String(b.server ?? '192.0.2.53:53'), rcode: nx ? 'NXDOMAIN' : 'NOERROR', rtt_ms: 4.2, records: [] });
      return { status: 200, stream: { lines, delayMs: 50 } };
    }
    if (tool === 'tcp-test') {
      const port = Number(b.port);
      const open = port === 22 || port === 443 || port === 80;
      lines.push({ type: 'summary', host, addr, port, open, result: open ? 'open' : 'refused', ...(open ? { rtt_ms: 1.7, local: '198.51.100.1:40112' } : { error: 'connection refused' }) });
      return { status: 200, stream: { lines, delayMs: 200 } };
    }
    return fail(404, 'not_found', 'no such tool');
  }

  services(m: string, s: string[], q: URLSearchParams, b: Json): MockReply {
    const mgmtIface = (n: unknown) => !!this.iface(String(n))?.management;
    switch (s[0]) {
      case 'dnsmasq': {
        if (s.length === 1 && m === 'GET') return ok({ items: [...this.dnsmasq.values()] });
        if (s.length === 1 && m === 'POST') {
          const dhcp = (b.dhcp ?? {}) as Json;
          if (dhcp.enabled && mgmtIface(b.interface)) return fail(409, 'conflict', `DHCP serving on management interface ${String(b.interface)} refused`);
          if (this.dnsmasq.size >= 8 && !this.dnsmasq.has(String(b.id))) return fail(429, 'resource_limit', 'at most 8 dnsmasq instances (8 running)');
          const st = { spec: b, paths: { config: `/run/csd/dnsmasq/${String(b.id)}.conf`, leases: '', pid: '' }, process: { state: 'running', pid: 900 + this.dnsmasq.size, restarts: 0, started_at: now() } };
          this.dnsmasq.set(String(b.id), st);
          return ok(st);
        }
        const st = this.dnsmasq.get(s[1] ?? '');
        if (!st) return fail(404, 'not_found', 'instance not found');
        if (s[2] === 'leases')
          return ok({
            items: [
              { expires: new Date(Date.now() + 3600e3).toISOString(), mac: '00:09:0f:aa:00:01', ip: '198.51.100.101', hostname: 'FGT-LAB-A' },
              { expires: new Date(Date.now() + 7200e3).toISOString(), mac: '00:09:0f:aa:00:02', ip: '198.51.100.102' },
            ],
          });
        if (m === 'DELETE') {
          this.dnsmasq.delete(s[1]!);
          return ok(undefined, 204);
        }
        return ok(st);
      }
      case 'nat': {
        const status = () => ({ rules: this.nat, ip_forward_managed: this.nat.length > 0, previous_ip_forward: this.nat.length ? '0' : '' });
        if (s.length === 1 && m === 'GET') return ok(status());
        if (s[1] === 'ruleset') return { status: 200, text: this.nat.length ? `table inet csd {\n  chain forward {\n    type filter hook forward priority 0;\n${this.nat.map((r) => `    iifname "${String(r.from_interface ?? '*')}" oifname "${String(r.to)}" accept`).join('\n')}\n  }\n}\n` : '' };
        if (s.length === 1 && m === 'POST') {
          if (!b.to) return fail(400, 'invalid_argument', 'to required');
          this.nat = [...this.nat.filter((r) => r.id !== b.id), b];
          return ok(b);
        }
        if (m === 'DELETE') {
          this.nat = this.nat.filter((r) => r.id !== s[1]);
          return ok(undefined, 204);
        }
        return ok(this.nat.find((r) => r.id === s[1]));
      }
      case 'wifiap':
      case 'service-ap': {
        const map = s[0] === 'wifiap' ? this.aps : this.saps;
        if (s.length === 1 && m === 'GET') return ok({ items: [...map.values()] });
        if (s.length === 1 && m === 'POST') {
          const { passphrase, ...spec } = b;
          if (typeof passphrase !== 'string' || passphrase.length < 8) return fail(400, 'invalid_argument', 'passphrase must be 8..63 printable ASCII');
          const ap = (s[0] === 'wifiap' ? spec : spec.ap) as Json;
          if (mgmtIface(ap.interface) && !ap.confirm_management) return fail(409, 'conflict', 'AP on management interface needs confirm_management');
          const st: Json =
            s[0] === 'wifiap'
              ? { spec, state: 'running', process: { state: 'running', pid: 1200, restarts: 0 } }
              : { spec, state: 'running', address_added: true, ap: { spec: ap, state: 'running' }, dnsmasq: { spec: { id: `sap-${String(spec.id)}`, interface: ap.interface, dhcp: { enabled: true }, dns: { enabled: !!spec.records }, persistent: spec.persistent }, process: { state: 'running', restarts: 0 } }, nat: spec.upstream ? { id: `sap-${String(spec.id)}`, from_interface: ap.interface, to: spec.upstream, masquerade: true, persistent: spec.persistent } : undefined };
          map.set(String(spec.id), st);
          return ok(st);
        }
        const st = map.get(s[1] ?? '');
        if (!st) return fail(404, 'not_found', 'not found');
        if (s[2] === 'secret') {
          if (st.state === 'running') return fail(409, 'conflict', 'already running');
          st.state = 'running';
          return ok(st);
        }
        if (m === 'DELETE') {
          map.delete(s[1]!);
          return ok(undefined, 204);
        }
        return ok(st);
      }
      case 'ntp': {
        const status = () => ({
          config: this.ntp,
          timezone: this.timezone,
          tracking: { ref_id: 'C6336414', ref_name: '198.51.100.20', stratum: 3, system_offset_s: 0.000123, last_offset_s: 0.00002, rms_offset_s: 0.00015, frequency_ppm: -12.3, residual_freq_ppm: 0.001, skew_ppm: 0.05, root_delay_s: 0.012, root_dispersion_s: 0.001, update_interval_s: 64, leap: 'Normal', synced: true },
          sources: ((this.ntp.servers as Json[]) ?? []).map((sv, i) => ({ mode: 'server', state: i === 0 ? 'synced' : 'combined', name: sv.host, stratum: 2, poll_log2: 6, reach: 255, last_rx_s: 12, adjusted_offset_s: 0.0001, measured_offset_s: 0.0001, error_s: 0.002 })),
        });
        if (m === 'GET') return ok(status());
        if (s[1] === 'config') {
          this.ntp = b;
          return ok(status());
        }
        if (s[1] === 'timezone') {
          if (!/^[A-Za-z_]+(\/[A-Za-z_+-]+)*$/.test(String(b.timezone))) return fail(400, 'invalid_argument', 'unknown timezone');
          this.timezone = String(b.timezone);
          return ok({ timezone: this.timezone });
        }
        break;
      }
      case 'syslog': {
        if (s[1] === 'stats') {
          const r: Record<string, unknown> = {};
          for (const [k, v] of this.receivers) r[k] = v.stats;
          return ok({ received: this.msgSeq, dropped_out: 0, out_len: 0, out_cap: 1024, ring_size: 512, last_seq: this.msgSeq, receivers: r });
        }
        if (s[1] === 'messages') {
          const since = Number(q.get('since') ?? 0);
          const limit = Number(q.get('limit') ?? 100);
          const items = this.messages.filter((x) => Number(x.seq) > since).slice(0, limit);
          return ok({ items, next_seq: items.length ? Number(items[items.length - 1]!.seq) : Math.max(since, this.msgSeq) });
        }
        if (s[1] === 'receivers') {
          if (s.length === 2) return ok({ items: [...this.receivers.values()] });
          const id = s[2]!;
          const r = this.receivers.get(id);
          if (m === 'PUT') {
            if (this.receivers.size >= 16 && !r) return fail(429, 'resource_limit', 'at most 16 receivers');
            const cfg: Json = { ...b, id };
            const ifs = (cfg.interfaces as string[]) ?? [];
            const st = { config: cfg, state: 'running', listen: ifs.flatMap((n) => (this.iface(n)?.addrs ?? []).filter((a) => !a.includes(':')).map((a) => `${cfg.tcp && !cfg.udp ? 'tcp' : 'udp'} ${a.split('/')[0]}:${String(cfg.port ?? 514)}`)), stats: r?.stats ?? this.rstats() };
            this.receivers.set(id, st);
            return ok(st);
          }
          if (!r) return fail(404, 'not_found', 'receiver not found');
          if (m === 'DELETE') {
            this.receivers.delete(id);
            return ok(undefined, 204);
          }
          if (s[3] === 'start') r.state = 'running';
          if (s[3] === 'stop') r.state = 'stopped';
          return ok(r);
        }
        break;
      }
    }
    return fail(404, 'not_found', `mock: no route ${m} /services/${s.join('/')}`);
  }

  pcap(m: string, s: string[], b: Json): MockReply {
    const limitErr = () => (this.running() >= this.limits.max_concurrent ? fail(429, 'resource_limit', `concurrent tcpdump limit reached: ${this.running()}/${this.limits.max_concurrent} running`, { limit: 'max_concurrent', used: this.running() }) : undefined);
    switch (s[0]) {
      case 'limits':
        return ok({ limits: this.limits, usage: { running: this.running(), ring_bytes: this.ringBytes() } });
      case 'validate-filter': {
        const f = String(b.filter ?? '');
        if (/[()]{2,}|\band and\b|^\s*(and|or)\b|[;|&`$]/.test(f) || /\bprot\b/.test(f)) return fail(400, 'invalid_argument', `tcpdump: syntax error in filter expression: ${f}`);
        return ok({ valid: true, program: '(000) ldh      [12]\n(001) jeq      #0x800           jt 2\tjf 5\n(002) ret      #262144' });
      }
      case 'captures': {
        if (s.length === 1 && m === 'GET') return ok({ items: [...this.captures.values()] });
        if (s.length === 1 && m === 'POST') {
          const le = limitErr();
          if (le) return le;
          if (Number(b.max_bytes ?? 0) > this.limits.max_capture_bytes) return fail(429, 'resource_limit', `max_bytes exceeds per-capture limit ${this.limits.max_capture_bytes}`);
          if (!this.iface(String(b.interface))) return fail(400, 'invalid_argument', 'unknown interface');
          const id = String(b.id || nid('cap-'));
          const c = { spec: { ...b, id }, state: 'running', file: `${id}.pcap`, bytes: 0, started_at: now() };
          this.captures.set(id, c);
          return ok(c, 201);
        }
        const c = this.captures.get(s[1] ?? '');
        if (!c) return fail(404, 'not_found', 'capture not found');
        if (s[2] === 'stop' && m === 'POST') {
          if (c.state === 'running') this.endCapture(c, 'stopped');
          return ok(c);
        }
        if (s[2] === 'file') return { status: 200, text: 'PCAP' };
        if (m === 'DELETE') {
          this.captures.delete(s[1]!);
          return ok(undefined, 204);
        }
        return ok(c);
      }
      case 'rings': {
        if (s.length === 1 && m === 'GET') return ok({ items: [...this.rings.values()] });
        if (s.length === 1 && m === 'POST') {
          const le = limitErr();
          if (le) return le;
          const q = Number(b.file_mb ?? 8) * 1e6 * Number(b.file_count ?? 8);
          if (this.ringBytes() + q > this.limits.ring_quota_bytes)
            return fail(429, 'resource_limit', `ring quota exceeded: requested ${q / 1e6} MB, ${(this.limits.ring_quota_bytes - this.ringBytes()) / 1e6} MB of ${this.limits.ring_quota_bytes / 1e6} MB free`, { quota: this.limits.ring_quota_bytes, used: this.ringBytes() });
          const r = { spec: b, state: 'armed', started_at: now(), quota_bytes: q, outputs: [] as Json[] };
          this.rings.set(String(b.id), r);
          return ok(r, 201);
        }
        const r = this.rings.get(s[1] ?? '');
        if (!r) return fail(404, 'not_found', 'ring not found');
        if (s[2] === 'trigger') {
          if (r.state !== 'armed') return fail(409, 'conflict', 'ring not armed');
          r.state = 'triggered';
          r.triggered_at = now();
          const post = goDur((r.spec as Json).post_window, 0);
          const t = setTimeout(() => {
            const file = `${String((r.spec as Json).id)}-${new Date().toISOString().replace(/[-:]/g, '').slice(0, 15)}Z.pcap`;
            (r.outputs as Json[]).push({ file, triggered_at: r.triggered_at, stats: { files: 3, packets: 1834, dropped: 211, truncated: 0 } });
            this.files.set(file, { size: 734_221, mod_time: now() });
            r.state = (r.spec as Json).rearm ? 'armed' : 'stopped';
          }, Math.min(post, 5000));
          (t as { unref?: () => void }).unref?.();
          return ok(r);
        }
        if (s[2] === 'stop') {
          r.state = 'stopped';
          return ok(r);
        }
        if (m === 'DELETE') {
          this.rings.delete(s[1]!);
          return ok(undefined, 204);
        }
        return ok(r);
      }
      case 'files': {
        if (s.length === 1) return ok({ items: [...this.files].map(([name, f]) => ({ name, ...f })) });
        if (m === 'DELETE') {
          this.files.delete(s[1]!);
          return ok(undefined, 204);
        }
        return { status: 200, text: 'PCAP' };
      }
      case 'convert': {
        const text = String(b.__text ?? '');
        if (!b.session_id && !text.trim()) return fail(400, 'invalid_argument', 'no input');
        const hex = (text.match(/^0x[0-9a-f]{4}/gim) ?? []).length;
        const starts = (text.match(/^0x0000/gim) ?? []).length;
        const packets = b.session_id ? 42 : starts;
        const name = String(b.name || `console-${new Date().toISOString().replace(/[-:]/g, '').slice(0, 15)}Z.${String(b.format ?? 'pcapng')}`);
        this.files.set(name, { size: 1200 + packets * 98, mod_time: now() });
        return ok({ file: { path: `pcap/${name}`, name, size: 1200 + packets * 98 }, parser: 'fortigate.sniffer', format: b.format ?? 'pcapng', stats: { lines: text.split('\n').length, packets, bytes: packets * 74, skipped: hex && !packets ? 1 : b.session_id ? 2 : 0, skip_reasons: b.session_id ? { no_data: 2 } : hex && !packets ? { missing_start: 1 } : {}, interfaces: ['port1'] } });
      }
    }
    return fail(404, 'not_found', `mock: no route ${m} /pcap/${s.join('/')}`);
  }
}

async function readRaw(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > 4 << 20) break;
    chunks.push(c as Buffer);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** Minimal multipart/form-data field extraction (dev mock only). */
export function parseMultipart(raw: string, contentType: string): Json {
  const m = /boundary=([^;]+)/.exec(contentType);
  if (!m) return {};
  const out: Json = {};
  for (const part of raw.split(`--${m[1]!.replace(/"/g, '')}`)) {
    const i = part.indexOf('\r\n\r\n');
    if (i < 0) continue;
    const head = part.slice(0, i);
    const name = /name="([^"]+)"/.exec(head)?.[1];
    if (!name) continue;
    const val = part.slice(i + 4).replace(/\r\n$/, '');
    if (name === 'file' || name === 'text') out.__text = val;
    else out[name] = val;
  }
  return out;
}

export function networkMock(): Plugin {
  const st = new NetMockState();
  const t1 = setInterval(() => Math.random() < 0.6 && st.syslogTick(), 1500);
  const t2 = setInterval(() => st.captureTick(), 1000);
  t1.unref?.();
  t2.unref?.();
  return {
    name: 'csd-mock-network',
    apply: 'serve',
    configureServer(server) {
      server.middlewares.use((req: IncomingMessage, res: ServerResponse, next: () => void) => {
        const url = new URL(req.url ?? '/', 'http://mock');
        if (!/^\/api\/v1\/(network|services|captures|pcap)\//.test(url.pathname)) return next();
        void (async () => {
          const ctype = String(req.headers['content-type'] ?? '');
          const raw = req.method === 'GET' ? '' : await readRaw(req);
          let body: Json = {};
          if (ctype.startsWith('multipart/form-data')) body = parseMultipart(raw, ctype);
          else if (raw) {
            try {
              body = JSON.parse(raw) as Json;
            } catch {
              body = {};
            }
          }
          const r = st.handle(req.method ?? 'GET', url.pathname.replace(/^\/api\/v1/, ''), url.searchParams, body) ?? fail(404, 'not_found', 'mock: no route');
          res.statusCode = r.status;
          if (r.stream) {
            res.setHeader('Content-Type', 'application/x-ndjson');
            let closed = false;
            req.on('close', () => (closed = true));
            for (const l of r.stream.lines) {
              if (closed) return;
              res.write(JSON.stringify(l) + '\n');
              await new Promise((ok2) => setTimeout(ok2, r.stream!.delayMs));
            }
            res.end();
            return;
          }
          if (r.text !== undefined) {
            res.setHeader('Content-Type', 'text/plain');
            res.end(r.text);
            return;
          }
          if (r.body === undefined) {
            res.end();
            return;
          }
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify(r.body));
        })().catch((e: unknown) => {
          res.statusCode = 500;
          res.end(JSON.stringify({ error: { code: 'internal', message: String(e) } }));
        });
      });
      server.config.logger.info('  csd network mock active on /api/v1/{network,services,pcap,captures/convert}');
    },
  };
}
