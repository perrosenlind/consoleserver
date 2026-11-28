// In-memory fake backend state for `npm run dev:mock`. Fixtures use only
// documentation addresses (RFC 5737) and fake serials (FT000001...).

import type {
  Adapter,
  Bookmark,
  CsdEvent,
  Device,
  DeviceInventory,
  Group,
  Lease,
  SerialSettings,
  Session,
  USBNode,
  WorkspaceRecord,
} from '../src/api/types';

const now = () => new Date().toISOString();
const t0 = new Date(Date.now() - 3 * 86400e3).toISOString();

let idc = 100;
export const newId = (p: string) => `${p}${(++idc).toString(36)}`;

const S = (baud: number): SerialSettings => ({ baud, data_bits: 8, parity: 'none', stop_bits: 1, flow: 'none' });

function inv(v: Partial<Record<keyof DeviceInventory, string>>, locked: (keyof DeviceInventory)[] = []): DeviceInventory {
  const f = (k: keyof DeviceInventory) =>
    v[k] ? { value: v[k], source: locked.includes(k) ? 'manual' : 'fingerprint', locked: locked.includes(k) } : {};
  return {
    vendor: f('vendor'),
    platform: f('platform'),
    hostname: f('hostname'),
    model: f('model'),
    serial: f('serial'),
    version: f('version'),
    ha_role: f('ha_role'),
  };
}

export interface StreamFrame {
  t: 'rx' | 'tx' | 'ev';
  seq: number;
  ts: number;
  src?: string;
  cid?: string;
  d?: string;
  ev?: { type: string; count?: number; message?: string; data?: Record<string, unknown> };
}

export interface MockSession extends Session {
  ring: StreamFrame[];
  seq: number;
  lineBuf: string;
  bookmarks: Bookmark[];
  listeners: Set<(f: StreamFrame) => void>;
  prompt: string;
}

export const MOCK_WORKSPACE_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
export const MOCK_MAX_WORKSPACES = 100;

export class MockState {
  workspaces = new Map<string, WorkspaceRecord>();

  /** PUT /workspaces/{id} (upsert). Returns an error message or the record. */
  putWorkspace(id: string, name: unknown, layout: unknown): WorkspaceRecord | string {
    if (!MOCK_WORKSPACE_ID_RE.test(id)) return 'invalid workspace id';
    if (typeof name !== 'string' || !name.trim()) return 'name required';
    if (layout === undefined || layout === null) return 'layout required';
    if (!this.workspaces.has(id) && this.workspaces.size >= MOCK_MAX_WORKSPACES) return 'too many workspaces';
    const r: WorkspaceRecord = { id, name: name.trim(), layout, updated_at: now() };
    this.workspaces.set(id, r);
    return r;
  }

  groups: Group[] = [
    { id: 'g-fgt', name: 'FortiGate', description: 'All FortiGate firewalls' },
    { id: 'g-rack1', name: 'Lab-Rack-1' },
    { id: 'g-ha', name: 'HA-Pair-01', description: 'FGT-LAB-A / FGT-LAB-B cluster' },
    { id: 'g-cust', name: 'Customer-A' },
  ];

  devices: Device[] = [
    {
      id: 'd-fgta',
      name: 'FGT-LAB-A',
      groups: ['g-fgt', 'g-rack1', 'g-ha'],
      inventory: inv(
        { vendor: 'Fortinet', platform: 'FortiGate', hostname: 'FGT-LAB-A', model: 'FortiGate-100F', serial: 'FT000001', version: 'v7.4.5', ha_role: 'primary' },
        ['hostname'],
      ),
      labels: { site: 'lab' },
    },
    {
      id: 'd-fgtb',
      name: 'FGT-LAB-B',
      groups: ['g-fgt', 'g-rack1', 'g-ha'],
      inventory: inv({ vendor: 'Fortinet', platform: 'FortiGate', hostname: 'FGT-LAB-B', model: 'FortiGate-100F', serial: 'FT000002', version: 'v7.4.5', ha_role: 'secondary' }),
    },
    {
      id: 'd-fsw1',
      name: 'FSW-LAB-1',
      groups: ['g-rack1'],
      inventory: inv({ vendor: 'Fortinet', platform: 'FortiSwitch', hostname: 'FSW-LAB-1', model: 'FS-148F', serial: 'FT000003', version: 'v7.4.2' }),
    },
    {
      id: 'd-csr',
      name: 'CSR-EDGE-1',
      groups: ['g-cust'],
      inventory: inv({ vendor: 'Cisco', platform: 'IOS-XE', hostname: 'edge1', model: 'C8200', serial: 'FT000004', version: '17.9.4' }, ['model']),
    },
  ];

  adapters: Adapter[] = [
    this.adapter('a-07', 'CONSOLE-07', 'FT000101', '1-1.4', 'present', true, 'd-fgta', 9600, 0),
    this.adapter('a-08', 'CONSOLE-08', 'FT000102', '1-1.3', 'present', true, 'd-fgtb', 9600, 0),
    this.adapter('a-09', 'CONSOLE-09', 'FT000103', '1-1.2', 'present', true, 'd-fsw1', 115200, 7),
    this.adapter('a-10', 'CONSOLE-10', 'FT000104', '1-1.1.2', 'absent', true, 'd-csr', 9600, 2),
    this.adapter('a-new1', 'ttyUSB4', 'FT000105', '1-1.1.3', 'present', false, undefined, 9600, 0),
    this.adapter('a-new2', 'ttyACM0', '', '1-1.1.4', 'present', false, undefined, 115200, 0),
  ];

  sessions = new Map<string, MockSession>();
  events: CsdEvent[] = [];
  private evSeq = 0;

  constructor() {
    this.adapters[0]!.background_logging = true;
    this.event('info', 'usb', 'adapter.added', 'Adapter CONSOLE-07 connected at 1-1.4', { adapter_id: 'a-07' });
    this.event('warning', 'usb', 'usb.unstable', 'Hub port 1-1.2 reconnected 7 times in 10 minutes', { adapter_id: 'a-09' });
    this.event('notice', 'usb', 'adapter.added', 'New unconfigured adapter ttyUSB4 (FT000105)', { adapter_id: 'a-new1' });
    this.event('info', 'health', 'health.ok', 'All components healthy');
    this.event('warning', 'health', 'health.undervoltage', 'Undervoltage detected since boot');
    this.event('info', 'audit', 'adapter.renamed', 'Adapter renamed to CONSOLE-09', { adapter_id: 'a-09', source: 'WEB' });
  }

  private adapter(
    id: string,
    name: string,
    serial: string,
    path: string,
    state: 'present' | 'absent',
    configured: boolean,
    device: string | undefined,
    baud: number,
    reconnects: number,
  ): Adapter {
    return {
      id,
      name,
      identity: {
        key: serial ? `usb-serial:0403:6001:${serial}` : `usb-path:1a86:7523:${path}`,
        vendor_id: serial ? '0403' : '1a86',
        product_id: serial ? '6001' : '7523',
        serial_number: serial || undefined,
        manufacturer: serial ? 'FTDI' : 'QinHeng Electronics',
        product: serial ? 'FT232R USB UART' : 'CH340 serial converter',
        interface: 0,
        usb_path: path,
        driver: serial ? 'ftdi_sio' : 'ch341',
      },
      configured,
      state,
      dev_node: state === 'present' ? `/dev/ttyUSB${id.length % 5}` : undefined,
      settings: S(baud),
      background_logging: false,
      device_id: device,
      first_seen: t0,
      last_seen: now(),
      reconnect_count: reconnects,
    };
  }

  event(severity: string, category: string, type: string, message: string, extra: Partial<CsdEvent> = {}): CsdEvent {
    const e: CsdEvent = { id: `e${(++this.evSeq).toString().padStart(6, '0')}`, ts: now(), severity, category, type, message, ...extra };
    this.events.push(e);
    if (this.events.length > 500) this.events.shift();
    return e;
  }

  topology(): USBNode {
    const leaf = (a: Adapter): USBNode => ({
      kind: 'device',
      path: a.identity.usb_path!,
      bus: 1,
      port: Number(a.identity.usb_path!.split('.').pop()),
      vendor_id: a.identity.vendor_id,
      product_id: a.identity.product_id,
      product: a.identity.product,
      manufacturer: a.identity.manufacturer,
      serial: a.identity.serial_number,
      speed: '12M',
      adapter_key: a.state === 'present' ? a.identity.key : undefined,
      unstable: a.reconnect_count > 5,
      identifiable: a.id === 'a-07' || a.id === 'a-08',
    });
    const port = (p: string, n: number, child?: USBNode, unstable = false): USBNode => ({
      kind: 'port',
      path: p,
      bus: 1,
      port: n,
      children: child ? [child] : [],
      unstable,
    });
    const present = (id: string) => {
      const a = this.adapters.find((x) => x.id === id)!;
      return a.state === 'present' ? leaf(a) : undefined;
    };
    return {
      kind: 'root',
      path: 'usb1',
      bus: 1,
      product: 'xHCI Host Controller',
      children: [
        {
          kind: 'hub',
          path: '1-1',
          bus: 1,
          port: 1,
          vendor_id: '2109',
          product_id: '3431',
          product: 'USB2.0 Hub',
          speed: '480M',
          children: [
            port('1-1.1', 1, {
              kind: 'hub',
              path: '1-1.1',
              bus: 1,
              port: 1,
              product: '4-Port USB 2.0 Hub',
              vendor_id: '05e3',
              product_id: '0610',
              speed: '480M',
              children: [port('1-1.1.1', 1), port('1-1.1.2', 2, present('a-10')), port('1-1.1.3', 3, present('a-new1')), port('1-1.1.4', 4, present('a-new2'))],
            }),
            port('1-1.2', 2, present('a-09'), true),
            port('1-1.3', 3, present('a-08')),
            port('1-1.4', 4, present('a-07')),
          ],
        },
      ],
    };
  }

  openSession(target: string, title: string | undefined, clientId: string): MockSession {
    for (const s of this.sessions.values()) {
      if (s.target === target && s.state !== 'closed') return s;
    }
    const a = this.adapters.find((x) => x.id === target);
    const dev = a?.device_id ? this.devices.find((d) => d.id === a.device_id) : undefined;
    const name = dev?.name ?? a?.name ?? target;
    const s: MockSession = {
      id: newId('s'),
      kind: 'serial',
      target,
      title: title || name,
      state: a?.state === 'absent' ? 'degraded' : 'active',
      tx_mode: 'shared',
      logging: a?.background_logging ?? false,
      clients: [],
      config_lock: null,
      created_at: now(),
      lines: { dtr: true, rts: true },
      ring: [],
      seq: 0,
      lineBuf: '',
      bookmarks: [],
      listeners: new Set(),
      prompt: `${name} # `,
    };
    void clientId;
    this.sessions.set(s.id, s);
    this.push(s, 'rx', `\r\n${name} login: admin\r\nPassword:\r\nWelcome!\r\n\r\n${s.prompt}`);
    this.event('info', 'audit', 'session.opened', `Session ${s.title} opened`, { session_id: s.id, adapter_id: target, source: 'WEB' });
    return s;
  }

  push(s: MockSession, t: StreamFrame['t'], text?: string, ev?: StreamFrame['ev'], src?: string, cid?: string): StreamFrame {
    const f: StreamFrame = { t, seq: ++s.seq, ts: Date.now() * 1e6, src, cid };
    if (text !== undefined) f.d = Buffer.from(text, 'utf8').toString('base64');
    if (ev) f.ev = ev;
    s.ring.push(f);
    if (s.ring.length > 2000) s.ring.shift();
    for (const l of s.listeners) l(f);
    return f;
  }

  input(s: MockSession, bytes: Buffer, cid: string): void {
    this.push(s, 'tx', bytes.toString('utf8'), undefined, 'WEB', cid);
    let echo = '';
    for (const ch of bytes.toString('utf8')) {
      if (ch === '\r' || ch === '\n') {
        const cmd = s.lineBuf.trim();
        s.lineBuf = '';
        echo += '\r\n' + this.respond(s, cmd) + s.prompt;
      } else if (ch === '\x7f' || ch === '\b') {
        if (s.lineBuf.length) {
          s.lineBuf = s.lineBuf.slice(0, -1);
          echo += '\b \b';
        }
      } else if (ch === '\x03') {
        s.lineBuf = '';
        echo += '^C\r\n' + s.prompt;
      } else if (ch >= ' ' || ch === '\t') {
        s.lineBuf += ch;
        echo += ch;
      }
    }
    if (echo) this.push(s, 'rx', echo);
  }

  private respond(s: MockSession, cmd: string): string {
    if (!cmd) return '';
    if (cmd === 'get system status') {
      return [
        'Version: FortiGate-100F v7.4.5,build2702,240813 (GA.F)',
        'Serial-Number: FT000001',
        'BIOS version: 06000100',
        `Hostname: ${s.prompt.replace(' # ', '')}`,
        'Operation Mode: NAT',
        'Current HA mode: a-p, primary',
        'System time: ' + new Date().toUTCString(),
        '',
      ].join('\r\n');
    }
    if (cmd.startsWith('show') || cmd.startsWith('get')) {
      return ['port1    192.0.2.1/24      up', 'port2    198.51.100.1/24   up', 'mgmt     192.0.2.254/24    down', ''].join('\r\n');
    }
    if (cmd === 'colors') {
      return [31, 32, 33, 34, 35, 36].map((c) => `\x1b[${c}mcolor ${c}\x1b[0m`).join('\r\n') + '\r\n';
    }
    if (cmd === 'flood') {
      return Array.from({ length: 200 }, (_, i) => `line ${i} ${'.'.repeat(i % 60)}`).join('\r\n') + '\r\n';
    }
    return `Unknown action 0\r\nCommand fail. Return code -61\r\n`;
  }

  lockFor(clientId: string, ttl = '30s'): Lease {
    const n = Date.now();
    return {
      holder: clientId,
      source: 'WEB',
      acquired_at: new Date(n).toISOString(),
      expires_at: new Date(n + 30_000).toISOString(),
      ttl,
    };
  }
}
