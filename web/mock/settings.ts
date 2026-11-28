// Dev-only in-memory mock for the Settings page endpoints (listeners, TLS,
// ACME, general, Serial-over-IP, SSH/Telnet profiles, secrets vault).
// Wire it from mock/plugin.ts:
//   const settingsMock = createSettingsMock();
//   const r = settingsMock.handle(method, path, body, url.searchParams); if (r) return send(res, r.status, r.body);
//
// The vault mock NEVER stores secret values: only a fake fingerprint derived
// from the value is kept. Fixtures use RFC 5737 addresses only.

export interface MockResult {
  status: number;
  body?: unknown;
}

type Json = Record<string, unknown>;

interface Listener {
  service: 'web' | 'api' | 'mcp';
  address: string;
  tls: 'self-signed' | 'uploaded' | 'acme';
  allow_any?: boolean;
}

interface SecretMeta {
  id: string;
  name: string;
  kind: string;
  created_at: string;
  updated_at: string;
  fingerprint: string;
  has_passphrase?: boolean;
  integrity: string;
}

const KINDS = ['password', 'ssh_private_key', 'token', 'wifi_psk', 'tls_private_key', 'generic'];
const WILDCARD = new Set(['', '0.0.0.0', '::', '[::]', '*']);

/** FNV-1a based fake fingerprint (the value itself is discarded). */
export function fakeFingerprint(value: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ c, 0x5bd1e995) >>> 0;
  }
  const hex = (h1.toString(16).padStart(8, '0') + h2.toString(16).padStart(8, '0')).toUpperCase();
  return 'SHA256:' + hex.match(/../g)!.join(':');
}

function err(status: number, code: string, message: string, details?: Json): MockResult {
  return { status, body: { error: { code, message, details } } };
}

function hostOf(addr: string): { host: string; port: number } | null {
  const m = /^(\[[^\]]*\]|[^:]*|::):(\d+)$/.exec(addr.trim());
  if (!m) return null;
  return { host: m[1]!, port: Number(m[2]) };
}

export function createSettingsMock(now: () => number = Date.now) {
  let seq = 1000;
  const id = (p: string) => `${p}${(seq++).toString(36).padStart(4, '0')}`;
  const iso = () => new Date(now()).toISOString();

  let listeners: Listener[] = [
    { service: 'web', address: '192.0.2.10:5173', tls: 'self-signed' },
    { service: 'api', address: '192.0.2.10:5173', tls: 'self-signed' },
    { service: 'mcp', address: '127.0.0.1:8443', tls: 'self-signed' },
  ];
  let pending: { id: string; revert_at: string; previous: Listener[]; timer?: ReturnType<typeof setTimeout> } | null = null;
  let acme: Json = { directory_url: 'https://acme.example.org/directory', email: 'ops@example.org', domains: ['csd.example.org'], challenge: 'http-01', enabled: false, status: 'disabled' };
  let general: Json = { timezone: 'Europe/Stockholm', display_ms: true, scrollback_default: 10000 };
  let cert: Json | null = null;
  const soip = new Map<string, Json>();
  const profiles: Record<'ssh' | 'telnet', Json[]> = {
    ssh: [{ id: 'pr-ssh-1', name: 'lab-fw-mgmt', host: '198.51.100.20', port: 22, username: 'admin', password_secret_id: 'sec-0001' }],
    telnet: [{ id: 'pr-tel-1', name: 'old-switch', host: '198.51.100.30', port: 23, username: 'admin' }],
  };
  const secrets: SecretMeta[] = [
    { id: 'sec-0001', name: 'lab-fw-admin', kind: 'password', created_at: '2026-01-02T03:04:05Z', updated_at: '2026-01-02T03:04:05Z', fingerprint: fakeFingerprint('x'), integrity: 'ok' },
    { id: 'sec-0002', name: 'ntfy-token', kind: 'token', created_at: '2026-01-03T03:04:05Z', updated_at: '2026-02-01T03:04:05Z', fingerprint: fakeFingerprint('y'), integrity: 'ok' },
  ];

  const wifi = createWifiMock(now);

  function validateListeners(ls: unknown): string | null {
    if (!Array.isArray(ls)) return 'listeners must be an array';
    for (const l of ls as Listener[]) {
      if (!['web', 'api', 'mcp'].includes(l.service)) return `invalid service ${String(l.service)}`;
      if (!['self-signed', 'uploaded', 'acme'].includes(l.tls)) return `invalid tls ${String(l.tls)}`;
      const h = hostOf(String(l.address ?? ''));
      if (!h || h.port < 1 || h.port > 65535) return `invalid address ${String(l.address)}`;
      if (WILDCARD.has(h.host) && !l.allow_any) return `${l.address}: binding to all interfaces needs allow_any`;
    }
    return null;
  }

  function validSoip(b: Json): string | null {
    if (!b.enabled) return null;
    const bind = String(b.bind_address ?? '');
    if (!bind || WILDCARD.has(bind)) return 'bind_address must be a specific address';
    const port = Number(b.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return 'invalid port';
    if (!['raw', 'rfc2217'].includes(String(b.protocol))) return 'invalid protocol';
    return null;
  }

  function handle(method: string, path: string, body: unknown, _query: URLSearchParams): MockResult | undefined {
    const b = (body ?? {}) as Json;
    const seg = path.split('/').filter(Boolean).map(decodeURIComponent);

    if (path === '/settings/listeners') {
      if (method === 'GET') return { status: 200, body: { listeners, pending: pending ? { id: pending.id, revert_at: pending.revert_at } : undefined } };
      if (method === 'PUT') {
        const e = validateListeners(b.listeners);
        if (e) return err(400, 'invalid_argument', e);
        const prev = listeners;
        listeners = (b.listeners as Listener[]).map((l) => ({ ...l }));
        if (b.confirm_within) {
          const secs = parseInt(String(b.confirm_within), 10) || 120;
          if (pending?.timer) clearTimeout(pending.timer);
          pending = { id: id('lc-'), revert_at: new Date(now() + secs * 1000).toISOString(), previous: prev };
          const pid = pending.id;
          pending.timer = setTimeout(() => {
            if (pending?.id === pid) {
              listeners = pending.previous;
              pending = null;
            }
          }, secs * 1000);
          (pending.timer as { unref?: () => void }).unref?.();
          return { status: 200, body: { listeners, pending: { id: pending.id, revert_at: pending.revert_at } } };
        }
        return { status: 200, body: { listeners } };
      }
    }
    if (path === '/settings/listeners/confirm' && method === 'POST') {
      if (!pending || pending.id !== b.id) return err(404, 'not_found', 'no pending listener change');
      if (pending.timer) clearTimeout(pending.timer);
      pending = null;
      return { status: 204 };
    }
    if (path === '/settings/listeners/revert' && method === 'POST') {
      if (!pending || pending.id !== b.id) return err(404, 'not_found', 'no pending listener change');
      if (pending.timer) clearTimeout(pending.timer);
      listeners = pending.previous;
      pending = null;
      return { status: 204 };
    }
    if (path === '/settings/tls/upload' && method === 'POST') {
      // multipart is not parsed by the mock plugin; pretend a certificate arrived
      cert = { subject: 'CN=csd.example.org', sans: ['csd.example.org', '192.0.2.10'], not_after: new Date(now() + 90 * 864e5).toISOString(), fingerprint: fakeFingerprint(iso()) };
      return { status: 201, body: cert };
    }
    if (path === '/settings/acme') {
      if (method === 'GET') return { status: 200, body: acme };
      if (method === 'PUT') {
        if (b.enabled && (!Array.isArray(b.domains) || b.domains.length === 0)) return err(400, 'invalid_argument', 'domains required');
        acme = { ...b, status: b.enabled ? 'pending' : 'disabled' };
        return { status: 200, body: acme };
      }
    }
    if (path === '/settings/general') {
      if (method === 'GET') return { status: 200, body: general };
      if (method === 'PUT') {
        const sb = Number(b.scrollback_default);
        if (!Number.isInteger(sb) || sb < 100 || sb > 200000) return err(400, 'invalid_argument', 'scrollback_default out of range');
        general = { timezone: String(b.timezone || 'UTC'), display_ms: !!b.display_ms, scrollback_default: sb };
        return { status: 200, body: general };
      }
    }
    if (seg[0] === 'adapters' && seg[2] === 'serial-over-ip' && seg.length === 3) {
      const aid = seg[1]!;
      if (method === 'GET') return { status: 200, body: soip.get(aid) ?? { enabled: false, protocol: 'rfc2217', bind_address: '', port: 0, max_clients: 1 } };
      if (method === 'PUT') {
        const e = validSoip(b);
        if (e) return err(400, 'invalid_argument', e);
        for (const [other, c] of soip) {
          if (other !== aid && c.enabled && b.enabled && c.port === b.port && c.bind_address === b.bind_address) return err(409, 'conflict', `port ${String(b.port)} in use`);
        }
        const v = { enabled: !!b.enabled, protocol: b.protocol, bind_address: b.bind_address, port: Number(b.port), max_clients: Number(b.max_clients) || 1 };
        soip.set(aid, v);
        return { status: 200, body: v };
      }
    }
    if (seg[0] === 'profiles' && (seg[1] === 'ssh' || seg[1] === 'telnet')) {
      const list = profiles[seg[1]];
      if (seg.length === 2 && method === 'GET') return { status: 200, body: { items: list } };
      if (seg.length === 2 && method === 'POST') {
        if (!b.name || !b.host) return err(400, 'invalid_argument', 'name and host required');
        if ('password' in b) return err(400, 'invalid_argument', 'use password_secret_id');
        const p = { ...b, id: id(`pr-${seg[1]}-`) };
        list.push(p);
        return { status: 201, body: p };
      }
      const i = list.findIndex((p) => p.id === seg[2]);
      if (i < 0) return err(404, 'not_found', 'profile not found');
      if (method === 'GET') return { status: 200, body: list[i] };
      if (method === 'PUT') {
        list[i] = { ...b, id: list[i]!.id };
        return { status: 200, body: list[i] };
      }
      if (method === 'DELETE') {
        list.splice(i, 1);
        return { status: 204 };
      }
    }
    if (seg[0] === 'secrets') {
      if (seg.length === 1 && method === 'GET') return { status: 200, body: { items: secrets } };
      if (seg.length === 1 && method === 'POST') {
        const name = String(b.name ?? '').trim();
        const kind = String(b.kind ?? '');
        const value = typeof b.value === 'string' ? b.value : '';
        if (!name || !value) return err(400, 'invalid_argument', 'name and value required');
        if (!KINDS.includes(kind)) return err(400, 'invalid_argument', `invalid kind ${kind}`);
        if (secrets.some((s) => s.name === name)) return err(409, 'conflict', 'name exists');
        const m: SecretMeta = { id: id('sec-'), name, kind, created_at: iso(), updated_at: iso(), fingerprint: fakeFingerprint(value), integrity: 'ok' };
        if (b.passphrase) m.has_passphrase = true;
        secrets.push(m);
        return { status: 201, body: m };
      }
      const s = secrets.find((x) => x.id === seg[1]);
      if (!s) return err(404, 'not_found', 'secret not found');
      if (seg.length === 2 && method === 'GET') return { status: 200, body: s };
      if (seg.length === 2 && method === 'PUT') {
        const value = typeof b.value === 'string' ? b.value : '';
        if (!value) return err(400, 'invalid_argument', 'value required');
        s.fingerprint = fakeFingerprint(value);
        s.updated_at = iso();
        s.has_passphrase = b.passphrase ? true : undefined;
        return { status: 200, body: s };
      }
      if (seg.length === 2 && method === 'DELETE') {
        secrets.splice(secrets.indexOf(s), 1);
        return { status: 204 };
      }
    }
    return wifi.handle(method, path, b, _query);
  }

  return { handle, _state: () => ({ listeners, pending, secrets, profiles, soip, cert, wifi: wifi.state }) };
}

// ---------------------------------------------------------------- Wi-Fi
// Mirrors what csd-app proxies from the host agent: /network/wifi/*
// (wificlient), /services/wifiap/profiles/* (wifiap profiles),
// /services/wifiap (running APs) and /network/transactions/* (merged iface +
// wifi transactions). STRICT like the agent: unknown request fields are
// rejected with 400 after removing the keys the proxy itself consumes
// (`*_ref`, `serve_ui`). Passphrases are accepted but never stored or
// returned (only has_passphrase). Changes that touch the active management
// network return a pending transaction and auto-revert after 90 s.

export interface WifiProfileM {
  id: string;
  name: string;
  connection_id: string;
  managed: boolean;
  storage: string;
  ssid: string;
  hidden: boolean;
  security: string;
  has_passphrase: boolean;
  passphrase_ref?: string;
  autoconnect: boolean;
  autoconnect_priority: number;
  autoconnect_retries: number;
  interface: string;
  ipv4: Json;
  ipv6: Json;
  metered: string;
  mac_randomization: string;
  active: boolean;
  active_device?: string;
  is_management: boolean;
}

export interface ApSpecM {
  id: string;
  interface: string;
  ssid: string;
  security: string;
  channel: number;
  country: string;
  hidden?: boolean;
  confirm_management?: boolean;
  persistent: boolean;
}

interface TxnM {
  id: string;
  interface: string;
  description: string;
  state: string;
  created_at: string;
  deadline: string;
  profiles?: string[];
  snapshot: { profiles: WifiProfileM[]; aps: ApStatusM[] };
}
interface ApStatusM {
  spec: ApSpecM;
  active: boolean;
  state?: string;
}

const PROFILE_REQ = ['name', 'ssid', 'hidden', 'security', 'passphrase', 'autoconnect', 'priority', 'interface', 'ipv4', 'ipv6', 'metered', 'mac_randomization', 'connect', 'revert_after'];
const PROXY_KEYS = ['passphrase_ref', 'serve_ui', 'ap_passphrase_ref'];
const AP_SPEC = ['id', 'interface', 'ssid', 'security', 'channel', 'country', 'hidden', 'confirm_management', 'persistent', 'passphrase'];
const FALLBACK = ['enabled', 'interface', 'ap_profile', 'address', 'range_start', 'range_end', 'after', 'retry_interval', 'client_window'];

/** First key of b not in allowed (proxy-consumed keys are ignored), or undefined. */
export function unknownField(b: Json, allowed: string[]): string | undefined {
  return Object.keys(b).find((k) => !allowed.includes(k) && !PROXY_KEYS.includes(k));
}

/** Seconds → Go duration string ("2m0s"). */
export function goDuration(sec: number): string {
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h) return `${h}h${m}m${s}s`;
  if (m) return `${m}m${s}s`;
  return `${s}s`;
}

/** Go duration string → seconds (NaN when invalid). */
export function parseDur(d: unknown): number {
  if (typeof d !== 'string' || !d) return NaN;
  let total = 0;
  let seen = '';
  for (const m of d.matchAll(/(\d+(?:\.\d+)?)(ms|h|m|s)/g)) {
    seen += m[0];
    const n = Number(m[1]);
    total += m[2] === 'h' ? n * 3600 : m[2] === 'm' ? n * 60 : m[2] === 's' ? n : n / 1000;
  }
  return seen === d ? total : NaN;
}

export function createWifiMock(now: () => number = Date.now) {
  let seq = 100;
  const nid = (p: string) => `${p}${(++seq).toString(36)}`;
  const iso = (off = 0) => new Date(now() + off).toISOString();
  const radios = [
    { interface: 'wlan0', phy: 'phy0', modes: ['managed', 'AP'], supports_ap: true, concurrent_ap_station: false, bands: ['2.4GHz', '5GHz'], nm_state: 'connected', management: true },
    { interface: 'wlan1', phy: 'phy1', modes: ['managed', 'AP', 'monitor'], supports_ap: true, concurrent_ap_station: true, bands: ['2.4GHz'], nm_state: 'disconnected', management: false },
  ];
  const mk = (p: Partial<WifiProfileM> & Pick<WifiProfileM, 'id' | 'ssid'>): WifiProfileM => ({
    name: p.ssid,
    connection_id: p.ssid,
    managed: true,
    storage: 'csd-keyfile',
    hidden: false,
    security: 'wpa2-psk',
    has_passphrase: false,
    autoconnect: true,
    autoconnect_priority: 0,
    autoconnect_retries: -1,
    interface: 'wlan0',
    ipv4: { method: 'auto' },
    ipv6: { method: 'auto' },
    metered: 'unknown',
    mac_randomization: 'default',
    active: false,
    is_management: false,
    ...p,
  });
  let profiles: WifiProfileM[] = [
    mk({ id: 'wf-1', ssid: 'Lab-Mgmt', has_passphrase: true, autoconnect_priority: 30, active: true, active_device: 'wlan0', is_management: true }),
    mk({ id: 'wf-2', ssid: 'Site-B', security: 'wpa3-sae', has_passphrase: true, autoconnect_priority: 20, ipv4: { method: 'manual', address: '198.51.100.50/24', gateway: '198.51.100.1', dns: ['198.51.100.53'] } }),
    mk({ id: 'wf-3', ssid: 'Corp-8021X', security: 'wpa2-enterprise', autoconnect: false, autoconnect_priority: 10, managed: false, storage: 'netplan', name: 'netplan-wlan0-Corp-8021X' }),
  ];
  const signals: Record<string, number> = { 'wf-1': 78 };
  const scan = [
    { in_use: true, ssid: 'Lab-Mgmt', bssid: '02:00:00:00:00:01', channel: 36, freq_mhz: 5180, rate_mbps: 270, signal: 78, security: 'wpa2-psk', interface: 'wlan0', known_profile: 'wf-1' },
    { in_use: false, ssid: 'Guest', bssid: '02:00:00:00:00:02', channel: 6, freq_mhz: 2437, rate_mbps: 130, signal: 41, security: 'none', interface: 'wlan0' },
    { in_use: false, ssid: 'Warehouse', bssid: '02:00:00:00:00:03', channel: 11, freq_mhz: 2462, rate_mbps: 65, signal: 22, security: 'wpa3-sae', interface: 'wlan1' },
  ];
  let aps: ApStatusM[] = [{ spec: { id: 'rescue-ap', interface: 'wlan1', ssid: 'csd-rescue', security: 'wpa2', channel: 6, country: 'SE', persistent: false }, active: false }];
  /** AP ids with a vault passphrase (proxy side; never returned). */
  const apSecrets = new Set<string>(['rescue-ap']);
  let fallback: Json = { enabled: false, after: '2m0s', retry_interval: '5m0s', client_window: '1m0s' };
  let serveUi = false;
  let hasApPassphrase = false;
  const txns = new Map<string, TxnM>();
  const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;
  const mgmt = () => profiles.find((p) => p.is_management && p.active);
  const pub = (t: TxnM) => {
    const { snapshot: _s, ...rest } = t;
    return rest;
  };

  /** Apply; when risky, record a pending transaction (ChangeResult.pending). */
  function guard(iface: string, risky: boolean, description: string, apply: () => unknown, ids: string[] = []): MockResult {
    if (!risky) {
      const r = apply();
      return { status: 200, body: { applied: true, pending: false, ...(r && typeof r === 'object' ? (r as Json) : {}) } };
    }
    const snapshot = { profiles: clone(profiles), aps: clone(aps) };
    const r = apply();
    const t: TxnM = { id: nid('wtx-'), interface: iface, description, state: 'pending', created_at: iso(), deadline: iso(90_000), profiles: ids, snapshot };
    txns.set(t.id, t);
    return { status: 200, body: { applied: true, pending: true, transaction: pub(t), ...(r && typeof r === 'object' ? (r as Json) : {}) } };
  }
  function expire() {
    for (const t of txns.values()) {
      if (Date.parse(t.deadline) <= now()) {
        profiles = t.snapshot.profiles;
        aps = t.snapshot.aps;
        txns.delete(t.id);
      }
    }
  }
  function request(b: Json, cur?: WifiProfileM): WifiProfileM | string {
    const bad = unknownField(b, PROFILE_REQ);
    if (bad) return `json: unknown field "${bad}"`;
    const ssid = String(b.ssid ?? '');
    if (!ssid || new TextEncoder().encode(ssid).length > 32) return 'ssid must be 1..32 bytes of UTF-8';
    const security = String(b.security ?? 'wpa2-psk');
    if (!['none', 'wpa2-psk', 'wpa3-sae'].includes(security)) return 'security must be none, wpa2-psk or wpa3-sae';
    const psk = security !== 'none';
    const has = !!b.passphrase || !!b.passphrase_ref || (!!cur?.has_passphrase && cur.security === security);
    if (psk && !has) return 'passphrase required';
    if (b.passphrase && (String(b.passphrase).length < 8 || String(b.passphrase).length > (security === 'wpa3-sae' ? 128 : 63))) return 'passphrase must be 8..63 characters';
    const ip = (b.ipv4 ?? { method: 'auto' }) as Json;
    if (ip.method !== 'manual' && (ip.address || ip.gateway)) return 'ipv4.address/gateway require ipv4.method manual';
    if (typeof b.priority === 'number' && (b.priority < -999 || b.priority > 999)) return 'priority must be -999..999';
    return mk({
      ...(cur ?? {}),
      id: cur?.id ?? nid('wf-'),
      name: String(b.name ?? ssid),
      connection_id: String(b.name ?? ssid),
      ssid,
      hidden: b.hidden === true,
      security,
      has_passphrase: psk && has,
      passphrase_ref: b.passphrase_ref ? String(b.passphrase_ref) : cur?.passphrase_ref,
      autoconnect: b.autoconnect !== false,
      autoconnect_priority: typeof b.priority === 'number' ? b.priority : (cur?.autoconnect_priority ?? Math.min(0, ...profiles.map((p) => p.autoconnect_priority)) - 10),
      interface: String(b.interface ?? ''),
      ipv4: { method: 'auto', ...ip },
      managed: true,
      storage: 'csd-keyfile',
    });
  }
  function profileView(p: WifiProfileM): Json {
    return { ...p };
  }
  function status(): Json {
    return {
      devices: radios.map((r) => {
        const p = profiles.find((x) => x.active && (x.active_device ?? x.interface) === r.interface);
        return {
          interface: r.interface,
          state: p ? 'connected' : 'disconnected',
          state_code: p ? 100 : 30,
          connection: p?.name,
          connection_uuid: p?.id,
          ssid: p?.ssid,
          signal: p ? (signals[p.id] ?? 55) : undefined,
          addresses: p ? ['192.0.2.77/24'] : [],
          management: !!p?.is_management,
        };
      }),
    };
  }
  function roamingStatus(): Json {
    const m = mgmt();
    const inRange = new Set(scan.map((s) => s.ssid));
    const ordered = [...profiles].sort((a, b) => b.autoconnect_priority - a.autoconnect_priority);
    const win = ordered.find((p) => p.autoconnect && inRange.has(p.ssid));
    return {
      config: { fallback: { ...fallback, serve_ui: serveUi } },
      has_ap_passphrase: hasApPassphrase,
      phase: fallback.enabled ? (m ? 'client' : 'ap') : 'disabled',
      connected: !!m,
      active_profile: m?.id,
      fallback_active: false,
      concurrent_ap_station: false,
      candidates: ordered.map((p) => ({
        id: p.id,
        name: p.name,
        ssid: p.ssid,
        priority: p.autoconnect_priority,
        managed: p.managed,
        autoconnect: p.autoconnect,
        hidden: p.hidden,
        in_range: inRange.has(p.ssid),
        last_seen: inRange.has(p.ssid) ? iso() : p.ssid === 'Site-B' ? '2026-01-02T03:04:05Z' : undefined,
        active: p.active,
      })),
      would_win: win?.id,
      serve_ui: serveUi,
    };
  }
  function putRoaming(b: Json): MockResult {
    const bad = unknownField(b, ['fallback', 'ap_passphrase', 'clear_ap_passphrase']);
    if (bad) return err(400, 'invalid_argument', `json: unknown field "${bad}"`);
    const f = (b.fallback ?? {}) as Json;
    const badF = unknownField(f, FALLBACK);
    if (badF) return err(400, 'invalid_argument', `json: unknown field "fallback.${badF}"`);
    const next: Json = { after: '2m0s', retry_interval: '5m0s', client_window: '1m0s' };
    for (const k of FALLBACK) if (f[k] !== undefined) next[k] = f[k];
    next.enabled = f.enabled === true;
    if (next.enabled) {
      if (typeof next.interface !== 'string' || !radios.some((r) => r.interface === next.interface)) return err(400, 'invalid_argument', 'fallback.interface is required');
      const ap = aps.find((a) => a.spec.id === next.ap_profile);
      if (!ap) return err(400, 'invalid_argument', 'fallback.ap_profile is required');
      if (!/^(\d{1,3}\.){3}\d{1,3}\/(\d|[12]\d|30)$/.test(String(next.address ?? ''))) return err(400, 'invalid_argument', 'fallback.address must be an IPv4 host address with prefix /8../30, e.g. 192.0.2.1/24');
      for (const [k, lo, hi] of [
        ['after', 30, 3600],
        ['retry_interval', 60, 86400],
        ['client_window', 20, 600],
      ] as const) {
        const v = parseDur(next[k]);
        if (!(v >= lo && v <= hi)) return err(400, 'invalid_argument', `fallback.${k} must be between ${goDuration(lo)} and ${goDuration(hi)}`);
        next[k] = goDuration(v);
      }
      const pass = b.ap_passphrase ? String(b.ap_passphrase) : '';
      if (pass && (pass.length < 8 || pass.length > 63)) return err(400, 'invalid_argument', 'ap_passphrase must be 8..63 characters');
      if (!pass && !b.ap_passphrase_ref && !hasApPassphrase && !apSecrets.has(ap.spec.id)) return err(400, 'invalid_argument', 'fallback AP passphrase required');
    }
    if (b.ap_passphrase || b.ap_passphrase_ref) hasApPassphrase = true;
    if (b.clear_ap_passphrase === true) hasApPassphrase = false;
    // serve_ui may arrive top-level and/or nested; nested wins, default false (stored app-side).
    serveUi = typeof f.serve_ui === 'boolean' ? f.serve_ui : b.serve_ui === true;
    fallback = next;
    return { status: 200, body: roamingStatus() };
  }
  function putAp(id: string, b: Json): MockResult {
    const bad = unknownField(b, AP_SPEC);
    if (bad) return err(400, 'invalid_argument', `json: unknown field "${bad}"`);
    if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(id)) return err(400, 'invalid_argument', 'invalid profile id');
    if (b.id && b.id !== id) return err(400, 'invalid_argument', 'body id does not match path');
    if (!b.ssid || !b.interface) return err(400, 'invalid_argument', 'ssid and interface required');
    if (!['wpa2', 'wpa3', 'wpa2-wpa3'].includes(String(b.security))) return err(400, 'invalid_argument', 'security must be wpa2, wpa3 or wpa2-wpa3');
    if (!/^[A-Z]{2}$/.test(String(b.country ?? ''))) return err(400, 'invalid_argument', 'country must be an ISO 3166-1 alpha-2 code');
    const cur = aps.find((a) => a.spec.id === id);
    if (b.passphrase || b.passphrase_ref) apSecrets.add(id);
    const spec: ApSpecM = { id, interface: String(b.interface), ssid: String(b.ssid), security: String(b.security), channel: Number(b.channel ?? 6), country: String(b.country), persistent: b.persistent === true };
    if (b.hidden === true) spec.hidden = true;
    if (cur) cur.spec = spec;
    else aps.push({ spec, active: false });
    return { status: 200, body: aps.find((a) => a.spec.id === id) };
  }

  function handle(method: string, path: string, b: Json, query: URLSearchParams): MockResult | undefined {
    expire();
    const seg = path.split('/').filter(Boolean).map(decodeURIComponent);
    if (seg[0] === 'network' && seg[1] === 'transactions') {
      if (seg.length === 2 && method === 'GET') return { status: 200, body: { items: [...txns.values()].map((t) => ({ ...pub(t), kind: 'wifi' })) } };
      const t = txns.get(seg[2] ?? '');
      if (!t) return err(404, 'not_found', 'transaction not found or already expired');
      if (method === 'POST' && seg[3] === 'confirm') {
        txns.delete(t.id);
        return { status: 200, body: { ...pub(t), state: 'confirmed' } };
      }
      if (method === 'POST' && seg[3] === 'revert') {
        profiles = t.snapshot.profiles;
        aps = t.snapshot.aps;
        txns.delete(t.id);
        return { status: 200, body: { ...pub(t), state: 'reverted' } };
      }
      return undefined;
    }
    if (seg[0] === 'services' && seg[1] === 'wifiap') {
      // Plain /services/wifiap lists running APs (wifiap.Status).
      if (seg.length === 2 && method === 'GET') return { status: 200, body: { items: aps.filter((a) => a.active).map((a) => ({ spec: a.spec, state: 'running' })) } };
      if (seg[2] !== 'profiles') return undefined;
      if (seg.length === 3 && method === 'GET') return { status: 200, body: { items: aps } };
      const id = seg[3] ?? '';
      if (seg.length === 4 && method === 'PUT') return putAp(id, b);
      const a = aps.find((x) => x.spec.id === id);
      if (!a) return err(404, 'not_found', 'AP profile not found');
      if (seg.length === 4 && method === 'GET') return { status: 200, body: a };
      if (seg.length === 4 && method === 'DELETE') {
        if (a.active) return err(409, 'conflict', 'deactivate the AP first');
        aps = aps.filter((x) => x !== a);
        apSecrets.delete(id);
        return { status: 204 };
      }
      if (method === 'POST' && (seg[4] === 'activate' || seg[4] === 'deactivate')) {
        const on = seg[4] === 'activate';
        if (on) {
          const bad = unknownField(b, ['passphrase', 'persistent']);
          if (bad) return err(400, 'invalid_argument', `json: unknown field "${bad}"`);
          if (!b.passphrase && !apSecrets.has(id)) return err(400, 'invalid_argument', 'passphrase required');
        }
        const radio = radios.find((r) => r.interface === a.spec.interface);
        const risky = on && mgmt()?.active_device === a.spec.interface && !radio?.concurrent_ap_station;
        return guard(a.spec.interface, risky, `activate AP ${id}`, () => {
          if (on) for (const x of aps) if (x.spec.interface === a.spec.interface) x.active = false;
          a.active = on;
          a.state = on ? 'running' : undefined;
          return { ...a };
        });
      }
      return undefined;
    }
    if (seg[0] !== 'network' || seg[1] !== 'wifi') return undefined;
    const sub = seg.slice(2);
    if (sub[0] === 'interfaces' && method === 'GET') return { status: 200, body: { items: radios } };
    if (sub[0] === 'status' && method === 'GET') return { status: 200, body: status() };
    if (sub[0] === 'scan' && method === 'GET') {
      const i = query.get('interface');
      return { status: 200, body: { items: i ? scan.filter((s) => s.interface === i) : scan } };
    }
    if (sub[0] === 'roaming') {
      if (method === 'GET') return { status: 200, body: roamingStatus() };
      if (method === 'PUT') return putRoaming(b);
      return undefined;
    }
    if (sub[0] !== 'profiles') return undefined;
    if (sub.length === 1 && method === 'GET') return { status: 200, body: { items: profiles.map(profileView) } };
    if (sub.length === 1 && method === 'POST') {
      const p = request(b);
      if (typeof p === 'string') return err(400, 'invalid_argument', p);
      profiles.push(p);
      return { status: 201, body: { applied: true, pending: false, profile: profileView(p) } };
    }
    if (sub[1] === 'bulk' && method === 'POST') {
      const bad = unknownField(b, ['profiles']);
      if (bad) return err(400, 'invalid_argument', `json: unknown field "${bad}"`);
      const list = Array.isArray(b.profiles) ? (b.profiles as Json[]) : [];
      if (list.length === 0 || list.length > 32) return err(400, 'invalid_argument', 'profiles must contain 1..32 entries');
      const items = list.map((x) => {
        const name = String(x.name ?? x.ssid ?? '');
        const p = request(x);
        if (typeof p === 'string') return { name, error: { code: 'invalid_argument', message: p } };
        if (profiles.some((o) => o.ssid === p.ssid && o.interface === p.interface)) return { name, error: { code: 'conflict', message: 'already saved' } };
        profiles.push(p);
        return { name, id: p.id, ...(p.has_passphrase ? { has_passphrase: true } : {}), ...(p.passphrase_ref ? { passphrase_ref: p.passphrase_ref } : {}) };
      });
      return { status: 200, body: { items } };
    }
    if (sub[1] === 'export' && method === 'GET') {
      const own = [...profiles].filter((p) => p.managed).sort((a, b) => b.autoconnect_priority - a.autoconnect_priority);
      return {
        status: 200,
        body: { version: 1, profiles: own.map((p) => ({ name: p.name, ssid: p.ssid, hidden: p.hidden, security: p.security, autoconnect: p.autoconnect, priority: p.autoconnect_priority, interface: p.interface, ipv4: p.ipv4, ipv6: p.ipv6 })) },
      };
    }
    if (sub[1] === 'order' && method === 'PUT') {
      // Every csd-managed profile exactly once; external (netplan / other NM) profiles are not orderable.
      const bad = unknownField(b, ['ids']);
      if (bad) return err(400, 'invalid_argument', `json: unknown field "${bad}"`);
      const ids = (b.ids as string[] | undefined) ?? [];
      const own = profiles.filter((p) => p.managed);
      if (ids.length !== own.length || new Set(ids).size !== ids.length || !ids.every((id) => own.some((p) => p.id === id))) return err(400, 'invalid_argument', 'ids must list every csd-managed profile exactly once');
      ids.forEach((id, i) => (own.find((p) => p.id === id)!.autoconnect_priority = 700 - i * 10));
      return { status: 200, body: { items: own.map(profileView) } };
    }
    const p = profiles.find((x) => x.id === sub[1]);
    if (!p) return err(404, 'not_found', 'profile not found');
    const risky = p.is_management && p.active;
    if (sub.length === 2 && method === 'GET') return { status: 200, body: profileView(p) };
    if (sub.length === 2 && method === 'PUT') {
      if (!p.managed) return err(409, 'conflict', 'profile is not managed by csd (adopt it first)');
      const n = request(b, p);
      if (typeof n === 'string') return err(400, 'invalid_argument', n);
      return guard(p.interface, risky, `update ${p.ssid}`, () => ({ profile: profileView(Object.assign(p, n)) }), [p.id]);
    }
    if (sub.length === 2 && method === 'DELETE') {
      if (!p.managed) return err(409, 'conflict', 'profile is not managed by csd');
      if (p.is_management && !profiles.some((o) => o.id !== p.id && o.interface === p.interface && o.autoconnect)) return err(409, 'conflict', 'cannot delete the last management network');
      return guard(p.interface, risky, `delete ${p.ssid}`, () => {
        profiles = profiles.filter((x) => x !== p);
      });
    }
    if (method === 'POST' && sub[2] === 'connect') {
      const m = mgmt();
      const dev = p.interface || 'wlan0';
      return guard(dev, !!m && m.id !== p.id && (m.active_device ?? m.interface) === dev, `connect ${p.ssid}`, () => {
        for (const o of profiles) if ((o.active_device ?? o.interface) === dev) o.active = false;
        p.active = true;
        p.active_device = dev;
        return { profile: profileView(p) };
      });
    }
    if (method === 'POST' && sub[2] === 'disconnect') {
      return guard(p.interface, risky, `disconnect ${p.ssid}`, () => {
        p.active = false;
        return { profile: profileView(p) };
      });
    }
    if (method === 'POST' && sub[2] === 'adopt') {
      const bad = unknownField(b, ['name', 'passphrase', 'disable_original', 'priority']);
      if (bad) return err(400, 'invalid_argument', `json: unknown field "${bad}"`);
      if (p.managed) return err(409, 'conflict', 'profile is already managed by csd');
      // The copy gets a new UUID; the original stays (external) with autoconnect=no.
      const copy = mk({ ...clone(p), id: nid('wf-'), name: String(b.name ?? p.ssid), connection_id: String(b.name ?? p.ssid), managed: true, storage: 'csd-keyfile', active: false, active_device: undefined });
      if (b.disable_original !== false) p.autoconnect = false;
      profiles.push(copy);
      return { status: 200, body: { applied: true, pending: false, profile: profileView(copy) } };
    }
    return undefined;
  }

  return { handle, state: () => ({ profiles, aps, roaming: { fallback, serve_ui: serveUi, has_ap_passphrase: hasApPassphrase }, txns, apSecrets }) };
}
