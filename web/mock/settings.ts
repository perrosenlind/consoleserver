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
// /network/wifi/*, /services/wifiap, /network/transactions/*. Passphrases are
// accepted but never stored or returned (only has_passphrase). Changes that
// touch the active management network return {transaction} and auto-revert
// after 90 s unless confirmed.

interface WifiProfileM {
  id: string;
  ssid: string;
  hidden: boolean;
  security: string;
  has_passphrase: boolean;
  passphrase_ref?: string;
  autoconnect: boolean;
  priority: number;
  interface: string;
  ipv4: Json;
  active: boolean;
  signal?: number;
  is_management: boolean;
  csd_managed: boolean;
}

export function createWifiMock(now: () => number = Date.now) {
  let seq = 100;
  const nid = (p: string) => `${p}${(++seq).toString(36)}`;
  const iso = (off = 0) => new Date(now() + off).toISOString();
  const interfaces = [
    { name: 'wlan0', driver: 'brcmfmac', capabilities: { sta: true, ap: true, ap_sta_concurrent: false, bands: ['2.4GHz', '5GHz'] }, state: 'connected' },
    { name: 'wlan1', driver: 'mt7601u', capabilities: { sta: true, ap: true, ap_sta_concurrent: true, bands: ['2.4GHz'] }, state: 'disconnected' },
  ];
  let profiles: WifiProfileM[] = [
    { id: 'wf-1', ssid: 'Lab-Mgmt', hidden: false, security: 'wpa2-psk', has_passphrase: true, autoconnect: true, priority: 30, interface: 'wlan0', ipv4: { method: 'auto' }, active: true, signal: -52, is_management: true, csd_managed: true },
    { id: 'wf-2', ssid: 'Site-B', hidden: false, security: 'wpa3-sae', has_passphrase: true, autoconnect: true, priority: 20, interface: 'wlan0', ipv4: { method: 'manual', address: '198.51.100.50/24', gateway: '198.51.100.1', dns: ['198.51.100.53'] }, active: false, is_management: false, csd_managed: true },
    { id: 'wf-3', ssid: 'Corp-8021X', hidden: false, security: 'wpa2-enterprise', has_passphrase: false, autoconnect: false, priority: 10, interface: 'wlan0', ipv4: { method: 'auto' }, active: false, is_management: false, csd_managed: false },
  ];
  const scan = [
    { ssid: 'Lab-Mgmt', bssid: '02:00:00:00:00:01', signal: -52, channel: 36, security: 'wpa2-psk', interface: 'wlan0' },
    { ssid: 'Guest', bssid: '02:00:00:00:00:02', signal: -71, channel: 6, security: 'none', interface: 'wlan0' },
    { ssid: 'Warehouse', bssid: '02:00:00:00:00:03', signal: -80, channel: 11, security: 'wpa3-sae', interface: 'wlan1' },
  ];
  let aps: Json[] = [
    { id: 'ap-1', name: 'Rescue AP', interface: 'wlan1', ssid: 'csd-rescue', security: 'wpa2-psk', has_passphrase: true, channel: 6, band: '2.4GHz', hidden: false, address_cidr: '192.0.2.1/24', active: false },
  ];
  let roaming: Json = { fallback: { enabled: false, ap_profile_id: 'ap-1', timeout_s: 120, retry_interval_s: 300, serve_ui: false }, serve_ui: false };
  const txns = new Map<string, { id: string; expires_at: string; interface?: string; snapshot: { profiles: WifiProfileM[]; aps: Json[] } }>();
  const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;
  const mgmt = () => profiles.find((p) => p.is_management && p.active);

  function guard(iface: string | undefined, risky: boolean, apply: () => unknown): MockResult {
    if (!risky) return { status: 200, body: apply() ?? undefined };
    const snapshot = { profiles: clone(profiles), aps: clone(aps) };
    apply();
    const t = { id: nid('tx-'), expires_at: iso(90_000), interface: iface, snapshot };
    txns.set(t.id, t);
    return { status: 202, body: { applied: true, pending: true, transaction: { id: t.id, kind: 'wifi', expires_at: t.expires_at, interface: iface } } };
  }
  function expire() {
    for (const t of txns.values()) {
      if (Date.parse(t.expires_at) <= now()) {
        profiles = t.snapshot.profiles;
        aps = t.snapshot.aps;
        txns.delete(t.id);
      }
    }
  }
  function input(b: Json, cur?: WifiProfileM): WifiProfileM | string {
    const ssid = String(b.ssid ?? '');
    if (!ssid) return 'ssid required';
    const security = String(b.security ?? 'wpa2-psk');
    if (!['none', 'wpa2-psk', 'wpa3-sae'].includes(security) && security !== cur?.security) return `unsupported security ${security}`;
    const psk = security === 'wpa2-psk' || security === 'wpa3-sae';
    const has = !!b.passphrase || !!b.passphrase_ref || (!!cur?.has_passphrase && cur.security === security);
    if (psk && !has) return 'passphrase required';
    if (b.passphrase && (String(b.passphrase).length < 8 || String(b.passphrase).length > 63)) return 'passphrase must be 8-63 characters';
    return {
      id: cur?.id ?? nid('wf-'),
      ssid,
      hidden: !!b.hidden,
      security,
      has_passphrase: psk && has,
      passphrase_ref: b.passphrase_ref ? String(b.passphrase_ref) : undefined,
      autoconnect: b.autoconnect !== false,
      priority: typeof b.priority === 'number' ? b.priority : (cur?.priority ?? Math.min(0, ...profiles.map((p) => p.priority)) - 10),
      interface: String(b.interface ?? 'wlan0'),
      ipv4: (b.ipv4 as Json) ?? { method: 'auto' },
      active: cur?.active ?? false,
      signal: cur?.signal,
      is_management: cur?.is_management ?? false,
      csd_managed: true,
    };
  }

  function status(): Json {
    return {
      management_interface: mgmt()?.interface,
      interfaces: interfaces.map((i) => {
        const p = profiles.find((x) => x.active && x.interface === i.name);
        return { interface: i.name, state: p ? 'connected' : 'disconnected', ssid: p?.ssid, signal: p?.signal, ipv4: p ? '192.0.2.77/24' : undefined, profile_id: p?.id };
      }),
    };
  }

  function handle(method: string, path: string, b: Json, query: URLSearchParams): MockResult | undefined {
    expire();
    const seg = path.split('/').filter(Boolean).map(decodeURIComponent);
    if (seg[0] === 'network' && seg[1] === 'transactions') {
      if (seg.length === 2 && method === 'GET') return { status: 200, body: { items: [...txns.values()].map(({ snapshot: _s, ...t }) => ({ ...t, kind: 'wifi', state: 'pending' })) } };
      const t = txns.get(seg[2] ?? '');
      if (!t) return err(404, 'not_found', 'transaction not found or already expired');
      if (method === 'POST' && seg[3] === 'confirm') {
        txns.delete(t.id);
        return { status: 204 };
      }
      if (method === 'POST' && seg[3] === 'revert') {
        profiles = t.snapshot.profiles;
        aps = t.snapshot.aps;
        txns.delete(t.id);
        return { status: 204 };
      }
      return undefined;
    }
    if (seg[0] === 'services' && seg[1] === 'wifiap') {
      if (seg.length === 2 && method === 'GET') return { status: 200, body: { items: aps } };
      if (seg.length === 2 && method === 'POST') {
        if (!b.name || !b.ssid) return err(400, 'invalid_argument', 'name and ssid required');
        const { passphrase, ...rest } = b;
        const a = { ...rest, id: nid('ap-'), has_passphrase: !!passphrase || !!b.passphrase_ref, active: false };
        aps.push(a);
        return { status: 201, body: a };
      }
      const a = aps.find((x) => x.id === seg[2]);
      if (!a) return err(404, 'not_found', 'AP profile not found');
      if (seg.length === 3 && method === 'PUT') {
        const { passphrase, ...rest } = b;
        Object.assign(a, rest, { has_passphrase: !!passphrase || !!b.passphrase_ref || !!a.has_passphrase });
        return { status: 200, body: a };
      }
      if (seg.length === 3 && method === 'DELETE') {
        if (a.active) return err(409, 'conflict', 'deactivate the AP first');
        aps = aps.filter((x) => x !== a);
        return { status: 204 };
      }
      if (method === 'POST' && (seg[3] === 'activate' || seg[3] === 'deactivate')) {
        const on = seg[3] === 'activate';
        const radio = interfaces.find((i) => i.name === a.interface);
        const risky = on && mgmt()?.interface === a.interface && !radio?.capabilities.ap_sta_concurrent;
        return guard(String(a.interface), risky, () => {
          if (on) for (const x of aps) if (x.interface === a.interface) x.active = false;
          a.active = on;
          return a;
        });
      }
      return undefined;
    }
    if (seg[0] !== 'network' || seg[1] !== 'wifi') return undefined;
    const sub = seg.slice(2);
    if (sub[0] === 'interfaces' && method === 'GET') return { status: 200, body: { items: interfaces } };
    if (sub[0] === 'status' && method === 'GET') return { status: 200, body: status() };
    if (sub[0] === 'scan' && method === 'GET') {
      const i = query.get('interface');
      return { status: 200, body: { items: i ? scan.filter((s) => s.interface === i) : scan } };
    }
    if (sub[0] === 'roaming') {
      if (method === 'GET') {
        const last_seen: Record<string, string> = { 'Site-B': '2026-01-02T03:04:05Z' };
        for (const s of scan) last_seen[s.ssid] = iso();
        return { status: 200, body: { ...roaming, status: { state: mgmt() ? 'client' : 'searching', last_seen, candidate: mgmt()?.ssid } } };
      }
      if (method === 'PUT') {
        const f = (b.fallback ?? {}) as Json;
        if (f.enabled) {
          const ap = aps.find((x) => x.id === f.ap_profile_id);
          if (!ap || !ap.has_passphrase) return err(400, 'invalid_argument', 'fallback AP profile with a passphrase required');
        }
        const fb = { ...(roaming.fallback as Json), ...f };
        // serve_ui may arrive top-level and/or nested; nested wins, default false.
        const serve_ui = typeof f.serve_ui === 'boolean' ? f.serve_ui : b.serve_ui === true;
        roaming = { fallback: { ...fb, serve_ui }, serve_ui };
        return { status: 200, body: roaming };
      }
      return undefined;
    }
    if (sub[0] !== 'profiles') return undefined;
    if (sub.length === 1 && method === 'GET') return { status: 200, body: { items: profiles } };
    if (sub.length === 1 && method === 'POST') {
      const p = input(b);
      if (typeof p === 'string') return err(400, 'invalid_argument', p);
      profiles.push(p);
      return { status: 201, body: p };
    }
    if (sub[1] === 'bulk' && method === 'POST') {
      const list = Array.isArray(b.profiles) ? (b.profiles as Json[]) : [];
      const created: WifiProfileM[] = [];
      const errors: { index: number; error: string }[] = [];
      list.forEach((x, index) => {
        const p = input(x);
        if (typeof p === 'string') errors.push({ index, error: p });
        else if (profiles.some((o) => o.ssid === p.ssid && o.interface === p.interface)) errors.push({ index, error: 'already saved' });
        else {
          profiles.push(p);
          created.push(p);
        }
      });
      return { status: 200, body: { created: created.length, profiles: created, errors } };
    }
    if (sub[1] === 'order' && method === 'PUT') {
      // Every csd-managed profile exactly once; external (netplan / other NM) profiles are not orderable.
      const ids = (b.ids as string[] | undefined) ?? [];
      const own = profiles.filter((p) => p.csd_managed);
      if (ids.length !== own.length || new Set(ids).size !== ids.length || !ids.every((id) => own.some((p) => p.id === id))) return err(400, 'invalid_argument', 'ids must list every csd profile exactly once');
      ids.forEach((id, i) => (own.find((p) => p.id === id)!.priority = (ids.length - i) * 10));
      return { status: 200, body: { ids } };
    }
    const p = profiles.find((x) => x.id === sub[1]);
    if (!p) return err(404, 'not_found', 'profile not found');
    const risky = p.is_management && p.active;
    if (sub.length === 2 && method === 'GET') return { status: 200, body: p };
    if (sub.length === 2 && method === 'PUT') {
      if (!p.csd_managed) return err(409, 'conflict', 'profile is managed outside csd');
      const n = input(b, p);
      if (typeof n === 'string') return err(400, 'invalid_argument', n);
      return guard(p.interface, risky, () => Object.assign(p, n));
    }
    if (sub.length === 2 && method === 'DELETE') {
      if (p.is_management && !profiles.some((o) => o.id !== p.id && o.interface === p.interface && o.autoconnect)) return err(409, 'conflict', 'cannot delete the last management network');
      const r = guard(p.interface, risky, () => {
        profiles = profiles.filter((x) => x !== p);
      });
      return r.status === 200 ? { status: 204 } : r;
    }
    if (method === 'POST' && sub[2] === 'connect') {
      const m = mgmt();
      return guard(p.interface, !!m && m.id !== p.id && m.interface === p.interface, () => {
        for (const o of profiles) if (o.interface === p.interface) o.active = false;
        p.active = true;
        p.signal = scan.find((s) => s.ssid === p.ssid)?.signal ?? -70;
        return p;
      });
    }
    if (method === 'POST' && sub[2] === 'adopt') {
      if (p.csd_managed) return err(409, 'conflict', 'profile is already managed by csd');
      return guard(p.interface, risky, () => {
        p.csd_managed = true;
        return { applied: true, pending: false, profile: p };
      });
    }
    if (method === 'POST' && sub[2] === 'disconnect') {
      return guard(p.interface, risky, () => {
        p.active = false;
        return p;
      });
    }
    return undefined;
  }

  return { handle, state: () => ({ profiles, aps, roaming, txns }) };
}
