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
    return undefined;
  }

  return { handle, _state: () => ({ listeners, pending, secrets, profiles, soip, cert }) };
}
