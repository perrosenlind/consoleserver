// Dev-only fake of /api/v1/auth/** (ADR-028 §9) plus the login gate for every other /api/v1 route,
// so `npm run dev:mock` starts at the login screen. Everything is in memory and the accounts below
// are throwaway development fixtures (never real credentials). Passkeys are stubbed.
//
//   admin / admin        admin, must change password at first sign-in
//   operator / operator  operator
//   viewer / viewer      viewer
//
// Mount it FIRST in the plugin list: the other mocks answer /api/v1 themselves.

import { randomBytes } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Plugin } from 'vite';

type Json = Record<string, unknown>;
type Role = 'admin' | 'operator' | 'viewer';
const RANK: Record<Role, number> = { viewer: 0, operator: 1, admin: 2 };

interface MUser {
  id: string;
  username: string;
  display_name: string;
  role: Role;
  password: string;
  disabled: boolean;
  must_change_password: boolean;
  passkeys: { id: string; name: string; created_at: string; last_used_at?: string }[];
  tokens: { id: string; name: string; role: Role; created_at: string; expires_at?: string; last_used_at?: string }[];
  created_at: string;
  last_login_at?: string;
}
interface MSession {
  id: string;
  user: string;
  created_at: string;
  last_seen_at: string;
  user_agent: string;
}

const COOKIE = 'csd_session';
const now = () => new Date().toISOString();
const rid = (n = 6) => randomBytes(n).toString('hex');

export function createAuthMock() {
  const users = new Map<string, MUser>();
  const sessions = new Map<string, MSession>();
  let settings = {
    webauthn: { rp_id: '', rp_display_name: 'Console Server', origins: [] as string[] },
    policy: { require_passkey: 'off' },
    session: { idle_timeout: '8h', max_lifetime: '168h' },
  };
  const add = (username: string, role: Role, must = false) => {
    const u: MUser = { id: 'u-' + username, username, display_name: username[0]!.toUpperCase() + username.slice(1), role, password: username, disabled: false, must_change_password: must, passkeys: [], tokens: [], created_at: now() };
    users.set(u.id, u);
  };
  add('admin', 'admin', true);
  add('operator', 'operator');
  add('viewer', 'viewer');

  const me = (u: MUser, s?: MSession) => ({
    id: u.id,
    username: u.username,
    display_name: u.display_name,
    role: u.role,
    provider: 'local',
    auth_method: 'password',
    must_change_password: u.must_change_password,
    passkey_enrollment_required: false,
    has_password: true,
    passkey_count: u.passkeys.length,
    created_at: u.created_at,
    last_login_at: u.last_login_at,
    ...(s ? {} : {}),
  });
  const pub = (u: MUser) => ({ ...me(u), disabled: u.disabled, token_count: u.tokens.length });

  const send = (res: ServerResponse, status: number, body?: unknown, headers: Record<string, string> = {}) => {
    res.statusCode = status;
    for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
    if (body === undefined) return void res.end();
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(body));
  };
  const err = (res: ServerResponse, status: number, code: string, message: string, details?: Json) => send(res, status, { error: { code, message, details } });

  async function body(req: IncomingMessage): Promise<Json> {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const c of req) {
      size += (c as Buffer).length;
      if (size > 1 << 20) break;
      chunks.push(c as Buffer);
    }
    try {
      return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Json;
    } catch {
      return {};
    }
  }

  function sessionOf(req: IncomingMessage): { s: MSession; u: MUser } | null {
    const m = new RegExp(`${COOKIE}=([^;]+)`).exec(req.headers.cookie ?? '');
    const s = m ? sessions.get(m[1]!) : undefined;
    const u = s ? users.get(s.user) : undefined;
    return s && u && !u.disabled ? { s, u } : null;
  }

  function login(req: IncomingMessage, res: ServerResponse, u: MUser) {
    const tok = rid(16);
    sessions.set(tok, { id: tok.slice(0, 8), user: u.id, created_at: now(), last_seen_at: now(), user_agent: String(req.headers['user-agent'] ?? '') });
    u.last_login_at = now();
    send(res, 200, { status: 'ok', user: me(u) }, { 'Set-Cookie': `${COOKIE}=${tok}; HttpOnly; SameSite=Strict; Path=/` });
  }

  const failures = new Map<string, number>();

  /** Returns true when the request was answered. */
  async function handle(req: IncomingMessage, res: ServerResponse): Promise<boolean> {
    const url = new URL(req.url ?? '/', 'http://mock');
    const p = url.pathname;
    const method = req.method ?? 'GET';
    if (!p.startsWith('/api/v1/')) return false;
    const path = p.slice('/api/v1'.length);
    if (path === '/health' && !sessionOf(req)) return send(res, 200, { status: 'ok' }), true;

    if (path === '/auth/providers') {
      send(res, 200, {
        providers: [{ id: 'local', kind: 'local', display_name: 'Local', type: 'password' }],
        passkeys: { available: false, rp_id: '', reason: 'No relying party ID is configured (mock backend).' },
      });
      return true;
    }
    if (path === '/auth/login' && method === 'POST') {
      const b = await body(req);
      const name = String(b.username ?? '').toLowerCase();
      const u = [...users.values()].find((x) => x.username === name);
      if ((failures.get(name) ?? 0) >= 5) return err(res, 429, 'resource_limit', 'Too many attempts', { retry_after_s: 30 }), true;
      if (!u || u.disabled || u.password !== b.password) {
        failures.set(name, (failures.get(name) ?? 0) + 1);
        return err(res, 401, 'unauthenticated', 'invalid username or password'), true;
      }
      failures.delete(name);
      login(req, res, u);
      return true;
    }
    if (path.startsWith('/auth/login/passkey')) return err(res, 409, 'conflict', 'passkeys are not configured', { reason: 'passkeys_not_configured' }), true;

    const ses = sessionOf(req);
    if (!ses) {
      err(res, 401, 'unauthenticated', 'authentication required');
      return true;
    }
    const { s, u } = ses;
    s.last_seen_at = now();
    if (path === '/auth/logout' && method === 'POST') {
      for (const [k, v] of sessions) if (v === s) sessions.delete(k);
      send(res, 204, undefined, { 'Set-Cookie': `${COOKIE}=; Max-Age=0; Path=/` });
      return true;
    }
    if (path === '/auth/me' && method === 'GET') return send(res, 200, me(u)), true;
    if (path === '/auth/me/password' && method === 'POST') {
      const b = await body(req);
      if (b.current_password !== u.password) return err(res, 403, 'forbidden', 'current password is incorrect'), true;
      const n = String(b.new_password ?? '');
      if (n.length < 10 || n === u.username) return err(res, 400, 'invalid_argument', 'password must be 10-256 characters and not the username'), true;
      u.password = n;
      u.must_change_password = false;
      return send(res, 204), true;
    }
    if (u.must_change_password && !path.startsWith('/auth/me')) {
      err(res, 403, 'forbidden', 'password change required', { reason: 'password_change_required' });
      return true;
    }
    const m = (re: RegExp) => re.exec(path);
    const need = (role: Role) => {
      if (RANK[u.role] >= RANK[role]) return true;
      err(res, 403, 'forbidden', `requires ${role} role`, { required_role: role });
      return false;
    };

    if (path === '/auth/me/reverify') return send(res, 204), true;
    if (path === '/auth/me/passkeys') {
      if (method === 'GET') return send(res, 200, { items: u.passkeys }), true;
    }
    if (path === '/auth/me/passkeys/begin') return err(res, 409, 'conflict', 'passkeys are not configured', { reason: 'passkeys_not_configured' }), true;
    {
      const x = m(/^\/auth\/me\/passkeys\/([^/]+)$/);
      if (x) {
        const k = u.passkeys.find((q) => q.id === x[1]);
        if (!k) return err(res, 404, 'not_found', 'no such passkey'), true;
        if (method === 'PATCH') k.name = String((await body(req)).name ?? k.name);
        if (method === 'DELETE') u.passkeys = u.passkeys.filter((q) => q !== k);
        return method === 'PATCH' ? (send(res, 200, k), true) : (send(res, 204), true);
      }
    }
    if (path === '/auth/me/tokens') {
      if (method === 'GET') return send(res, 200, { items: u.tokens }), true;
      if (method === 'POST') {
        const b = await body(req);
        const role = (b.role as Role) ?? u.role;
        if (RANK[role] > RANK[u.role]) return err(res, 403, 'forbidden', 'token role exceeds your role', { required_role: role }), true;
        const days = Number(b.expires_in_days ?? 0);
        const t = { id: rid(6), name: String(b.name ?? 'token'), role, created_at: now(), ...(days ? { expires_at: new Date(Date.now() + days * 864e5).toISOString() } : {}) };
        u.tokens.push(t);
        return send(res, 201, { ...t, token: `csd_${t.id}_${randomBytes(24).toString('base64url')}` }), true;
      }
    }
    {
      const x = m(/^\/auth\/me\/tokens\/([^/]+)$/);
      if (x && method === 'DELETE') return (u.tokens = u.tokens.filter((t) => t.id !== x[1])), send(res, 204), true;
    }
    if (path === '/auth/me/sessions' && method === 'GET') {
      const items = [...sessions.values()].filter((q) => q.user === u.id).map((q) => ({ id: q.id, created_at: q.created_at, last_seen_at: q.last_seen_at, remote: '192.0.2.10', user_agent: q.user_agent, auth_method: 'password', current: q === s }));
      return send(res, 200, { items }), true;
    }
    {
      const x = m(/^\/auth\/me\/sessions\/([^/]+)$/);
      if (x && method === 'DELETE') {
        for (const [k, v] of sessions) if (v.id === x[1] && v.user === u.id) sessions.delete(k);
        return send(res, 204), true;
      }
    }

    if (path.startsWith('/auth/users') || path === '/auth/settings') {
      if (!need('admin')) return true;
      if (path === '/auth/settings') {
        if (method === 'GET') return send(res, 200, settings), true;
        const b = await body(req);
        const changed = (b.webauthn as { rp_id?: string } | undefined)?.rp_id !== settings.webauthn.rp_id;
        const passkeys = [...users.values()].reduce((n, x) => n + x.passkeys.length, 0);
        if (changed && settings.webauthn.rp_id && passkeys > 0 && !b.confirm_invalidate) return err(res, 409, 'conflict', 'changing rp_id invalidates registered passkeys', { reason: 'confirm_invalidate_required' }), true;
        settings = { ...settings, webauthn: { ...settings.webauthn, ...(b.webauthn as Json) }, policy: { ...settings.policy, ...(b.policy as Json) } } as typeof settings;
        return send(res, 200, settings), true;
      }
      if (path === '/auth/users') {
        if (method === 'GET') return send(res, 200, { items: [...users.values()].map(pub) }), true;
        const b = await body(req);
        const name = String(b.username ?? '').toLowerCase();
        if (!name || [...users.values()].some((x) => x.username === name)) return err(res, 409, 'conflict', 'username already exists'), true;
        const generated = b.password ? undefined : randomBytes(9).toString('base64url');
        const nu: MUser = { id: 'u-' + rid(3), username: name, display_name: String(b.display_name ?? ''), role: (b.role as Role) ?? 'viewer', password: String(b.password ?? generated), disabled: false, must_change_password: !!generated, passkeys: [], tokens: [], created_at: now() };
        users.set(nu.id, nu);
        return send(res, 201, { user: pub(nu), ...(generated ? { initial_password: generated } : {}) }), true;
      }
      const x = m(/^\/auth\/users\/([^/]+)(?:\/(password|passkeys)(?:\/([^/]+))?)?$/);
      const t = x ? users.get(x[1]!) : undefined;
      if (!x || !t) return err(res, 404, 'not_found', 'no such user'), true;
      const admins = () => [...users.values()].filter((q) => q.role === 'admin' && !q.disabled);
      const lastAdmin = t.role === 'admin' && !t.disabled && admins().length === 1;
      if (x[2] === 'password') {
        const b = await body(req);
        const generated = b.password ? undefined : randomBytes(9).toString('base64url');
        t.password = String(b.password ?? generated);
        t.must_change_password = true;
        return send(res, 200, generated ? { initial_password: generated } : {}), true;
      }
      if (x[2] === 'passkeys') {
        if (method === 'GET') return send(res, 200, { items: t.passkeys }), true;
        t.passkeys = t.passkeys.filter((k) => k.id !== x[3]);
        return send(res, 204), true;
      }
      if (method === 'GET') return send(res, 200, pub(t)), true;
      if (method === 'PATCH') {
        const b = await body(req);
        if (lastAdmin && ((b.role && b.role !== 'admin') || b.disabled === true)) return err(res, 409, 'conflict', 'cannot demote or disable the last enabled admin'), true;
        if (typeof b.display_name === 'string') t.display_name = b.display_name;
        if (b.role) t.role = b.role as Role;
        if (typeof b.disabled === 'boolean') t.disabled = b.disabled;
        return send(res, 200, pub(t)), true;
      }
      if (method === 'DELETE') {
        if (lastAdmin) return err(res, 409, 'conflict', 'cannot delete the last enabled admin'), true;
        users.delete(t.id);
        return send(res, 204), true;
      }
    }
    if (path.startsWith('/auth/')) return err(res, 404, 'not_found', `mock: no route ${method} ${path}`), true;
    return false; // authenticated: fall through to the other mocks
  }

  return { handle };
}

export function authMock(): Plugin {
  const a = createAuthMock();
  return {
    name: 'csd-mock-auth',
    apply: 'serve',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        a.handle(req, res).then(
          (done) => (done ? undefined : next()),
          (e: unknown) => err500(res, e),
        );
      });
      server.config.logger.info('  csd mock auth: sign in as admin/admin (must change password), operator/operator or viewer/viewer');
    },
  };
}

function err500(res: ServerResponse, e: unknown) {
  res.statusCode = 500;
  res.end(JSON.stringify({ error: { code: 'internal', message: String(e) } }));
}
