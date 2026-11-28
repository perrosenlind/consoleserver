// Vite dev-server plugin that fakes /api/v1 and the session WebSocket so the
// UI can be developed and screenshotted without a backend:  npm run dev:mock
//
// Only /api/v1/sessions/*/stream upgrades are handled here; Vite's own HMR
// websocket on the same server is left alone.

import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Duplex } from 'node:stream';
import type { Plugin } from 'vite';
import { WebSocketServer, type WebSocket } from 'ws';
import type { Adapter, Device, Group } from '../src/api/types';
import { opsMiddleware } from './ops.ts';
import { createPolicyMock } from './policy.ts';
import { createSettingsMock } from './settings.ts';
import { MockState, newId, type MockSession, type StreamFrame } from './state.ts';
import { terminalPlusMock } from './terminalplus.ts';

type Json = Record<string, unknown>;

function send(res: ServerResponse, status: number, body?: unknown) {
  res.statusCode = status;
  if (body === undefined) {
    res.end();
    return;
  }
  res.setHeader('Content-Type', 'application/json');
  res.end(JSON.stringify(body));
}

function err(res: ServerResponse, status: number, code: string, message: string, details?: Json) {
  send(res, status, { error: { code, message, details } });
}

async function readBody(req: IncomingMessage): Promise<Json> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > 1 << 20) break; // bounded
    chunks.push(c as Buffer);
  }
  const s = Buffer.concat(chunks).toString('utf8');
  if (!s) return {};
  try {
    return JSON.parse(s) as Json;
  } catch {
    return {};
  }
}

export function mockBackend(): Plugin {
  const st = new MockState();
  const tp = terminalPlusMock();
  const settingsMock = createSettingsMock();
  const policyMock = createPolicyMock();
  const startedAt = Date.now();

  // Background chatter: periodic console output on active sessions, occasional events.
  const chatter = setInterval(() => {
    for (const s of st.sessions.values()) {
      if (s.state !== 'active') continue;
      if (Math.random() < 0.15) {
        const msg = `\r\n${new Date().toISOString()} kernel: port${1 + Math.floor(Math.random() * 4)} link ${Math.random() < 0.5 ? 'up' : 'down'}\r\n${s.prompt}${s.lineBuf}`;
        st.push(s, 'rx', msg);
      }
    }
    if (Math.random() < 0.1) st.event('info', 'syslog', 'syslog.message', `<134>FGT-LAB-A: traffic log from 192.0.2.${10 + Math.floor(Math.random() * 50)}`);
  }, 3000);
  chatter.unref?.();

  const wss = new WebSocketServer({ noServer: true, maxPayload: 1 << 20 });

  function sessionJson(s: MockSession) {
    const { ring: _r, seq: _s, lineBuf: _l, bookmarks: _b, listeners: _x, prompt: _p, ...pub } = s;
    return pub;
  }

  function attach(ws: WebSocket, s: MockSession, cid: string, fromSeq: number | undefined) {
    s.clients.push({ client_id: cid, source: 'WEB', attached_at: new Date().toISOString(), interactive: true });
    ws.send(JSON.stringify({ t: 'hello', session: sessionJson(s), head_seq: s.seq }));
    const tail = s.ring[0]?.seq ?? s.seq + 1;
    const start = fromSeq === undefined ? Math.max(tail, s.seq - 200) : fromSeq + 1;
    if (fromSeq !== undefined && start < tail) {
      ws.send(JSON.stringify({ t: 'ev', seq: tail - 1, ts: Date.now() * 1e6, ev: { type: 'gap', count: tail - start } }));
    }
    for (const f of s.ring) if (f.seq >= start) ws.send(JSON.stringify(f));
    const l = (f: StreamFrame) => {
      if (ws.readyState === ws.OPEN && ws.bufferedAmount < 1 << 20) ws.send(JSON.stringify(f));
    };
    s.listeners.add(l);
    ws.on('message', (raw, isBinary) => {
      if (isBinary) return;
      let m: Json;
      try {
        m = JSON.parse(raw.toString()) as Json;
      } catch {
        return;
      }
      if (m.t === 'ping') ws.send('{"t":"pong"}');
      else if (m.t === 'in' && typeof m.d === 'string') {
        if (s.tx_mode === 'readonly' || (s.tx_mode === 'exclusive' && s.tx_owner !== cid)) {
          st.push(s, 'ev', undefined, { type: 'tx_mode_changed', message: 'input denied by TX mode' });
          return;
        }
        st.input(s, Buffer.from(m.d, 'base64'), cid);
      } else if (m.t === 'resize') {
        s.cols = Number(m.cols);
        s.rows = Number(m.rows);
      }
    });
    ws.on('close', () => {
      s.listeners.delete(l);
      s.clients = s.clients.filter((c) => c.client_id !== cid);
    });
  }

  function evt(s: MockSession, type: string, message?: string, data?: Json) {
    st.push(s, 'ev', undefined, { type, message, data });
  }

  function requireLock(res: ServerResponse, s: MockSession, cid: string): boolean {
    if (!s.config_lock || s.config_lock.holder !== cid) {
      err(res, 409, 'locked', s.config_lock ? `config lock held by ${s.config_lock.holder}` : 'config lock required');
      return false;
    }
    return true;
  }

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', 'http://mock');
    const path = url.pathname.replace(/^\/api\/v1/, '');
    const m = req.method ?? 'GET';
    const cid = String(req.headers['x-csd-client-id'] ?? 'rest');
    const seg = path.split('/').filter(Boolean).map(decodeURIComponent);
    const body = m === 'GET' ? {} : await readBody(req);
    // terminal-plus routes (vendors, CLI library, log search, replay) never clash with the ones below.
    const tpr = tp.handle(m, path, url.searchParams, body) ?? settingsMock.handle(m, path, body, url.searchParams) ?? policyMock.handle(m, path, body, url.searchParams);
    if (tpr) return send(res, tpr.status, tpr.body);

    if (path === '/health') {
      return send(res, 200, {
        status: 'degraded',
        components: ['app', 'broker', 'agent'].map((c) => ({
          component: c,
          status: c === 'agent' ? 'degraded' : 'ok',
          version: '0.1.0-mock',
          uptime: `${Math.round((Date.now() - startedAt) / 1000)}s`,
          checks: c === 'agent' ? { undervoltage: 'detected since boot', temperature: '52.1C', serial: 'ok' } : { db: 'ok' },
        })),
      });
    }
    if (path === '/system/info') {
      const up = Math.round((Date.now() - startedAt) / 1000) + 73 * 3600;
      return send(res, 200, {
        version: '0.1.0-mock',
        hostname: 'csd-lab',
        platform: 'linux/arm64',
        arch: 'arm64',
        go_version: 'go1.27',
        started_at: new Date(Date.now() - up * 1000).toISOString(),
        uptime: `${Math.floor(up / 3600)}h${Math.floor((up % 3600) / 60)}m${up % 60}s`,
        uptime_seconds: up,
        timezone: 'Europe/Stockholm',
      });
    }
    if (path === '/usb/topology') return send(res, 200, st.topology());

    if (seg[0] === 'adapters') {
      if (seg.length === 1 && m === 'GET') {
        const c = url.searchParams.get('configured');
        const items = c === null ? st.adapters : st.adapters.filter((a) => String(a.configured) === c);
        return send(res, 200, { items });
      }
      const a = st.adapters.find((x) => x.id === seg[1]);
      if (!a) return err(res, 404, 'not_found', 'adapter not found');
      if (seg.length === 2 && m === 'GET') return send(res, 200, a);
      if (seg.length === 2 && m === 'PATCH') {
        const b = body as Partial<Adapter>;
        if (typeof b.name === 'string') {
          if (!b.name.trim()) return err(res, 400, 'invalid_argument', 'name must not be empty');
          a.name = b.name;
        }
        if (b.settings) a.settings = b.settings;
        if (typeof b.background_logging === 'boolean') {
          a.background_logging = b.background_logging;
          st.event('notice', 'audit', 'adapter.background_logging', `Background logging ${b.background_logging ? 'enabled' : 'disabled'} on ${a.name}`, { adapter_id: a.id, source: 'WEB' });
        }
        if (typeof b.device_id === 'string') a.device_id = b.device_id || undefined;
        if (typeof b.configured === 'boolean') a.configured = b.configured;
        return send(res, 200, a);
      }
      if (seg[2] === 'identify' && m === 'POST') {
        st.event('info', 'usb', 'adapter.identify', `Identify ${a.name} for ${String(body.duration ?? '10s')}`, { adapter_id: a.id });
        return send(res, 204);
      }
    }

    if (seg[0] === 'devices') {
      if (seg.length === 1 && m === 'GET') return send(res, 200, { items: st.devices });
      if (seg.length === 1 && m === 'POST') {
        const d = { ...(body as unknown as Device), id: newId('d-') };
        if (!d.name) return err(res, 400, 'invalid_argument', 'name required');
        st.devices.push(d);
        return send(res, 201, d);
      }
      const i = st.devices.findIndex((x) => x.id === seg[1]);
      if (i < 0) return err(res, 404, 'not_found', 'device not found');
      if (m === 'GET') return send(res, 200, st.devices[i]);
      if (m === 'PATCH') {
        st.devices[i] = { ...st.devices[i]!, ...(body as Partial<Device>), id: st.devices[i]!.id };
        return send(res, 200, st.devices[i]);
      }
      if (m === 'DELETE') {
        st.devices.splice(i, 1);
        return send(res, 204);
      }
    }

    if (seg[0] === 'groups') {
      if (seg.length === 1 && m === 'GET') return send(res, 200, { items: st.groups });
      if (seg.length === 1 && m === 'POST') {
        const g = { ...(body as unknown as Group), id: newId('g-') };
        if (!g.name) return err(res, 400, 'invalid_argument', 'name required');
        st.groups.push(g);
        return send(res, 201, g);
      }
      const i = st.groups.findIndex((x) => x.id === seg[1]);
      if (i < 0) return err(res, 404, 'not_found', 'group not found');
      if (m === 'GET') return send(res, 200, st.groups[i]);
      if (m === 'PATCH') {
        st.groups[i] = { ...st.groups[i]!, ...(body as Partial<Group>), id: st.groups[i]!.id };
        return send(res, 200, st.groups[i]);
      }
      if (m === 'DELETE') {
        st.groups.splice(i, 1);
        return send(res, 204);
      }
    }

    if (seg[0] === 'workspaces') {
      const id = seg[1];
      if (!id && m === 'GET') return send(res, 200, { items: [...st.workspaces.values()] });
      if (id && m === 'GET') {
        const w = st.workspaces.get(id);
        return w ? send(res, 200, w) : err(res, 404, 'not_found', 'workspace not found');
      }
      if (id && m === 'PUT') {
        const r = st.putWorkspace(id, body.name, body.layout);
        return typeof r === 'string' ? err(res, 400, 'invalid_argument', r) : send(res, 200, r);
      }
      if (id && m === 'DELETE') {
        if (!st.workspaces.delete(id)) return err(res, 404, 'not_found', 'workspace not found');
        return send(res, 204);
      }
    }

    if (seg[0] === 'events' && m === 'GET') {
      const since = url.searchParams.get('since');
      const cat = url.searchParams.get('category');
      const limit = Math.min(500, Number(url.searchParams.get('limit') ?? 200));
      let items = st.events.filter((e) => (!since || e.id > since) && (!cat || cat.split(',').includes(e.category)));
      items = items.slice(-limit);
      return send(res, 200, { items });
    }

    if (seg[0] === 'sessions') {
      if (seg.length === 1 && m === 'GET') return send(res, 200, { items: [...st.sessions.values()].map(sessionJson) });
      if (seg.length === 1 && m === 'POST') {
        const target = String(body.target ?? '');
        const a = st.adapters.find((x) => x.id === target);
        if (!a) return err(res, 404, 'not_found', `adapter ${target} not found`);
        return send(res, 201, sessionJson(st.openSession(target, body.title as string | undefined, cid)));
      }
      const s = st.sessions.get(seg[1] ?? '');
      if (!s) return err(res, 404, 'not_found', 'session not found');
      const sub = seg.slice(2).join('/');
      if (!sub && m === 'GET') return send(res, 200, sessionJson(s));
      if (!sub && m === 'DELETE') {
        s.state = 'closed';
        evt(s, 'closed', 'session closed');
        st.sessions.delete(s.id);
        return send(res, 204);
      }
      switch (`${m} ${sub}`) {
        case 'POST input': {
          const bytes = typeof body.text === 'string' ? Buffer.from(body.text) : Buffer.from(String(body.data_b64 ?? ''), 'base64');
          if (/^\s*(execute\s+)?(factoryreset|format)/.test(bytes.toString())) {
            return err(res, 202, 'approval_required', 'command matched risk rule "factory reset"', { approval_id: newId('ap-') });
          }
          st.input(s, bytes, cid);
          return send(res, 204);
        }
        case 'GET output': {
          const from = Number(url.searchParams.get('from_seq') ?? 0);
          const frames = s.ring.filter((f) => f.seq > from).map((f) => ({ seq: f.seq, ts: f.ts, dir: f.t === 'ev' ? 'event' : f.t, data: f.d, event: f.ev }));
          return send(res, 200, { frames, next_seq: s.seq });
        }
        case 'PUT tx-mode': {
          s.tx_mode = body.mode as MockSession['tx_mode'];
          s.tx_owner = s.tx_mode === 'exclusive' ? String(body.owner || cid) : undefined;
          evt(s, 'tx_mode_changed', `TX mode ${s.tx_mode}`, { mode: s.tx_mode, owner: s.tx_owner });
          return send(res, 204);
        }
        case 'POST config-lock': {
          if (s.config_lock && s.config_lock.holder !== cid && Date.parse(s.config_lock.expires_at) > Date.now()) {
            return err(res, 409, 'locked', `config lock held by ${s.config_lock.holder}`, { holder: s.config_lock.holder });
          }
          s.config_lock = st.lockFor(cid, String(body.ttl ?? '30s'));
          evt(s, 'lock_changed', 'config lock acquired', { holder: cid });
          return send(res, 200, s.config_lock);
        }
        case 'PUT config-lock':
          if (!requireLock(res, s, cid)) return;
          s.config_lock = st.lockFor(cid);
          return send(res, 200, s.config_lock);
        case 'DELETE config-lock':
          if (!requireLock(res, s, cid)) return;
          s.config_lock = null;
          evt(s, 'lock_changed', 'config lock released');
          return send(res, 204);
        case 'POST config-lock/force-release':
          s.config_lock = null;
          evt(s, 'lock_changed', 'config lock force-released');
          st.event('warning', 'lock', 'lock.force_release', `Config lock on ${s.title} force-released`, { session_id: s.id, source: 'WEB' });
          return send(res, 204);
        case 'POST config-lock/force-takeover':
          s.config_lock = st.lockFor(cid);
          evt(s, 'lock_changed', 'config lock taken over', { holder: cid });
          st.event('warning', 'lock', 'lock.force_takeover', `Config lock on ${s.title} taken over`, { session_id: s.id, source: 'WEB' });
          return send(res, 200, s.config_lock);
        case 'PUT settings': {
          if (!requireLock(res, s, cid)) return;
          const a = st.adapters.find((x) => x.id === s.target);
          if (a) a.settings = body as unknown as Adapter['settings'];
          evt(s, 'settings_changed', `settings ${JSON.stringify(body)}`);
          return send(res, 204);
        }
        case 'PUT lines':
          if (!requireLock(res, s, cid)) return;
          s.lines = { dtr: Boolean(body.dtr), rts: Boolean(body.rts) };
          evt(s, 'lines_changed', `DTR=${body.dtr ? 1 : 0} RTS=${body.rts ? 1 : 0}`, body);
          return send(res, 204);
        case 'POST break':
          evt(s, 'break', `BREAK ${String(body.duration ?? '250ms')}`);
          st.push(s, 'rx', '\r\n\r\n*** BREAK received ***\r\n' + s.prompt);
          return send(res, 204);
        case 'PUT logging':
          s.logging = Boolean(body.enabled);
          st.event('notice', 'audit', 'session.logging', `Logging ${s.logging ? 'started' : 'stopped'} on ${s.title}`, { session_id: s.id, source: 'WEB' });
          evt(s, 'settings_changed', `logging ${s.logging ? 'on' : 'off'}`);
          return send(res, 204);
        case 'GET bookmarks':
          return send(res, 200, { items: s.bookmarks });
        case 'POST bookmarks': {
          const b = { id: newId('b-'), session_id: s.id, adapter_id: s.target, ts: new Date().toISOString(), comment: String(body.comment ?? ''), created_by: 'WEB' as const };
          s.bookmarks.push(b);
          evt(s, 'bookmark', b.comment, { id: b.id });
          return send(res, 201, b);
        }
        case 'GET log': {
          // Attribution arrives as ?client=web&client_id=… (downloads cannot set headers).
          st.event('info', 'audit', 'session.log_download', `Log of ${s.title} downloaded`, {
            session_id: s.id,
            source: url.searchParams.get('client') === 'web' ? 'WEB' : 'REST',
          });
          const lines = s.ring
            .filter((f) => f.t !== 'ev' && f.d)
            .map((f) => `${new Date(Math.floor(f.ts / 1e6)).toISOString()} ${f.t.toUpperCase()}${f.src ? `[${f.src}]` : ''} ${JSON.stringify(Buffer.from(f.d!, 'base64').toString())}`);
          res.setHeader('Content-Type', 'text/plain; charset=utf-8');
          res.setHeader('Content-Disposition', `attachment; filename="${s.title}.log"`);
          res.end(lines.join('\n') + '\n');
          return;
        }
      }
    }
    err(res, 404, 'not_found', `mock: no route ${m} ${path}`);
  }

  return {
    name: 'csd-mock-backend',
    apply: 'serve',
    configureServer(server) {
      server.middlewares.use(opsMiddleware());
      server.middlewares.use((req, res, next) => {
        if (!req.url?.startsWith('/api/v1/')) return next();
        handle(req, res).catch((e: unknown) => err(res, 500, 'internal', String(e)));
      });
      server.httpServer?.on('upgrade', (req: IncomingMessage, socket: Duplex, head: Buffer) => {
        const url = new URL(req.url ?? '/', 'http://mock');
        const m = /^\/api\/v1\/sessions\/([^/]+)\/stream$/.exec(url.pathname);
        if (!m) return; // leave HMR and others alone
        const s = st.sessions.get(decodeURIComponent(m[1]!));
        if (!s) {
          socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
          socket.destroy();
          return;
        }
        const from = url.searchParams.get('from_seq');
        const cid = url.searchParams.get('client_id') ?? 'anon';
        wss.handleUpgrade(req, socket, head, (ws) => attach(ws, s, cid, from === null ? undefined : Number(from)));
      });
      server.config.logger.info('  csd mock backend active on /api/v1 (no real hardware)');
    },
  };
}
