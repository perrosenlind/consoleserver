// Shared test doubles: a routable fake backend for the real ApiClient, a fake
// xterm terminal and a controllable fake session stream.

import { setMe } from '../state/auth';
import type { Me } from '../api/types';
import { ApiClient } from '../api/client';
import type { Adapter, Device, Group, Session } from '../api/types';
import { emptyWorkspace } from '../layout/model';
import { LocalWorkspaceStore, MemoryKV } from '../layout/store';
import { broadcastOn, broadcastSelection } from '../state/broadcast';
import { adapters, backendOnline, devices, groups, sessions, systemInfo } from '../state/data';
import { setServices } from '../state/services';
import { workspace, currentView } from '../state/workspace';
import { dialogs } from '../ui/dialogs';
import { toasts } from '../state/toasts';
import type { StreamHandlers, TerminalStream } from '../stream/stream';
import type { Addons, TermLike } from '../terminal/controller';
import { disposeAll } from '../terminal/registry';

export type Route = (body: unknown, url: URL) => { status?: number; body?: unknown } | unknown;

export interface FakeBackend {
  routes: Map<string, Route>;
  calls: { method: string; path: string; body: unknown }[];
  on(method: string, path: string, r: Route): void;
  api: ApiClient;
}

export function fakeBackend(clientId = 'web-me'): FakeBackend {
  const routes = new Map<string, Route>();
  const calls: FakeBackend['calls'] = [];
  const api = new ApiClient({
    clientId,
    fetch: async (input, init) => {
      const url = new URL(input, 'http://test');
      const method = init?.method ?? 'GET';
      const path = url.pathname.replace(/^\/api\/v1/, '');
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ method, path, body });
      const r = routes.get(`${method} ${path}`) ?? routes.get(`${method} *`);
      if (!r) return new Response(JSON.stringify({ error: { code: 'not_found', message: `no route ${method} ${path}` } }), { status: 404 });
      const out = r(body, url) as { status?: number; body?: unknown } | undefined;
      const isEnv =
        !!out && typeof out === 'object' && Object.keys(out).every((k) => k === 'status' || k === 'body') && (typeof out.status === 'number' || 'body' in out);
      const status = isEnv ? (out.status ?? 200) : 200;
      const payload = isEnv ? out.body : out;
      return new Response(payload === undefined ? null : JSON.stringify(payload), { status });
    },
  });
  return { routes, calls, api, on: (m, p, r) => routes.set(`${m} ${p}`, r) };
}

export class FakeStream {
  sent: Uint8Array[] = [];
  bids: (string | undefined)[] = [];
  resized: [number, number][] = [];
  started = false;
  stopped = false;
  reconnects = 0;
  connected = true;
  constructor(public sessionId: string, public h: StreamHandlers) {}
  start() {
    this.started = true;
  }
  stop() {
    this.stopped = true;
  }
  send(d: Uint8Array, bid?: string) {
    if (!this.connected) return false;
    this.sent.push(d);
    this.bids.push(bid);
    return true;
  }
  resize(c: number, r: number) {
    this.resized.push([c, r]);
  }
  reconnectNow() {
    this.reconnects++;
  }
}

export const streams: FakeStream[] = [];

export function fakeOpenStream(sessionId: string, h: StreamHandlers): TerminalStream {
  const s = new FakeStream(sessionId, h);
  streams.push(s);
  return s as unknown as TerminalStream;
}

export interface FakeTerm extends TermLike {
  written: (string | Uint8Array)[];
  pasted: string[];
  keyHandler?: (e: KeyboardEvent) => boolean;
  emit: { data?: (d: string) => void; binary?: (d: string) => void; resize?: (s: { cols: number; rows: number }) => void; render?: () => void; scroll?: () => void };
  selection: string;
  lines: string[];
  disposed: boolean;
}

export function fakeCreateTerminal(): { term: TermLike; addons: Addons } {
  let markerLine = 0;
  const t: FakeTerm = {
    cols: 80,
    rows: 4,
    options: {},
    written: [],
    pasted: [],
    emit: {},
    selection: '',
    lines: ['line one', 'line two', '', ''],
    disposed: false,
    buffer: {
      active: {
        baseY: 0,
        cursorY: 0,
        viewportY: 0,
        get length() {
          return t.lines.length;
        },
        getLine: (i: number) => (t.lines[i] === undefined ? undefined : { translateToString: () => t.lines[i]! }),
      },
    },
    open: () => {},
    write(d, cb) {
      t.written.push(d);
      const text = typeof d === 'string' ? d : new TextDecoder().decode(d);
      const nl = (text.match(/\n/g) ?? []).length;
      (t.buffer.active as { cursorY: number }).cursorY += nl;
      cb?.();
    },
    paste: (s) => {
      t.pasted.push(s);
      t.emit.data?.(s);
    },
    focus: () => {},
    clear: () => {},
    reset: () => {},
    dispose: () => {
      t.disposed = true;
    },
    hasSelection: () => t.selection.length > 0,
    getSelection: () => t.selection,
    selectAll: () => {
      t.selection = t.lines.join('\n');
    },
    scrollToBottom: () => {},
    loadAddon: () => {},
    registerMarker: (offset = 0) => {
      const line = t.buffer.active.baseY + t.buffer.active.cursorY + offset;
      markerLine = line;
      return { line, isDisposed: false, dispose() {} };
    },
    attachCustomKeyEventHandler: (fn) => {
      t.keyHandler = fn;
    },
    onData: (fn) => ((t.emit.data = fn), { dispose() {} }),
    onBinary: (fn) => ((t.emit.binary = fn), { dispose() {} }),
    onResize: (fn) => ((t.emit.resize = fn), { dispose() {} }),
    onRender: (fn) => ((t.emit.render = fn), { dispose() {} }),
    onScroll: (fn) => ((t.emit.scroll = fn), { dispose() {} }),
  };
  void markerLine;
  const addons: Addons = {
    fit: { fit: () => {} },
    search: {
      findNext: (q, o) => {
        if (o?.regex) new RegExp(q);
        return t.lines.some((l) => l.includes(q));
      },
      findPrevious: (q) => t.lines.some((l) => l.includes(q)),
      clearDecorations: () => {},
    },
    serialize: { serialize: () => '\x1b[1mANSI\x1b[0m' },
  };
  lastTerm = t;
  return { term: t, addons };
}

export let lastTerm: FakeTerm | null = null;

// ---- fixtures ----

export const T0 = '2026-01-02T03:04:05Z';

export function adapter(p: Partial<Adapter> & { id: string; name: string }): Adapter {
  return {
    identity: { key: `usb-serial:0403:6001:FT${p.id}`, vendor_id: '0403', product_id: '6001', serial_number: `FT${p.id}`, interface: 0, usb_path: '1-1.4', product: 'FT232R' },
    configured: true,
    state: 'present',
    dev_node: '/dev/ttyUSB0',
    settings: { baud: 9600, data_bits: 8, parity: 'none', stop_bits: 1, flow: 'none' },
    background_logging: false,
    first_seen: T0,
    last_seen: T0,
    reconnect_count: 0,
    ...p,
  };
}

export function device(p: Partial<Device> & { id: string; name: string }): Device {
  return {
    inventory: { vendor: { value: 'Fortinet', source: 'fingerprint' }, platform: { value: 'FortiGate' }, hostname: {}, model: { value: 'FG-100F', source: 'manual', locked: true }, serial: {}, version: {}, ha_role: {} },
    ...p,
  };
}

export function session(p: Partial<Session> & { id: string }): Session {
  return {
    kind: 'serial',
    target: 'a1',
    title: 'FGT-LAB-A',
    state: 'active',
    tx_mode: 'shared',
    logging: false,
    clients: [],
    created_at: T0,
    ...p,
  };
}

export const fixtures = {
  adapters: [
    adapter({ id: 'a1', name: 'CONSOLE-07', device_id: 'd1' }),
    adapter({ id: 'a2', name: 'CONSOLE-08', device_id: 'd2', background_logging: true }),
    adapter({ id: 'a3', name: 'ttyUSB4', configured: false, reconnect_count: 9 }),
    adapter({ id: 'a4', name: 'CONSOLE-10', state: 'absent' }),
  ],
  devices: [device({ id: 'd1', name: 'FGT-LAB-A', groups: ['g1'] }), device({ id: 'd2', name: 'FGT-LAB-B', groups: ['FortiGate'] })],
  groups: [{ id: 'g1', name: 'FortiGate' }] as Group[],
};

/** Reset all global state and install fakes. Returns the fake backend. */
export function resetAll(): FakeBackend {
  disposeAll();
  streams.length = 0;
  const be = fakeBackend();
  be.on('GET', '/auth/me', () => TEST_ME);
  setMe(TEST_ME);
  setServices({ api: be.api, store: new LocalWorkspaceStore(new MemoryKV()), openStream: fakeOpenStream, createTerminal: fakeCreateTerminal });
  adapters.value = fixtures.adapters;
  devices.value = fixtures.devices;
  groups.value = fixtures.groups;
  sessions.value = [];
  systemInfo.value = null;
  backendOnline.value = null;
  workspace.value = emptyWorkspace();
  currentView.value = 'terminals';
  broadcastOn.value = false;
  broadcastSelection.value = new Set();
  dialogs.value = [];
  toasts.value = [];
  return be;
}

export const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));

/** Wait until a dialog is open, then resolve it with v. */
export async function answer(v: unknown, tries = 50): Promise<void> {
  for (let i = 0; i < tries && dialogs.value.length === 0; i++) await tick();
  const d = dialogs.value[dialogs.value.length - 1];
  if (!d) throw new Error('no dialog open');
  d.resolve(v);
}

/** Standard routes for a session-capable backend. */
export function sessionRoutes(be: FakeBackend, s: Session): void {
  // Mutable server-side copy: logging/settings changes are reflected in GET and returned like csd-app does.
  let cur: Session = { ...s };
  be.on('POST', '/sessions', (b) => ({ ...s, ...(b as object), id: s.id }));
  be.on('GET', `/sessions/${s.id}`, () => cur);
  be.on('GET', '/sessions', () => ({ items: [cur] }));
  for (const p of ['tx-mode', 'lines']) be.on('PUT', `/sessions/${s.id}/${p}`, () => ({ status: 204 }));
  be.on('PUT', `/sessions/${s.id}/logging`, (b) => (cur = { ...cur, logging: (b as { enabled: boolean }).enabled }));
  be.on('PUT', `/sessions/${s.id}/settings`, (b) => (cur = { ...cur, settings: b as Session['settings'] }));
  be.on('POST', `/sessions/${s.id}/break`, () => ({ status: 204 }));
  be.on('POST', `/sessions/${s.id}/config-lock`, () => ({ holder: 'web-me', source: 'WEB', acquired_at: T0, expires_at: '2999-01-01T00:00:00Z', ttl: '30s' }));
  be.on('DELETE', `/sessions/${s.id}/config-lock`, () => ({ status: 204 }));
  be.on('POST', `/sessions/${s.id}/config-lock/force-release`, () => ({ status: 204 }));
  be.on('POST', `/sessions/${s.id}/config-lock/force-takeover`, () => ({ holder: 'web-me', source: 'WEB', acquired_at: T0, expires_at: '2999-01-01T00:00:00Z', ttl: '30s' }));
  be.on('POST', `/sessions/${s.id}/bookmarks`, (b) => ({ id: 'b1', session_id: s.id, ts: T0, comment: (b as { comment: string }).comment, created_by: 'WEB' }));
  be.on('GET', `/sessions/${s.id}/bookmarks`, () => ({ items: [] }));
  be.on('DELETE', `/sessions/${s.id}`, () => ({ status: 204 }));
}

/** Default signed-in identity installed by resetAll(): an admin with no restrictions. */
export const TEST_ME: Me = {
  id: 'u1',
  username: 'admin',
  display_name: 'Administrator',
  role: 'admin',
  provider: 'local',
  must_change_password: false,
  passkey_enrollment_required: false,
  has_password: true,
  passkey_count: 0,
};
