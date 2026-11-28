// Test harness for the Network section: the shared fake JSON backend plus a raw
// fetch for NDJSON / multipart / text endpoints.

import type { FetchLike } from '../../api/client';
import { resetAll, type FakeBackend } from '../../test/fakes';
import { NetApi, setNetApi } from './api';
import { interfaces, interfacesError, interfacesLoaded, pendingTx, txOutcome } from './state';
import type { NetInterface } from './types';

export interface RawCall {
  method: string;
  path: string;
  url: URL;
  init?: RequestInit;
}

export interface Harness {
  be: FakeBackend;
  raw: Map<string, (init: RequestInit | undefined, url: URL) => Response | Promise<Response>>;
  rawCalls: RawCall[];
  net: NetApi;
}

export function iface(p: Partial<NetInterface> & { name: string }): NetInterface {
  return { index: 2, kind: 'ethernet', mtu: 1500, admin_up: true, oper_state: 'up', addrs: [], management: false, ...p };
}

export const IFACES: NetInterface[] = [
  iface({ name: 'lo', index: 1, kind: 'loopback', addrs: ['127.0.0.1/8'] }),
  iface({ name: 'eth0', index: 2, addrs: ['192.0.2.10/24'], management: true, owner: 'networkmanager', mac: '02:00:00:00:00:01', speed_mbps: 1000 }),
  iface({ name: 'wlan0', index: 3, kind: 'wifi', oper_state: 'down' }),
  iface({ name: 'eth1', index: 4, kind: 'usb-ethernet', addrs: ['198.51.100.1/24'], usb_path: '1-1.4', driver: 'ax88179', owner: 'csd', speed_mbps: 100 }),
  iface({ name: 'eth0.100', index: 5, kind: 'vlan', parent: 'eth0', vlan_id: 100, addrs: ['203.0.113.1/24'] }),
];

/** NDJSON response; with hang, the stream stays open until the request aborts. */
export function ndjson(lines: unknown[], o: { hang?: boolean; signal?: AbortSignal | null; status?: number; chunked?: boolean } = {}): Response {
  const enc = new TextEncoder();
  const body = new ReadableStream<Uint8Array>({
    start(c) {
      const text = lines.map((l) => (typeof l === 'string' ? l : JSON.stringify(l))).join('\n') + (lines.length ? '\n' : '');
      if (o.chunked) for (let i = 0; i < text.length; i += 7) c.enqueue(enc.encode(text.slice(i, i + 7)));
      else c.enqueue(enc.encode(text));
      if (!o.hang) c.close();
      else
        o.signal?.addEventListener('abort', () => {
          const e = new Error('aborted');
          e.name = 'AbortError';
          c.error(e);
        });
    },
  });
  return new Response(body, { status: o.status ?? 200, headers: { 'Content-Type': 'application/x-ndjson' } });
}

export function harness(list: NetInterface[] = IFACES): Harness {
  const be = resetAll();
  const raw: Harness['raw'] = new Map();
  const rawCalls: RawCall[] = [];
  const fetch: FetchLike = async (input, init) => {
    const url = new URL(input, 'http://test');
    const method = init?.method ?? 'GET';
    const path = url.pathname.replace(/^\/api\/v1/, '');
    rawCalls.push({ method, path, url, init });
    const r = raw.get(`${method} ${path}`);
    if (!r) return new Response(JSON.stringify({ error: { code: 'not_found', message: `no raw route ${method} ${path}` } }), { status: 404 });
    return r(init, url);
  };
  const net = new NetApi(be.api, fetch);
  setNetApi(net);
  interfaces.value = list;
  interfacesLoaded.value = true;
  interfacesError.value = null;
  pendingTx.value = null;
  txOutcome.value = null;
  be.on('GET', '/network/interfaces', () => ({ items: interfaces.value }));
  be.on('GET', '/network/transactions', () => ({ items: [] }));
  return { be, raw, rawCalls, net };
}

export function lastCall(be: FakeBackend, method: string, path: string) {
  return [...be.calls].reverse().find((c) => c.method === method && c.path === path);
}
