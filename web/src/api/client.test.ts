import { describe, expect, it, vi } from 'vitest';
import { ApiClient, ApiError, buildQuery, errorText, isEnvelopeOn2xx, isErrorEnvelope, type FetchLike } from './client';
import { CLIENT_ID_KEY, getClientId, type KV } from './clientId';

interface Call {
  url: string;
  init: RequestInit;
}

function fakeFetch(responses: Array<{ status?: number; body?: unknown; raw?: string } | Error>) {
  const calls: Call[] = [];
  const f: FetchLike = async (url, init) => {
    calls.push({ url, init: init ?? {} });
    const r = responses.shift();
    if (!r) throw new Error('no more responses');
    if (r instanceof Error) throw r;
    const text = r.raw ?? (r.body === undefined ? '' : JSON.stringify(r.body));
    return new Response(text === '' ? null : text, { status: r.status ?? 200 });
  };
  return { f, calls };
}

function client(responses: Parameters<typeof fakeFetch>[0]) {
  const ff = fakeFetch(responses);
  const c = new ApiClient({ clientId: 'web-test', fetch: ff.f, idempotencyKey: () => 'idem-1' });
  return { c, calls: ff.calls };
}

function hdr(call: Call, name: string): string | undefined {
  return (call.init.headers as Record<string, string>)[name];
}

describe('buildQuery', () => {
  it('skips empty values and encodes', () => {
    expect(buildQuery(undefined)).toBe('');
    expect(buildQuery({ a: undefined, b: null, c: '' })).toBe('');
    expect(buildQuery({ configured: false, q: 'a b', n: 3 })).toBe('?configured=false&q=a+b&n=3');
  });
});

describe('ApiClient', () => {
  it('sends web client headers on every request', async () => {
    const { c, calls } = client([{ body: { items: [] } }]);
    await c.listAdapters();
    expect(calls[0]!.url).toBe('/api/v1/adapters');
    expect(hdr(calls[0]!, 'X-CSD-Client')).toBe('web');
    expect(hdr(calls[0]!, 'X-CSD-Client-Id')).toBe('web-test');
    expect(hdr(calls[0]!, 'Idempotency-Key')).toBeUndefined();
  });

  it('adds Idempotency-Key and JSON body on POST', async () => {
    const { c, calls } = client([{ body: { id: 's1' } }]);
    const s = await c.openSession({ kind: 'serial', target: 'a1', title: 'X' });
    expect(s.id).toBe('s1');
    expect(calls[0]!.init.method).toBe('POST');
    expect(hdr(calls[0]!, 'Idempotency-Key')).toBe('idem-1');
    expect(hdr(calls[0]!, 'Content-Type')).toBe('application/json');
    expect(JSON.parse(calls[0]!.init.body as string)).toEqual({ kind: 'serial', target: 'a1', title: 'X' });
  });

  it('passes the configured filter', async () => {
    const { c, calls } = client([{ body: { items: [{ id: 'a' }] } }]);
    const r = await c.listAdapters({ configured: false });
    expect(r).toEqual([{ id: 'a' }]);
    expect(calls[0]!.url).toBe('/api/v1/adapters?configured=false');
  });

  it('follows next_cursor', async () => {
    const { c, calls } = client([
      { body: { items: [1, 2], next_cursor: 'c2' } },
      { body: { items: [3] } },
    ]);
    expect(await c.listAll<number>('/devices')).toEqual([1, 2, 3]);
    expect(calls[1]!.url).toBe('/api/v1/devices?cursor=c2');
  });

  it('stops after maxPages', async () => {
    const { c } = client([
      { body: { items: [1], next_cursor: 'x' } },
      { body: { items: [2], next_cursor: 'y' } },
    ]);
    expect(await c.listAll<number>('/x', {}, 2)).toEqual([1, 2]);
  });

  it('tolerates a page without items', async () => {
    const { c } = client([{ body: {} }]);
    expect(await c.listGroups()).toEqual([]);
  });

  it('maps the error envelope to ApiError', async () => {
    const { c } = client([{ status: 409, body: { error: { code: 'locked', message: 'held by other', details: { holder: 'x' } } } }]);
    const err = await c.acquireLock('s1').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    const e = err as ApiError;
    expect(e.code).toBe('locked');
    expect(e.status).toBe(409);
    expect(e.details).toEqual({ holder: 'x' });
    expect(e.isApprovalRequired).toBe(false);
    expect(errorText(e)).toBe('locked: held by other');
  });

  it('treats 202 approval_required envelope as an error, not success', async () => {
    const { c } = client([
      { status: 202, body: { error: { code: 'approval_required', message: 'needs approval', details: { approval_id: 'ap1' } } } },
    ]);
    const e = (await c.sendText('s1', 'reboot').catch((x: unknown) => x)) as ApiError;
    expect(e.isApprovalRequired).toBe(true);
    expect(e.approvalId).toBe('ap1');
    expect(errorText(e)).toContain('Queued for approval (ap1)');
  });

  it('returns 2xx resources that merely carry an error field (failed job/run) as data', async () => {
    const run = { id: 'r1', state: 'failed', error: { code: 'internal', message: 'step 3 timed out' } };
    const { c } = client([
      { status: 200, body: run },
      { status: 202, body: { ...run, state: 'queued' } },
      { status: 200, body: { error: { code: 'unavailable', message: 'bare envelope' } } },
      { status: 202, body: { error: { code: 'approval_required', message: 'q' }, run_id: 'r2' } },
      { status: 500, body: { id: 'r1', error: { code: 'internal', message: 'boom' } } },
    ]);
    expect(await c.get('/runs/r1')).toEqual(run);
    expect(await c.get('/runs/r1')).toMatchObject({ state: 'queued' });
    await expect(c.get('/x')).rejects.toMatchObject({ code: 'unavailable', status: 200 });
    await expect(c.post('/workflows/w/run', {})).rejects.toMatchObject({ isApprovalRequired: true });
    await expect(c.get('/x')).rejects.toMatchObject({ code: 'internal', status: 500, message: 'boom' });
  });

  it('envelope helpers', () => {
    expect(isErrorEnvelope({ error: { code: 'x', message: '' } })).toBe(true);
    expect(isErrorEnvelope({ error: 'x' })).toBe(false);
    expect(isErrorEnvelope(null)).toBe(false);
    const env = { error: { code: 'conflict' as const, message: '' } };
    expect(isEnvelopeOn2xx(200, env)).toBe(true);
    expect(isEnvelopeOn2xx(200, { ...env, id: 'j' } as never)).toBe(false);
    expect(isEnvelopeOn2xx(202, { error: { code: 'approval_required', message: '' }, id: 'j' } as never)).toBe(true);
  });

  it('approvalId is undefined when absent', () => {
    expect(new ApiError(202, { code: 'approval_required', message: '' }).approvalId).toBeUndefined();
  });

  it('maps non-JSON error bodies by status', async () => {
    const { c } = client([{ status: 503, raw: 'upstream down' }, { status: 500, raw: '' }, { status: 418, raw: '{}' }]);
    const e1 = (await c.health().catch((x: unknown) => x)) as ApiError;
    expect(e1.code).toBe('unavailable');
    expect(e1.message).toBe('upstream down');
    const e2 = (await c.health().catch((x: unknown) => x)) as ApiError;
    expect(e2.code).toBe('internal');
    expect(e2.message).toBe('HTTP 500');
    const e3 = (await c.health().catch((x: unknown) => x)) as ApiError;
    expect(e3.code).toBe('invalid_argument');
  });

  it('wraps network failures as unavailable', async () => {
    const { c } = client([new TypeError('Failed to fetch')]);
    const e = (await c.systemInfo().catch((x: unknown) => x)) as ApiError;
    expect(e.code).toBe('unavailable');
    expect(e.status).toBe(0);
  });

  it('rethrows aborts untouched', async () => {
    const abort = Object.assign(new Error('aborted'), { name: 'AbortError' });
    const { c } = client([abort]);
    await expect(c.health()).rejects.toBe(abort);
  });

  it('returns undefined for empty 204 bodies', async () => {
    const { c } = client([{ status: 204 }]);
    expect(await c.closeSession('s1')).toBeUndefined();
  });

  it('hits every M1 endpoint with the documented method/path/body', async () => {
    const n = 40;
    const { c, calls } = client(Array.from({ length: n }, () => ({ body: { items: [] } })));
    await c.getAdapter('a/1');
    await c.patchAdapter('a1', { name: 'CONSOLE-07', background_logging: true });
    await c.identifyAdapter('a1');
    await c.usbTopology();
    await c.listDevices();
    await c.getDevice('d1');
    await c.createDevice({ name: 'FGT', inventory: {} as never });
    await c.patchDevice('d1', { name: 'FGT2' });
    await c.deleteDevice('d1');
    await c.createGroup({ name: 'G' });
    await c.patchGroup('g1', { name: 'H' });
    await c.deleteGroup('g1');
    await c.listSessions();
    await c.getSession('s1');
    await c.sendText('s1', 'hi');
    await c.sendBytes('s1', new Uint8Array([0xff, 0x00]));
    await c.sendBytes('s1', 'é');
    await c.output('s1', { from_seq: 5, wait: '5s' });
    await c.setTxMode('s1', 'exclusive', 'web-test');
    await c.setTxMode('s1', 'shared');
    await c.acquireLock('s1', '30s');
    await c.heartbeatLock('s1');
    await c.releaseLock('s1');
    await c.forceReleaseLock('s1');
    await c.forceTakeoverLock('s1', '30s');
    await c.forceTakeoverLock('s1');
    await c.applySettings('s1', { baud: 115200, data_bits: 8, parity: 'none', stop_bits: 1, flow: 'none' });
    await c.setLines('s1', { dtr: true, rts: false, cts: true } as never);
    await c.sendBreak('s1');
    await c.setLogging('s1', true);
    await c.listBookmarks('s1');
    await c.addBookmark('s1', 'HA failover observed here');
    await c.listEvents({ since: 'e5', category: 'usb', limit: 100 });
    const got = calls.map((x) => `${x.init.method} ${x.url} ${x.init.body ?? ''}`);
    expect(got).toEqual([
      'GET /api/v1/adapters/a%2F1 ',
      'PATCH /api/v1/adapters/a1 {"name":"CONSOLE-07","background_logging":true}',
      'POST /api/v1/adapters/a1/identify {"duration":"10s"}',
      'GET /api/v1/usb/topology ',
      'GET /api/v1/devices ',
      'GET /api/v1/devices/d1 ',
      'POST /api/v1/devices {"name":"FGT","inventory":{}}',
      'PATCH /api/v1/devices/d1 {"name":"FGT2"}',
      'DELETE /api/v1/devices/d1 ',
      'POST /api/v1/groups {"name":"G"}',
      'PATCH /api/v1/groups/g1 {"name":"H"}',
      'DELETE /api/v1/groups/g1 ',
      'GET /api/v1/sessions ',
      'GET /api/v1/sessions/s1 ',
      'POST /api/v1/sessions/s1/input {"text":"hi"}',
      'POST /api/v1/sessions/s1/input {"data_b64":"/wA="}',
      'POST /api/v1/sessions/s1/input {"data_b64":"w6k="}',
      'GET /api/v1/sessions/s1/output?from_seq=5&wait=5s ',
      'PUT /api/v1/sessions/s1/tx-mode {"mode":"exclusive","owner":"web-test"}',
      'PUT /api/v1/sessions/s1/tx-mode {"mode":"shared","owner":""}',
      'POST /api/v1/sessions/s1/config-lock {"ttl":"30s"}',
      'PUT /api/v1/sessions/s1/config-lock {}',
      'DELETE /api/v1/sessions/s1/config-lock {}',
      'POST /api/v1/sessions/s1/config-lock/force-release {}',
      'POST /api/v1/sessions/s1/config-lock/force-takeover {"ttl":"30s"}',
      'POST /api/v1/sessions/s1/config-lock/force-takeover {}',
      'PUT /api/v1/sessions/s1/settings {"baud":115200,"data_bits":8,"parity":"none","stop_bits":1,"flow":"none"}',
      'PUT /api/v1/sessions/s1/lines {"dtr":true,"rts":false}',
      'POST /api/v1/sessions/s1/break {"duration":"250ms"}',
      'PUT /api/v1/sessions/s1/logging {"enabled":true}',
      'GET /api/v1/sessions/s1/bookmarks ',
      'POST /api/v1/sessions/s1/bookmarks {"comment":"HA failover observed here"}',
      'GET /api/v1/events?since=e5&category=usb&limit=100 ',
    ]);
  });

  it('builds log and stream URLs', () => {
    const c = new ApiClient({ clientId: 'web-x' });
    expect(c.logUrl('s1')).toBe('/api/v1/sessions/s1/log?format=text&client=web&client_id=web-x');
    expect(c.logUrl('s1', { from: '2026-01-01T00:00:00Z', format: 'raw' })).toBe(
      '/api/v1/sessions/s1/log?format=raw&from=2026-01-01T00%3A00%3A00Z&client=web&client_id=web-x',
    );
    expect(c.streamUrl('s1', {}, { protocol: 'https:', host: 'csd.example' })).toBe(
      'wss://csd.example/api/v1/sessions/s1/stream?client_id=web-x',
    );
    expect(c.streamUrl('s1', { from_seq: 42 }, { protocol: 'http:', host: '192.0.2.10:8080' })).toBe(
      'ws://192.0.2.10:8080/api/v1/sessions/s1/stream?client_id=web-x&from_seq=42',
    );
  });

  it('uses global fetch by default', async () => {
    const spy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{"version":"1"}'));
    const c = new ApiClient({ clientId: 'x' });
    expect(await c.systemInfo()).toEqual({ version: '1' });
    spy.mockRestore();
  });
});

describe('errorText', () => {
  it('formats plain errors and values', () => {
    expect(errorText(new Error('boom'))).toBe('boom');
    expect(errorText('x')).toBe('x');
  });
});

describe('getClientId', () => {
  function mem(): KV & { data: Map<string, string> } {
    const data = new Map<string, string>();
    return {
      data,
      getItem: (k) => data.get(k) ?? null,
      setItem: (k, v) => void data.set(k, v),
      removeItem: (k) => void data.delete(k),
    };
  }

  it('creates once and persists', () => {
    const s = mem();
    const a = getClientId(s);
    expect(a).toMatch(/^web-/);
    expect(s.data.get(CLIENT_ID_KEY)).toBe(a);
    expect(getClientId(s)).toBe(a);
  });

  it('falls back to a stable in-memory id when storage throws or is missing', () => {
    const bad: KV = {
      getItem: () => {
        throw new Error('denied');
      },
      setItem: () => {},
      removeItem: () => {},
    };
    const a = getClientId(bad);
    expect(a).toMatch(/^web-/);
    expect(getClientId(null)).toBe(a);
  });
});
