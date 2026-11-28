import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../api/client';
import { toasts } from '../../state/toasts';
import { net, NetApi, normalizeConvert, readNdjson, responseError, setNetApi } from './api';
import { harness, IFACES, iface, lastCall, ndjson } from './harness.test-util';
import { anchorDeadline, applyChange, confirmPending, interfaces, mgmtOverlaps, pendingTx, refreshInterfaces, refreshTx, revertPending, trackTx, txOutcome, upsertInterface } from './state';
import type { Transaction } from './types';
import * as u from './util';

const T0 = Date.parse('2026-11-28T10:00:00Z');
const tx = (p: Partial<Transaction> = {}): Transaction => ({
  id: 'tx1',
  link: 'eth0',
  description: 'static 192.0.2.11/24',
  state: 'pending',
  created_at: new Date(T0).toISOString(),
  deadline: new Date(T0 + 60_000).toISOString(),
  before: { link: 'eth0', exists: true, admin_up: true, dhcp: false },
  ...p,
});

afterEach(() => setNetApi(null));

describe('util', () => {
  it('validates addresses', () => {
    expect(u.isIPv4('192.0.2.1')).toBe(true);
    expect(u.isIPv4('256.0.0.1')).toBe(false);
    expect(u.isIPv6('2001:db8::1')).toBe(true);
    expect(u.isIPv6('::ffff:192.0.2.1')).toBe(true);
    expect(u.isIPv6('2001:db8:::1')).toBe(false);
    expect(u.isIPv6('192.0.2.1')).toBe(false);
    expect(u.isIP('x')).toBe(false);
    expect(u.cidrError('192.0.2.5/24')).toBeNull();
    expect(u.cidrError('2001:db8::5/64')).toBeNull();
    expect(u.cidrError('192.0.2.5')).toMatch(/address\/prefix/);
    expect(u.cidrError('')).toMatch(/empty/);
    expect(u.cidrError('192.0.2.5/33')).toMatch(/0–32/);
    expect(u.cidrError('2001:db8::5/129')).toMatch(/0–128/);
    expect(u.cidrError('foo/24')).toMatch(/not an IP/);
    expect(u.inSubnet('192.0.2.77', '192.0.2.0/24')).toBe(true);
    expect(u.inSubnet('192.0.3.1', '192.0.2.0/24')).toBe(false);
    expect(u.inSubnet('192.0.3.1', '0.0.0.0/0')).toBe(true);
    expect(u.inSubnet('192.0.2.1', '192.0.2.1/32')).toBe(true);
    expect(u.inSubnet('x', '192.0.2.0/24')).toBe(false);
    expect(u.splitList(' a, b\nc  ')).toEqual(['a', 'b', 'c']);
  });

  it('durations and formatting', () => {
    expect(u.durationMs('1m30s')).toBe(90_000);
    expect(u.durationMs('abc')).toBeNaN();
    expect(u.durationError('', 0, 1)).toBeNull();
    expect(u.durationError('x')).toMatch(/Go duration/);
    expect(u.durationError('100ms', 200, 10_000, 'Interval')).toMatch(/Interval: must be between 200ms and 10s/);
    expect(u.fmtMs(3_600_000)).toBe('1h');
    expect(u.fmtMs(120_000)).toBe('2m');
    expect(u.fmtMs(1500)).toBe('1.5s');
    expect(u.countdown(61_000)).toBe('1:01');
    expect(u.countdown(-5)).toBe('0:00');
    expect(u.fmtRtt(undefined)).toBe('—');
    expect(u.fmtRtt(1.234)).toBe('1.23 ms');
    expect(u.fmtRtt(12.34)).toBe('12.3 ms');
    expect(u.nsToHuman(0)).toBe('—');
    expect(u.nsToHuman(43200e9)).toBe('12h');
    expect(u.idError('')).toMatch(/required/);
    expect(u.idError('a b')).toMatch(/letters/);
    expect(u.idError('ok-1')).toBeNull();
    expect(u.pct(5, 0)).toBe(0);
    expect(u.pct(150, 100)).toBe(100);
    expect(u.localToRfc3339('')).toBe('');
    expect(u.localToRfc3339('nope')).toBe('');
    expect(u.localToRfc3339('2026-11-28T10:00:00')).toMatch(/Z$/);
    expect(u.sevClass(2)).toMatch(/error/);
    expect(u.sevClass(4)).toMatch(/warning/);
    expect(u.sevClass(5)).toMatch(/notice/);
    expect(u.sevClass(6)).toBe('sev');
    expect(u.sevClass(7)).toMatch(/debug/);
    expect(u.serviceIfaces(IFACES).some((i) => i.kind === 'loopback')).toBe(false);
    expect(u.isMgmt(IFACES, 'eth0')).toBe(true);
    expect(u.isMgmt(IFACES, undefined)).toBe(false);
  });

  it('explains errors', () => {
    const rl = u.explainError(new ApiError(429, { code: 'resource_limit', message: 'ring quota exceeded' }));
    expect(rl.title).toMatch(/Resource limit/);
    expect(rl.hint).toMatch(/Stop or delete another capture/);
    expect(u.explainError(new ApiError(409, { code: 'conflict', message: 'x', details: { transaction_id: 't9' } })).hint).toMatch(/t9/);
    expect(u.explainError(new ApiError(409, { code: 'conflict', message: 'x' })).hint).toBeUndefined();
    expect(u.explainError(new ApiError(400, { code: 'invalid_argument', message: 'bad' })).title).toBe('Invalid input');
    expect(u.explainError(new ApiError(403, { code: 'forbidden', message: 'no' })).title).toBe('Not permitted');
    expect(u.explainError(new ApiError(503, { code: 'unavailable', message: 'down' })).hint).toMatch(/reverts/);
    expect(u.explainError(new ApiError(500, { code: 'internal', message: 'boom' })).title).toBe('internal');
    expect(u.explainError(new Error('plain')).text).toBe('plain');
    expect(u.explainError('str').text).toBe('str');
  });
});

describe('api', () => {
  it('reads NDJSON across chunk boundaries', async () => {
    const got: unknown[] = [];
    await readNdjson(ndjson([{ type: 'a', n: 1 }, 'not json', '', { type: 'b' }], { chunked: true }).body!, (v) => got.push(v));
    expect(got).toEqual([{ type: 'a', n: 1 }, { type: 'text', text: 'not json' }, { type: 'b' }]);
    // trailing line without newline
    const enc = new TextEncoder();
    const s = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(enc.encode('{"x":1}'));
        c.close();
      },
    });
    const got2: unknown[] = [];
    await readNdjson(s, (v) => got2.push(v));
    expect(got2).toEqual([{ x: 1 }]);
  });

  it('maps error responses', () => {
    expect(responseError(429, '{"error":{"code":"resource_limit","message":"m"}}').code).toBe('resource_limit');
    const e = responseError(502, 'gateway down');
    expect(e.code).toBe('internal');
    expect(e.message).toBe('gateway down');
    expect(responseError(400, '').message).toBe('HTTP 400');
    expect(responseError(403, '{}').code).toBe('forbidden');
  });

  it('normalizes convert results', () => {
    const a = normalizeConvert({ file: { path: '/files/pcap/a.pcapng', name: 'a.pcapng', size: 10 }, parser: 'fortigate.sniffer', format: 'pcapng', stats: { packets: 3, skipped: 1, skip_reasons: { no_data: 1 }, interfaces: ['port1'] } });
    expect(a).toMatchObject({ path: 'pcap/a.pcapng', name: 'a.pcapng', size: 10, parser: 'fortigate.sniffer', stats: { packets: 3, skipped: 1, skip_reasons: { no_data: 1 }, interfaces: ['port1'] } });
    const b = normalizeConvert({ file_path: 'pcap/b.pcap', converter: 'x', Stats: { Packets: 2, Skipped: 4, SkipReasons: { offset_gap: 4 }, Lines: 9 } });
    expect(b).toMatchObject({ path: 'pcap/b.pcap', name: 'b.pcap', parser: 'x', stats: { packets: 2, skipped: 4, lines: 9, skip_reasons: { offset_gap: 4 }, interfaces: [] } });
    const c = normalizeConvert({ path: 'pcap/c.pcap', packets: 5, skipped_lines: 2 });
    expect(c.stats.packets).toBe(5);
    expect(c.stats.skipped).toBe(2);
    expect(normalizeConvert(null).path).toBe('');
  });

  it('streams tools, surfaces trailing errors and falls back to aggregated bodies', async () => {
    const h = harness();
    h.raw.set('POST /network/tools/ping', () => ndjson([{ type: 'reply', seq: 1 }, { type: 'summary', sent: 1 }]));
    const seen: unknown[] = [];
    const r = await h.net.runTool('ping', { host: '192.0.2.1' }, (e) => seen.push(e));
    expect(r.events).toHaveLength(1);
    expect(r.summary).toMatchObject({ sent: 1 });
    expect(seen).toHaveLength(2);
    const call = h.rawCalls[0]!;
    expect(call.url.searchParams.get('stream')).toBe('1');
    expect((call.init!.headers as Record<string, string>)['Accept']).toBe('application/x-ndjson');
    expect((call.init!.headers as Record<string, string>)['Idempotency-Key']).toBeTruthy();
    h.raw.set('POST /network/tools/dns', () => ndjson([{ type: 'record' }, { error: { code: 'unavailable', message: 'resolver down' } }]));
    await expect(h.net.runTool('dns', { name: 'x' }, () => {})).rejects.toMatchObject({ code: 'unavailable' });
    h.raw.set('POST /network/tools/tcp-test', () => new Response('{"error":{"code":"invalid_argument","message":"port"}}', { status: 400 }));
    await expect(h.net.runTool('tcp-test', {}, () => {})).rejects.toMatchObject({ code: 'invalid_argument' });
    h.raw.set('POST /network/tools/traceroute', () => ({ ok: true, status: 200, body: null, text: async () => JSON.stringify({ events: [{ type: 'hop', ttl: 1 }], summary: { type: 'summary', hops: 1 } }) }) as unknown as Response);
    h.raw.set('POST /network/tools/ping', () => ndjson([{ type: 'reply', seq: 1 }, { summary: { type: 'summary', sent: 9 } }]));
    expect((await h.net.runTool('ping', {}, () => {})).summary).toMatchObject({ type: 'summary', sent: 9 });
    const tr = await h.net.runTool('traceroute', {}, () => {});
    expect(tr.events).toHaveLength(1);
    expect(tr.summary).toMatchObject({ hops: 1 });
  });

  it('maps network failures and passes aborts through', async () => {
    const n = new NetApi(harness().be.api, async () => {
      throw new TypeError('offline');
    });
    await expect(n.natRuleset()).rejects.toMatchObject({ code: 'unavailable' });
    const n2 = new NetApi(harness().be.api, async () => {
      const e = new Error('a');
      e.name = 'AbortError';
      throw e;
    });
    await expect(n2.natRuleset()).rejects.toMatchObject({ name: 'AbortError' });
  });

  it('sends multipart for pasted text and JSON for sessions', async () => {
    const h = harness();
    let form: FormData | undefined;
    h.raw.set('POST /captures/convert', (init) => {
      form = init!.body as FormData;
      return new Response(JSON.stringify({ file: { path: 'pcap/x.pcapng', name: 'x.pcapng' }, stats: { packets: 1 } }));
    });
    const r = await h.net.convertText('0x0000 ...', 'pcapng', 'x.pcapng');
    expect(r.name).toBe('x.pcapng');
    expect(form!.get('format')).toBe('pcapng');
    expect(form!.get('name')).toBe('x.pcapng');
    expect(await (form!.get('file') as Blob).text()).toBe('0x0000 ...');
    h.be.on('POST', '/captures/convert', (b) => ({ file: { path: 'pcap/s.pcap', name: 's.pcap' }, stats: { packets: 2 }, echo: b }));
    const s = await h.net.convertSession({ session_id: 's1', format: 'pcap' });
    expect(s.stats.packets).toBe(2);
    expect(lastCall(h.be, 'POST', '/captures/convert')!.body).toEqual({ session_id: 's1', format: 'pcap' });
  });

  it('builds URLs and query parameters', async () => {
    const h = harness();
    expect(h.net.captureFileUrl('c 1')).toBe('/api/v1/captures/captures/c%201/file');
    expect(h.net.pcapFileUrl('a.pcap')).toBe('/api/v1/captures/files/a.pcap');
    expect(h.net.filesContentUrl('pcap/a.pcap')).toBe('/api/v1/files/content?path=pcap%2Fa.pcap');
    h.raw.set('GET /services/nat/ruleset', () => new Response('table inet csd {}'));
    expect(await h.net.natRuleset()).toBe('table inet csd {}');
    // empty pages
    for (const p of ['/services/dnsmasq', '/services/wifiap', '/services/service-ap', '/services/syslog/receivers', '/captures/captures', '/captures/rings', '/captures/files', '/network/tools/neighbors', '/services/dnsmasq/x/leases']) h.be.on('GET', p, () => ({}));
    expect(await h.net.dnsmasq()).toEqual([]);
    expect(await h.net.wifiAps()).toEqual([]);
    expect(await h.net.serviceAps()).toEqual([]);
    expect(await h.net.syslogReceivers()).toEqual([]);
    expect(await h.net.captures()).toEqual([]);
    expect(await h.net.rings()).toEqual([]);
    expect(await h.net.pcapFiles()).toEqual([]);
    expect(await h.net.neighbors('eth0')).toEqual([]);
    expect(await h.net.leases('x')).toEqual([]);
    h.be.on('GET', '/network/transactions', () => ({}));
    expect(await h.net.transactions()).toEqual([]);
    h.be.on('GET', '/network/interfaces', () => ({}));
    expect(await h.net.interfaces()).toEqual([]);
    h.be.on('DELETE', '/captures/captures/c1', () => ({ status: 204 }));
    await h.net.deleteCapture('c1', false);
    h.be.on('POST', '/captures/validate-filter', () => ({ valid: true }));
    await h.net.validateFilter('tcp');
    expect(lastCall(h.be, 'POST', '/captures/validate-filter')!.body).toEqual({ filter: 'tcp' });
    // net() falls back to the services api
    setNetApi(null);
    expect(net()).toBe(net());
    expect(net().api).toBe(h.be.api);
  });
});

describe('state', () => {
  it('anchors deadlines and corrects gross clock skew', () => {
    expect(anchorDeadline(tx(), T0 + 10_000)).toBe(T0 + 60_000);
    // browser clock 1 h behind the server
    expect(anchorDeadline(tx(), T0 - 3_600_000)).toBe(T0 - 3_600_000 + 60_000);
    // browser clock ahead: deadline would already be past
    expect(anchorDeadline(tx(), T0 + 600_000)).toBe(T0 + 600_000 + 60_000);
    expect(anchorDeadline(tx({ deadline: 'bad' }), 5)).toBe(5);
  });

  it('tracks pending and finished transactions', () => {
    harness();
    trackTx(tx(), T0);
    expect(pendingTx.value!.localDeadline).toBe(T0 + 60_000);
    trackTx(tx(), T0 + 30_000); // same id keeps the anchor
    expect(pendingTx.value!.localDeadline).toBe(T0 + 60_000);
    trackTx(tx({ state: 'confirmed' }));
    expect(pendingTx.value).toBeNull();
    expect(txOutcome.value!.state).toBe('confirmed');
    trackTx(tx()); // stale poll after confirm is ignored
    expect(pendingTx.value).toBeNull();
  });

  it('refreshTx resolves a vanished transaction and flags unreachable servers', async () => {
    const h = harness();
    h.be.on('GET', '/network/transactions', () => ({ items: [tx()] }));
    await refreshTx();
    expect(pendingTx.value!.tx.id).toBe('tx1');
    h.be.on('GET', '/network/transactions', () => ({ items: [] }));
    h.be.on('GET', '/network/transactions/tx1', () => tx({ state: 'reverted', revert_error: 'addr busy' }));
    await refreshTx();
    expect(pendingTx.value).toBeNull();
    expect(txOutcome.value!.revert_error).toBe('addr busy');
    // pending, then the server becomes unreachable
    trackTx(tx({ id: 'tx2' }));
    h.be.on('GET', '/network/transactions', () => ({ status: 503, body: { error: { code: 'unavailable', message: 'x' } } }));
    await refreshTx();
    expect(pendingTx.value!.unreachable).toBe(true);
    // tx detail lookup fails → cleared
    h.be.on('GET', '/network/transactions', () => ({ items: [] }));
    await refreshTx();
    expect(pendingTx.value).toBeNull();
  });

  it('confirms and reverts', async () => {
    const h = harness();
    await confirmPending(); // no-op
    txOutcome.value = null;
    trackTx(tx());
    h.be.on('POST', '/network/transactions/tx1/confirm', () => tx({ state: 'confirmed' }));
    await confirmPending();
    expect(txOutcome.value!.state).toBe('confirmed');
    txOutcome.value = null;
    trackTx(tx());
    h.be.on('POST', '/network/transactions/tx1/revert', () => ({}));
    await revertPending();
    expect(txOutcome.value!.state).toBe('reverted');
    await revertPending(); // no-op
    txOutcome.value = null;
    trackTx(tx());
    h.be.on('POST', '/network/transactions/tx1/confirm', () => ({ status: 409, body: { error: { code: 'conflict', message: 'expired' } } }));
    h.be.on('GET', '/network/transactions', () => ({ items: [] }));
    h.be.on('GET', '/network/transactions/tx1', () => tx({ state: 'reverted' }));
    await confirmPending();
    expect(toasts.value.some((t) => /expired/.test(t.text))).toBe(true);
    expect(txOutcome.value!.state).toBe('reverted');
    txOutcome.value = null;
    trackTx(tx());
    h.be.on('POST', '/network/transactions/tx1/revert', () => ({ status: 500, body: { error: { code: 'internal', message: 'nope' } } }));
    await revertPending();
    expect(toasts.value.some((t) => /nope/.test(t.text))).toBe(true);
  });

  it('applyChange handles pending, direct, conflict and errors', async () => {
    const h = harness();
    const r = await applyChange('Static eth0', async () => ({ applied: true, pending: true, transaction: tx(), interface: iface({ name: 'eth0', management: true, addrs: ['192.0.2.11/24'] }) }));
    expect(r!.pending).toBe(true);
    expect(pendingTx.value!.tx.id).toBe('tx1');
    expect(interfaces.value.find((i) => i.name === 'eth0')!.addrs).toEqual(['192.0.2.11/24']);
    await applyChange('Link eth1', async () => ({ applied: true, pending: false }));
    expect(toasts.value.some((t) => t.text === 'Link eth1: applied')).toBe(true);
    h.be.on('GET', '/network/transactions', () => ({ items: [tx({ id: 'other' })] }));
    const c = await applyChange('X', () => Promise.reject(new ApiError(409, { code: 'conflict', message: 'pending', details: { transaction_id: 'other' } })));
    expect(c).toBeUndefined();
    expect(pendingTx.value!.tx.id).toBe('other');
    await applyChange('Y', () => Promise.reject(new ApiError(400, { code: 'invalid_argument', message: 'bad addr' })));
    expect(toasts.value.some((t) => /bad addr/.test(t.text))).toBe(true);
  });

  it('a guarded change whose answer is lost shows a provisional countdown until the server reports', async () => {
    const h = harness();
    h.be.on('GET', '/network/transactions', () => ({ status: 0 }));
    const offline = () => Promise.reject(new ApiError(0, { code: 'unavailable', message: 'network error: Failed to fetch' }));
    // the transactions poll also fails → provisional banner
    h.be.api.request = (async () => {
      throw new ApiError(0, { code: 'unavailable', message: 'offline' });
    }) as typeof h.be.api.request;
    const t0 = Date.now();
    await applyChange('Static eth0', offline, { revertAfter: '30s', link: 'eth0' });
    const p = pendingTx.value!;
    expect(p.provisional).toBe(true);
    expect(p.unreachable).toBe(true);
    expect(p.tx.link).toBe('eth0');
    expect(p.localDeadline - t0).toBeGreaterThanOrEqual(29_000);
    expect(p.localDeadline - t0).toBeLessThanOrEqual(31_000);
    expect(toasts.value.some((x) => /no answer from the server/.test(x.text))).toBe(true);
    // server comes back with the real transaction → it replaces the provisional one
    const h2 = harness();
    pendingTx.value = p;
    h2.be.on('GET', '/network/transactions', () => ({ items: [tx({ id: 'real' })] }));
    await refreshTx();
    expect(pendingTx.value!.tx.id).toBe('real');
    expect(pendingTx.value!.provisional).toBeUndefined();
    // or with nothing pending → outcome explains it
    pendingTx.value = p;
    h2.be.on('GET', '/network/transactions', () => ({ items: [] }));
    await refreshTx();
    expect(pendingTx.value).toBeNull();
    expect(txOutcome.value!.description).toMatch(/reverted or never applied/);
  });

  it('lost answers without a guard, or with the server reachable, just toast', async () => {
    const h = harness();
    await applyChange('Link eth1', () => Promise.reject(new ApiError(0, { code: 'unavailable', message: 'offline' })));
    expect(pendingTx.value).toBeNull();
    h.be.on('GET', '/network/transactions', () => ({ items: [] }));
    await applyChange('Static eth0', () => Promise.reject(new ApiError(502, { code: 'internal', message: 'bad gateway' })), { revertAfter: 'bogus' });
    expect(pendingTx.value).toBeNull();
    expect(toasts.value.some((x) => /bad gateway/.test(x.text))).toBe(true);
  });

  it('refreshInterfaces records errors; upsert adds', async () => {
    const h = harness();
    h.be.on('GET', '/network/interfaces', () => ({ status: 503, body: { error: { code: 'unavailable', message: 'agent down' } } }));
    await refreshInterfaces();
    const { interfacesError } = await import('./state');
    expect(interfacesError.value).toMatch(/agent down/);
    upsertInterface(iface({ name: 'eth9' }));
    expect(interfaces.value.some((i) => i.name === 'eth9')).toBe(true);
  });

  it('detects overlaps with management subnets', () => {
    expect(mgmtOverlaps(['192.0.2.200/24'], IFACES, 'eth1')).toEqual(['192.0.2.200/24 overlaps eth0 192.0.2.10/24']);
    expect(mgmtOverlaps(['198.51.100.9/24', '2001:db8::1/64'], IFACES, 'eth1')).toEqual([]);
    expect(mgmtOverlaps(['192.0.2.200/24'], IFACES, 'eth0')).toEqual([]);
    expect(mgmtOverlaps(['192.0.0.0/16'], IFACES, 'eth1')).toHaveLength(1);
  });
});

vi.setConfig({ testTimeout: 10_000 });
