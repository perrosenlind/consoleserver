import { describe, expect, it } from 'vitest';
import { NetMockState, parseMultipart } from './network.ts';

const q = (s = '') => new URLSearchParams(s);

describe('network mock', () => {
  it('opens a transaction for management changes and confirms / reverts it', () => {
    const st = new NetMockState();
    const r = st.handle('PUT', '/network/interfaces/eth0/static', q(), { addrs: ['192.0.2.11/24'], takeover: true, revert_after: '10s' })!;
    const b = r.body as { pending: boolean; transaction: { id: string } };
    expect(b.pending).toBe(true);
    expect(st.handle('PUT', '/network/interfaces/eth0/link', q(), { up: false })!.status).toBe(409);
    expect((st.handle('GET', '/network/transactions', q(), {})!.body as { items: unknown[] }).items).toHaveLength(1);
    const rv = st.handle('POST', `/network/transactions/${b.transaction.id}/revert`, q(), {})!;
    expect((rv.body as { state: string }).state).toBe('reverted');
    expect(st.iface('eth0')!.addrs).toEqual(['192.0.2.10/24', '2001:db8::10/64']);
    expect((st.handle('GET', `/network/transactions/${b.transaction.id}`, q(), {})!.body as { state: string }).state).toBe('reverted');
    // non-management applies directly
    const d = st.handle('PUT', '/network/interfaces/eth1/link', q(), { up: false })!.body as { pending: boolean };
    expect(d.pending).toBe(false);
  });

  it('refuses DHCP on management, enforces ring quota and concurrency', () => {
    const st = new NetMockState();
    expect(st.handle('POST', '/services/dnsmasq', q(), { id: 'x', interface: 'eth0', dhcp: { enabled: true } })!.status).toBe(409);
    expect(st.handle('POST', '/captures/rings', q(), { id: 'big', interface: 'eth1', pre_window: '60s', file_mb: 64, file_count: 8 })!.status).toBe(429);
    expect(st.handle('POST', '/captures/captures', q(), { interface: 'eth1' })!.status).toBe(201);
    expect(st.handle('POST', '/captures/captures', q(), { interface: 'eth1' })!.status).toBe(201);
    const r = st.handle('POST', '/captures/captures', q(), { interface: 'eth1' })!;
    expect(r.status).toBe(429);
    expect((r.body as { error: { code: string } }).error.code).toBe('resource_limit');
  });

  it('streams tools and converts multipart text', () => {
    const st = new NetMockState();
    const p = st.handle('POST', '/network/tools/ping', q(), { host: '192.0.2.1', count: 3 })!;
    expect(p.stream!.lines).toHaveLength(4);
    const form = parseMultipart('--b\r\nContent-Disposition: form-data; name="file"; filename="c.txt"\r\n\r\n0x0000 aa\n0x0010 bb\r\n--b\r\nContent-Disposition: form-data; name="format"\r\n\r\npcap\r\n--b--\r\n', 'multipart/form-data; boundary=b');
    expect(form).toEqual({ __text: '0x0000 aa\n0x0010 bb', format: 'pcap' });
    const c = st.handle('POST', '/captures/convert', q(), form)!.body as { stats: { packets: number }; file: { name: string } };
    expect(c.stats.packets).toBe(1);
    expect(c.file.name).toMatch(/\.pcap$/);
    expect(st.handle('GET', '/unknown', q(), {})).toBeUndefined();
  });
});
