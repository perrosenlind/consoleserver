import { afterEach, describe, expect, it, vi } from 'vitest';
import { createSettingsMock, fakeFingerprint } from './settings';

const q = new URLSearchParams();

afterEach(() => vi.useRealTimers());

describe('settings mock', () => {
  it('ignores foreign paths', () => {
    expect(createSettingsMock().handle('GET', '/devices', undefined, q)).toBeUndefined();
  });

  it('secrets never store or return values', () => {
    const m = createSettingsMock();
    const r = m.handle('POST', '/secrets', { name: 'k', kind: 'ssh_private_key', value: 'TOPSECRET', passphrase: 'pp' }, q)!;
    expect(r.status).toBe(201);
    expect(JSON.stringify(r.body)).not.toContain('TOPSECRET');
    expect(JSON.stringify(m._state())).not.toContain('TOPSECRET');
    const meta = r.body as { id: string; fingerprint: string; has_passphrase: boolean };
    expect(meta.fingerprint).toBe(fakeFingerprint('TOPSECRET'));
    expect(meta.has_passphrase).toBe(true);
    expect(m.handle('POST', '/secrets', { name: 'k', kind: 'password', value: 'x' }, q)!.status).toBe(409);
    expect(m.handle('POST', '/secrets', { name: 'z', kind: 'nope', value: 'x' }, q)!.status).toBe(400);
    expect(m.handle('POST', '/secrets', { name: '', kind: 'password', value: '' }, q)!.status).toBe(400);
    const rep = m.handle('PUT', `/secrets/${meta.id}`, { value: 'OTHER' }, q)!;
    expect((rep.body as { fingerprint: string }).fingerprint).toBe(fakeFingerprint('OTHER'));
    expect(m.handle('PUT', `/secrets/${meta.id}`, {}, q)!.status).toBe(400);
    expect(m.handle('GET', `/secrets/${meta.id}`, undefined, q)!.status).toBe(200);
    expect(m.handle('DELETE', `/secrets/${meta.id}`, undefined, q)!.status).toBe(204);
    expect(m.handle('GET', `/secrets/${meta.id}`, undefined, q)!.status).toBe(404);
    expect((m.handle('GET', '/secrets', undefined, q)!.body as { items: unknown[] }).items.length).toBe(2);
  });

  it('listeners: refuses wildcard without allow_any, pending confirm and revert', () => {
    vi.useFakeTimers();
    const m = createSettingsMock();
    expect(m.handle('PUT', '/settings/listeners', { listeners: [{ service: 'web', address: '0.0.0.0:443', tls: 'acme' }] }, q)!.status).toBe(400);
    expect(m.handle('PUT', '/settings/listeners', { listeners: [{ service: 'x', address: '192.0.2.1:443', tls: 'acme' }] }, q)!.status).toBe(400);
    expect(m.handle('PUT', '/settings/listeners', { listeners: [{ service: 'web', address: '192.0.2.1:443', tls: 'x' }] }, q)!.status).toBe(400);
    expect(m.handle('PUT', '/settings/listeners', { listeners: 'nope' }, q)!.status).toBe(400);
    expect(m.handle('PUT', '/settings/listeners', { listeners: [{ service: 'web', address: '0.0.0.0:443', tls: 'acme', allow_any: true }] }, q)!.status).toBe(200);
    const r = m.handle('PUT', '/settings/listeners', { listeners: [{ service: 'web', address: '192.0.2.11:443', tls: 'self-signed' }], confirm_within: '120s' }, q)!;
    const p = (r.body as { pending: { id: string } }).pending;
    expect(p.id).toBeTruthy();
    expect(m.handle('POST', '/settings/listeners/confirm', { id: 'nope' }, q)!.status).toBe(404);
    expect(m.handle('POST', '/settings/listeners/revert', { id: p.id }, q)!.status).toBe(204);
    expect(m._state().listeners[0]!.address).toBe('0.0.0.0:443');
    const r2 = m.handle('PUT', '/settings/listeners', { listeners: [{ service: 'web', address: '192.0.2.12:443', tls: 'self-signed' }], confirm_within: '120s' }, q)!;
    const p2 = (r2.body as { pending: { id: string } }).pending;
    expect((m.handle('GET', '/settings/listeners', undefined, q)!.body as { pending: unknown }).pending).toBeTruthy();
    expect(m.handle('POST', '/settings/listeners/confirm', { id: p2.id }, q)!.status).toBe(204);
    expect(m.handle('POST', '/settings/listeners/revert', { id: p2.id }, q)!.status).toBe(404);
    // auto revert
    m.handle('PUT', '/settings/listeners', { listeners: [{ service: 'web', address: '192.0.2.13:443', tls: 'self-signed' }], confirm_within: '5s' }, q);
    vi.advanceTimersByTime(6000);
    expect(m._state().listeners[0]!.address).toBe('192.0.2.12:443');
  });

  it('tls, acme, general, serial-over-ip, profiles', () => {
    const m = createSettingsMock();
    expect((m.handle('POST', '/settings/tls/upload', undefined, q)!.body as { subject: string }).subject).toMatch(/CN=/);
    expect(m.handle('GET', '/settings/acme', undefined, q)!.status).toBe(200);
    expect(m.handle('PUT', '/settings/acme', { enabled: true, domains: [] }, q)!.status).toBe(400);
    expect((m.handle('PUT', '/settings/acme', { enabled: true, domains: ['a.example.org'] }, q)!.body as { status: string }).status).toBe('pending');
    expect(m.handle('GET', '/settings/general', undefined, q)!.status).toBe(200);
    expect(m.handle('PUT', '/settings/general', { scrollback_default: 5 }, q)!.status).toBe(400);
    expect(m.handle('PUT', '/settings/general', { timezone: 'UTC', scrollback_default: 500 }, q)!.status).toBe(200);

    expect((m.handle('GET', '/adapters/a1/serial-over-ip', undefined, q)!.body as { enabled: boolean }).enabled).toBe(false);
    const cfg = { enabled: true, protocol: 'rfc2217', bind_address: '192.0.2.10', port: 7001, max_clients: 2 };
    expect(m.handle('PUT', '/adapters/a1/serial-over-ip', { ...cfg, bind_address: '0.0.0.0' }, q)!.status).toBe(400);
    expect(m.handle('PUT', '/adapters/a1/serial-over-ip', { ...cfg, port: 0 }, q)!.status).toBe(400);
    expect(m.handle('PUT', '/adapters/a1/serial-over-ip', { ...cfg, protocol: 'x' }, q)!.status).toBe(400);
    expect(m.handle('PUT', '/adapters/a1/serial-over-ip', cfg, q)!.status).toBe(200);
    expect(m.handle('PUT', '/adapters/a2/serial-over-ip', cfg, q)!.status).toBe(409);
    expect(m.handle('PUT', '/adapters/a2/serial-over-ip', { enabled: false }, q)!.status).toBe(200);

    expect((m.handle('GET', '/profiles/ssh', undefined, q)!.body as { items: unknown[] }).items.length).toBe(1);
    expect(m.handle('POST', '/profiles/ssh', { name: 'x' }, q)!.status).toBe(400);
    expect(m.handle('POST', '/profiles/ssh', { name: 'x', host: '198.51.100.1', password: 'p' }, q)!.status).toBe(400);
    const p = m.handle('POST', '/profiles/telnet', { name: 'x', host: '198.51.100.1', port: 23 }, q)!.body as { id: string };
    expect(m.handle('GET', `/profiles/telnet/${p.id}`, undefined, q)!.status).toBe(200);
    expect((m.handle('PUT', `/profiles/telnet/${p.id}`, { name: 'y', host: '198.51.100.2' }, q)!.body as { name: string }).name).toBe('y');
    expect(m.handle('DELETE', `/profiles/telnet/${p.id}`, undefined, q)!.status).toBe(204);
    expect(m.handle('DELETE', `/profiles/telnet/${p.id}`, undefined, q)!.status).toBe(404);
  });
});
