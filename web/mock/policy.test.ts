import { describe, expect, it } from 'vitest';
import { createPolicyMock } from './policy.ts';

const q = (s = '') => new URLSearchParams(s);

describe('policy mock', () => {
  it('serves and decides approvals, expiring stale ones', () => {
    let t = Date.parse('2026-01-02T03:04:05Z');
    const pm = createPolicyMock(() => t);
    const list = pm.handle('GET', '/approvals', undefined, q('state=pending'))!;
    expect((list.body as { items: unknown[] }).items).toHaveLength(1);
    expect(pm.handle('POST', '/approvals/ap-1/approve', { comment: 'ok' }, q())!.body).toMatchObject({ state: 'approved', comment: 'ok' });
    expect(pm.handle('POST', '/approvals/ap-1/deny', {}, q())!.status).toBe(409);
    expect(pm.handle('GET', '/approvals/nope', undefined, q())!.status).toBe(404);
    expect(pm.handle('GET', '/approvals/stream', undefined, q())).toBeUndefined();
    const ap = pm.requestApproval({ source: 'WEB', command: 'reboot' });
    expect(pm.handle('GET', `/approvals/${ap.id}`, undefined, q())!.body).toMatchObject({ state: 'pending' });
    t += 10 * 60_000;
    expect(pm.handle('GET', `/approvals/${ap.id}`, undefined, q())!.body).toMatchObject({ state: 'expired' });
  });

  it('CRUD risk rules; vendor rules only allow enabled; evaluate', () => {
    const pm = createPolicyMock();
    const c = pm.handle('POST', '/risk-rules', { name: 'reboot', pattern: '^reboot', scope: 'global', action: 'block', enabled: true }, q())!;
    expect(c.status).toBe(201);
    const id = (c.body as { id: string }).id;
    expect(pm.handle('PATCH', `/risk-rules/${id}`, { action: 'allow' }, q())!.body).toMatchObject({ action: 'allow' });
    expect(pm.handle('POST', '/risk-rules', { name: 'x', pattern: '(' }, q())!.status).toBe(400);
    expect(pm.handle('PATCH', '/risk-rules/vr-fgt-format', { pattern: 'x' }, q())!.status).toBe(400);
    expect(pm.handle('PATCH', '/risk-rules/vr-fgt-format', { enabled: false }, q())!.status).toBe(200);
    expect(pm.handle('DELETE', '/risk-rules/vr-fgt-format', undefined, q())!.status).toBe(409);
    expect(pm.handle('POST', '/risk-rules/evaluate', { text: 'execute factoryreset', source: 'WEB' }, q())!.body).toMatchObject({ action: 'approval', rule_id: 'rr-factory' });
    expect(pm.handle('POST', '/risk-rules/evaluate', { text: 'show version', source: 'WEB' }, q())!.body).toMatchObject({ action: 'allow' });
    expect(pm.handle('DELETE', `/risk-rules/${id}`, undefined, q())!.status).toBe(204);
    expect(pm.handle('GET', `/risk-rules/${id}`, undefined, q())!.status).toBe(404);
  });

  it('redaction test, windows, triggers, notifications', () => {
    const pm = createPolicyMock();
    expect(pm.handle('POST', '/redaction-rules/test', { text: 'set password hunter2' }, q())!.body).toMatchObject({ text: 'set password «redacted»' });
    expect(pm.handle('GET', '/maintenance-windows', undefined, q())!.body).toMatchObject({ items: [{ id: 'mw-sat' }] });
    expect(pm.handle('GET', '/maintenance-windows/active', undefined, q())!.body).toEqual({ items: [] });
    expect(pm.handle('PUT', '/maintenance-windows/mw-sat', { name: 'Sat', tz: 'UTC' }, q())!.body).toMatchObject({ name: 'Sat' });
    const tt = pm.handle('POST', '/triggers/test', { text: 'a\nHA became primary', trigger: { condition: { type: 'regex', pattern: 'became (primary)' } } }, q())!;
    expect((tt.body as { matches: unknown[] }).matches).toHaveLength(1);
    expect(pm.handle('POST', '/triggers/test', { text: 'LINK DOWN', trigger: { condition: { type: 'literal', pattern: 'link down', case_insensitive: true } } }, q())!.body).toMatchObject({ matches: [{ matched: true }] });
    expect(pm.handle('POST', '/triggers/trg_ha/disable', {}, q())!.body).toMatchObject({ enabled: false });
    expect(pm.handle('POST', '/triggers/trg_ha/test', { text: 'became master' }, q())!.status).toBe(200);
    expect(pm.handle('POST', '/triggers/zzz/enable', {}, q())!.status).toBe(404);
    expect(pm.handle('GET', '/triggers/actions', undefined, q())!.status).toBe(200);
    expect(pm.handle('POST', '/notifications/targets/ntg_hook/test', {}, q())!.body).toMatchObject({ status: 'delivered' });
    expect((pm.handle('GET', '/notifications/deliveries', undefined, q('target_id=ntg_hook'))!.body as { items: unknown[] }).items).toHaveLength(1);
    expect(pm.handle('GET', '/notifications/routes', undefined, q())!.status).toBe(200);
    expect(pm.handle('GET', '/notifications/nope', undefined, q())).toBeUndefined();
    expect(pm.handle('GET', '/unknown', undefined, q())).toBeUndefined();
  });

  it('scripts and timeline', () => {
    const pm = createPolicyMock();
    const ok = pm.handle('POST', '/scripts/sc-ping/run', { params: { subnet: '192.0.2.0/24' } }, q())!;
    expect(ok.body).toMatchObject({ state: 'succeeded', outputs: { alive: 3 } });
    const bad = pm.handle('POST', '/scripts/sc-ping/run', { params: {} }, q())!;
    expect(bad.body).toMatchObject({ state: 'failed', exit_code: 2 });
    const rid = (ok.body as { id: string }).id;
    expect(pm.handle('GET', `/scripts/runs/${rid}`, undefined, q())!.status).toBe(200);
    expect(pm.handle('POST', `/scripts/runs/${rid}/cancel`, {}, q())!.status).toBe(202);
    expect((pm.handle('GET', '/scripts/runs', undefined, q('script_id=sc-ping'))!.body as { items: unknown[] }).items).toHaveLength(2);
    expect(pm.handle('GET', '/scripts/interpreters', undefined, q())!.status).toBe(200);
    const tl = pm.handle('GET', '/timeline', undefined, q('kinds=event,syslog&order=desc&limit=5'))!.body as { items: { kind: string }[]; next_cursor?: string };
    expect(tl.items).toHaveLength(5);
    expect(tl.items.every((i) => i.kind === 'event' || i.kind === 'syslog')).toBe(true);
    expect(tl.next_cursor).toBe('5');
    expect(pm.handle('GET', '/timeline/kinds', undefined, q())!.status).toBe(200);
    expect(pm.handle('GET', '/macros', undefined, q())!.status).toBe(200);
    expect(pm.handle('GET', '/workflows', undefined, q())!.status).toBe(200);
  });
});
