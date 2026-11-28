import { describe, expect, it } from 'vitest';
import type { Approval } from '../features/policy/api';
import { approvalMatches, CANCEL_COMMENT, decidedNote, EMPTY_RISK, eraseBytes, eraseFor, FALLBACK_ERASE_LEN, MAX_ERASE_LEN, phraseOk, promptFromApproval, RateLimiter, reduceRiskError, riskInfo, riskRuleHref, scopeText, type RiskState } from './riskNotice';

const BLOCK = { rule_id: 'fortinet.factoryreset', rule_name: 'Factory reset', scope: 'vendor:fortinet', consequence: 'Wipes the configuration.', command: 'execute factoryreset full', vendor: 'fortinet', device_id: 'd1', device_name: 'FGT-LAB-A' };

const ap = (p: Partial<Approval> & { id: string }): Approval => ({
  created_at: '2026-01-01T00:00:00Z',
  expires_at: '2999-01-01T00:00:00Z',
  state: 'pending',
  source: 'WEB',
  action: 'send',
  rule_id: 'r1',
  ...p,
});

describe('riskInfo / scopeText', () => {
  it('normalises details and tolerates junk', () => {
    expect(riskInfo({ ...BLOCK, critical: true, vendor_unknown: true, action: 'block' })).toEqual({
      ruleId: 'fortinet.factoryreset',
      ruleName: 'Factory reset',
      scope: 'vendor:fortinet',
      consequence: 'Wipes the configuration.',
      critical: true,
      command: 'execute factoryreset full',
      vendor: 'fortinet',
      deviceId: 'd1',
      deviceName: 'FGT-LAB-A',
      vendorUnknown: true,
      action: 'block',
    });
    const j = riskInfo({ rule_id: 7, critical: 'yes', vendor_unknown: 1, command: '' });
    expect(j).toMatchObject({ ruleId: '', ruleName: 'risk rule', critical: false, vendorUnknown: false, command: undefined });
    expect(riskInfo({ rule_id: 'x' }).ruleName).toBe('x');
    expect(riskInfo(undefined).ruleName).toBe('risk rule');
  });

  it.each([
    ['vendor:fortinet', undefined, 'Fortinet'],
    ['vendor:', 'cisco', 'Cisco'],
    ['vendor:', undefined, 'vendor'],
    ['global', undefined, 'global'],
    ['device:d1', undefined, 'device d1'],
    ['', 'juniper', 'Juniper'],
    ['', undefined, ''],
  ])('scopeText(%j, %j) = %j', (s, v, out) => expect(scopeText(s, v)).toBe(out));
});

describe('reduceRiskError', () => {
  it('risk_blocked: banner + toast; repeated blocks count up and re-flash', () => {
    let r = reduceRiskError(EMPTY_RISK, { code: 'risk_blocked', message: 'blocked', details: BLOCK }, 100);
    expect(r.state.block).toMatchObject({ ruleName: 'Factory reset', count: 1, at: 100 });
    expect(r.toast).toEqual({ text: 'Blocked by risk rule “Factory reset”. Nothing was sent.', kind: 'error' });
    expect(r.toast!.key).toBeUndefined(); // never rate-limited: each block is reported
    r = reduceRiskError(r.state, { code: 'risk_blocked', message: 'blocked', details: BLOCK }, 200);
    expect(r.state.block).toMatchObject({ count: 2, at: 200 });
    expect(r.toast!.text).toMatch(/\(×2\)$/);
    // a different rule restarts the count
    r = reduceRiskError(r.state, { code: 'risk_blocked', message: 'b', details: { rule_id: 'other' } }, 300);
    expect(r.state.block).toMatchObject({ ruleId: 'other', count: 1 });
  });

  it('approval_required: opens a prompt (confirm or approval mode) and clears a stale banner', () => {
    const blocked = reduceRiskError(EMPTY_RISK, { code: 'risk_blocked', message: '', details: BLOCK }, 1).state;
    const r = reduceRiskError(blocked, { code: 'approval_required', message: 'held', details: { ...BLOCK, approval_id: 'ap1', mode: 'confirm', critical: true, confirm_phrase: 'CONSOLE-02' } }, 5);
    expect(r.state.block).toBeNull();
    expect(r.opened).toBe('ap1');
    expect(r.toast).toBeUndefined();
    expect(r.state.prompt).toMatchObject({ approvalId: 'ap1', mode: 'confirm', confirmPhrase: 'CONSOLE-02', critical: true, partial: false, flash: 5 });
    const a = reduceRiskError(EMPTY_RISK, { code: 'approval_required', message: '', details: { approval_id: 'ap2', mode: 'approval', confirm_phrase: 'RUN' } }, 6).state.prompt!;
    expect(a).toMatchObject({ mode: 'approval', critical: true });
    expect(reduceRiskError(EMPTY_RISK, { code: 'approval_required', message: '', details: { approval_id: 'ap3' } }, 6).state.prompt!.mode).toBe('approval');
  });

  it('approval_required without an id only toasts', () => {
    const r = reduceRiskError(EMPTY_RISK, { code: 'approval_required', message: 'needs approval' }, 1);
    expect(r.state).toBe(EMPTY_RISK);
    expect(r.toast).toMatchObject({ text: 'needs approval', kind: 'warning' });
    expect(reduceRiskError(EMPTY_RISK, { code: 'approval_required', message: '' }, 1).toast!.text).toBe('Approval required');
  });

  it('risk_blocked with pending_approval_id re-highlights the open prompt, no new banner/toast', () => {
    const open: RiskState = reduceRiskError(EMPTY_RISK, { code: 'approval_required', message: '', details: { ...BLOCK, approval_id: 'ap1', mode: 'confirm' } }, 1).state;
    const r = reduceRiskError(open, { code: 'risk_blocked', message: '', details: { ...BLOCK, pending_approval_id: 'ap1' } }, 9);
    expect(r.state.block).toBeNull();
    expect(r.toast).toBeUndefined();
    expect(r.opened).toBeUndefined();
    expect(r.state.prompt).toMatchObject({ approvalId: 'ap1', flash: 9 });
  });

  it('pending_approval_id without a local prompt rebuilds it (from the queue, or partially)', () => {
    const fromQueue = reduceRiskError(EMPTY_RISK, { code: 'risk_blocked', message: '', details: { pending_approval_id: 'ap7' } }, 3, (id) =>
      id === 'ap7' ? ap({ id: 'ap7', rule_name: 'Factory reset', command: 'execute factoryreset', context: { mode: 'confirm', confirm_phrase: 'FGT-LAB-A', consequence: 'Wipes.' } }) : undefined,
    );
    expect(fromQueue.opened).toBe('ap7');
    expect(fromQueue.state.prompt).toMatchObject({ approvalId: 'ap7', mode: 'confirm', confirmPhrase: 'FGT-LAB-A', critical: true, consequence: 'Wipes.', ruleName: 'Factory reset', partial: false, flash: 3 });
    const partial = reduceRiskError(EMPTY_RISK, { code: 'risk_blocked', message: '', details: { ...BLOCK, pending_approval_id: 'ap8', mode: 'confirm' } }, 4, () => undefined);
    expect(partial.state.prompt).toMatchObject({ approvalId: 'ap8', mode: 'confirm', ruleName: 'Factory reset', partial: true });
    expect(reduceRiskError(EMPTY_RISK, { code: 'risk_blocked', message: '', details: { pending_approval_id: 'ap9' } }, 4).state.prompt!.mode).toBe('approval');
  });

  it('other codes: keyed toast only', () => {
    const r = reduceRiskError(EMPTY_RISK, { code: 'tx_denied', message: 'read-only session' }, 1);
    expect(r.state).toBe(EMPTY_RISK);
    expect(r.toast).toEqual({ text: 'Input refused: read-only session', kind: 'warning', key: 'tx_denied:read-only session' });
    expect(reduceRiskError(EMPTY_RISK, { code: 'unavailable', message: '' }, 1).toast).toMatchObject({ text: 'Input refused: unavailable', kind: 'error' });
  });
});

describe('promptFromApproval / phraseOk / decidedNote', () => {
  it('builds a prompt from the queue, keeping base fields when the context lacks them', () => {
    const p = promptFromApproval(ap({ id: 'a', device_id: 'd1', context: { mode: 'approval' } }), { ruleName: 'Kept', confirmPhrase: 'RUN', critical: true, flash: 4, consequence: undefined });
    expect(p).toMatchObject({ approvalId: 'a', mode: 'approval', ruleName: 'Kept', confirmPhrase: 'RUN', critical: true, flash: 4, deviceId: 'd1', partial: false });
    expect(promptFromApproval(ap({ id: 'b' }))).toMatchObject({ mode: 'approval', critical: false, flash: 0, ruleId: 'r1' });
  });

  it('phrase check is case-insensitive and trims', () => {
    expect(phraseOk({}, '')).toBe(true);
    expect(phraseOk({ confirmPhrase: 'CONSOLE-02' }, ' console-02 ')).toBe(true);
    expect(phraseOk({ confirmPhrase: 'CONSOLE-02' }, 'console')).toBe(false);
    expect(phraseOk({ confirmPhrase: 'CONSOLE-02' }, 'ＣＯＮＳＯＬＥ-02')).toBe(true); // NFKC
    expect(phraseOk({ confirmPhrase: 'Swä' }, 'Swä')).toBe(true); // NFC vs NFD
    expect(phraseOk({ confirmPhrase: 'RUN' }, '')).toBe(false);
    expect(phraseOk({ confirmPhrase: 'RUN' }, '')).toBe(false);
  });

  it('describes decisions', () => {
    const now = Date.parse('2026-06-01T00:00:00Z');
    expect(decidedNote(ap({ id: 'a', state: 'approved', decided_by: 'alice' }), now)).toBe('Approved by alice — the held line was sent');
    expect(decidedNote(ap({ id: 'a', state: 'approved' }), now)).toBe('Approved elsewhere — the held line was sent');
    expect(decidedNote(ap({ id: 'a', state: 'denied', decided_by: 'bob' }), now)).toMatch(/^Denied by bob/);
    expect(decidedNote(ap({ id: 'a', state: 'denied' }), now)).toMatch(/^Denied —/);
    expect(decidedNote(ap({ id: 'a', state: 'expired' }), now)).toMatch(/expired/);
    expect(decidedNote(ap({ id: 'a', expires_at: '2026-01-01T00:00:00Z' }), now)).toMatch(/expired/);
    expect(decidedNote(ap({ id: 'a' }), now)).toBeNull();
  });
});

describe('RateLimiter', () => {
  it('drops identical keys inside the window and stays bounded', () => {
    const l = new RateLimiter(2000, 3);
    expect(l.allow('a', 0)).toBe(true);
    expect(l.allow('a', 1999)).toBe(false);
    expect(l.allow('b', 10)).toBe(true);
    expect(l.allow('a', 2000)).toBe(true);
    expect(l.allow('c', 2001)).toBe(true);
    expect(l.allow('d', 2002)).toBe(true); // evicts the oldest
    expect(l.size).toBeLessThanOrEqual(3);
    expect(l.allow('x', 100_000)).toBe(true);
    expect(l.size).toBe(1); // expired entries pruned
  });
});

describe('riskRuleHref', () => {
  it('links to the rule on Policy → Risk rules', () => {
    expect(riskRuleHref('global.erase')).toBe('#/policy/risk/global.erase');
    expect(riskRuleHref('a/b')).toBe('#/policy/risk/a%2Fb');
    expect(riskRuleHref('')).toBe('#/policy/risk');
  });
});

describe('approvalMatches', () => {
  it('matches the id or the mirror of a broker-held approval', () => {
    const a = { id: 'app1', context: { broker_approval_id: 'apr-b1' } } as unknown as Approval;
    expect(approvalMatches(a, 'app1')).toBe(true);
    expect(approvalMatches(a, 'apr-b1')).toBe(true);
    expect(approvalMatches(a, 'other')).toBe(false);
    expect(approvalMatches({ id: 'x', context: { broker_approval_id: '' } } as unknown as Approval, '')).toBe(false);
  });
});

describe('line erase', () => {
  const b = (u: Uint8Array) => [...u];
  it('builds the erase bytes per mode, default DEL per char then ^U', () => {
    expect(b(eraseBytes('del', 3))).toEqual([0x7f, 0x7f, 0x7f]);
    expect(b(eraseBytes('bs', 2))).toEqual([0x08, 0x08]);
    expect(b(eraseBytes('ctrl-u', 9))).toEqual([0x15]);
    expect(b(eraseBytes('del+ctrl-u', 2))).toEqual([0x7f, 0x7f, 0x15]);
    expect(b(eraseBytes('bs+ctrl-u', 1))).toEqual([0x08, 0x15]);
    expect(b(eraseBytes(undefined, 1))).toEqual([0x7f, 0x15]);
    expect(b(eraseBytes('bogus', 1))).toEqual([0x7f, 0x15]);
    expect(b(eraseBytes('del', -3))).toEqual([]);
    expect(b(eraseBytes('del', Number.NaN))).toEqual([]);
    expect(eraseBytes('del', 1e9).length).toBe(MAX_ERASE_LEN);
  });

  it('eraseFor uses the server length, else the command length, else a generous default', () => {
    expect(b(eraseFor({ lineErase: 'del', lineLength: 20, command: 'x' }))).toEqual(Array<number>(20).fill(0x7f));
    expect(eraseFor({ command: 'exécute' }).length).toBe(7 + 1); // characters, not bytes
    expect(eraseFor(null).length).toBe(FALLBACK_ERASE_LEN + 1);
    expect(eraseFor({ lineLength: 0 }).length).toBe(FALLBACK_ERASE_LEN + 1);
    expect(b(eraseFor({ lineErase: 'ctrl-u' }))).toEqual([0x15]);
    expect(CANCEL_COMMENT).toBe('cancelled by user');
  });

  it('riskInfo and promptFromApproval carry line_erase / line_length', () => {
    const i = riskInfo({ ...BLOCK, line_erase: 'del', line_length: 20 });
    expect(i.lineErase).toBe('del');
    expect(i.lineLength).toBe(20);
    expect(riskInfo({ line_length: '20' }).lineLength).toBeUndefined();
    expect(riskInfo({ line_length: 0 }).lineLength).toBeUndefined();
    const p = promptFromApproval(ap({ id: 'a1', context: { mode: 'confirm', line_erase: 'del', line_length: 12 } }));
    expect(p.lineErase).toBe('del');
    expect(p.lineLength).toBe(12);
  });
});
