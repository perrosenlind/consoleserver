// Risk rules "confirm" action, built-in rule action overrides/reset, rule
// focus via #/policy/risk/<id>, and critical approvals on the Approvals page.

import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { subRoute } from '../../state/route';
import { toasts } from '../../state/toasts';
import { answer, resetAll, type FakeBackend } from '../../test/fakes';
import { DialogHost } from '../../ui/dialogs';
import type { Approval, RiskRule } from './api';
import { ApprovalsTab, confirmPhraseOf, contextEntries, decide, phraseMatches, SHOWN_CONTEXT } from './Approvals';
import { approvals, resetApprovalsStore, setEventSource } from './approvalsStore';
import { actionBadgeClass, emptyRiskRule, RISK_ACTIONS, RiskRulesTab, toRiskInput, verdictClass } from './RiskRules';

let be: FakeBackend;
beforeEach(() => {
  be = resetAll();
  resetApprovalsStore();
  setEventSource(null);
  subRoute.value = '';
});
afterEach(() => {
  cleanup();
  resetApprovalsStore();
  subRoute.value = '';
});

const withDialogs = (el: preact.JSX.Element) =>
  render(
    <>
      {el}
      <DialogHost />
    </>,
  );

const RULES: RiskRule[] = [
  { id: 'r1', name: 'my reboot', pattern: '(?i)reboot', scope: 'global', action: 'confirm', enabled: true, consequence: 'Reboots the device.', critical: true },
  { id: 'fortinet.factoryreset', name: 'Factory reset', pattern: '(?i)factoryreset', scope: 'vendor:fortinet', vendor: 'fortinet', action: 'block', enabled: true, builtin: true, origin: 'vendor', consequence: 'Wipes the configuration.' },
  { id: 'global.erase', name: 'Erase startup', pattern: '(?i)erase', scope: 'global', action: 'confirm', enabled: true, builtin: true, origin: 'vendor', overridden: true, action_override: 'confirm', critical: true },
];

function routes(opts: { patchBody?: 'rule' | 'empty' } = {}) {
  let rules = RULES.map((r) => ({ ...r }));
  be.on('GET', '/risk-rules', () => ({ items: rules }));
  be.on('GET', '/maintenance-windows', () => ({ items: [] }));
  be.on('PATCH', '*', (b, url) => {
    const id = decodeURIComponent(url.pathname.split('/').pop()!);
    rules = rules.map((r) => (r.id === id ? { ...r, ...(b as object), overridden: true } : r));
    return opts.patchBody === 'empty' ? { status: 204 } : rules.find((r) => r.id === id);
  });
  be.on('DELETE', '*', (_b, url) => {
    const id = decodeURIComponent(url.pathname.split('/').pop()!);
    rules = rules.map((r) => (r.id === id ? { ...r, action: 'block', overridden: false, action_override: undefined } : r));
    return { status: 204 };
  });
  be.on('POST', '/risk-rules/evaluate', () => ({ action: 'confirm', rule_id: 'r1' }));
  return () => rules;
}

describe('risk rule helpers', () => {
  it('lists confirm with the terminal hint and maps badge/verdict classes', () => {
    const c = RISK_ACTIONS.find((a) => a.id === 'confirm')!;
    expect(c.hint).toMatch(/confirms in the terminal; automation \(MCP\/REST\/macro\/workflow\) needs an approval/);
    expect(RISK_ACTIONS.map((a) => a.id)).toEqual(['block', 'confirm', 'approval', 'allow']);
    expect(actionBadgeClass('block')).toBe('badge-err');
    expect(actionBadgeClass('confirm')).toBe('badge-confirm');
    expect(actionBadgeClass('approval')).toBe('badge-warn');
    expect(actionBadgeClass('allow')).toBe('');
    expect(verdictClass('block')).toBe('err');
    expect(verdictClass('confirm')).toBe('warn-text');
    expect(verdictClass('approval')).toBe('warn-text');
    expect(verdictClass('allow')).toBe('');
    expect(emptyRiskRule()).toMatchObject({ consequence: '', critical: false });
    expect(toRiskInput(RULES[0]!)).toMatchObject({ action: 'confirm', consequence: 'Reboots the device.', critical: true, sources: [] });
    expect(toRiskInput({ ...RULES[0]!, consequence: undefined, critical: undefined })).toMatchObject({ consequence: '', critical: false });
  });
});

describe('risk rules tab: confirm, built-in overrides', () => {
  it('shows confirm/critical/consequence and edits them on a user rule', async () => {
    routes();
    withDialogs(<RiskRulesTab />);
    const custom = await screen.findByLabelText('Custom risk rules');
    await within(custom).findByText('my reboot');
    expect(within(custom).getByText('confirm').className).toContain('badge-confirm');
    expect(within(custom).getByText('critical')).toBeTruthy();
    expect(within(custom).getByText('Reboots the device.')).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Edit my reboot'));
    expect((screen.getByRole('radio', { name: 'Confirm' }) as HTMLElement).getAttribute('aria-checked')).toBe('true');
    expect(screen.getByText(/automation \(MCP\/REST\/macro\/workflow\) needs an approval/)).toBeTruthy();
    expect((screen.getByLabelText('Critical') as HTMLInputElement).checked).toBe(true);
    fireEvent.input(screen.getByLabelText('Rule consequence'), { target: { value: 'Reboots it now.' } });
    fireEvent.click(screen.getByLabelText('Critical'));
    fireEvent.click(screen.getByRole('radio', { name: 'Require approval' }));
    fireEvent.click(screen.getByText('Save rule'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PATCH' && c.path === '/risk-rules/r1')).toBe(true));
    expect(be.calls.find((c) => c.method === 'PATCH')!.body).toMatchObject({ action: 'approval', consequence: 'Reboots it now.', critical: false });
  });

  it('changes the action of a built-in rule (PATCH {action}) and resets it (DELETE)', async () => {
    const rules = routes();
    withDialogs(<RiskRulesTab />);
    const builtin = await screen.findByLabelText('Vendor default rules');
    await within(builtin).findByText('Factory reset');
    expect(within(builtin).getByText('Wipes the configuration.')).toBeTruthy();
    expect(within(builtin).queryByLabelText(/Edit/)).toBeNull();
    expect(within(builtin).queryByLabelText(/Delete/)).toBeNull();
    expect(within(builtin).getByText('global')).toBeTruthy(); // global default scope
    const sel = within(builtin).getByLabelText('Action for Factory reset') as HTMLSelectElement;
    expect(sel.value).toBe('block');
    expect([...sel.options].map((o) => o.value)).toEqual(['block', 'confirm', 'approval', 'allow']);
    // only the overridden rule offers a reset
    expect(within(builtin).queryByLabelText('Reset Factory reset to default')).toBeNull();
    expect(within(builtin).getByText('overridden')).toBeTruthy();

    fireEvent.change(sel, { target: { value: 'block' } }); // same action: no request
    expect(be.calls.some((c) => c.method === 'PATCH')).toBe(false);
    fireEvent.change(sel, { target: { value: 'confirm' } });
    await waitFor(() => expect(rules().find((r) => r.id === 'fortinet.factoryreset')!.action).toBe('confirm'));
    expect(be.calls.find((c) => c.method === 'PATCH')!).toMatchObject({ path: '/risk-rules/fortinet.factoryreset', body: { action: 'confirm' } });
    await waitFor(() => expect(within(builtin).getByLabelText('Reset Factory reset to default')).toBeTruthy());
    expect(toasts.value.some((t) => t.text === '“Factory reset” now confirm')).toBe(true);

    fireEvent.click(within(builtin).getByLabelText('Reset Factory reset to default'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'DELETE' && c.path === '/risk-rules/fortinet.factoryreset')).toBe(true));
    await waitFor(() => expect((within(builtin).getByLabelText('Action for Factory reset') as HTMLSelectElement).value).toBe('block'));
    expect(toasts.value.some((t) => /reset to its default/.test(t.text))).toBe(true);
  });

  it('reloads when the PATCH answers without a body; failures toast', async () => {
    routes({ patchBody: 'empty' });
    withDialogs(<RiskRulesTab />);
    const builtin = await screen.findByLabelText('Vendor default rules');
    const sel = (await within(builtin).findByLabelText('Action for Factory reset')) as HTMLSelectElement;
    fireEvent.change(sel, { target: { value: 'approval' } });
    await waitFor(() => expect((within(builtin).getByLabelText('Action for Factory reset') as HTMLSelectElement).value).toBe('approval'));
    be.on('PATCH', '*', () => ({ status: 400, body: { error: { code: 'invalid_argument', message: 'bad action' } } }));
    be.on('DELETE', '*', () => ({ status: 500, body: { error: { code: 'internal', message: 'boom' } } }));
    fireEvent.change(within(builtin).getByLabelText('Action for Factory reset'), { target: { value: 'allow' } });
    await waitFor(() => expect(toasts.value.some((t) => /bad action/.test(t.text))).toBe(true));
    fireEvent.click(within(builtin).getByLabelText('Reset Erase startup to default'));
    await waitFor(() => expect(toasts.value.some((t) => /boom/.test(t.text))).toBe(true));
  });

  it('highlights the rule named in #/policy/risk/<id> and shows a confirm verdict', async () => {
    routes();
    subRoute.value = 'risk/fortinet.factoryreset';
    const seen: string[] = [];
    const orig = HTMLElement.prototype.scrollIntoView;
    HTMLElement.prototype.scrollIntoView = function (this: HTMLElement) {
      seen.push(this.dataset['rule'] ?? '');
    } as typeof orig;
    try {
      withDialogs(<RiskRulesTab />);
      const builtin = await screen.findByLabelText('Vendor default rules');
      await within(builtin).findByText('Factory reset');
      const row = builtin.querySelector('tr[data-rule="fortinet.factoryreset"]')!;
      expect(row.className).toContain('risk-focus');
      expect(builtin.querySelector('tr[data-rule="global.erase"]')!.className).toBe('');
      await waitFor(() => expect(seen).toContain('fortinet.factoryreset'));
    } finally {
      HTMLElement.prototype.scrollIntoView = orig;
    }
    fireEvent.input(screen.getByLabelText('Evaluate command'), { target: { value: 'reboot' } });
    fireEvent.click(screen.getByText('Evaluate'));
    const v = await screen.findByText('confirm', { selector: 'b' });
    expect(v.className).toBe('warn-text');
    expect(screen.getByText(/the typing user confirms in the terminal/)).toBeTruthy();
  });
});

const future = (ms: number) => new Date(Date.now() + ms).toISOString();
function ap(p: Partial<Approval> & { id: string }): Approval {
  return { created_at: future(-1000), expires_at: future(5 * 60_000), state: 'pending', source: 'WEB', action: 'send', command: 'execute factoryreset full', rule_id: 'fortinet.factoryreset', ...p };
}

describe('approvals: critical confirm phrase and context', () => {
  it('helpers', () => {
    expect(confirmPhraseOf(ap({ id: 'x' }))).toBeUndefined();
    expect(confirmPhraseOf(ap({ id: 'x', context: { confirm_phrase: '' } }))).toBeUndefined();
    expect(confirmPhraseOf(ap({ id: 'x', context: { confirm_phrase: 'FGT-LAB-A' } }))).toBe('FGT-LAB-A');
    expect(phraseMatches(undefined, '')).toBe(true);
    expect(phraseMatches('FGT-LAB-A', ' fgt-lab-a ')).toBe(true);
    expect(phraseMatches('FGT-LAB-A', 'FGT-LAB')).toBe(false);
    expect(contextEntries({ mode: 'confirm', x: 1 }, SHOWN_CONTEXT)).toEqual([['x', '1']]);
  });

  it('shows mode/consequence/rule name and requires the phrase before Approve', async () => {
    const a = ap({ id: 'c1', context: { mode: 'confirm', consequence: 'Wipes the configuration.', rule_name: 'Factory reset', critical: true, confirm_phrase: 'FGT-LAB-A', vendor: 'fortinet' } });
    be.on('GET', '/risk-rules', () => ({ items: [] }));
    be.on('GET', '/approvals', () => ({ items: [a, ap({ id: 'c2', context: { mode: 'approval' } })] }));
    be.on('POST', '/approvals/c1/approve', (b) => ({ ...a, state: 'approved', comment: (b as { comment: string }).comment }));
    withDialogs(<ApprovalsTab />);
    const card = await screen.findByLabelText('Approval c1');
    expect(within(card).getByText('confirm').className).toContain('badge-confirm');
    expect(within(card).getByText('critical')).toBeTruthy();
    expect(within(card).getByText('Wipes the configuration.')).toBeTruthy();
    expect(within(card).getByText('Factory reset')).toBeTruthy();
    expect(within(card).getByText('fortinet')).toBeTruthy(); // other context keys still listed
    expect(within(card).queryByText('FGT-LAB-A', { selector: '.mono' })).toBeNull();
    expect(within(screen.getByLabelText('Approval c2')).getByText('approval').className).toContain('badge-warn');

    fireEvent.click(within(card).getByText('Approve'));
    const input = (await screen.findByLabelText('Type FGT-LAB-A to confirm')) as HTMLInputElement;
    const submit = screen.getAllByRole('button', { name: 'Approve' }).at(-1) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    // submitting the form (Enter) without the phrase does nothing
    fireEvent.submit(submit.closest('form')!);
    expect(be.calls.some((c) => c.method === 'POST')).toBe(false);
    fireEvent.input(input, { target: { value: 'fgt-lab-a' } });
    expect(submit.disabled).toBe(false);
    fireEvent.click(submit);
    await waitFor(() => expect(approvals.value.find((x) => x.id === 'c1')?.state).toBe('approved'));
    expect(be.calls.find((c) => c.path === '/approvals/c1/approve')!.body).toEqual({ comment: '', confirm: 'fgt-lab-a' });
  });

  it('decide() refuses a critical approval without the phrase; deny needs none', async () => {
    const a = ap({ id: 'c3', context: { critical: true, confirm_phrase: 'RUN' } });
    be.on('POST', '/approvals/c3/deny', () => ({ ...a, state: 'denied' }));
    let p = decide(a, 'approve');
    await answer('no phrase');
    await p;
    expect(be.calls.some((c) => c.method === 'POST')).toBe(false);
    expect(toasts.value.some((t) => /Type RUN to approve/.test(t.text))).toBe(true);
    p = decide(a, 'deny');
    await answer({ comment: 'nope' });
    await p;
    expect(be.calls.find((c) => c.path === '/approvals/c3/deny')!.body).toEqual({ comment: 'nope' });
  });
});
