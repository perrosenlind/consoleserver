import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { toasts } from '../../state/toasts';
import { answer, resetAll, type FakeBackend } from '../../test/fakes';
import { DialogHost } from '../../ui/dialogs';
import type { MaintenanceWindow, RedactionRule, RiskRule } from './api';
import { emptyWindow, MaintenanceWindowsTab, toInput, validateWindow } from './MaintenanceWindows';
import { emptyRedaction, isBuiltinRedaction, RedactionTab, validateRedaction } from './Redaction';
import { emptyRiskRule, isActionRule, isHardRegexError, RiskRulesTab, validateRiskRule } from './RiskRules';

let be: FakeBackend;
beforeEach(() => {
  be = resetAll();
});
afterEach(cleanup);

const withDialogs = (el: preact.JSX.Element) =>
  render(
    <>
      {el}
      <DialogHost />
    </>,
  );

const RULES: RiskRule[] = [
  { id: 'r1', name: 'factory reset', pattern: '(?i)factoryreset', scope: 'global', action: 'approval', enabled: true, maintenance_window: 'w1' },
  { id: 'r2', name: 'cfg', pattern: 'action:config\\.apply', scope: 'device:d1', action: 'block', enabled: false, sources: ['MCP'] },
  { id: 'v1', name: 'format disk', pattern: 'formatlogdisk', scope: 'vendor:fortinet', vendor: 'fortinet', action: 'block', enabled: true, builtin: true },
];
const WINDOWS: MaintenanceWindow[] = [{ id: 'w1', name: 'Sat night', tz: 'UTC', weekly: [{ days: [6], start: '22:00', end: '06:00' }], enabled: true, pre_authorized_rule_ids: ['r1'], pre_authorized_actions: ['config.apply'] }];

function riskRoutes() {
  let rules = [...RULES];
  be.on('GET', '/risk-rules', () => ({ items: rules }));
  be.on('GET', '/maintenance-windows', () => ({ items: WINDOWS }));
  be.on('POST', '/risk-rules', (b) => {
    const r = { ...(b as RiskRule), id: 'r9' };
    rules = [...rules, r];
    return { status: 201, body: r };
  });
  be.on('PATCH', '*', (b, url) => {
    const id = url.pathname.split('/').pop()!;
    rules = rules.map((r) => (r.id === id ? { ...r, ...(b as object) } : r));
    return rules.find((r) => r.id === id);
  });
  be.on('DELETE', '*', (_b, url) => {
    const id = url.pathname.split('/').pop()!;
    rules = rules.filter((r) => r.id !== id);
    return { status: 204 };
  });
  be.on('POST', '/risk-rules/evaluate', () => ({ action: 'approval', rule_id: 'r1' }));
  return () => rules;
}

describe('risk rule validation', () => {
  it('validates name, pattern, regex and scope', () => {
    const base = emptyRiskRule();
    expect(validateRiskRule(base)).toMatch(/Name/);
    expect(validateRiskRule({ ...base, name: 'x' })).toMatch(/Pattern/);
    expect(validateRiskRule({ ...base, name: 'x', pattern: 'action:' })).toMatch(/after "action:"/);
    expect(validateRiskRule({ ...base, name: 'x', pattern: '(' })).toMatch(/Invalid regex/);
    expect(validateRiskRule({ ...base, name: 'x', pattern: '\\Areboot' })).toBeNull(); // RE2-only is soft
    expect(validateRiskRule({ ...base, name: 'x', pattern: 'reboot', scope: 'device:' })).toMatch(/Choose/);
    expect(isActionRule({ pattern: 'action:x' })).toBe(true);
    expect(isHardRegexError(null)).toBe(false);
  });
});

describe('risk rules tab', () => {
  it('lists custom and vendor rules; toggles; deletes; evaluates; links window', async () => {
    const rules = riskRoutes();
    let opened = '';
    withDialogs(<RiskRulesTab onOpenWindow={(id) => (opened = id)} />);
    const custom = await screen.findByLabelText('Custom risk rules');
    await within(custom).findByText('factory reset');
    const vendor = screen.getByLabelText('Vendor default rules');
    expect(within(vendor).getByText('format disk')).toBeTruthy();
    expect(within(vendor).queryByLabelText(/Edit/)).toBeNull();
    expect(within(vendor).queryByLabelText(/Delete/)).toBeNull();
    expect(within(custom).getByText('Device: FGT-LAB-A')).toBeTruthy();
    fireEvent.click(within(vendor).getByLabelText('Enable format disk'));
    await waitFor(() => expect(rules().find((r) => r.id === 'v1')!.enabled).toBe(false));
    expect(be.calls.find((c) => c.method === 'PATCH')!.body).toEqual({ enabled: false });

    fireEvent.click(within(custom).getByText('Sat night'));
    expect(opened).toBe('w1');

    fireEvent.click(screen.getByLabelText('Delete cfg'));
    await answer(true);
    await waitFor(() => expect(rules().some((r) => r.id === 'r2')).toBe(false));

    fireEvent.input(screen.getByLabelText('Evaluate command'), { target: { value: 'execute factoryreset' } });
    fireEvent.change(screen.getByLabelText('Evaluate source'), { target: { value: 'MCP' } });
    fireEvent.change(screen.getByLabelText('Evaluate device'), { target: { value: 'd1' } });
    fireEvent.click(screen.getByText('Evaluate'));
    await screen.findByText('approval', { selector: 'b' });
    expect(be.calls.find((c) => c.path === '/risk-rules/evaluate')!.body).toEqual({ text: 'execute factoryreset', source: 'MCP', device_id: 'd1' });
  });

  it('creates a rule with scope, action, sources, window and live tester', async () => {
    const rules = riskRoutes();
    withDialogs(<RiskRulesTab onOpenWindow={() => {}} />);
    await screen.findAllByText('factory reset');
    fireEvent.click(screen.getByText('New rule'));
    const save = screen.getByText('Save rule') as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('Rule name'), { target: { value: 'reboot' } });
    fireEvent.input(screen.getByLabelText('Rule pattern'), { target: { value: '(?i)^\\s*reboot' } });
    fireEvent.input(screen.getByLabelText('Sample command lines'), { target: { value: 'REBOOT\nshow version' } });
    expect(screen.getByText(/1 of 2 lines match/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Scope kind'), { target: { value: 'vendor' } });
    fireEvent.input(screen.getByLabelText('Scope vendor id'), { target: { value: 'cisco' } });
    fireEvent.click(screen.getByRole('radio', { name: 'Block' }));
    fireEvent.click(screen.getByRole('button', { name: 'MCP' }));
    fireEvent.change(screen.getByLabelText('Maintenance window'), { target: { value: 'w1' } });
    expect(screen.getByText(/The rule only applies while the window is open/)).toBeTruthy();
    fireEvent.click(screen.getByRole('radio', { name: 'Allow' }));
    expect(screen.getByText(/Pre-authorization/)).toBeTruthy();
    fireEvent.click(screen.getByText('Open window'));
    fireEvent.input(screen.getByLabelText('Rule description'), { target: { value: 'd' } });
    fireEvent.change(screen.getByLabelText('Match kind'), { target: { value: 'action' } });
    expect((screen.getByLabelText('Rule pattern') as HTMLInputElement).value).toBe('(?i)^\\s*reboot');
    fireEvent.change(screen.getByLabelText('Match kind'), { target: { value: 'line' } });
    fireEvent.click(screen.getByText('Save rule'));
    await waitFor(() => expect(rules().some((r) => r.id === 'r9')).toBe(true));
    expect(be.calls.find((c) => c.method === 'POST' && c.path === '/risk-rules')!.body).toMatchObject({
      name: 'reboot',
      scope: 'vendor:cisco',
      action: 'allow',
      sources: ['MCP'],
      maintenance_window: 'w1',
    });
    await waitFor(() => expect(toasts.value.some((t) => /saved/.test(t.text))).toBe(true));
  });

  it('edits an existing rule (PATCH) and cancels', async () => {
    riskRoutes();
    withDialogs(<RiskRulesTab />);
    fireEvent.click(await screen.findByLabelText('Edit factory reset'));
    expect((screen.getByLabelText('Rule name') as HTMLInputElement).value).toBe('factory reset');
    fireEvent.input(screen.getByLabelText('Rule name'), { target: { value: 'factory reset 2' } });
    fireEvent.click(screen.getByText('Save rule'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PATCH' && c.path === '/risk-rules/r1')).toBe(true));
    fireEvent.click(screen.getByText('New rule'));
    fireEvent.click(screen.getByText('Cancel'));
    expect(screen.queryByLabelText('Risk rule editor')).toBeNull();
  });

  it('shows load errors', async () => {
    be.on('GET', '/risk-rules', () => ({ status: 503, body: { error: { code: 'unavailable', message: 'nope' } } }));
    be.on('GET', '/maintenance-windows', () => ({ items: [] }));
    render(<RiskRulesTab />);
    await screen.findByText(/Could not load risk rules/);
  });
});

describe('maintenance windows', () => {
  it('validates windows', () => {
    const w = emptyWindow('UTC');
    expect(validateWindow(w)).toMatch(/Name/);
    expect(validateWindow({ ...w, name: 'x' })).toMatch(/at least one/);
    expect(validateWindow({ ...w, name: 'x', weekly: [{ days: [], start: '22:00', end: '06:00' }] })).toMatch(/day/);
    expect(validateWindow({ ...w, name: 'x', weekly: [{ days: [1], start: 'x', end: '06:00' }] })).toMatch(/HH:MM/);
    expect(validateWindow({ ...w, name: 'x', weekly: [{ days: [1], start: '06:00', end: '06:00' }] })).toMatch(/differ/);
    expect(validateWindow({ ...w, name: 'x', one_off: [{ start: '', end: '' }] })).toMatch(/start and end/);
    expect(validateWindow({ ...w, name: 'x', one_off: [{ start: '2026-01-02T00:00:00Z', end: '2026-01-01T00:00:00Z' }] })).toMatch(/after/);
    expect(validateWindow({ ...w, name: 'x', weekly: [{ days: [6], start: '22:00', end: '06:00' }] })).toBeNull();
    expect(toInput({ ...WINDOWS[0]!, active: true, next_open: 'x' })).not.toHaveProperty('active');
  });

  it('lists, creates with weekly + one-off + pre-authorizations, toggles and deletes', async () => {
    let wins = [...WINDOWS];
    be.on('GET', '/maintenance-windows', () => ({ items: wins }));
    be.on('GET', '/risk-rules', () => ({ items: RULES }));
    be.on('POST', '/maintenance-windows', (b) => {
      const w = { ...(b as MaintenanceWindow), id: 'w2' };
      wins = [...wins, w];
      return { status: 201, body: w };
    });
    be.on('PATCH', '/maintenance-windows/w1', () => ({ status: 204 }));
    be.on('DELETE', '/maintenance-windows/w1', () => {
      wins = wins.filter((w) => w.id !== 'w1');
      return { status: 204 };
    });
    withDialogs(<MaintenanceWindowsTab />);
    const table = await screen.findByLabelText('Maintenance windows');
    await within(table).findByText('Sat night');
    expect(within(table).getByText('Sat 22:00 → Sun 06:00')).toBeTruthy();
    expect(within(table).getByText('UTC')).toBeTruthy();
    expect(within(table).getByText('factory reset')).toBeTruthy();

    fireEvent.click(screen.getByLabelText('Enable Sat night'));
    await waitFor(() => expect(within(table).getByText('disabled')).toBeTruthy());

    fireEvent.click(screen.getByText('New window'));
    fireEvent.input(screen.getByLabelText('Window name'), { target: { value: 'Upgrade' } });
    fireEvent.change(screen.getByLabelText('Window time zone'), { target: { value: 'Europe/Stockholm' } });
    fireEvent.click(screen.getByText('Weekly span'));
    expect(screen.getByText('overnight')).toBeTruthy();
    fireEvent.click(within(screen.getByLabelText('Days for span 1')).getByText('Sun'));
    fireEvent.input(screen.getByLabelText('Start 1'), { target: { value: '01:00' } });
    fireEvent.input(screen.getByLabelText('End 1'), { target: { value: '03:00' } });
    fireEvent.click(screen.getByText('One-off span'));
    fireEvent.input(screen.getByLabelText('One-off start 1'), { target: { value: '2026-07-01T12:00' } });
    fireEvent.input(screen.getByLabelText('One-off end 1'), { target: { value: '2026-07-01T14:00' } });
    fireEvent.click(screen.getByText('One-off span'));
    fireEvent.click(screen.getByLabelText('Remove one-off span 2'));
    fireEvent.click(within(screen.getByLabelText('Pre-authorized rules')).getByText('factory reset'));
    fireEvent.input(screen.getByLabelText('Pre-authorized actions'), { target: { value: 'config.apply' } });
    fireEvent.keyDown(screen.getByLabelText('Pre-authorized actions'), { key: 'Enter' });
    fireEvent.click(within(screen.getByLabelText('Pre-authorized sources')).getByText('WORKFLOW'));
    fireEvent.click(screen.getByText('Save window'));
    await waitFor(() => expect(wins.some((w) => w.id === 'w2')).toBe(true));
    expect(be.calls.find((c) => c.method === 'POST')!.body).toMatchObject({
      name: 'Upgrade',
      tz: 'Europe/Stockholm',
      weekly: [{ days: [0, 6], start: '01:00', end: '03:00' }],
      one_off: [{ start: '2026-07-01T10:00:00Z', end: '2026-07-01T12:00:00Z' }],
      pre_authorized_rule_ids: ['r1'],
      pre_authorized_actions: ['config.apply'],
      pre_authorized_sources: ['WORKFLOW'],
    });

    fireEvent.click(screen.getByLabelText('Delete Sat night'));
    await screen.findByText(/1 risk rule\(s\) reference it/);
    await answer(true);
    await waitFor(() => expect(wins.some((w) => w.id === 'w1')).toBe(false));
  });

  it('focuses a window from a risk rule link and edits it', async () => {
    be.on('GET', '/maintenance-windows', () => ({ items: WINDOWS }));
    be.on('GET', '/risk-rules', () => ({ items: [] }));
    be.on('PATCH', '/maintenance-windows/w1', (b) => ({ ...WINDOWS[0]!, ...(b as object) }));
    render(<MaintenanceWindowsTab focusId="w1" />);
    await waitFor(() => expect((screen.getByLabelText('Window name') as HTMLInputElement).value).toBe('Sat night'));
    fireEvent.click(screen.getByLabelText('Remove weekly span 1'));
    expect((screen.getByText('Save window') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByText('Cancel'));
  });
});

describe('redaction', () => {
  const RD: RedactionRule[] = [
    { id: 'builtin.keyword', name: 'secret keyword', pattern: '(?i)\\bpassword\\s+(\\S+)', scope: 'global', enabled: true },
    { id: 'rd1', name: 'community', pattern: 'community (\\S+)', scope: 'vendor:cisco', enabled: true, replacement: '***' },
  ];

  it('validates and detects built-ins', () => {
    expect(validateRedaction(emptyRedaction())).toMatch(/Name/);
    expect(validateRedaction({ ...emptyRedaction(), name: 'x' })).toMatch(/Pattern/);
    expect(validateRedaction({ ...emptyRedaction(), name: 'x', pattern: '(' })).toMatch(/Invalid/);
    expect(validateRedaction({ ...emptyRedaction(), name: 'x', pattern: 'a', scope: 'device:d1' })).toMatch(/not allowed/);
    expect(isBuiltinRedaction(RD[0]!)).toBe(true);
    expect(isBuiltinRedaction(RD[1]!)).toBe(false);
  });

  it('live-tests all rules, server-tests, creates, toggles, deletes', async () => {
    let rules = [...RD];
    be.on('GET', '/redaction-rules', () => ({ items: rules }));
    be.on('POST', '/redaction-rules/test', () => ({ text: 'SERVER OUT' }));
    be.on('POST', '/redaction-rules', (b) => {
      const r = { ...(b as RedactionRule), id: 'rd2' };
      rules = [...rules, r];
      return { status: 201, body: r };
    });
    be.on('PATCH', '/redaction-rules/builtin.keyword', () => ({ status: 204 }));
    be.on('DELETE', '/redaction-rules/rd1', () => {
      rules = rules.filter((r) => r.id !== 'rd1');
      return { status: 204 };
    });
    withDialogs(<RedactionTab />);
    await screen.findByText('secret keyword');
    expect(screen.queryByLabelText('Edit secret keyword')).toBeNull();
    const out = screen.getByLabelText('Redacted preview');
    expect(out.textContent).toContain('set password «redacted»');
    expect(out.textContent).toContain('community *** RO');
    fireEvent.click(screen.getByText('Test on server'));
    await screen.findByText('SERVER OUT');

    fireEvent.click(screen.getByLabelText('Enable secret keyword'));
    await waitFor(() => expect(screen.getByLabelText('Redacted preview').textContent).toContain('set password hunter2'));

    fireEvent.click(screen.getByText('New rule'));
    fireEvent.input(screen.getByLabelText('Redaction name'), { target: { value: 'bearer' } });
    fireEvent.input(screen.getByLabelText('Redaction pattern'), { target: { value: 'Bearer (\\S+)"' } });
    fireEvent.input(screen.getByLabelText('Replacement'), { target: { value: '<tok>' } });
    expect(screen.getAllByLabelText('Redacted preview')[0]!.textContent).toContain('Bearer <tok>');
    fireEvent.click(screen.getAllByText('Test on server')[0]!);
    await waitFor(() => expect(be.calls.filter((c) => c.path === '/redaction-rules/test').at(-1)!.body).toMatchObject({ rules: [{ name: 'bearer' }] }));
    fireEvent.click(screen.getByText('Save rule'));
    await waitFor(() => expect(rules.some((r) => r.id === 'rd2')).toBe(true));

    fireEvent.click(screen.getByLabelText('Edit community'));
    expect((screen.getByLabelText('Redaction name') as HTMLInputElement).value).toBe('community');
    fireEvent.click(screen.getByText('Cancel'));
    fireEvent.click(screen.getByLabelText('Delete community'));
    await answer(true);
    await waitFor(() => expect(rules.some((r) => r.id === 'rd1')).toBe(false));
  });
});
