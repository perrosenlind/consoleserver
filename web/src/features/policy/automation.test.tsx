import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { toasts } from '../../state/toasts';
import { answer, resetAll, T0, type FakeBackend } from '../../test/fakes';
import { DialogHost } from '../../ui/dialogs';
import type { NotifyRoute, NotifyTarget, Script, ScriptRun, TimelineItem, Trigger } from './api';
import { resetApprovalsStore, setEventSource } from './approvalsStore';
import PolicyPage, { ApprovalBadge, POLICY_TABS } from './index';
import { deliveryClass, emptyTarget, NotificationsTab, validateRoute, validateTarget } from './Notifications';
import { buildRunParams, coerceParam, emptyScript, ScriptsTab, validateScript } from './Scripts';
import { buildTimelineQuery, DEFAULT_FILTERS, itemContext, TimelineTab } from './Timeline';
import { actionLabel, cleanTrigger, emptyTrigger, toTriggerInput, TriggersTab, validateTrigger } from './Triggers';

let be: FakeBackend;
beforeEach(() => {
  be = resetAll();
  resetApprovalsStore();
  setEventSource(null);
});
afterEach(() => {
  cleanup();
  resetApprovalsStore();
});

const withDialogs = (el: preact.JSX.Element) =>
  render(
    <>
      {el}
      <DialogHost />
    </>,
  );

const TARGETS: NotifyTarget[] = [
  { id: 'ntg_phone', name: 'phone', type: 'ntfy', enabled: true, ntfy: { server: 'https://ntfy.example.org', topic: 'lab', token_ref: 'vault:s1' } },
  { id: 'ntg_hook', name: 'ops hook', type: 'webhook', enabled: true, webhook: { method: 'POST', url: 'https://hooks.example.org/x', template: '' } },
];

describe('trigger logic', () => {
  it('validates triggers and actions', () => {
    const t = emptyTrigger();
    expect(validateTrigger(t)).toMatch(/Name/);
    const n = { ...t, name: 'x' };
    expect(validateTrigger({ ...n, sources: [] })).toMatch(/source/);
    expect(validateTrigger(n)).toMatch(/Pattern/);
    const p = { ...n, condition: { type: 'regex' as const, pattern: 'panic' } };
    expect(validateTrigger({ ...p, condition: { type: 'regex', pattern: 'x'.repeat(1025) } })).toMatch(/1024/);
    expect(validateTrigger({ ...p, condition: { type: 'regex', pattern: '(' } })).toMatch(/Invalid regex/);
    expect(validateTrigger({ ...p, condition: { type: 'literal', pattern: '(' } })).toBeNull();
    expect(validateTrigger({ ...p, condition: { type: 'regex', pattern: 'a', window_lines: 40 } })).toMatch(/Window/);
    expect(validateTrigger({ ...p, limits: { cooldown: 'soon' } })).toMatch(/cooldown/);
    expect(validateTrigger({ ...p, actions: [] })).toMatch(/at least one/);
    expect(validateTrigger({ ...p, actions: Array.from({ length: 9 }, () => ({ type: 'create_event' })) })).toMatch(/At most 8/);
    expect(validateTrigger({ ...p, actions: [{ type: 'ntfy', params: {} }] })).toMatch(/target/);
    expect(validateTrigger({ ...p, actions: [{ type: 'run_macro' }] })).toMatch(/macro/);
    expect(validateTrigger({ ...p, actions: [{ type: 'run_workflow' }] })).toMatch(/workflow/);
    expect(validateTrigger({ ...p, actions: [{ type: 'start_pcap', params: { interface: '' } }] })).toMatch(/interface/);
    expect(validateTrigger({ ...p, actions: [{ type: 'start_logging', params: { duration: '25h' } }] })).toMatch(/24h/);
    expect(validateTrigger({ ...p, actions: [{ type: 'capture_incident', params: { pre: 'x' } }] })).toMatch(/pre/);
    expect(validateTrigger(p)).toBeNull();
    expect(actionLabel('zzz')).toBe('zzz');
  });

  it('cleans empty params and scope lists', () => {
    const c = cleanTrigger({ ...emptyTrigger(), scope: { vendors: [], device_ids: ['d1'], max_syslog_severity: undefined }, limits: { cooldown: '', rate_max: NaN, debounce: '2s' }, actions: [{ type: 'create_event', params: { message: '' } }, { type: 'ntfy', params: { target: 't' } }] });
    expect(c.scope).toEqual({ device_ids: ['d1'] });
    expect(c.limits).toEqual({ debounce: '2s' });
    expect(c.actions).toEqual([{ type: 'create_event' }, { type: 'ntfy', params: { target: 't' } }]);
    const t: Trigger = { ...emptyTrigger(), id: 'x', builtin: true, stats: { matches: 1, fired: 1, suppressed: 0, action_errors: 0 }, scope: undefined, limits: undefined };
    expect(toTriggerInput(t)).not.toHaveProperty('builtin');
  });
});

describe('triggers tab', () => {
  it('builds a trigger with tester, scope, limits and actions incl. pcap/macro/workflow', async () => {
    let list: Trigger[] = [
      { ...emptyTrigger(), id: 'trg_1', name: 'kernel panic', builtin: true, condition: { type: 'regex', pattern: 'panic', case_insensitive: true }, stats: { matches: 2, fired: 1, suppressed: 0, action_errors: 0, last_fired: T0 } },
      { ...emptyTrigger(), id: 'trg_2', name: 'link', condition: { type: 'literal', pattern: 'link down' }, actions: [{ type: 'create_event' }, { type: 'ntfy', params: { target: 'ntg_phone' } }], stats: { matches: 0, fired: 0, suppressed: 0, action_errors: 0, last_fired: '0001-01-01T00:00:00Z' } },
    ];
    be.on('GET', '/triggers', () => ({ items: list }));
    be.on('GET', '/notifications/targets', () => ({ items: TARGETS }));
    be.on('GET', '/macros', () => ({ items: [{ id: 'm1', name: 'backup config' }] }));
    be.on('GET', '/workflows', () => ({ status: 404, body: { error: { code: 'not_found', message: 'x' } } }));
    be.on('POST', '/triggers/test', () => ({ matches: [{ matched: true, line: 'HA became primary', match: 'became primary' }] }));
    be.on('POST', '/triggers', (b) => {
      const t = { ...(b as Trigger), id: 'trg_9' };
      list = [...list, t];
      return { status: 201, body: t };
    });
    be.on('POST', '/triggers/trg_2/disable', () => ({ status: 204 }));
    be.on('DELETE', '/triggers/trg_2', () => {
      list = list.filter((t) => t.id !== 'trg_2');
      return { status: 204 };
    });
    be.on('PUT', '/triggers/trg_1', (b) => ({ ...list[0]!, ...(b as object) }));
    withDialogs(<TriggersTab />);
    await screen.findByText('kernel panic');
    // never-fired triggers (Go zero time) read "never", not 0001-01-01
    expect(screen.getByText('never')).toBeTruthy();
    expect(document.body.textContent).not.toContain('0001-01-01');
    expect(screen.getByText('Create event → ntfy')).toBeTruthy();
    expect(screen.queryByLabelText('Delete kernel panic')).toBeNull();

    fireEvent.click(screen.getByLabelText('Enable link'));
    await waitFor(() => expect(be.calls.some((c) => c.path === '/triggers/trg_2/disable')).toBe(true));
    await waitFor(() => expect((screen.getByLabelText('Enable link') as HTMLInputElement).checked).toBe(false));

    fireEvent.click(screen.getByText('New trigger'));
    fireEvent.input(screen.getByLabelText('Trigger name'), { target: { value: 'HA' } });
    fireEvent.click(within(screen.getByLabelText('Trigger sources')).getByText('syslog'));
    fireEvent.input(screen.getByLabelText('Trigger pattern'), { target: { value: 'became (primary|master)' } });
    fireEvent.click(screen.getByText('Ignore case'));
    fireEvent.input(screen.getByLabelText('Window lines'), { target: { value: '2' } });
    expect(screen.getByText(/1 of 3 lines match/)).toBeTruthy();
    fireEvent.click(screen.getByText('Test on server'));
    await screen.findByText(/server: 1 match/);
    expect(be.calls.find((c) => c.path === '/triggers/test')!.body).toMatchObject({ trigger: { name: 'HA', condition: { pattern: 'became (primary|master)', case_insensitive: true } } });

    fireEvent.change(screen.getByLabelText('Devices'), { target: { value: 'd1' } });
    fireEvent.input(screen.getByLabelText('Syslog hosts'), { target: { value: '192.0.2.*' } });
    fireEvent.keyDown(screen.getByLabelText('Syslog hosts'), { key: 'Enter' });
    fireEvent.change(screen.getByLabelText('Max syslog severity'), { target: { value: '4' } });
    fireEvent.input(screen.getByLabelText('Cooldown'), { target: { value: '5m' } });
    fireEvent.input(screen.getByLabelText('Rate max'), { target: { value: '10' } });

    const addAction = (type: string) => {
      fireEvent.change(screen.getByLabelText('Action type to add'), { target: { value: type } });
      fireEvent.click(screen.getByText('Add action'));
    };
    addAction('ntfy');
    expect(screen.getByText(/choose a notification target/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText('ntfy target'), { target: { value: 'ntg_phone' } });
    addAction('start_pcap');
    fireEvent.input(screen.getByLabelText('BPF filter'), { target: { value: 'host 192.0.2.1' } });
    fireEvent.input(screen.getAllByLabelText('Pre window')[0]!, { target: { value: '30s' } });
    addAction('run_macro');
    fireEvent.change(screen.getByLabelText('Macro'), { target: { value: 'm1' } });
    fireEvent.input(screen.getByLabelText('Variables'), { target: { value: '{bad' } });
    expect(screen.getByText('Must be a JSON object')).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Variables'), { target: { value: '{"why":"${match}"}' } });
    addAction('run_workflow');
    expect(screen.getByText(/choose a workflow/)).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Remove action 5'));
    addAction('capture_incident');
    fireEvent.change(screen.getByLabelText('Incident format'), { target: { value: 'csl' } });
    fireEvent.click(screen.getByText('Export log'));
    addAction('create_bookmark');
    addAction('start_logging');
    fireEvent.click(screen.getByLabelText('Move action 2 up'));
    fireEvent.click(screen.getByLabelText('Move action 1 down'));
    fireEvent.input(screen.getByLabelText('Message'), { target: { value: '${line}' } });
    fireEvent.change(screen.getByLabelText('Event severity'), { target: { value: 'error' } });
    expect((screen.getByText('Add action') as HTMLButtonElement).disabled).toBe(false);
    addAction('create_event');
    expect((screen.getByText('Add action') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByLabelText('Remove action 8'));
    fireEvent.click(screen.getByText('Save trigger'));
    await waitFor(() => expect(list.some((t) => t.id === 'trg_9')).toBe(true));
    const body = be.calls.find((c) => c.method === 'POST' && c.path === '/triggers')!.body as Trigger;
    expect(body.sources).toEqual(['console', 'syslog']);
    expect(body.scope).toEqual({ device_ids: ['d1'], syslog_hosts: ['192.0.2.*'], max_syslog_severity: 4 });
    expect(body.limits).toMatchObject({ cooldown: '5m', rate_max: 10 });
    expect(body.actions.map((a) => a.type)).toEqual(['create_event', 'ntfy', 'start_pcap', 'run_macro', 'capture_incident', 'create_bookmark', 'start_logging']);
    expect(body.actions[2]!.params).toMatchObject({ interface: 'eth0', filter: 'host 192.0.2.1', pre: '30s', post: '5m' });
    expect(body.actions[3]!.params).toEqual({ macro_id: 'm1', vars: { why: '${match}' } });
    expect(body.actions[4]!.params).toMatchObject({ format: 'csl', export: false });
    expect(body.actions[0]!.params).toEqual({ message: '${line}', severity: 'error' });

    fireEvent.click(screen.getByLabelText('Edit kernel panic'));
    fireEvent.click(screen.getByText('Save trigger'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT')).toBe(true));
    fireEvent.click(screen.getByLabelText('Delete link'));
    await answer(true);
    await waitFor(() => expect(list.some((t) => t.id === 'trg_2')).toBe(false));
  });

  it('shows the workflow picker and the generic params editor', async () => {
    be.on('GET', '/triggers', () => ({ items: [{ ...emptyTrigger(), id: 't', name: 'odd', actions: [{ type: 'custom_x', params: { a: 1 } }] }] }));
    be.on('GET', '/notifications/targets', () => ({ items: [] }));
    be.on('GET', '/macros', () => ({ items: [] }));
    be.on('GET', '/workflows', () => ({ items: [{ id: 'w1', name: 'collect' }] }));
    render(<TriggersTab />);
    fireEvent.click(await screen.findByLabelText('Edit odd'));
    expect(screen.getByLabelText('Params')).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Action type to add'), { target: { value: 'run_workflow' } });
    fireEvent.click(screen.getByText('Add action'));
    fireEvent.change(screen.getByLabelText('Workflow'), { target: { value: 'w1' } });
    fireEvent.input(screen.getByLabelText('Inputs'), { target: { value: '' } });
    fireEvent.change(screen.getByLabelText('Action type to add'), { target: { value: 'webhook' } });
    fireEvent.click(screen.getByText('Add action'));
    expect(screen.getByText(/No webhook targets/)).toBeTruthy();
    fireEvent.click(screen.getByText('Cancel'));
  });
});

describe('notifications', () => {
  it('validates targets and routes', () => {
    const w = emptyTarget('webhook');
    expect(validateTarget(w)).toMatch(/Name/);
    expect(validateTarget({ ...w, name: 'x' })).toMatch(/URL/);
    const ok = { ...w, name: 'x', webhook: { ...w.webhook!, url: 'https://h.example.org' } };
    expect(validateTarget(ok)).toBeNull();
    expect(validateTarget({ ...ok, webhook: { ...ok.webhook, template: '{"a":${event.nope}}' } })).toMatch(/Template/);
    expect(validateTarget({ ...ok, webhook: { ...ok.webhook, hmac_secret_ref: 'vault:x', hmac_header: '' } })).toMatch(/HMAC/);
    expect(validateTarget({ ...ok, webhook: { ...ok.webhook, headers: { 'bad name': 'x' } } })).toMatch(/header/);
    expect(validateTarget({ ...ok, max_retries: 11 })).toMatch(/retries/);
    expect(validateTarget({ ...ok, timeout: 'later' })).toMatch(/duration/);
    const n = { ...emptyTarget('ntfy'), name: 'x' };
    expect(validateTarget({ ...n, ntfy: { ...n.ntfy!, server: 'nope' } })).toMatch(/server/);
    expect(validateTarget(n)).toMatch(/topic/);
    const nt = { ...n, ntfy: { ...n.ntfy!, topic: 'lab' } };
    expect(validateTarget(nt)).toBeNull();
    expect(validateTarget({ ...nt, ntfy: { ...nt.ntfy, title: '${nope}' } })).toMatch(/Template/);
    expect(validateTarget({ ...nt, ntfy: { ...nt.ntfy, priority: 9 } })).toMatch(/Priority/);
    expect(validateRoute({ name: '', enabled: true, filter: {}, targets: [] })).toMatch(/Name/);
    expect(validateRoute({ name: 'x', enabled: true, filter: {}, targets: [] })).toMatch(/target/);
    expect(deliveryClass('delivered')).toBe('state-active');
    expect(deliveryClass('failed')).toMatch(/err/);
    expect(deliveryClass('rate_limited')).toBe('state-degraded');
    expect(deliveryClass('x')).toBe('');
  });

  it('manages targets with secret refs + template, test send, routes and deliveries', async () => {
    let targets = [...TARGETS];
    let routes: NotifyRoute[] = [{ id: 'ntr_1', name: 'health', enabled: true, filter: { categories: ['health'], min_severity: 'warning', types: ['health.*'] }, targets: ['ntg_phone'] }];
    be.on('GET', '/notifications/targets', () => ({ items: targets }));
    be.on('GET', '/notifications/routes', () => ({ items: routes }));
    be.on('GET', '/secrets', () => ({ items: [{ id: 's1', name: 'ntfy-token', kind: 'token' }, { id: 's2', name: 'wifi', kind: 'wifi_psk' }] }));
    be.on('GET', '/notifications/deliveries', (_b, url) => ({ items: [{ id: 'dl1', target_id: url.searchParams.get('target_id') ?? 'ntg_phone', status: 'failed', attempts: 3, status_code: 500, error: 'boom', created_at: T0 }] }));
    be.on('POST', '/notifications/targets/ntg_hook/test', () => ({ id: 'dl2', target_id: 'ntg_hook', status: 'delivered', status_code: 200 }));
    be.on('POST', '/notifications/targets', (b) => {
      const t = { ...(b as NotifyTarget), id: 'ntg_new' };
      targets = [...targets, t];
      return { status: 201, body: t };
    });
    be.on('PUT', '/notifications/targets/ntg_phone', (b) => b);
    be.on('POST', '/notifications/routes', (b) => {
      const r = { ...(b as NotifyRoute), id: 'ntr_2' };
      routes = [...routes, r];
      return { status: 201, body: r };
    });
    be.on('PUT', '/notifications/routes/ntr_1', () => ({ status: 204 }));
    be.on('DELETE', '/notifications/targets/ntg_hook', () => {
      targets = targets.filter((t) => t.id !== 'ntg_hook');
      return { status: 204 };
    });
    be.on('DELETE', '/notifications/routes/ntr_1', () => {
      routes = routes.filter((r) => r.id !== 'ntr_1');
      return { status: 204 };
    });
    withDialogs(<NotificationsTab />);
    await screen.findAllByText('ops hook');
    expect(screen.getByText('vault:s1')).toBeTruthy();
    await screen.findByText('boom');

    fireEvent.click(screen.getAllByText('Test send')[1]!);
    await waitFor(() => expect(toasts.value.some((t) => /Test to ops hook: delivered \(HTTP 200\)/.test(t.text))).toBe(true));

    fireEvent.click(screen.getByLabelText('Enable phone'));
    await waitFor(() => expect((screen.getByLabelText('Enable phone') as HTMLInputElement).checked).toBe(false));

    fireEvent.click(screen.getByText('New target'));
    fireEvent.input(screen.getByLabelText('Target name'), { target: { value: 'hook2' } });
    fireEvent.input(screen.getByLabelText('Webhook URL'), { target: { value: 'https://hooks.example.org/2' } });
    fireEvent.change(screen.getByLabelText('Method'), { target: { value: 'PUT' } });
    expect(screen.getByLabelText('Template help').textContent).toContain('${event.message}');
    fireEvent.input(screen.getByLabelText('Webhook template'), { target: { value: '{"t":"${event.mesage}"}' } });
    expect(within(screen.getByLabelText('Template errors')).getByText(/Unknown field/)).toBeTruthy();
    expect((screen.getByText('Save target') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('Webhook template'), { target: { value: '{"t":"${event.message}","raw":${event.json}}' } });
    expect(screen.getByText('Preview with a sample event')).toBeTruthy();
    const tokenSel = screen.getByLabelText('Bearer token secret') as HTMLSelectElement;
    expect(Array.from(tokenSel.options).map((o) => o.textContent)).toEqual(['— none —', 'ntfy-token (token)']);
    fireEvent.change(tokenSel, { target: { value: 'vault:s1' } });
    fireEvent.change(screen.getByLabelText('HMAC secret'), { target: { value: 'vault:s1' } });
    expect((screen.getByLabelText('HMAC header') as HTMLInputElement).value).toBe('X-CSD-Signature');
    fireEvent.click(screen.getByText('Header'));
    fireEvent.input(screen.getByLabelText('Header name 1'), { target: { value: 'X-Env' } });
    fireEvent.input(screen.getByLabelText('Header value 1'), { target: { value: 'lab' } });
    fireEvent.click(screen.getByText('Header'));
    fireEvent.click(screen.getByLabelText('Remove header 2'));
    fireEvent.input(screen.getByLabelText('Rate max'), { target: { value: '5' } });
    fireEvent.input(screen.getByLabelText('Rate per'), { target: { value: '1h' } });
    fireEvent.input(screen.getByLabelText('Max retries'), { target: { value: '2' } });
    fireEvent.input(screen.getByLabelText('Timeout'), { target: { value: '5s' } });
    fireEvent.click(screen.getByText('Save target'));
    await waitFor(() => expect(targets.some((t) => t.id === 'ntg_new')).toBe(true));
    expect(be.calls.find((c) => c.method === 'POST' && c.path === '/notifications/targets')!.body).toMatchObject({
      name: 'hook2',
      type: 'webhook',
      webhook: { method: 'PUT', url: 'https://hooks.example.org/2', headers: { 'X-Env': 'lab' }, token_ref: 'vault:s1', hmac_secret_ref: 'vault:s1', hmac_header: 'X-CSD-Signature' },
      rate_max: 5,
      rate_per: '1h',
      max_retries: 2,
      timeout: '5s',
    });

    // ntfy editor
    fireEvent.click(screen.getByLabelText('Edit phone'));
    expect((screen.getByLabelText('ntfy topic') as HTMLInputElement).value).toBe('lab');
    fireEvent.input(screen.getByLabelText('ntfy server'), { target: { value: 'https://ntfy.example.org' } });
    fireEvent.input(screen.getByLabelText('ntfy priority'), { target: { value: '4' } });
    fireEvent.input(screen.getByLabelText('ntfy title'), { target: { value: '[${event.severity}]' } });
    fireEvent.input(screen.getByLabelText('ntfy message'), { target: { value: '${event.message}' } });
    fireEvent.input(screen.getByLabelText('ntfy tags'), { target: { value: 'rotating_light' } });
    fireEvent.keyDown(screen.getByLabelText('ntfy tags'), { key: 'Enter' });
    fireEvent.change(screen.getByLabelText('Access token secret'), { target: { value: '' } });
    fireEvent.click(screen.getByText('Save target'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT' && c.path === '/notifications/targets/ntg_phone' && (c.body as NotifyTarget).ntfy?.priority === 4)).toBe(true));

    // switching type resets the editor
    fireEvent.click(screen.getByText('New target'));
    fireEvent.change(screen.getByLabelText('Target type'), { target: { value: 'ntfy' } });
    expect(screen.getByLabelText('ntfy topic')).toBeTruthy();
    fireEvent.click(screen.getByText('Cancel'));

    // routes
    fireEvent.click(screen.getByText('New route'));
    fireEvent.input(screen.getByLabelText('Route name'), { target: { value: 'all errors' } });
    fireEvent.change(screen.getByLabelText('Route min severity'), { target: { value: 'error' } });
    fireEvent.click(within(screen.getByLabelText('Route categories')).getByText('All'));
    fireEvent.input(screen.getByLabelText('Route types'), { target: { value: 'trigger.*' } });
    fireEvent.keyDown(screen.getByLabelText('Route types'), { key: 'Enter' });
    fireEvent.click(within(screen.getByLabelText('Route targets')).getByText('ntg_phone'));
    fireEvent.click(screen.getByText('Save route'));
    await waitFor(() => expect(routes.some((r) => r.id === 'ntr_2')).toBe(true));
    expect(be.calls.find((c) => c.method === 'POST' && c.path === '/notifications/routes')!.body).toEqual({ name: 'all errors', enabled: true, filter: { categories: [], min_severity: 'error', types: ['trigger.*'] }, targets: ['ntg_phone'] });

    fireEvent.click(screen.getByLabelText('Enable route health'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT' && c.path === '/notifications/routes/ntr_1')).toBe(true));
    fireEvent.click(screen.getByLabelText('Edit route health'));
    fireEvent.click(screen.getByText('Save route'));
    fireEvent.click(screen.getByLabelText('Delete route health'));
    await answer(true);
    await waitFor(() => expect(routes.some((r) => r.id === 'ntr_1')).toBe(false));

    fireEvent.click(screen.getByLabelText('Delete ops hook'));
    await answer(true);
    await waitFor(() => expect(targets.some((t) => t.id === 'ntg_hook')).toBe(false));

    fireEvent.change(screen.getByLabelText('Deliveries target filter'), { target: { value: 'ntg_phone' } });
    await waitFor(() => expect(be.calls.some((c) => c.path === '/notifications/deliveries' && c.method === 'GET')).toBe(true));
    fireEvent.click(screen.getAllByText('Refresh').at(-1)!);
  });
});

describe('scripts', () => {
  it('validates scripts and coerces params', () => {
    const s = emptyScript();
    expect(validateScript({ ...s, name: '' })).toMatch(/Name/);
    expect(validateScript({ ...s, name: 'x', body: ' ' })).toMatch(/body/);
    expect(validateScript({ ...s, name: 'x', timeout: '2h' })).toMatch(/1h/);
    expect(validateScript({ ...s, name: 'x', params: [{ name: '1x', type: 'text' }] })).toMatch(/letters/);
    expect(validateScript({ ...s, name: 'x', params: [{ name: 'a', type: 'text' }, { name: 'A', type: 'text' }] })).toMatch(/Duplicate/);
    expect(validateScript({ ...s, name: 'x', params: [{ name: 'n', type: 'integer', default: 'x' }] })).toMatch(/Default/);
    expect(validateScript({ ...s, name: 'x' })).toBeNull();
    expect(coerceParam('integer', '42')).toBe(42);
    expect(coerceParam('integer', '4.2')).toBeUndefined();
    expect(coerceParam('boolean', 'true')).toBe(true);
    expect(coerceParam('boolean', false)).toBe(false);
    expect(coerceParam('boolean', 'x')).toBeUndefined();
    expect(coerceParam('ip', '192.0.2.1')).toBe('192.0.2.1');
    expect(coerceParam('ip', 'host')).toBeUndefined();
    expect(coerceParam('subnet', '192.0.2.0/24')).toBe('192.0.2.0/24');
    expect(coerceParam('subnet', '192.0.2.0')).toBeUndefined();
    expect(coerceParam('timeout', '5s')).toBe('5s');
    expect(coerceParam('timeout', 'x')).toBeUndefined();
    expect(coerceParam('file', '../etc/passwd')).toBeUndefined();
    expect(coerceParam('file', 'configs/a.txt')).toBe('configs/a.txt');
    expect(coerceParam('text', '')).toBeUndefined();
    const params = [
      { name: 'subnet', type: 'subnet' as const, required: true },
      { name: 'count', type: 'integer' as const, default: 1 },
    ];
    expect(buildRunParams(params, {}).error).toMatch(/required/);
    expect(buildRunParams(params, { subnet: 'x' }).error).toMatch(/valid subnet/);
    expect(buildRunParams(params, { subnet: '192.0.2.0/24', count: '3' })).toEqual({ params: { subnet: '192.0.2.0/24', count: 3 }, error: null });
  });

  it('edits the library, runs with inputs and follows the run to completion', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let scripts: Script[] = [
      {
        id: 'sc1',
        name: 'ping sweep',
        language: 'sh',
        timeout: '30s',
        body: 'echo',
        params: [
          { name: 'subnet', type: 'subnet', required: true, description: 'target' },
          { name: 'count', type: 'integer', default: 1 },
          { name: 'verbose', type: 'boolean' },
          { name: 'key', type: 'secret' },
          { name: 'dev', type: 'device' },
        ],
      },
    ];
    let run: ScriptRun = { id: 'run1', script_id: 'sc1', state: 'running' };
    be.on('GET', '/scripts', () => ({ items: scripts }));
    be.on('GET', '/scripts/interpreters', () => [
      { language: 'sh', available: true },
      { language: 'python', available: false },
    ]);
    be.on('GET', '/secrets', () => ({ items: [{ id: 'k1', name: 'lab-key', kind: 'ssh_private_key' }] }));
    be.on('GET', '/scripts/runs', () => ({ items: [{ id: 'run0', script_id: 'sc1', state: 'failed', exit_code: 1, stderr: 'old failure', started_at: T0 }] }));
    be.on('POST', '/scripts/sc1/run', () => ({ status: 202, body: run }));
    be.on('GET', '/scripts/runs/run1', () => run);
    be.on('POST', '/scripts/runs/run1/cancel', () => ({ status: 202 }));
    be.on('POST', '/scripts', (b) => {
      const s = { ...(b as Script), id: 'sc2' };
      scripts = [...scripts, s];
      return { status: 201, body: s };
    });
    be.on('PUT', '/scripts/sc1', () => ({ status: 204 }));
    be.on('DELETE', '/scripts/sc2', () => {
      scripts = scripts.filter((s) => s.id !== 'sc2');
      return { status: 204 };
    });
    withDialogs(<ScriptsTab />);
    await screen.findByText('ping sweep');
    expect(screen.getByText('python: missing')).toBeTruthy();
    expect(screen.getByText(/subnet:subnet\*/)).toBeTruthy();

    fireEvent.click(screen.getByText('Run…'));
    await screen.findByText('Run “ping sweep”');
    fireEvent.click(screen.getByText('Run'));
    expect(screen.getByText('“subnet” is required')).toBeTruthy();
    fireEvent.input(screen.getByLabelText('subnet'), { target: { value: '192.0.2.0/24' } });
    fireEvent.input(screen.getByLabelText('count'), { target: { value: '3' } });
    fireEvent.click(screen.getByLabelText('verbose'));
    fireEvent.change(screen.getByLabelText('key'), { target: { value: 'k1' } });
    fireEvent.change(screen.getByLabelText('dev'), { target: { value: 'd1' } });
    fireEvent.click(screen.getByText('Run'));
    await screen.findByText('running');
    expect(be.calls.find((c) => c.path === '/scripts/sc1/run')!.body).toEqual({ params: { subnet: '192.0.2.0/24', count: 3, verbose: true, key: 'k1', dev: 'd1' }, wait: '10s' });
    fireEvent.click(screen.getByText('Cancel'));
    run = { ...run, state: 'succeeded', exit_code: 0, stdout: 'alive 3\n', stderr: 'warn\n', stdout_truncated: true, outputs: { alive: 3 }, started_at: T0 };
    await vi.advanceTimersByTimeAsync(1100);
    await screen.findByText('succeeded');
    expect(screen.getByLabelText('stdout').textContent).toBe('alive 3\n');
    expect(screen.getByText('stdout (truncated)')).toBeTruthy();
    expect(screen.getByLabelText('stderr').textContent).toBe('warn\n');
    expect(screen.getByLabelText('outputs').textContent).toContain('"alive": 3');
    vi.useRealTimers();

    fireEvent.click(await screen.findByText('Details'));
    expect(screen.getByText('old failure')).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Close run details'));

    // new script with params schema
    fireEvent.click(screen.getByText('New script'));
    fireEvent.input(screen.getByLabelText('Script name'), { target: { value: 'collect' } });
    fireEvent.change(screen.getByLabelText('Language'), { target: { value: 'python' } });
    expect(screen.getByText(/python interpreter is not installed/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Script timeout'), { target: { value: '2m' } });
    fireEvent.input(screen.getByLabelText('Script description'), { target: { value: 'gather' } });
    fireEvent.click(screen.getByText('Parameter'));
    fireEvent.input(screen.getByLabelText('Param 1 name'), { target: { value: 'host' } });
    fireEvent.change(screen.getByLabelText('Param 1 type'), { target: { value: 'ip' } });
    fireEvent.click(screen.getByLabelText('Param 1 required'));
    fireEvent.input(screen.getByLabelText('Param 1 default'), { target: { value: '192.0.2.9' } });
    fireEvent.input(screen.getByLabelText('Param 1 description'), { target: { value: 'device ip' } });
    fireEvent.click(screen.getByText('Parameter'));
    fireEvent.change(screen.getByLabelText('Param 2 type'), { target: { value: 'secret' } });
    expect(screen.getByText(/secrets have no default/)).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Remove param 2'));
    fireEvent.input(screen.getByLabelText('Script body'), { target: { value: 'print("hi")' } });
    fireEvent.click(screen.getByText('Save script'));
    await waitFor(() => expect(scripts.some((s) => s.id === 'sc2')).toBe(true));
    expect(be.calls.find((c) => c.method === 'POST' && c.path === '/scripts')!.body).toMatchObject({
      name: 'collect',
      language: 'python',
      timeout: '2m',
      params: [{ name: 'host', type: 'ip', required: true, default: '192.0.2.9', description: 'device ip' }],
      body: 'print("hi")',
    });
    fireEvent.click(screen.getByLabelText('Edit ping sweep'));
    fireEvent.click(screen.getByText('Save script'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT')).toBe(true));
    fireEvent.click(await screen.findByLabelText('Delete collect'));
    await answer(true);
    await waitFor(() => expect(scripts.some((s) => s.id === 'sc2')).toBe(false));
  });
});

describe('timeline', () => {
  it('builds queries', () => {
    const now = Date.parse('2026-01-02T03:00:00Z');
    expect(buildTimelineQuery(DEFAULT_FILTERS, now)).toEqual({
      from: '2026-01-02T02:00:00.000Z',
      to: '2026-01-02T03:00:00.000Z',
      kinds: ['event', 'bookmark', 'syslog'],
      device_id: undefined,
      host: undefined,
      q: undefined,
      order: 'desc',
      limit: 200,
      cursor: undefined,
    });
    expect(buildTimelineQuery({ ...DEFAULT_FILTERS, range: 'zz', kinds: [], q: ' x ' }, now, 'c1')).toMatchObject({ from: '2026-01-02T02:00:00.000Z', q: 'x', cursor: 'c1', kinds: ['event', 'bookmark', 'syslog'] });
    expect(itemContext({ ts: T0, kind: 'syslog', id: '1', device_id: 'd1', adapter_id: 'a1', host: '192.0.2.21', session_id: 's1' })).toBe('FGT-LAB-A · CONSOLE-07 · 192.0.2.21 · session s1');
  });

  it('shows combined items, filters, console opt-in and paging', async () => {
    const page1: TimelineItem[] = [
      { ts: T0, kind: 'event', id: 'e1', title: 'trigger.fired', text: 'HA failover', severity: 'warning', device_id: 'd1' },
      { ts: T0, kind: 'syslog', id: 'y1', text: '<134>link down', host: '192.0.2.21', severity: 'notice' },
      { ts: T0, kind: 'bookmark', id: 'b1', text: 'before upgrade' },
    ];
    be.on('GET', '/timeline', (_b, url) => (url.searchParams.get('cursor') ? { items: [{ ts: T0, kind: 'console', id: 'c1', text: 'FGT # get sys' }] } : { items: page1, next_cursor: 'n1' }));
    render(<TimelineTab />);
    await screen.findByText('HA failover');
    expect(screen.getByText('<134>link down')).toBeTruthy();
    expect(screen.getByText('before upgrade')).toBeTruthy();
    expect(be.calls[0]!.path).toBe('/timeline');
    fireEvent.click(screen.getByText('Load more'));
    await screen.findByText('FGT # get sys');
    fireEvent.click(within(screen.getByLabelText('Timeline kinds')).getByText('console'));
    expect(screen.getByText(/Console summaries are on/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Time range'), { target: { value: '24h' } });
    fireEvent.change(screen.getByLabelText('Timeline device'), { target: { value: 'd1' } });
    fireEvent.change(screen.getByLabelText('Order'), { target: { value: 'asc' } });
    fireEvent.input(screen.getByLabelText('Timeline search'), { target: { value: 'link' } });
    fireEvent.keyDown(screen.getByLabelText('Timeline search'), { key: 'Enter' });
    fireEvent.input(screen.getByLabelText('Syslog host'), { target: { value: '192.0.2.21' } });
    fireEvent.click(screen.getByText('Refresh'));
    await waitFor(() => {
      const last = be.calls.filter((c) => c.path === '/timeline').at(-1)!;
      expect(last).toBeTruthy();
    });
  });

  it('shows errors', async () => {
    be.on('GET', '/timeline', () => ({ status: 500, body: { error: { code: 'internal', message: 'broken' } } }));
    render(<TimelineTab />);
    await screen.findByText(/Could not load timeline/);
  });
});

describe('policy page', () => {
  it('switches tabs and shows the pending badge', async () => {
    be.on('GET', '*', () => ({ items: [] }));
    be.on('GET', '/approvals', () => ({ items: [{ id: 'a', state: 'pending', created_at: T0, expires_at: new Date(Date.now() + 60_000).toISOString(), source: 'WEB', action: 'send', rule_id: 'r' }] }));
    render(
      <>
        <PolicyPage />
        <ApprovalBadge />
      </>,
    );
    expect(screen.getByText('Policy & Automation')).toBeTruthy();
    await screen.findByLabelText('1 pending approval');
    for (const t of POLICY_TABS) {
      fireEvent.click(screen.getByRole('tab', { name: new RegExp(t.label) }));
      expect(screen.getByRole('tab', { name: new RegExp(t.label) }).getAttribute('aria-selected')).toBe('true');
    }
    fireEvent.click(screen.getByRole('tab', { name: /Risk rules/ }));
    await screen.findByText('Vendor default rules');
  });

  it('jumps from a risk rule to its maintenance window', async () => {
    be.on('GET', '/approvals', () => ({ items: [] }));
    be.on('GET', '/risk-rules', () => ({ items: [{ id: 'r1', name: 'x', pattern: 'x', scope: 'global', action: 'approval', enabled: true, maintenance_window: 'w1' }] }));
    be.on('GET', '/maintenance-windows', () => ({ items: [{ id: 'w1', name: 'Sat night', tz: 'UTC', weekly: [] }] }));
    render(<PolicyPage initialTab="risk" />);
    fireEvent.click(await screen.findByText('Sat night'));
    await waitFor(() => expect((screen.getByLabelText('Window name') as HTMLInputElement).value).toBe('Sat night'));
  });
});
