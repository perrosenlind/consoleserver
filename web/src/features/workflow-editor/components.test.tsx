import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { useState } from 'preact/hooks';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { toasts } from '../../state/toasts';
import { DialogHost, dialogs } from '../../ui/dialogs';
import { canvasKey, isEditableTarget } from './components/Canvas';
import { TemplateInput, parseLoose, formatLoose } from './components/fields';
import { groupCatalog } from './components/Palette';
import { inputRefs } from './components/SchemaForm';
import { fromLocalInput, newSchedule, scheduleProblems, toLocalInput } from './components/ScheduleEditor';
import { needsApproval, summarizeImpact } from './components/DryRunPanel';
import { inputSpecProblems, newInput } from './components/WorkflowSettings';
import { macroScope } from './components/MacroEditor';
import { EditorStore } from './store';
import { CATALOG, sampleMacro, sampleWorkflow } from './testing/fixtures';
import { mockApi, type MockApi } from './testing/mockApi';
import { WorkflowEditorPage } from './WorkflowEditorPage';
import type { Definition } from './types';

let m: MockApi;
beforeEach(() => {
  m = mockApi();
  dialogs.value = [];
  toasts.value = [];
});
afterEach(cleanup);

const page = (props: Partial<Parameters<typeof WorkflowEditorPage>[0]> = {}) =>
  render(
    <>
      <WorkflowEditorPage api={m.api} {...props} />
      <DialogHost />
    </>,
  );

async function openSample() {
  page({ initialId: 'fortigate-recover' });
  await screen.findByRole('button', { name: /Reboot \(reboot\)/ });
}

const node = (id: string) => document.querySelector(`[data-node-id="${id}"]`) as HTMLElement;
const canvas = () => document.querySelector('.wfe-canvas') as HTMLElement;
const pointer = (el: Element, type: 'pointerDown' | 'pointerMove' | 'pointerUp', x: number, y: number, extra: Record<string, unknown> = {}) =>
  fireEvent[type](el, { clientX: x, clientY: y, button: 0, pointerId: 1, ...extra });

describe('WorkflowEditorPage', () => {
  it('lists workflows and opens one on the canvas with catalog palette', async () => {
    page();
    expect(await screen.findByText('FortiGate recover and verify')).toBeTruthy();
    expect(screen.getByText('Ping sweep')).toBeTruthy();
    fireEvent.click(screen.getByText('FortiGate recover and verify'));
    await screen.findByRole('button', { name: /Reboot \(reboot\)/ });
    expect(document.querySelectorAll('.wfe-node')).toHaveLength(8);
    expect(document.querySelectorAll('.wfe-edge.k-goto')).toHaveLength(1);
    expect(screen.getAllByText('true').length).toBeGreaterThan(0); // condition edge label
    await screen.findByRole('button', { name: 'Add Wait step' });
    // palette search
    fireEvent.input(screen.getByLabelText('Search step types'), { target: { value: 'zzz' } });
    expect(screen.getByText(/No step types match/)).toBeTruthy();
    // filter list
    fireEvent.input(screen.getByLabelText('Filter workflows'), { target: { value: 'ping' } });
    expect(screen.queryByText('FortiGate recover and verify', { selector: '.wfe-item-name' })).toBeNull();
  });

  it('selects nodes, edits params in the inspector, undo/redo and saves', async () => {
    await openSample();
    pointer(node('ping'), 'pointerDown', 10, 10);
    pointer(canvas(), 'pointerUp', 10, 10);
    const insp = await screen.findByLabelText('Step ping');
    expect(within(insp).getByText('Network tool')).toBeTruthy();
    const name = within(insp).getByLabelText('Name') as HTMLInputElement;
    fireEvent.input(name, { target: { value: 'Ping mgmt' } });
    expect(node('ping').textContent).toContain('Ping mgmt');
    expect(document.querySelector('.wfe-dirty')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Undo' }));
    expect(node('ping').textContent).not.toContain('Ping mgmt');
    fireEvent.click(screen.getByRole('button', { name: 'Redo' }));
    expect(node('ping').textContent).toContain('Ping mgmt');
    // param edit via schema form
    const tool = within(insp).getByLabelText('Tool') as HTMLInputElement;
    fireEvent.input(tool, { target: { value: 'traceroute' } });
    // retry editor
    fireEvent.input(within(insp).getByLabelText('Retry max'), { target: { value: '5' } });
    // condition
    fireEvent.input(within(insp).getByLabelText('Condition'), { target: { value: "steps.read_ip.status == 'succeeded'" } });
    expect(node('ping').textContent).toContain('if');
    // save -> PUT
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(m.calls.some((c) => c.method === 'PUT' && c.path === '/workflows/fortigate-recover')).toBe(true));
    const saved = m.state.workflows.get('fortigate-recover')!;
    expect(saved.steps.find((s) => s.id === 'ping')).toMatchObject({ name: 'Ping mgmt', retry: { max: 5 }, params: { tool: 'traceroute' } });
    expect(saved.version).toBe(2);
    await waitFor(() => expect(document.querySelector('.wfe-dirty')).toBeNull());
  });

  it('renames a step id and updates references; rejects invalid ids', async () => {
    await openSample();
    pointer(node('read_ip'), 'pointerDown', 1, 1);
    pointer(canvas(), 'pointerUp', 1, 1);
    const insp = await screen.findByLabelText('Step read_ip');
    const id = within(insp).getByLabelText('ID') as HTMLInputElement;
    fireEvent.input(id, { target: { value: '9bad' } });
    fireEvent.blur(id);
    expect(await within(insp).findByText(/letter first/)).toBeTruthy();
    fireEvent.input(id, { target: { value: 'confirm' } });
    fireEvent.keyDown(id, { key: 'Enter' });
    expect(await within(insp).findByText(/already exists/)).toBeTruthy();
    fireEvent.input(id, { target: { value: 'get_ip' } });
    fireEvent.keyDown(id, { key: 'Enter' });
    await waitFor(() => expect(node('get_ip')).toBeTruthy());
    expect(node('read_ip')).toBeNull();
  });

  it('keyboard: delete, copy/paste, select all, nudge, layout, fit, zoom, tab, escape', async () => {
    await openSample();
    const c = canvas();
    c.focus();
    fireEvent.keyDown(c, { key: ']' });
    expect(node('reboot').classList.contains('sel')).toBe(true);
    fireEvent.keyDown(c, { key: '[' });
    expect(node('notify_fail').classList.contains('sel')).toBe(true);
    fireEvent.keyDown(c, { key: 'ArrowRight' });
    fireEvent.keyDown(c, { key: 'ArrowDown', shiftKey: true });
    fireEvent.keyDown(c, { key: 'c', ctrlKey: true });
    fireEvent.keyDown(c, { key: 'v', ctrlKey: true });
    expect(document.querySelectorAll('.wfe-node')).toHaveLength(9);
    fireEvent.keyDown(c, { key: 'd', metaKey: true });
    expect(document.querySelectorAll('.wfe-node')).toHaveLength(10);
    fireEvent.keyDown(c, { key: 'Delete' });
    expect(document.querySelectorAll('.wfe-node')).toHaveLength(9);
    fireEvent.keyDown(c, { key: 'z', ctrlKey: true });
    expect(document.querySelectorAll('.wfe-node')).toHaveLength(10);
    fireEvent.keyDown(c, { key: 'z', ctrlKey: true, shiftKey: true });
    fireEvent.keyDown(c, { key: 'y', ctrlKey: true });
    fireEvent.keyDown(c, { key: 'a', ctrlKey: true });
    expect(document.querySelectorAll('.wfe-node.sel')).toHaveLength(9);
    fireEvent.keyDown(c, { key: 'x', ctrlKey: true });
    expect(document.querySelectorAll('.wfe-node')).toHaveLength(0);
    expect(screen.getByText(/Drag a step type/)).toBeTruthy();
    fireEvent.keyDown(c, { key: 'z', ctrlKey: true });
    fireEvent.keyDown(c, { key: 'l' });
    fireEvent.keyDown(c, { key: 'f' });
    fireEvent.keyDown(c, { key: '+' });
    fireEvent.keyDown(c, { key: '-' });
    fireEvent.keyDown(c, { key: '0' });
    expect(screen.getByText('100%')).toBeTruthy();
    fireEvent.keyDown(c, { key: 'Escape' });
    expect(document.querySelectorAll('.wfe-node.sel')).toHaveLength(0);
    // keys typed in inputs are ignored by the canvas handler
    expect(isEditableTarget(document.createElement('input'))).toBe(true);
    expect(isEditableTarget(null)).toBe(false);
    // zoom buttons
    fireEvent.click(screen.getByLabelText('Zoom in'));
    fireEvent.click(screen.getByLabelText('Zoom out'));
    fireEvent.click(screen.getByLabelText('Fit to view'));
  });

  it('pointer: drag-move with snap, marquee select, pan, wheel zoom, connect ports, edge select/delete', async () => {
    await openSample();
    const store = { before: node('reboot').style.left };
    // drag move
    pointer(node('reboot'), 'pointerDown', 100, 100);
    pointer(canvas(), 'pointerMove', 130, 117);
    pointer(canvas(), 'pointerUp', 130, 117);
    expect(node('reboot').style.left).not.toBe(store.before);
    // pan on background
    pointer(canvas(), 'pointerDown', 5, 5);
    pointer(canvas(), 'pointerMove', 25, 25);
    pointer(canvas(), 'pointerUp', 25, 25);
    // marquee with shift (world space covers everything)
    pointer(canvas(), 'pointerDown', -5000, -5000, { shiftKey: true });
    pointer(canvas(), 'pointerMove', 5000, 5000);
    pointer(canvas(), 'pointerUp', 5000, 5000);
    expect(document.querySelectorAll('.wfe-node.sel').length).toBe(8);
    // toggle selection with ctrl-click
    pointer(node('ping'), 'pointerDown', 0, 0, { ctrlKey: true });
    pointer(canvas(), 'pointerUp', 0, 0);
    expect(node('ping').classList.contains('sel')).toBe(false);
    // wheel: ctrl zooms, plain pans
    fireEvent.wheel(canvas(), { deltaY: -100, ctrlKey: true, clientX: 10, clientY: 10 });
    fireEvent.wheel(canvas(), { deltaY: 30, deltaX: 10 });
    // connect via a port: drop on a node's position (world coords = client coords / k + offsets)
    const fail = node('ping').querySelector('[data-port="fail"]')!;
    pointer(fail, 'pointerDown', 0, 0);
    pointer(canvas(), 'pointerMove', 3, 3);
    expect(document.querySelector('.wfe-edge-temp')).toBeTruthy();
    pointer(canvas(), 'pointerUp', -99999, -99999);
    expect(document.querySelector('.wfe-edge-temp')).toBeNull();
    // edge select + delete
    const goto = document.querySelector('.wfe-edge.k-goto') as SVGGElement;
    pointer(goto.querySelector('.wfe-edge-hit')!, 'pointerDown', 0, 0);
    expect(goto.classList.contains('on')).toBe(true);
    fireEvent.keyDown(canvas(), { key: 'Backspace' });
    expect(document.querySelector('.wfe-edge.k-goto')).toBeNull();
    // dblclick opens step tab
    fireEvent.dblClick(node('ping'));
    pointer(canvas(), 'pointerDown', 0, 0, { button: 2 });
    fireEvent.pointerCancel(canvas());
  });

  it('adds steps from the palette (click and drop) and connects them', async () => {
    await openSample();
    pointer(node('notify_ok'), 'pointerDown', 1, 1);
    pointer(canvas(), 'pointerUp', 1, 1);
    fireEvent.click(screen.getByRole('button', { name: 'Add Wait step' }));
    await waitFor(() => expect(node('wait_1')).toBeTruthy());
    expect(document.querySelector('[data-edge-id="dep:notify_ok->wait_1"]')).toBeTruthy();
    const dt = { getData: (t: string) => (t === 'application/x-csd-workflow-node' ? 'notify' : ''), types: ['application/x-csd-workflow-node'], dropEffect: '' };
    fireEvent.dragOver(canvas(), { dataTransfer: dt });
    fireEvent.drop(canvas(), { dataTransfer: dt, clientX: 300, clientY: 300 });
    await waitFor(() => expect(node('notify_1')).toBeTruthy());
    fireEvent.drop(canvas(), { dataTransfer: { getData: () => '' } });
  });

  it('workflow settings: inputs editor and vars', async () => {
    await openSample();
    fireEvent.click(screen.getByRole('tab', { name: 'Workflow' }));
    expect(screen.getByDisplayValue('fortigate-recover')).toHaveProperty('disabled', true);
    fireEvent.click(screen.getByRole('button', { name: '+ Input' }));
    const row = await screen.findByRole('group', { name: 'Input input1' });
    fireEvent.change(within(row).getByLabelText('Input type'), { target: { value: 'integer' } });
    fireEvent.input(within(row).getByLabelText('Default'), { target: { value: '7' } });
    fireEvent.input(within(row).getByLabelText('Minimum'), { target: { value: '10' } });
    expect(await within(row).findByText(/default: must be ≥ 10/)).toBeTruthy();
    fireEvent.input(within(row).getByLabelText('Allowed values'), { target: { value: '1, 2, x' } });
    fireEvent.click(within(row).getByRole('switch'));
    fireEvent.input(within(row).getByLabelText('Input name'), { target: { value: 'device' } });
    expect(await within(screen.getAllByRole('group', { name: 'Input device' })[1] as HTMLElement).findByText(/duplicate name/)).toBeTruthy();
    fireEvent.click(screen.getAllByLabelText(/Move .* up/).at(-1)!);
    fireEvent.click(screen.getAllByLabelText(/Move .* down/)[0]!);
    fireEvent.click(screen.getAllByLabelText(/Remove input/)[0]!);
    fireEvent.input(screen.getByLabelText('Name', { selector: 'input' }), { target: { value: 'Renamed' } });
    fireEvent.input(screen.getByLabelText('Concurrency'), { target: { value: '20' } });
    expect(screen.getByText('must be 0..16')).toBeTruthy();
    // add a var
    fireEvent.input(screen.getByLabelText('New Variables key'), { target: { value: 'retries' } });
    fireEvent.keyDown(screen.getByLabelText('New Variables key'), { key: 'Enter' });
    fireEvent.input(screen.getByLabelText('Variables value retries'), { target: { value: '3' } });
    // inputs: type-specific rows
    for (const t of ['boolean', 'timeout', 'text', 'secret']) {
      fireEvent.click(screen.getByRole('button', { name: '+ Input' }));
      const rows = screen.getAllByRole('group', { name: /^Input input/ });
      fireEvent.change(within(rows.at(-1)!).getByLabelText('Input type'), { target: { value: t } });
    }
    expect(newInput({ id: '', name: '', steps: [], inputs: [{ name: 'input1', type: 'text' }] })).toEqual({ name: 'input2', type: 'text' });
    const d: Definition = { id: '', name: '', steps: [], inputs: [{ name: 'x', type: 'secret', default: 'p' }] };
    expect(inputSpecProblems(d, d.inputs![0]!, 0)).toEqual(['secrets cannot have defaults']);
    expect(inputSpecProblems(d, { name: '1', type: 'text', pattern: '(' }, 1)).toEqual(['name: letter or _ first, then letters, digits or _', 'pattern: invalid regex']);
  });

  it('validate shows server problems inline on nodes; problems tab navigates', async () => {
    await openSample();
    m.state.workflows.get('fortigate-recover');
    pointer(node('ping'), 'pointerDown', 1, 1);
    pointer(canvas(), 'pointerUp', 1, 1);
    const insp = await screen.findByLabelText('Step ping');
    fireEvent.input(within(insp).getByLabelText('Tool'), { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Validate' }));
    await waitFor(() => expect(m.calls.some((c) => c.path === '/workflows/validate')).toBe(true));
    await waitFor(() => expect(screen.getByRole('tab', { name: /Problems \(/ })).toBeTruthy());
    expect(node('ping').classList.contains('has-err')).toBe(true);
    fireEvent.click(screen.getByRole('tab', { name: /Problems/ }));
    fireEvent.click(screen.getByRole('button', { name: 'ping' }));
    expect(await screen.findByLabelText('Step ping')).toBeTruthy();
  });

  it('dry run panel shows impact and approval warnings', async () => {
    await openSample();
    fireEvent.click(screen.getByRole('button', { name: 'Dry run' }));
    fireEvent.input(screen.getByLabelText('Device'), { target: { value: 'd-1' } });
    fireEvent.click(screen.getByRole('button', { name: 'Run dry run' }));
    expect(await screen.findByText('potentially destructive')).toBeTruthy();
    expect(screen.getByText('1 approval expected')).toBeTruthy();
    expect(screen.getByText('execute reboot')).toBeTruthy();
    expect(screen.getByText(/run will pause until an operator approves/)).toBeTruthy();
    fireEvent.click(screen.getAllByRole('button', { name: 'reboot' })[0]!);
    // invalid definition -> problems
    m.failing.add('/workflows/dry-run');
    fireEvent.click(screen.getByRole('button', { name: 'Re-run dry run' }));
    expect(await screen.findByText(/injected failure/)).toBeTruthy();
    expect(summarizeImpact({ workflow_id: '', steps: [], terminals: [{ step_id: 'a', unresolved: true }], interfaces: [], files: [], commands: [{ step_id: 'a', target: 't', text: 'x', blocked: true, unresolved: true }], services: [], destructive: false, warnings: ['w'] })).toEqual({
      destructive: false,
      approvals: 0,
      blocked: 1,
      commands: 1,
      terminals: 1,
      warnings: 1,
      unresolved: 2,
    });
    expect(needsApproval({ step_id: 'a', target: 't', text: 'x', risk: [{ rule_id: 'r', name: 'n', action: 'confirm' }] })).toBe(true);
  });

  it('run dialog: typed inputs, impact confirmation, live run view and cancel', async () => {
    await openSample();
    fireEvent.click(screen.getByRole('button', { name: '▶ Run' }));
    const dlg = await screen.findByRole('heading', { name: /Run FortiGate/ });
    const form = dlg.closest('form')!;
    fireEvent.click(within(form).getByRole('button', { name: 'Run' }));
    expect(await within(form).findAllByText('required')).toHaveLength(2);
    fireEvent.input(within(form).getByLabelText('Device'), { target: { value: 'd-1' } });
    fireEvent.input(within(form).getByLabelText('admin_pass'), { target: { value: 'lab-admin' } });
    fireEvent.input(within(form).getByLabelText('boot_timeout'), { target: { value: 'soon' } });
    expect(within(form).getByText(/Go duration/)).toBeTruthy();
    fireEvent.input(within(form).getByLabelText('boot_timeout'), { target: { value: '5m' } });
    fireEvent.click(within(form).getByRole('switch'));
    fireEvent.click(within(form).getByRole('button', { name: 'Run' }));
    const anyway = await within(form).findByRole('button', { name: 'Run anyway' });
    expect(within(form).getByText('execute reboot')).toBeTruthy();
    fireEvent.click(within(form).getByRole('button', { name: 'Back' }));
    fireEvent.click(within(form).getByRole('button', { name: 'Run' }));
    fireEvent.click(await within(form).findByRole('button', { name: 'Run anyway' }));
    void anyway;
    expect(await screen.findByText(/run-/, { selector: '.wfe-run-head .mono' })).toBeTruthy();
    const start = m.calls.find((c) => c.method === 'POST' && c.path === '/workflows/fortigate-recover/runs')!;
    expect(start.body).toEqual({ inputs: { device: 'd-1', admin_pass: 'lab-admin', mgmt_iface: 'eth0', boot_timeout: '5m', verify_ping: false } });
    // canvas shows live status
    await waitFor(() => expect(document.querySelector('.wfe-node.st-run, .wfe-node.st-idle, .wfe-node.st-ok')).toBeTruthy());
    // expand a step
    fireEvent.click(screen.getByRole('button', { name: /^rebootsend_expect/ }));
    // cancel
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Cancel run' }));
    await waitFor(() => expect(screen.getAllByText('cancelled').length).toBeGreaterThan(0));
    // history lists it
    expect(await screen.findByRole('button', { name: 'Refresh runs' })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Refresh runs' }));
    fireEvent.click(screen.getByLabelText('Close run view'));
  });

  it('source view: YAML/JSON two-way editing with error reporting', async () => {
    await openSample();
    fireEvent.click(screen.getByRole('button', { name: 'Source' }));
    const ta = screen.getByLabelText('Workflow source (YAML)') as HTMLTextAreaElement;
    expect(ta.value).toContain('id: fortigate-recover');
    fireEvent.focus(ta);
    fireEvent.input(ta, { target: { value: ta.value.replace('name: FortiGate recover and verify', 'name: Edited in YAML') } });
    fireEvent.blur(ta);
    await waitFor(() => expect(screen.getByText('Edited in YAML')).toBeTruthy());
    fireEvent.focus(ta);
    fireEvent.input(ta, { target: { value: 'steps: [\n' } });
    fireEvent.blur(ta);
    expect(await screen.findByText(/expected , or \]/)).toBeTruthy();
    fireEvent.keyDown(ta, { key: 'Tab' });
    fireEvent.click(screen.getByRole('radio', { name: 'JSON' }));
    const js = screen.getByLabelText('Workflow source (JSON)') as HTMLTextAreaElement;
    expect(JSON.parse(js.value).name).toBe('Edited in YAML');
    fireEvent.click(screen.getByRole('button', { name: 'Graph' }));
    expect(node('reboot')).toBeTruthy();
  });

  it('creates a new workflow, requires id/name, saves with POST, deletes', async () => {
    page();
    await screen.findByText('Ping sweep');
    fireEvent.click(screen.getByRole('button', { name: 'New' }));
    await screen.findByRole('tab', { name: 'Workflow', selected: true });
    fireEvent.click(await screen.findByRole('button', { name: 'Add Fail step' }));
    fireEvent.click(screen.getByRole('button', { name: 'Add Parallel step' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(m.calls.some((c) => c.method === 'POST' && c.path === '/workflows')).toBe(true));
    await waitFor(() => expect(m.state.workflows.has('new-workflow')).toBe(true));
    // after save it is a normal workflow: delete it (type-to-confirm)
    fireEvent.click(await screen.findByRole('button', { name: 'Delete workflow' }));
    fireEvent.input(await screen.findByLabelText('confirmation text'), { target: { value: 'new-workflow' } });
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(m.state.workflows.has('new-workflow')).toBe(false));
  });

  it('save shows server problems; unsaved changes guard when switching', async () => {
    await openSample();
    m.failing.add('/workflows/fortigate-recover');
    pointer(node('ping'), 'pointerDown', 1, 1);
    pointer(canvas(), 'pointerUp', 1, 1);
    fireEvent.input(within(await screen.findByLabelText('Step ping')).getByLabelText('Name'), { target: { value: 'x' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(toasts.value.some((t) => /Save failed/.test(t.text))).toBe(true));
    fireEvent.click(screen.getByRole('tab', { name: 'Macros' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Discard' }));
    expect(await screen.findByText('FortiGate login')).toBeTruthy();
  });
});

describe('Macro editor', () => {
  it('edits the step list, validates, saves, runs', async () => {
    page({ initialTab: 'macros' });
    fireEvent.click(await screen.findByText('FortiGate login'));
    await screen.findByLabelText('Step 1: Send');
    // add steps of every op
    for (const op of ['Sleep', 'Wait for', 'Expect any', 'Set variable', 'Fail', 'Go to label']) fireEvent.click(screen.getByRole('button', { name: op }));
    expect(screen.getByLabelText('Step 12: Go to label')).toBeTruthy();
    expect(screen.getAllByText(/empty pattern|unknown label/).length).toBeGreaterThan(0);
    fireEvent.change(screen.getByLabelText('Step 12 operation'), { target: { value: 'send' } });
    fireEvent.click(screen.getByLabelText('Move step 12 up'));
    fireEvent.click(screen.getByLabelText('Move step 1 down'));
    fireEvent.click(screen.getByLabelText('Insert step after 1'));
    fireEvent.click(screen.getByLabelText('Remove step 2'));
    fireEvent.input(screen.getByLabelText('Step 2 label'), { target: { value: 'top' } });
    // wait_for fields
    fireEvent.input(screen.getByLabelText('Step 8 pattern'), { target: { value: '(' } });
    fireEvent.click(screen.getAllByLabelText('regex')[0] ?? document.body);
    fireEvent.change(screen.getAllByLabelText('On timeout')[0]!, { target: { value: 'goto' } });
    // expect_any case editing
    fireEvent.change(screen.getByLabelText('Case 2 action'), { target: { value: 'goto' } });
    fireEvent.change(screen.getAllByLabelText('Case 2 label')[0]!, { target: { value: 'top' } });
    fireEvent.click(screen.getAllByRole('button', { name: '+ Case' })[0]!);
    fireEvent.click(screen.getAllByLabelText('Remove case 1')[0]!);
    // remove all invalid trailing steps
    while (screen.queryByLabelText(/Remove step 8/)) fireEvent.click(screen.getByLabelText('Remove step 8'));
    fireEvent.click(screen.getByRole('button', { name: 'Undo' }));
    fireEvent.click(screen.getByRole('button', { name: 'Redo' }));
    // source view toggle
    fireEvent.click(screen.getByRole('button', { name: 'Source' }));
    const src = screen.getByLabelText('Macro source') as HTMLTextAreaElement;
    fireEvent.input(src, { target: { value: src.value.replace('FortiGate login', 'FGT login') } });
    fireEvent.input(src, { target: { value: '- bad' } });
    expect(screen.getByText(/mapping/)).toBeTruthy();
    fireEvent.click(screen.getByRole('radio', { name: 'JSON' }));
    fireEvent.click(screen.getByRole('button', { name: 'Steps' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(m.state.macros.get('fortinet-login')!.name).toBe('FGT login'));
    // run (saved, not dirty)
    await waitFor(() => expect((screen.getByRole('button', { name: '▶ Run' }) as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByRole('button', { name: '▶ Run' }));
    await screen.findByRole('heading', { name: /Run macro/ });
    fireEvent.click(screen.getByRole('radio', { name: 'Session' }));
    fireEvent.input(screen.getByLabelText('Target'), { target: { value: 's-1' } });
    fireEvent.click(screen.getByRole('button', { name: 'Run' }));
    expect(await screen.findByText('succeeded')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Close' }));
  });

  it('creates and deletes a macro; scope exposes captured vars', async () => {
    page({ initialTab: 'macros' });
    await screen.findByText('FortiGate login');
    fireEvent.click(screen.getByRole('button', { name: 'New' }));
    fireEvent.input(await screen.findByLabelText('ID', { selector: 'input' }), { target: { value: 'm-new' } });
    fireEvent.input(screen.getByLabelText('Vendor', { selector: 'input' }), { target: { value: 'cisco' } });
    fireEvent.change(screen.getByLabelText('Newline', { selector: 'select' }), { target: { value: '\n' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(m.state.macros.has('m-new')).toBe(true));
    fireEvent.click(await screen.findByRole('button', { name: 'Delete' }));
    fireEvent.click(within((await screen.findByRole('heading', { name: /Delete (macro|schedule)/ })).closest('form')!).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(m.state.macros.has('m-new')).toBe(false));
    const scope = macroScope({ ...sampleMacro(), steps: [{ op: 'wait_for', pattern: 'x', var: 'cap' }, { op: 'expect_any', cases: [{ pattern: 'y', var: 'c2' }] }] });
    expect(Object.keys(scope.def.vars!)).toEqual(['user', 'cap', 'c2']);
  });
});

describe('Schedule editor', () => {
  it('edits kinds with preview, toggles enable, saves and deletes', async () => {
    page({ initialTab: 'schedules' });
    fireEvent.click(await screen.findByText('Nightly backup'));
    expect((await screen.findAllByText(/2026/, { selector: 'li' })).length).toBe(5);
    fireEvent.input(screen.getByLabelText('Cron', { selector: 'input' }), { target: { value: '61 * * * *' } });
    expect(screen.getByText(/out of range/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Cron preset'), { target: { value: '@monthly' } });
    fireEvent.click(screen.getByRole('radio', { name: 'Interval' }));
    fireEvent.input(screen.getByLabelText('Every', { selector: 'input' }), { target: { value: '500ms' } });
    expect(screen.getByText('must be at least 1s')).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Every', { selector: 'input' }), { target: { value: '6h' } });
    fireEvent.input(screen.getByLabelText('Time zone', { selector: 'input' }), { target: { value: 'Not/AZone' } });
    expect(screen.getByText('unknown IANA time zone')).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Time zone', { selector: 'input' }), { target: { value: 'Europe/Stockholm' } });
    fireEvent.click(screen.getByRole('radio', { name: 'Once' }));
    fireEvent.input(screen.getByLabelText('At', { selector: 'input' }), { target: { value: '2030-01-01T10:00' } });
    fireEvent.input(screen.getByLabelText('admin_pass'), { target: { value: 'lab-admin' } });
    // server preview fails -> local estimate
    m.failing.add('/schedules/preview');
    fireEvent.click(screen.getByRole('radio', { name: 'Cron' }));
    expect(await screen.findByText(/local estimate/, {}, { timeout: 2000 })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(m.calls.some((c) => c.method === 'PUT' && c.path === '/schedules/sch-1')).toBe(true));
    fireEvent.click(screen.getByRole('switch', { name: 'Enabled' }));
    await waitFor(() => expect(m.state.schedules.get('sch-1')!.enabled).toBe(false));
    expect(await screen.findByText(/Disabled: nothing will fire/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
    fireEvent.click(within((await screen.findByRole('heading', { name: /Delete (macro|schedule)/ })).closest('form')!).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(m.state.schedules.has('sch-1')).toBe(false));
  });

  it('creates a schedule and validates fields', async () => {
    page({ initialTab: 'schedules' });
    await screen.findByText('Nightly backup');
    fireEvent.click(screen.getByRole('button', { name: 'New' }));
    fireEvent.input(await screen.findByLabelText('Name', { selector: 'input' }), { target: { value: 'Hourly ping' } });
    await waitFor(() => expect(screen.getByLabelText('Workflow', { selector: 'select' }).querySelectorAll('option').length).toBeGreaterThan(1));
    fireEvent.change(screen.getByLabelText('Workflow', { selector: 'select' }), { target: { value: 'ping-sweep' } });
    fireEvent.input(screen.getByLabelText('target'), { target: { value: '192.0.2.1' } });
    fireEvent.click(screen.getByRole('switch', { name: 'Enabled' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect([...m.state.schedules.values()].some((s) => s.name === 'Hourly ping' && !s.enabled)).toBe(true));
    expect(scheduleProblems({ ...newSchedule(), name: '', kind: 'once', jitter: 'x', start_at: '2026-01-02T00:00:00Z', end_at: '2026-01-01T00:00:00Z' })).toEqual({
      name: 'required',
      workflow_id: 'required',
      at: 'required',
      jitter: 'use a Go duration like 30s, 5m or 1h30m',
      end_at: 'must be after start',
    });
    expect(scheduleProblems({ ...newSchedule('w'), name: 'n', kind: 'interval', every: 'x' })).toEqual({ every: 'use a Go duration like 15m or 1h' });
    expect(toLocalInput('0001-01-01T00:00:00Z')).toBe('');
    expect(toLocalInput('garbage')).toBe('');
    expect(fromLocalInput('')).toBeUndefined();
    expect(fromLocalInput('nope')).toBeUndefined();
    expect(fromLocalInput(toLocalInput('2026-05-01T10:20:00Z'))).toBe('2026-05-01T10:20:00.000Z');
  });
});

describe('small components and helpers', () => {
  it('TemplateInput autocompletes with keyboard', async () => {
    const scope = { def: sampleWorkflow(), catalog: CATALOG, stepId: 'notify_ok' };
    let v = '';
    function Host() {
      const [val, setVal] = useState('');
      v = val;
      return <TemplateInput value={val} scope={scope} label="tpl" onInput={setVal} />;
    }
    render(<Host />);
    const el = screen.getByLabelText('tpl') as HTMLInputElement;
    fireEvent.input(el, { target: { value: '${steps.re' } });
    const opts = await screen.findAllByRole('option');
    expect(opts.map((o) => o.textContent)).toEqual([expect.stringContaining('read_ip'), expect.stringContaining('reboot')]);
    fireEvent.keyDown(el, { key: 'ArrowDown' });
    fireEvent.keyDown(el, { key: 'ArrowUp' });
    fireEvent.keyDown(el, { key: 'Enter' });
    await waitFor(() => expect(v).toBe('${steps.read_ip.'));
    fireEvent.keyDown(el, { key: ' ', ctrlKey: true });
    fireEvent.keyDown(el, { key: 'Escape' });
    fireEvent.click(el);
    fireEvent.keyUp(el, { key: 'End' });
    fireEvent.blur(el);
    // mouse selection
    fireEvent.input(el, { target: { value: '${in' } });
    const o = await screen.findAllByRole('option');
    fireEvent.mouseDown(o[0]!);
    await waitFor(() => expect(v).toBe('${inputs.'));
  });

  it('helpers', () => {
    expect(parseLoose('12')).toBe(12);
    expect(parseLoose('{"a":1}')).toEqual({ a: 1 });
    expect(parseLoose('[x')).toBe('[x');
    expect(parseLoose('{bad}')).toBe('{bad}');
    expect(parseLoose('  ')).toBe('');
    expect(parseLoose('hello')).toBe('hello');
    expect(formatLoose(undefined)).toBe('');
    expect(formatLoose(3)).toBe('3');
    expect(groupCatalog(CATALOG, '').map(([c]) => c)).toEqual(['terminal', 'service', 'flow', 'data', 'human']);
    expect(groupCatalog([...CATALOG, { ...CATALOG[0]!, type: 'plugin:x', category: 'plugin' }], 'plugin').map(([c]) => c)).toEqual(['plugin']);
    expect(inputRefs(sampleWorkflow(), ['device'])).toEqual([{ value: '${inputs.device}', label: 'input: Device' }]);
    const s = new EditorStore(sampleWorkflow(), { catalog: CATALOG });
    const size = () => ({ w: 800, h: 600 });
    expect(canvasKey(s, { key: 'q', shiftKey: false, ctrlKey: true, metaKey: false, altKey: false }, size)).toBe(false);
    expect(canvasKey(s, { key: 'ArrowUp', shiftKey: false, ctrlKey: false, metaKey: false, altKey: false }, size)).toBe(false);
    expect(canvasKey(s, { key: ']', shiftKey: false, ctrlKey: false, metaKey: false, altKey: false }, size)).toBe(true);
    // Tab is never captured (no keyboard trap)
    expect(canvasKey(s, { key: 'Tab', shiftKey: false, ctrlKey: false, metaKey: false, altKey: false }, size)).toBe(false);
    expect(canvasKey(new EditorStore(), { key: '[', shiftKey: false, ctrlKey: false, metaKey: false, altKey: false }, size)).toBe(false);
    expect(canvasKey(s, { key: 'q', shiftKey: false, ctrlKey: false, metaKey: false, altKey: false }, size)).toBe(false);
  });
});
