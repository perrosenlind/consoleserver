import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { useState } from 'preact/hooks';
import { afterEach, describe, expect, it } from 'vitest';
import { Inspector } from './components/Inspector';
import { JsonField, RefPicker, SchemaForm } from './components/SchemaForm';
import { Section, StringList } from './components/fields';
import { RefData } from './refs';
import { EditorStore } from './store';
import { CATALOG, sampleWorkflow } from './testing/fixtures';
import { mockApi } from './testing/mockApi';
import type { NodeSpec } from './types';

afterEach(cleanup);

const spec = (t: string) => CATALOG.find((c) => c.type === t)!;

function Host({ type, initial, onParams }: { type: string; initial: Record<string, unknown>; onParams: (p: Record<string, unknown>) => void }) {
  const [params, setParams] = useState(initial);
  const m = mockApi();
  const [refs] = useState(() => new RefData(m.api));
  const def = sampleWorkflow();
  return (
    <SchemaForm
      spec={spec(type) as NodeSpec}
      params={params}
      def={def}
      stepId="x"
      refs={refs}
      scope={{ def, catalog: CATALOG }}
      onChange={(p) => {
        setParams(p);
        onParams(p);
      }}
    />
  );
}

describe('SchemaForm', () => {
  it('renders every catalog node type without errors', () => {
    for (const s of CATALOG) {
      const { unmount } = render(<Host type={s.type} initial={{}} onParams={() => {}} />);
      unmount();
    }
    render(<SchemaForm spec={undefined} params={{}} def={sampleWorkflow()} stepId="x" refs={new RefData(mockApi().api)} scope={{ def: sampleWorkflow(), catalog: [] }} onChange={() => {}} />);
    expect(screen.getByText(/Unknown node type/)).toBeTruthy();
  });

  it('send_expect: target selector, booleans with expression mode, durations', async () => {
    let p: Record<string, unknown> = {};
    render(<Host type="send_expect" initial={{ text: 'x' }} onParams={(x) => (p = x)} />);
    // device picker loads devices and lists input refs
    await waitFor(() => expect(screen.getByRole('option', { name: 'FGT-LAB-A' })).toBeTruthy());
    fireEvent.change(screen.getByLabelText('Device', { selector: 'select' }), { target: { value: '${inputs.device}' } });
    expect(p['device']).toBe('${inputs.device}');
    fireEvent.click(screen.getByRole('radio', { name: 'Session' }));
    expect(p).toMatchObject({ session_id: '${inputs.device}' });
    expect('device' in p).toBe(false);
    fireEvent.input(screen.getByLabelText('Session'), { target: { value: 's-9' } });
    fireEvent.click(screen.getByRole('radio', { name: 'Device group' }));
    await waitFor(() => expect(screen.getByRole('option', { name: 'Rack 1' })).toBeTruthy());
    fireEvent.change(screen.getByLabelText('Device group', { selector: 'select' }), { target: { value: 'g-1' } });
    expect(p['device_group']).toBe('g-1');
    // custom value path
    fireEvent.change(screen.getByLabelText('Device group', { selector: 'select' }), { target: { value: '\u0000custom' } });
    fireEvent.input(screen.getByLabelText('Device group'), { target: { value: '${inputs.grp}' } });
    fireEvent.click(screen.getByLabelText('Pick Device group from list'));
    // boolean: select then expression mode
    fireEvent.change(screen.getByLabelText('Regex'), { target: { value: 'false' } });
    expect(p['regex']).toBe(false);
    fireEvent.change(screen.getByLabelText('Regex'), { target: { value: '' } });
    expect('regex' in p).toBe(false);
    fireEvent.click(screen.getByLabelText('Regex: expression mode'));
    expect(p['regex']).toBe('${}');
    fireEvent.input(screen.getByLabelText('Regex'), { target: { value: '${inputs.verify_ping}' } });
    fireEvent.click(screen.getByLabelText('Regex: expression mode'));
    expect('regex' in p).toBe(false);
    // duration + error
    fireEvent.input(screen.getByLabelText('Timeout'), { target: { value: 'soon' } });
    expect(screen.getByText(/Go duration/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Timeout'), { target: { value: '45s' } });
    expect(p['timeout']).toBe('45s');
    fireEvent.input(screen.getByLabelText('Text'), { target: { value: '' } });
    expect(screen.getAllByText('required').length).toBeGreaterThan(0);
  });

  it('file_transfer: enum, number, secret picker, interface picker', async () => {
    let p: Record<string, unknown> = {};
    render(<Host type="file_transfer" initial={{ protocol: 'tftp', direction: 'get', port: '${inputs.p}' }} onParams={(x) => (p = x)} />);
    fireEvent.change(screen.getByLabelText('Protocol'), { target: { value: 'scp' } });
    expect(p['protocol']).toBe('scp');
    fireEvent.change(screen.getByLabelText('Protocol'), { target: { value: '' } });
    expect('protocol' in p).toBe(false);
    fireEvent.input(screen.getByLabelText('Port'), { target: { value: '69' } });
    expect(p['port']).toBe(69);
    fireEvent.change(screen.getByLabelText('Password', { selector: 'select' }), { target: { value: '${inputs.admin_pass}' } });
    expect(p['password']).toBe('${inputs.admin_pass}');
    await waitFor(() => expect(screen.getByRole('option', { name: 'eth1.20' })).toBeTruthy());
    fireEvent.change(screen.getByLabelText('Interface', { selector: 'select' }), { target: { value: 'eth1' } });
    expect(p['interface']).toBe('eth1');
    fireEvent.change(screen.getByLabelText('Interface', { selector: 'select' }), { target: { value: '' } });
    expect('interface' in p).toBe(false);
  });

  it('condition/branch/config/notify/set_variable/macro/sub_workflow fields', async () => {
    let p: Record<string, unknown> = {};
    const r1 = render(<Host type="condition" initial={{ expression: 'true', then: ['ping'] }} onParams={(x) => (p = x)} />);
    fireEvent.input(screen.getByLabelText('Add to Else'), { target: { value: 'notify_ok' } });
    fireEvent.keyDown(screen.getByLabelText('Add to Else'), { key: 'Enter' });
    expect(p['else']).toEqual(['notify_ok']);
    fireEvent.click(screen.getByLabelText('Remove ping'));
    expect(p['then']).toEqual([]);
    fireEvent.input(screen.getByLabelText('Expression'), { target: { value: '' } });
    r1.unmount();
    const r2 = render(<Host type="branch" initial={{ branches: [{ name: 'a', when: 'true', steps: [] }] }} onParams={(x) => (p = x)} />);
    fireEvent.click(screen.getByRole('button', { name: '+ Branch' }));
    expect((p['branches'] as unknown[]).length).toBe(2);
    fireEvent.input(screen.getByLabelText('Branch 2 name'), { target: { value: 'slow' } });
    fireEvent.input(screen.getByLabelText('Branch 2 when'), { target: { value: 'steps.ping.status == "failed"' } });
    fireEvent.input(screen.getByLabelText('Add to Branch 2 steps'), { target: { value: 'ping' } });
    fireEvent.blur(screen.getByLabelText('Add to Branch 2 steps'));
    expect((p['branches'] as { steps: string[] }[])[1]!.steps).toEqual(['ping']);
    fireEvent.click(screen.getByLabelText('Remove branch a'));
    expect((p['branches'] as unknown[]).length).toBe(1);
    r2.unmount();
    const r3 = render(<Host type="config_deploy" initial={{ config_path: 'c', verify: ['x'] }} onParams={(x) => (p = x)} />);
    fireEvent.click(screen.getByLabelText('Remove x'));
    expect('verify' in p).toBe(false);
    r3.unmount();
    const r4 = render(<Host type="notify" initial={{ message: 'hi', data: { a: 1 } }} onParams={(x) => (p = x)} />);
    fireEvent.input(screen.getByLabelText('Data value a'), { target: { value: '{"b":2}' } });
    expect(p['data']).toEqual({ a: { b: 2 } });
    fireEvent.click(screen.getByLabelText('Remove a'));
    expect('data' in p).toBe(false);
    fireEvent.input(screen.getByLabelText('New Data key'), { target: { value: 'k' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add' }));
    expect(p['data']).toEqual({ k: '' });
    fireEvent.change(screen.getByLabelText('Data key 1'), { target: { value: 'k2' } });
    expect(p['data']).toEqual({ k2: '' });
    fireEvent.input(screen.getByLabelText('New Data key'), { target: { value: 'k2' } });
    expect(screen.getByText('duplicate')).toBeTruthy();
    r4.unmount();
    const r5 = render(<Host type="set_variable" initial={{ value: { x: 1 } }} onParams={(x) => (p = x)} />);
    const v = screen.getByLabelText('Value') as HTMLTextAreaElement;
    fireEvent.input(v, { target: { value: '{bad' } });
    expect(screen.getByText('invalid JSON')).toBeTruthy();
    fireEvent.input(v, { target: { value: '42' } });
    expect(p['value']).toBe(42);
    fireEvent.input(v, { target: { value: '' } });
    expect('value' in p).toBe(false);
    r5.unmount();
    render(<Host type="macro" initial={{ device: 'd-1' }} onParams={(x) => (p = x)} />);
    await waitFor(() => expect(screen.getByRole('option', { name: 'FortiGate login (fortinet)' })).toBeTruthy());
    fireEvent.change(screen.getByLabelText('Macro id', { selector: 'select' }), { target: { value: 'fortinet-login' } });
    expect(p['macro_id']).toBe('fortinet-login');
    cleanup();
    render(<Host type="sub_workflow" initial={{}} onParams={(x) => (p = x)} />);
    await waitFor(() => expect(screen.getByRole('option', { name: 'Ping sweep' })).toBeTruthy());
  });

  it('RefPicker starts in custom mode for unknown values; JsonField with strings; Section toggles; StringList with options', () => {
    let v = '';
    render(<RefPicker value="custom-val" onChange={(x) => (v = x)} options={[{ value: 'a', label: 'A' }]} label="Pick" />);
    fireEvent.input(screen.getByLabelText('Pick'), { target: { value: 'z' } });
    expect(v).toBe('z');
    cleanup();
    let j: unknown;
    render(<JsonField value="plain" onChange={(x) => (j = x)} label="J" />);
    fireEvent.input(screen.getByLabelText('J'), { target: { value: 'text' } });
    expect(j).toBe('text');
    cleanup();
    render(
      <Section title="S" collapsed>
        <p>body</p>
      </Section>,
    );
    expect(screen.queryByText('body')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /S/ }));
    expect(screen.getByText('body')).toBeTruthy();
    cleanup();
    let l: string[] = [];
    render(<StringList value={['a']} onChange={(x) => (l = x)} label="L" options={['a', 'b']} />);
    fireEvent.input(screen.getByLabelText('Add to L'), { target: { value: '  ' } });
    fireEvent.keyDown(screen.getByLabelText('Add to L'), { key: 'Enter' });
    expect(l).toEqual([]);
  });
});

describe('Inspector', () => {
  const mk = () => {
    const store = new EditorStore(sampleWorkflow(), { catalog: CATALOG });
    const refs = new RefData(mockApi().api);
    return { store, refs };
  };

  it('empty and multi-selection states', () => {
    const { store, refs } = mk();
    const r = render(<Inspector store={store} refs={refs} />);
    expect(screen.getByText(/Select a step/)).toBeTruthy();
    store.select(['ping', 'check']);
    r.rerender(<Inspector store={store} refs={refs} />);
    expect(screen.getByText('2')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Duplicate' }));
    expect(store.def.value.steps).toHaveLength(10);
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
    expect(store.def.value.steps).toHaveLength(8);
  });

  it('on failure, goto handler, idempotent, outputs, dependencies, escape on id', async () => {
    const { store, refs } = mk();
    store.select(['ping']);
    render(<Inspector store={store} refs={refs} />);
    const insp = screen.getByLabelText('Step ping');
    fireEvent.change(within(insp).getByLabelText('On failure'), { target: { value: 'continue' } });
    expect(store.def.value.steps.find((s) => s.id === 'ping')!.on_failure).toBe('continue');
    fireEvent.change(within(insp).getByLabelText('On failure'), { target: { value: 'goto' } });
    const handler = await within(insp).findByLabelText('Failure handler');
    expect([...handler.querySelectorAll('option')].map((o) => o.value)).toContain('notify_fail');
    fireEvent.change(handler, { target: { value: 'notify_fail' } });
    expect(store.def.value.steps.find((s) => s.id === 'ping')).toMatchObject({ on_failure: 'goto', goto: 'notify_fail' });
    fireEvent.change(within(insp).getByLabelText('On failure'), { target: { value: '' } });
    expect(store.def.value.steps.find((s) => s.id === 'ping')!.on_failure).toBeUndefined();
    fireEvent.change(within(insp).getByLabelText('Idempotent'), { target: { value: 'true' } });
    expect(store.def.value.steps.find((s) => s.id === 'ping')!.idempotent).toBe(true);
    fireEvent.change(within(insp).getByLabelText('Idempotent'), { target: { value: '' } });
    expect(store.def.value.steps.find((s) => s.id === 'ping')!.idempotent).toBeUndefined();
    // retry toggles and fields
    fireEvent.input(within(insp).getByLabelText('Retry backoff'), { target: { value: '1s' } });
    fireEvent.input(within(insp).getByLabelText('Retry factor'), { target: { value: '1.5' } });
    fireEvent.input(within(insp).getByLabelText('Retry max backoff'), { target: { value: '1m' } });
    expect(store.def.value.steps.find((s) => s.id === 'ping')!.retry).toEqual({ max: 3, backoff: '1s', factor: 1.5, max_backoff: '1m' });
    fireEvent.input(within(insp).getByLabelText('Retry factor'), { target: { value: '' } });
    fireEvent.click(within(insp).getByRole('checkbox'));
    expect(store.def.value.steps.find((s) => s.id === 'ping')!.retry).toBeUndefined();
    fireEvent.click(within(insp).getByRole('checkbox'));
    expect(store.def.value.steps.find((s) => s.id === 'ping')!.retry).toEqual({ max: 3, backoff: '5s' });
    // timeout
    fireEvent.input(within(insp).getByLabelText('Timeout', { selector: '#' + within(insp).getAllByLabelText('Timeout')[1]!.id }), { target: { value: '2m' } });
    // outputs (collapsed section)
    fireEvent.click(within(insp).getByRole('button', { name: /Outputs/ }));
    fireEvent.input(within(insp).getByLabelText('New Outputs key'), { target: { value: 'ok' } });
    fireEvent.keyDown(within(insp).getByLabelText('New Outputs key'), { key: 'Enter' });
    expect(store.def.value.steps.find((s) => s.id === 'ping')!.outputs).toEqual({ ok: '' });
    fireEvent.input(within(insp).getByLabelText('Outputs value ok'), { target: { value: '${result.success}' } });
    expect(store.def.value.steps.find((s) => s.id === 'ping')!.outputs).toEqual({ ok: '${result.success}' });
    fireEvent.click(within(insp).getByLabelText('Remove ok'));
    expect(store.def.value.steps.find((s) => s.id === 'ping')!.outputs).toBeUndefined();
    // id escape resets draft
    const id = within(insp).getByLabelText('ID') as HTMLInputElement;
    fireEvent.input(id, { target: { value: 'zzz' } });
    fireEvent.keyDown(id, { key: 'Escape' });
    fireEvent.blur(id);
    expect(store.def.value.steps.some((s) => s.id === 'zzz')).toBe(false);
    // clearing name removes it
    const nm = within(insp).getAllByLabelText('Name')[0]!;
    fireEvent.input(nm, { target: { value: 'N' } });
    fireEvent.input(nm, { target: { value: '' } });
    expect(store.def.value.steps.find((s) => s.id === 'ping')!.name).toBeUndefined();
    // dependencies
    fireEvent.click(within(insp).getByLabelText('Remove dependency check'));
    expect(store.def.value.steps.find((s) => s.id === 'ping')!.depends_on).toBeUndefined();
    store.apply((d) => ({ ...d, steps: d.steps.map((s) => (s.id === 'ping' ? { ...s, depends_on: ['check'] } : s)) }));
    fireEvent.click(await within(screen.getByLabelText('Step ping')).findByRole('button', { name: 'check' }));
    expect(store.selection.value).toEqual(['check']);
  });

  it('shows handler badge and root/handler dependency hints', () => {
    const { store, refs } = mk();
    store.select(['notify_fail']);
    render(<Inspector store={store} refs={refs} />);
    expect(screen.getByText('failure handler')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /Dependencies/ }));
    expect(screen.getByText(/run only via goto/)).toBeTruthy();
    cleanup();
    store.select(['reboot']);
    render(<Inspector store={store} refs={refs} />);
    fireEvent.click(screen.getByRole('button', { name: /Dependencies/ }));
    expect(screen.getByText(/Root step/)).toBeTruthy();
    // params cleared entirely removes params
    store.select(['skip_note']);
    cleanup();
    render(<Inspector store={store} refs={refs} />);
    fireEvent.input(screen.getByLabelText('Name', { selector: '#' + screen.getAllByLabelText('Name')[1]!.id }), { target: { value: '' } });
    fireEvent.input(screen.getByLabelText('Value'), { target: { value: '' } });
    expect(store.def.value.steps.find((s) => s.id === 'skip_note')!.params).toBeUndefined();
  });
});
