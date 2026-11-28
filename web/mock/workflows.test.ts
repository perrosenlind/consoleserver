import { describe, expect, it } from 'vitest';
import { WorkflowMockState } from './workflowsState';
import { workflowsMock } from './workflows';
import type { Definition, Run } from '../src/features/workflow-editor/types';

const q = (s = '') => new URLSearchParams(s);

describe('workflow mock backend', () => {
  it('serves catalog, schema, CRUD with versioning and validation', () => {
    const st = new WorkflowMockState(() => 0);
    expect((st.handle('GET', '/workflows/catalog', q(), {})!.body as unknown[]).length).toBe(18);
    expect(st.handle('GET', '/workflows/schema', q(), {})!.status).toBe(200);
    const list = st.handle('GET', '/workflows', q(), {})!.body as { items: Definition[] };
    expect(list.items.map((w) => w.id)).toEqual(['fortigate-recover', 'ping-sweep']);
    const def: Definition = { id: 'n', name: 'n', steps: [{ id: 'a', type: 'wait', params: { duration: '1s' } }] };
    expect(st.handle('POST', '/workflows', q(), def)!.status).toBe(201);
    expect(st.handle('POST', '/workflows', q(), def)!.status).toBe(409);
    expect(st.handle('POST', '/workflows', q(), { name: 'x' })!.status).toBe(400);
    const bad = st.handle('POST', '/workflows', q(), { id: 'b', name: 'b', steps: [] })!;
    expect(bad.status).toBe(400);
    expect((bad.body as { error: { details: { problems: string[] } } }).error.details.problems).toContain('no steps');
    expect((st.handle('PUT', '/workflows/n', q(), def)!.body as Definition).version).toBe(2);
    expect(st.handle('PUT', '/workflows/n', q(), { ...def, steps: [] })!.status).toBe(400);
    expect(st.handle('GET', '/workflows/n', q(), {})!.status).toBe(200);
    expect(st.handle('DELETE', '/workflows/n', q(), {})!.status).toBe(204);
    expect(st.handle('GET', '/workflows/n', q(), {})!.status).toBe(404);
    expect(st.handle('PATCH', '/workflows/ping-sweep', q(), {})!.status).toBe(404);
    expect(st.handle('POST', '/workflows/validate', q(), def)!.body).toEqual({ valid: true, problems: [] });
    expect(st.handle('GET', '/elsewhere', q(), {})).toBeNull();
  });

  it('dry-runs with risk evaluation and rejects invalid definitions', () => {
    const st = new WorkflowMockState(() => 0);
    const wf = st.handle('GET', '/workflows/fortigate-recover', q(), {})!.body as Definition;
    const imp = st.handle('POST', '/workflows/dry-run', q(), { definition: wf, inputs: { device: 'd-1' } })!.body as { commands: { text: string; risk?: { action: string }[] }[]; destructive: boolean; terminals: unknown[]; interfaces: { name: string }[] };
    expect(imp.destructive).toBe(true);
    expect(imp.commands[0]).toMatchObject({ text: 'execute reboot', risk: [{ action: 'approval' }] });
    expect(imp.interfaces[0]!.name).toBe('eth0');
    const all: Definition = {
      id: 'x',
      name: 'x',
      inputs: [{ name: 'p', type: 'secret' }],
      steps: [
        { id: 'a', type: 'send_expect', params: { session_id: 's1', text: 'execute factoryreset ${inputs.p}' } },
        { id: 'b', type: 'macro', params: { device: 'd', macro_id: 'fortinet-login' } },
        { id: 'c', type: 'macro', params: { device: 'd', macro_id: 'nope' } },
        { id: 'd', type: 'file_transfer', params: { protocol: 'tftp', direction: 'get', host: 'h', remote_path: 'r', local_path: 'l' } },
        { id: 'e', type: 'config_deploy', params: { device: 'd', config_path: 'c' } },
        { id: 'f', type: 'config_capture', params: { device: 'd' } },
        { id: 'g', type: 'script', params: { script_id: 's' } },
        { id: 'h', type: 'approval', params: { message: 'm' } },
        { id: 'i', type: 'send_expect', params: { device_group: '${inputs.zz}', text: 'x', secret: true } },
      ],
    };
    const r = st.handle('POST', '/workflows/dry-run', q(), { definition: { ...all, inputs: [...all.inputs!, { name: 'zz', type: 'device_group' }] }, inputs: {} })!.body as { commands: { blocked?: boolean; text: string; unresolved?: boolean }[]; warnings: string[]; files: unknown[]; services: unknown[] };
    expect(r.commands[0]).toMatchObject({ blocked: true, text: 'execute factoryreset <secret>' });
    expect(r.commands.at(-1)).toMatchObject({ text: '***', secret: true });
    expect(r.warnings.some((w) => w.includes('macro not found'))).toBe(true);
    expect(r.files).toHaveLength(3);
    expect(r.services.length).toBeGreaterThan(3);
    expect(st.handle('POST', '/workflows/dry-run', q(), { definition: { id: 'x', name: 'x', steps: [] } })!.status).toBe(400);
  });

  it('simulates runs, lists, cancels and bounds history', () => {
    let t = 1_000_000;
    const st = new WorkflowMockState(() => t);
    expect(st.handle('POST', '/workflows/fortigate-recover/runs', q(), { inputs: {} })!.status).toBe(400);
    expect(st.handle('POST', '/workflows/nope/runs', q(), {})!.status).toBe(404);
    const r = st.handle('POST', '/workflows/fortigate-recover/runs', q(), { inputs: { device: 'd-1', admin_pass: 'lab' } })!.body as Run;
    expect(r.status).toBe('running');
    t += 1300;
    let cur = st.handle('GET', `/runs/${r.id}`, q(), {})!.body as Run;
    expect(cur.steps['reboot']!.status).toBe('succeeded');
    expect(cur.steps['notify_fail']!.status).toBe('skipped');
    expect(cur.steps['skip_note']!.status).toBe('skipped');
    t += 60_000;
    cur = st.handle('GET', `/runs/${r.id}`, q(), {})!.body as Run;
    expect(cur.status).toBe('succeeded');
    expect((st.handle('GET', '/runs', q('workflow_id=fortigate-recover&limit=5'), {})!.body as { items: Run[] }).items).toHaveLength(1);
    expect((st.handle('GET', '/workflows/fortigate-recover/runs', q(), {})!.body as { items: Run[] }).items).toHaveLength(1);
    const r2 = st.handle('POST', '/workflows/ping-sweep/runs', q(), { inputs: { target: '192.0.2.1' } })!.body as Run;
    expect((st.handle('POST', `/runs/${r2.id}/cancel`, q(), {})!.body as Run).status).toBe('cancelled');
    expect(st.handle('PUT', `/runs/${r2.id}`, q(), {})!.status).toBe(405);
    expect(st.handle('GET', '/runs/none', q(), {})!.status).toBe(404);
    // failing step
    st.workflows.set('f', { id: 'f', name: 'f', steps: [{ id: 'a', type: 'fail', params: { message: 'mock-fail' } }, { id: 'b', type: 'fail', depends_on: ['a'] }] });
    const r3 = st.handle('POST', '/workflows/f/runs', q(), {})!.body as Run;
    t += 10_000;
    const f = st.handle('GET', `/runs/${r3.id}`, q(), {})!.body as Run;
    expect(f.status).toBe('failed');
    expect(f.steps['b']!.status).toBe('skipped');
    for (let i = 0; i < 205; i++) st.handle('POST', '/workflows/ping-sweep/runs', q(), { inputs: { target: '192.0.2.1' } });
    expect(st.runs.size).toBe(200);
  });

  it('macros CRUD and run; schedules CRUD, enable/disable and preview', () => {
    const st = new WorkflowMockState(() => Date.parse('2026-11-28T10:00:00Z'));
    expect(st.handle('POST', '/macros/fortinet-login/run', q(), { device: 'd', vars: { user: 'ops' } })!.body).toMatchObject({ status: 'succeeded', transcript: expect.arrayContaining([expect.objectContaining({ kind: 'tx', text: 'ops' })]) });
    expect(st.handle('POST', '/macros/nope/run', q(), {})!.status).toBe(404);
    expect(st.handle('POST', '/macros', q(), { id: 'm2', name: 'm2' })!.status).toBe(400);
    expect(st.handle('POST', '/macros', q(), { id: 'm2', name: 'm2', steps: [] })!.status).toBe(201);
    expect(st.handle('GET', '/macros/m2/other', q(), {})).toBeNull();
    const created = st.handle('POST', '/schedules', q(), { name: 's', workflow_id: 'ping-sweep', kind: 'interval', every: '1h', enabled: true })!.body as { id: string; next_run: string };
    expect(created.id).toMatch(/^sch-/);
    expect(created.next_run).toBe('2026-11-28T11:00:00.000Z');
    expect(st.handle('POST', '/schedules', q(), { name: 's', kind: 'weird' })!.status).toBe(400);
    expect((st.handle('POST', `/schedules/${created.id}/disable`, q(), {})!.body as { enabled: boolean; next_run: string }).next_run).toMatch(/^0001/);
    expect((st.handle('POST', `/schedules/${created.id}/enable`, q(), {})!.body as { enabled: boolean }).enabled).toBe(true);
    expect(st.handle('POST', '/schedules/none/enable', q(), {})!.status).toBe(404);
    expect(st.handle('POST', '/schedules/preview', q(), { schedule: { kind: 'cron', cron: '0 12 * * *' }, n: 2 })!.body).toEqual({ times: ['2026-11-28T12:00:00.000Z', '2026-11-29T12:00:00.000Z'] });
    expect((st.handle('GET', '/secrets', q(), {})!.body as { items: unknown[] }).items).toHaveLength(2);
    expect((st.handle('GET', '/network/interfaces', q(), {})!.body as { items: unknown[] }).items).toHaveLength(4);
    expect(st.handle('POST', '/secrets', q(), {})).toBeNull();
    expect(new WorkflowMockState(() => 0, false).workflows.size).toBe(0);
  });

  it('exposes a pre-ordered Vite plugin', () => {
    const p = workflowsMock();
    expect(p.name).toBe('csd-mock-workflows');
    expect(p.enforce).toBe('pre');
  });
});
