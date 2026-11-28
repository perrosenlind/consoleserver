import { afterEach, describe, expect, it } from 'vitest';
import { ApiClient, ApiError } from '../../api/client';
import { setServices } from '../../state/services';
import { fakeBackend } from '../../test/fakes';
import { createWorkflowApi, ENDPOINTS, itemsOf, problemsOf, scheduleBody, workflowApi } from './api';
import { sampleMacro, sampleSchedule, sampleWorkflow } from './testing/fixtures';

describe('workflowApi', () => {
  afterEach(() => setServices({}));

  it('calls every documented endpoint with the expected method, path and body', async () => {
    const be = fakeBackend();
    const api = createWorkflowApi(be.api);
    const wf = sampleWorkflow();
    be.on('GET', '/workflows', () => ({ items: [wf] }));
    be.on('GET', '/workflows/fortigate-recover', () => wf);
    be.on('POST', '/workflows', (b) => b);
    be.on('PUT', '/workflows/fortigate-recover', (b) => ({ ...(b as object), version: 2 }));
    be.on('DELETE', '/workflows/fortigate-recover', () => ({ status: 204 }));
    be.on('GET', '/workflows/catalog', () => [{ type: 'wait' }]);
    be.on('GET', '/workflows/schema', () => ({ title: 's' }));
    be.on('POST', '/workflows/validate', () => ({ valid: true, problems: [] }));
    be.on('POST', '/workflows/dry-run', () => ({ workflow_id: 'x', steps: [] }));
    be.on('POST', '/workflows/fortigate-recover/runs', () => ({ id: 'r1', status: 'queued' }));
    be.on('GET', '/runs', () => ({ items: [{ id: 'r1' }] }));
    be.on('GET', '/runs/r1', () => ({ id: 'r1', status: 'running' }));
    be.on('POST', '/runs/r1/cancel', () => ({ id: 'r1', status: 'cancelled' }));
    be.on('GET', '/macros', () => [sampleMacro()]);
    be.on('GET', '/macros/fortinet-login', () => sampleMacro());
    be.on('POST', '/macros', (b) => b);
    be.on('PUT', '/macros/fortinet-login', (b) => b);
    be.on('DELETE', '/macros/fortinet-login', () => ({ status: 204 }));
    be.on('POST', '/macros/fortinet-login/run', () => ({ status: 'succeeded', transcript: [] }));
    be.on('GET', '/schedules', () => ({ items: [sampleSchedule()] }));
    be.on('GET', '/schedules/sch-1', () => sampleSchedule());
    be.on('POST', '/schedules', (b) => b);
    be.on('PUT', '/schedules/sch-1', (b) => b);
    be.on('DELETE', '/schedules/sch-1', () => ({ status: 204 }));
    be.on('POST', '/schedules/sch-1/enable', () => ({ ...sampleSchedule(), enabled: true }));
    be.on('POST', '/schedules/sch-1/disable', () => ({ ...sampleSchedule(), enabled: false }));
    be.on('POST', '/schedules/preview', () => ({ times: ['2026-12-01T02:30:00Z'] }));
    be.on('GET', '/devices', () => ({ items: [{ id: 'd1', name: 'FGT' }] }));
    be.on('GET', '/groups', () => ({ items: [{ id: 'g1', name: 'Rack' }] }));
    be.on('GET', '/network/interfaces', () => ({ items: [{ name: 'eth0' }, 'eth1', {}] }));
    be.on('GET', '/secrets', () => [{ id: 's1' }, { id: 's2', name: 'Two' }]);

    expect(await api.listWorkflows()).toEqual([wf]);
    expect((await api.getWorkflow('fortigate-recover')).id).toBe('fortigate-recover');
    expect((await api.createWorkflow(wf)).id).toBe(wf.id);
    expect((await api.updateWorkflow(wf)).version).toBe(2);
    await api.deleteWorkflow(wf.id);
    expect(await api.catalog()).toEqual([{ type: 'wait' }]);
    expect(await api.schema()).toEqual({ title: 's' });
    expect(await api.validate(wf)).toEqual({ valid: true, problems: [] });
    expect((await api.dryRun(wf, { device: 'd1' })).workflow_id).toBe('x');
    expect((await api.startRun(wf.id, { device: 'd1' })).id).toBe('r1');
    expect(await api.listRuns(wf.id, 10)).toEqual([{ id: 'r1' }]);
    expect((await api.getRun('r1')).status).toBe('running');
    expect((await api.cancelRun('r1'))!.status).toBe('cancelled');
    expect(await api.listMacros()).toHaveLength(1);
    expect((await api.getMacro('fortinet-login')).id).toBe('fortinet-login');
    await api.createMacro(sampleMacro());
    await api.updateMacro(sampleMacro());
    await api.deleteMacro('fortinet-login');
    expect((await api.runMacro('fortinet-login', { device: 'd1' })).status).toBe('succeeded');
    expect(await api.listSchedules()).toHaveLength(1);
    expect((await api.getSchedule('sch-1')).id).toBe('sch-1');
    await api.createSchedule(sampleSchedule());
    await api.updateSchedule(sampleSchedule());
    await api.deleteSchedule('sch-1');
    expect((await api.setScheduleEnabled('sch-1', true)).enabled).toBe(true);
    expect((await api.setScheduleEnabled('sch-1', false)).enabled).toBe(false);
    expect(await api.previewSchedule(sampleSchedule(), 3)).toEqual(['2026-12-01T02:30:00Z']);
    expect(await api.listDevices()).toHaveLength(1);
    expect(await api.listGroups()).toHaveLength(1);
    expect(await api.listInterfaces()).toEqual(['eth0', 'eth1']);
    expect(await api.listSecrets()).toEqual([{ id: 's1', name: 's1', description: undefined }, { id: 's2', name: 'Two', description: undefined }]);

    const byPath = (m: string, p: string) => be.calls.find((c) => c.method === m && c.path === p);
    expect(byPath('POST', '/workflows/dry-run')!.body).toEqual({ definition: wf, inputs: { device: 'd1' } });
    expect(byPath('POST', '/workflows/fortigate-recover/runs')!.body).toEqual({ inputs: { device: 'd1' } });
    expect(byPath('POST', '/macros/fortinet-login/run')!.body).toEqual({ device: 'd1' });
    expect(byPath('POST', '/schedules/preview')!.body).toMatchObject({ n: 3, schedule: { kind: 'cron' } });
    expect(be.calls.find((c) => c.path === '/runs')).toBeTruthy();
  });

  it('handles alternative shapes and validation errors', async () => {
    const be = fakeBackend();
    const api = createWorkflowApi(() => be.api);
    be.on('GET', '/workflows/catalog', () => ({ nodes: [{ type: 'x' }] }));
    expect(await api.catalog()).toEqual([{ type: 'x' }]);
    be.on('POST', '/workflows/validate', () => ({ status: 400, body: { error: { code: 'invalid_argument', message: 'invalid workflow: a; b' } } }));
    expect(await api.validate(sampleWorkflow())).toEqual({ valid: false, problems: ['a', 'b'] });
    be.on('POST', '/workflows/validate', () => ({ status: 400, body: { error: { code: 'invalid_argument', message: 'x', details: { problems: ['p1'] } } } }));
    expect(await api.validate(sampleWorkflow())).toEqual({ valid: false, problems: ['p1'] });
    be.on('POST', '/workflows/validate', () => ({ problems: ['q'] }));
    expect(await api.validate(sampleWorkflow())).toEqual({ valid: false, problems: ['q'] });
    be.on('POST', '/workflows/validate', () => ({ status: 200 }));
    expect(await api.validate(sampleWorkflow())).toEqual({ valid: true, problems: [] });
    be.on('POST', '/workflows/validate', () => ({ status: 500, body: { error: { code: 'internal', message: 'boom' } } }));
    await expect(api.validate(sampleWorkflow())).rejects.toBeInstanceOf(ApiError);
    be.on('POST', '/schedules/preview', () => ['t1']);
    expect(await api.previewSchedule(sampleSchedule())).toEqual(['t1']);
    be.on('POST', '/schedules/preview', () => ({}));
    expect(await api.previewSchedule(sampleSchedule())).toEqual([]);
  });

  it('helpers', () => {
    expect(itemsOf([1])).toEqual([1]);
    expect(itemsOf({ items: [2] })).toEqual([2]);
    expect(itemsOf(null)).toEqual([]);
    expect(problemsOf(new Error('x'))).toBeNull();
    expect(problemsOf(new ApiError(404, { code: 'not_found', message: 'x' }))).toBeNull();
    expect(problemsOf(new ApiError(400, { code: 'invalid_argument', message: 'plain' }))).toEqual(['plain']);
    expect(scheduleBody({ ...sampleSchedule(), at: '0001-01-01T00:00:00Z', start_at: '', end_at: '2027-01-01T00:00:00Z', next_run: 'x', last_error: '', enabled: false })).toEqual({
      id: 'sch-1',
      name: 'Nightly backup',
      workflow_id: 'fortigate-recover',
      enabled: false,
      kind: 'cron',
      cron: '30 2 * * 1-5',
      timezone: 'UTC',
      inputs: { device: 'd-1' },
      end_at: '2027-01-01T00:00:00Z',
    });
    expect(ENDPOINTS.workflow('a b')).toBe('/workflows/a%20b');
  });

  it('default instance uses the shared ApiClient lazily', async () => {
    const be = fakeBackend();
    be.on('GET', '/workflows', () => []);
    setServices({ api: be.api as ApiClient });
    expect(await workflowApi.listWorkflows()).toEqual([]);
    expect(be.calls[0]!.path).toBe('/workflows');
  });
});
