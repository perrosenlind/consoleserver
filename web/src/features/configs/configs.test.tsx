import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { devices } from '../../state/data';
import { subRoute } from '../../state/route';
import { currentView } from '../../state/workspace';
import { device } from '../../test/fakes';
import { DialogHost } from '../../ui/dialogs';
import { setEditorLoader } from '../files/CodeEditor';
import { fakeEditorModule, setupKit, type Kit } from '../files/testkit';
import { changeSettled, configsApi, timing } from './api';
import { deployRequest, describeCheck, LiveChange, riskBadge } from './ChangeView';
import ConfigsPage, { deviceVendor, previewRequest, validatePrepare, type PrepareState } from './index';
import { failedAt, stepperModel } from './Stepper';
import type { Change, ChangeState } from './types';

let kit: Kit;
let ed: ReturnType<typeof fakeEditorModule>;
beforeEach(async () => {
  kit = await setupKit();
  ed = fakeEditorModule();
  setEditorLoader(() => Promise.resolve(ed.module as never));
  timing.pollMs = 5;
  devices.value = [device({ id: 'd-fgta', name: 'FGT-LAB-A' }), device({ id: 'd2', name: 'FGT-LAB-B' })];
});
afterEach(cleanup);

const page = () =>
  render(
    <>
      <ConfigsPage />
      <DialogHost />
    </>,
  );

function change(p: Partial<Change> & { state: ChangeState }): Change {
  return {
    id: 'chg_1',
    device_id: 'd1',
    vendor: 'cisco',
    session_id: 's1',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    preview: {} as Change['preview'],
    backup: {},
    events: [],
    ...p,
  };
}

const statuses = (c: Change, done = false) => stepperModel(c, done).map((s) => `${s.id}:${s.status}`);

describe('stepper model', () => {
  it('walks the happy path', () => {
    expect(statuses(change({ state: 'previewed' }))).toEqual(['backing_up:pending', 'deploying:pending', 'verifying:pending', 'succeeded:pending']);
    expect(statuses(change({ state: 'deploying' }))).toEqual(['backing_up:done', 'deploying:active', 'verifying:pending', 'succeeded:pending']);
    expect(statuses(change({ state: 'succeeded', backup: { skipped: true } }))).toEqual(['backing_up:warn', 'deploying:done', 'verifying:done', 'succeeded:done']);
  });

  it('shows the failure branch', () => {
    const ev = (state: ChangeState) => ({ ts: '', state, level: 'info', message: '' });
    const backupFail = change({ state: 'failed', events: [ev('previewed'), ev('backing_up'), ev('failed')], error: 'capture failed' });
    expect(failedAt(backupFail)).toBe('backing_up');
    expect(statuses(backupFail, true)).toEqual(['backing_up:failed', 'deploying:skipped', 'verifying:skipped', 'failed:failed', 'rolling_back:skipped']);
    expect(stepperModel(backupFail)[3]!.note).toBe('capture failed');
    expect(stepperModel(backupFail)[4]!.note).toBe('nothing reached the device');
    const sent = { session_id: 's', method: 'serial', strategy: 'paste', lines_total: 3, lines_sent: 3 };
    const verifyFail = change({ state: 'failed', deploy: sent, verify: { ok: false, checks: [] } });
    expect(failedAt(verifyFail)).toBe('verifying');
    expect(statuses(verifyFail)).toContain('rolling_back:pending');
    expect(stepperModel(verifyFail, true).at(-1)!.note).toBe('not attempted');
    expect(failedAt(change({ state: 'failed', deploy: sent }))).toBe('deploying');
    expect(statuses(change({ state: 'rolling_back', deploy: sent, backup: { skipped: true }, events: [ev('deploying')] }))).toEqual([
      'backing_up:warn',
      'deploying:failed',
      'verifying:skipped',
      'failed:failed',
      'rolling_back:active',
      'rolled_back:pending',
    ]);
    expect(statuses(change({ state: 'rolled_back', deploy: sent, verify: { ok: false, checks: [] } })).slice(-2)).toEqual(['rolling_back:done', 'rolled_back:done']);
    expect(statuses(change({ state: 'rollback_failed', deploy: sent })).at(-1)).toBe('rollback_failed:failed');
  });

  it('settles and builds requests', () => {
    expect(changeSettled(change({ state: 'succeeded' }))).toBe(true);
    expect(changeSettled(change({ state: 'deploying' }))).toBe(false);
    expect(changeSettled(change({ state: 'failed' }), { id: 'j', kind: 'deploy', device_id: 'd', state: 'running', created_at: '' })).toBe(false);
    expect(changeSettled(change({ state: 'failed' }))).toBe(true);
    expect(deployRequest('c', { ackNoBackup: true, reason: ' no flash ', approvalId: ' apr ', noRollback: true })).toEqual({ change_id: 'c', acknowledge_no_backup: true, no_backup_reason: 'no flash', approval_id: 'apr', no_rollback: true });
    expect(deployRequest('c', { ackNoBackup: false, reason: 'x', approvalId: '', noRollback: false })).toEqual({ change_id: 'c' });
    expect(describeCheck({ type: 'ping', target: '192.0.2.1', count: 3 })).toBe('ping 192.0.2.1 ×3');
    expect(describeCheck({ type: 'ssh', target: '192.0.2.1:22' })).toBe('SSH reachable 192.0.2.1:22');
    expect(describeCheck({ type: 'prompt' })).toBe('CLI prompt returns');
    expect(describeCheck({ type: 'expect', command: 'show x', expect: 'y' })).toBe('"show x" matches /y/');
    expect(describeCheck({ type: 'other' as never })).toBe('other');
    render(<>{[riskBadge('block'), riskBadge('approval'), riskBadge('allow'), riskBadge('confirm')]}</>);
    expect(screen.getByText('block')).toBeTruthy();
    expect(screen.getByText('confirm').className).toContain('badge-confirm');
    const s: PrepareState = { source: 'edited', configId: '', content: 'x\n', strategy: 'commit', confirmMinutes: '5', save: true, checks: [{ type: 'prompt' }] };
    expect(previewRequest('d', 'cisco', s)).toEqual({ device_id: 'd', vendor: 'cisco', content: 'x\n', strategy: 'commit', confirm_minutes: 5, save: true, verification: [{ type: 'prompt' }] });
    expect(previewRequest('d', undefined, { ...s, source: 'captured', configId: 'c1', strategy: '', save: false, checks: [] })).toEqual({ device_id: 'd', config_id: 'c1' });
    expect(validatePrepare({ ...s, source: 'captured' })).toMatch(/Pick/);
    expect(validatePrepare({ ...s, content: ' ' })).toMatch(/Enter/);
    expect(validatePrepare({ ...s, confirmMinutes: '99' })).toMatch(/1–60/);
    expect(validatePrepare({ ...s, checks: [{ type: 'ping', target: '' }] })).toMatch(/target/);
    expect(validatePrepare({ ...s, checks: [{ type: 'expect', command: 'x' }] })).toMatch(/pattern/);
    expect(validatePrepare({ ...s, checks: [{ type: 'expect', command: 'x', expect: '(' }] })).toMatch(/Invalid pattern/);
    expect(validatePrepare(s)).toBeNull();
    expect(deviceVendor(undefined)).toBeUndefined();
  });
});

describe('config management page', () => {
  it('lists captures with reason badges, views and diffs two', async () => {
    page();
    await screen.findByText('scheduled');
    expect(screen.getByText('manual')).toBeTruthy();
    const boxes = screen.getAllByLabelText(/^Select d-fgta~/);
    fireEvent.click(boxes[0]!);
    expect(screen.getByText('1/2 selected')).toBeTruthy();
    fireEvent.click(boxes[1]!);
    fireEvent.click(screen.getByText('Diff selected'));
    await waitFor(() => expect(document.querySelector('tr[data-op="modify"]')).toBeTruthy());
    const diffCall = kit.calls.find((c) => c.path === '/diff')!;
    expect(diffCall.body).toMatchObject({ ignore_comments: true, vendor: 'fortinet' });
    expect((diffCall.body as { left: { path: string } }).left.path).toMatch(/scheduled\.conf$/);
    fireEvent.click(screen.getAllByTitle(/manual$/)[0]!);
    await waitFor(() => expect(ed.created.at(-1)?.el.value).toContain('config system global'));
    expect(ed.created.at(-1)!.el.readOnly).toBe(true);
    fireEvent.click(screen.getByText('Deploy this…'));
    await screen.findByText('Prepare change for FGT-LAB-A');
    fireEvent.click(screen.getByText('Cancel'));
    await screen.findByText(/Select a capture/);
  });

  it('captures now with job progress', async () => {
    page();
    await screen.findByText('scheduled');
    fireEvent.click(screen.getByText('Capture now'));
    await waitFor(() => expect(screen.getAllByText('manual').length).toBe(2));
    fireEvent.click(screen.getByText('Capture now'));
    fireEvent.click(screen.getByTitle('Refresh'));
  });

  it('reports capture failures and conflicts', async () => {
    kit.mock.cfgJobs.set('busy', { id: 'busy', kind: 'capture', device_id: 'd-fgta', state: 'running', created_at: '' });
    kit.mock.tickConfigs = () => {};
    page();
    await screen.findByText('scheduled');
    fireEvent.click(screen.getByText('Capture now'));
    await screen.findByText(/already running/);
  });

  it('switches devices and shows empty lists', async () => {
    page();
    await screen.findByText('scheduled');
    fireEvent.change(screen.getByLabelText('Device'), { target: { value: 'd2' } });
    await screen.findByText(/No captures yet/);
    expect(screen.getByText('No changes.')).toBeTruthy();
  });

  it('prepare → preview → deploy → succeeded, with pre-change backup', async () => {
    page();
    await screen.findByText('scheduled');
    fireEvent.click(screen.getByText('Prepare change'));
    await screen.findByText('Prepare change for FGT-LAB-A');
    fireEvent.change(screen.getByLabelText('Strategy'), { target: { value: 'commit' } });
    fireEvent.input(screen.getByLabelText('Confirm minutes'), { target: { value: '5' } });
    fireEvent.click(screen.getByLabelText('Save after success'));
    fireEvent.click(screen.getByText('Add check'));
    expect(screen.getByText('ping check needs a target')).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Check 1 target'), { target: { value: '192.0.2.10' } });
    fireEvent.click(screen.getByText('Add check'));
    fireEvent.change(screen.getByLabelText('Check 2 type'), { target: { value: 'expect' } });
    fireEvent.input(screen.getByLabelText('Check 2 command'), { target: { value: 'get system status' } });
    fireEvent.input(screen.getByLabelText('Check 2 pattern'), { target: { value: 'FGT' } });
    fireEvent.click(screen.getByText('Add check'));
    fireEvent.click(screen.getByLabelText('Remove check 3'));
    fireEvent.click(screen.getByText('Preview'));
    await screen.findByText('Commands to be sent', { exact: false });
    const prev = kit.calls.find((c) => c.path === '/configs/preview')!;
    expect(prev.body).toMatchObject({ device_id: 'd-fgta', strategy: 'commit', confirm_minutes: 5, save: true, verification: [{ type: 'ping', target: '192.0.2.10' }, { type: 'expect', command: 'get system status', expect: 'FGT' }] });
    expect(screen.getByText(/via CONSOLE-07/)).toBeTruthy();
    expect(screen.getByText(/merge candidate/)).toBeTruthy();
    expect(screen.getByText(/Mandatory pre-change backup/)).toBeTruthy();
    expect(screen.getByLabelText('Commands to be sent')).toBeTruthy();
    fireEvent.click(screen.getByText('Deploy'));
    await screen.findByText('Rolled back', {}, { timeout: 100 }).catch(() => undefined);
    await waitFor(() => expect(document.querySelector('[data-state="succeeded"][data-status="done"]')).toBeTruthy(), { timeout: 3000 });
    expect(screen.getAllByText('pre-change').length).toBeGreaterThan(0);
    expect(screen.getAllByText('Verification').length).toBeGreaterThan(1);
    expect(screen.getByText(/3\/3 replies/)).toBeTruthy();
    fireEvent.click(screen.getByText('Close'));
    await screen.findByText('succeeded');
    fireEvent.click(screen.getByText('succeeded'));
    await screen.findByText('Change', { selector: 'h2' });
    fireEvent.click(screen.getByText('Close'));
  });

  it('failure path rolls back and shows verification and rollback outcome', async () => {
    page();
    await screen.findByText('scheduled');
    fireEvent.click(screen.getByText('Prepare change'));
    fireEvent.click(await screen.findByText('Edited config'));
    await waitFor(() => expect(ed.created.length).toBeGreaterThan(0));
    fireEvent.input(ed.created.at(-1)!.el, { target: { value: 'config system ntp\n    set fail-safe enable\nend\n' } });
    fireEvent.click(screen.getByText('Preview'));
    await screen.findByText('Commands to be sent', { exact: false });
    expect(kit.calls.find((c) => c.path === '/configs/preview')!.body).toMatchObject({ content: expect.stringContaining('fail-safe') });
    fireEvent.click(screen.getByText('Deploy'));
    await waitFor(() => expect(document.querySelector('[data-state="rolled_back"][data-status="done"]')).toBeTruthy(), { timeout: 3000 });
    expect(document.querySelector('[data-state="verifying"][data-status="failed"]')).toBeTruthy();
    expect(screen.getByText(/0\/3 replies/)).toBeTruthy();
    expect(screen.getByText(/pre-config re-sent|pre-change config re-sent/)).toBeTruthy();
    expect(screen.getByText('Post-rollback check')).toBeTruthy();
    expect(screen.getAllByText(/verification failed/).length).toBeGreaterThan(0);
  });

  it('edit a copy of a captured config', async () => {
    page();
    await screen.findByText('scheduled');
    fireEvent.click(screen.getByText('Prepare change'));
    await screen.findByText('Prepare change for FGT-LAB-A');
    fireEvent.click(screen.getByText('Edit a copy'));
    await waitFor(() => expect(ed.created.at(-1)?.el.value).toContain('config system global'));
    fireEvent.click(screen.getByText('Captured config'));
    fireEvent.change(screen.getByLabelText('Config to deploy'), { target: { value: '' } });
    expect(screen.getByText('Pick a captured config')).toBeTruthy();
  });

  it('approval-required links to the approvals queue and retries with the approval id', async () => {
    page();
    await screen.findByText('scheduled');
    fireEvent.click(screen.getByText('Prepare change'));
    fireEvent.click(await screen.findByText('Edited config'));
    await waitFor(() => expect(ed.created.length).toBeGreaterThan(0));
    fireEvent.input(ed.created.at(-1)!.el, { target: { value: 'config firewall policy\n    purge\nend\n' } });
    fireEvent.click(screen.getByText('Preview'));
    await screen.findByText(/need approval\. Deploying creates/);
    fireEvent.click(screen.getByText('Deploy'));
    await screen.findByText(/Approval required/);
    const id = (screen.getByLabelText('Approval id') as HTMLInputElement).value;
    expect(id).toMatch(/^apr_/);
    fireEvent.click(screen.getByText('Open the approvals queue'));
    expect(currentView.value).toBe('policy');
    expect(subRoute.value).toBe('approvals');
    fireEvent.click(screen.getByText('Retry deploy'));
    await waitFor(() => expect(document.querySelector('.cx-stepper')).toBeTruthy());
    expect(kit.calls.filter((c) => c.path === '/configs/deploy').at(-1)!.body).toMatchObject({ approval_id: id });
  });

  it('blocked commands cannot be deployed', async () => {
    page();
    await screen.findByText('scheduled');
    fireEvent.click(screen.getByText('Prepare change'));
    fireEvent.click(await screen.findByText('Edited config'));
    await waitFor(() => expect(ed.created.length).toBeGreaterThan(0));
    fireEvent.input(ed.created.at(-1)!.el, { target: { value: 'execute factoryreset\n' } });
    fireEvent.click(screen.getByText('Preview'));
    await screen.findByText(/blocked by risk policy/);
    expect((screen.getByText('Deploy') as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText('destructive command')).toBeTruthy();
  });

  it('acknowledge-no-backup path is explicit and dangerous', async () => {
    page();
    await screen.findByText('scheduled');
    fireEvent.click(screen.getByText('Prepare change'));
    await screen.findByText('Prepare change for FGT-LAB-A');
    fireEvent.click(screen.getByText('Preview'));
    await screen.findByText('Commands to be sent', { exact: false });
    fireEvent.click(screen.getByText(/Deploy without a backup/));
    fireEvent.click(screen.getByLabelText('Acknowledge deploying without backup'));
    const btn = screen.getByText('Deploy (backup may be skipped)') as HTMLButtonElement;
    expect(btn.className).toMatch(/btn-danger/);
    expect(btn.disabled).toBe(true);
    expect(screen.getByText(/A reason is required/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('No-backup reason'), { target: { value: 'console has no flash' } });
    fireEvent.click(screen.getByLabelText('No automatic rollback'));
    fireEvent.click(btn);
    await waitFor(() => expect(document.querySelector('.cx-stepper')).toBeTruthy());
    expect(kit.calls.filter((c) => c.path === '/configs/deploy').at(-1)!.body).toEqual({ change_id: expect.any(String), acknowledge_no_backup: true, no_backup_reason: 'console has no flash', no_rollback: true });
  });

  it('deploy errors are shown', async () => {
    page();
    await screen.findByText('scheduled');
    fireEvent.click(screen.getByText('Prepare change'));
    await screen.findByText('Prepare change for FGT-LAB-A');
    fireEvent.click(screen.getByText('Preview'));
    await screen.findByText('Commands to be sent', { exact: false });
    kit.mock.cfgJobs.set('busy', { id: 'busy', kind: 'capture', device_id: 'd-fgta', state: 'running', created_at: '' });
    kit.mock.tickConfigs = () => {};
    fireEvent.click(screen.getByText('Deploy'));
    await screen.findByText(/Another job is running on d-fgta \(busy\)/);
    kit.mock.cfgJobs.clear();
    kit.mock.changes.clear();
    fireEvent.click(screen.getByText('Deploy'));
    await screen.findByText(/change not found/);
  });

  it('preview errors are shown', async () => {
    page();
    await screen.findByText('scheduled');
    fireEvent.click(screen.getByText('Prepare change'));
    fireEvent.click(await screen.findByText('Edited config'));
    await waitFor(() => expect(ed.created.length).toBeGreaterThan(0));
    fireEvent.input(ed.created.at(-1)!.el, { target: { value: '# only a comment' } });
    kit.mock.configs.length = 0;
    fireEvent.click(screen.getByText('Preview'));
    await waitFor(() => expect(screen.getAllByText(/no previous capture/).length).toBe(2));
  });

  it('LiveChange shows errors, skipped backups and deploy failures', async () => {
    kit.mock.changes.set('c9', {
      ...change({
        id: 'c9',
        state: 'rollback_failed',
        backup: { skipped: true, skip_reason: 'no flash', capture_error: 'timeout' },
        deploy: { session_id: 's', method: 'ssh', strategy: 'merge', lines_total: 4, lines_sent: 2, failed_at: 'set x', error_line: '% Invalid input', tx_mode_error: 'owner mismatch', compare: '+ set x' },
        rollback: { path: 'none', ok: false, message: 'no backup to roll back to' },
        events: [{ ts: '2026-01-01T00:00:00Z', state: 'deploying', level: 'warning', message: 'backup skipped' }],
        events_dropped: 2,
      }),
    } as never);
    render(<LiveChange changeId="c9" />);
    await screen.findByText(/Backup skipped \(acknowledged\): no flash/);
    expect(screen.getByText(/% Invalid input/)).toBeTruthy();
    expect(screen.getByText('not possible')).toBeTruthy();
    expect(screen.getByText(/2 dropped/)).toBeTruthy();
    expect(screen.getByText(/owner mismatch/)).toBeTruthy();
    cleanup();
    render(<LiveChange changeId="nope" />);
    await screen.findByText(/change not found/);
    cleanup();
    kit.mock.changes.set('c10', { ...change({ id: 'c10', state: 'failed', backup: { capture_error: 'no prompt' }, deploy: { session_id: 's', method: 'ssh', strategy: 'merge', lines_total: 1, lines_sent: 0, error: 'session closed' } }) } as never);
    render(<LiveChange changeId="c10" job={{ id: 'j', kind: 'deploy', device_id: 'd', state: 'failed', created_at: '', error: { code: 'internal', message: 'job broke' } }} />);
    await screen.findByText(/Capture failed: no prompt/);
    expect(screen.getByText('session closed')).toBeTruthy();
    expect(screen.getByText('job broke')).toBeTruthy();
    const stepper = screen.getByLabelText('Change progress');
    expect(within(stepper).getByText('nothing reached the device')).toBeTruthy();
  });

  it('a change opened from history keeps polling through the rollback', async () => {
    page();
    await screen.findByText('scheduled');
    fireEvent.click(screen.getByText('Prepare change'));
    fireEvent.click(await screen.findByText('Edited config'));
    await waitFor(() => expect(ed.created.length).toBeGreaterThan(0));
    fireEvent.input(ed.created.at(-1)!.el, { target: { value: 'config system ntp\n    set fail-safe enable\nend\n' } });
    fireEvent.click(screen.getByText('Preview'));
    await screen.findByText('Commands to be sent', { exact: false });
    kit.mock.tickConfigs = () => {};
    fireEvent.click(screen.getByText('Deploy'));
    await waitFor(() => expect(document.querySelector('.cx-stepper')).toBeTruthy());
    fireEvent.click(screen.getByText('Close'));
    // Put the change into "failed" with its job still running (rollback pending).
    const ch = [...kit.mock.changes.values()].at(-1)!;
    ch.state = 'failed';
    ch.deploy = { session_id: 's', method: 'serial', strategy: 'paste', lines_total: 3, lines_sent: 3, committed: true };
    const job = [...kit.mock.cfgJobs.values()].at(-1)!;
    job.state = 'running';
    fireEvent.click(screen.getByTitle('Refresh'));
    fireEvent.click(await screen.findByText('failed'));
    await waitFor(() => expect(document.querySelector('[data-state="rolling_back"][data-status="pending"]')).toBeTruthy());
    ch.state = 'rolled_back';
    job.state = 'failed';
    await waitFor(() => expect(document.querySelector('[data-state="rolled_back"][data-status="done"]')).toBeTruthy());
  });

  it('loads devices when the store is empty and handles no devices', async () => {
    devices.value = [];
    page();
    await screen.findByText('No devices');
    expect(await configsApi.meta(kit.mock.configs[0]!.id as string)).toMatchObject({ device_id: 'd-fgta' });
  });
});
