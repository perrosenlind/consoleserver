import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { toasts } from '../../state/toasts';
import { answer, tick } from '../../test/fakes';
import { DialogHost, dialogs } from '../../ui/dialogs';
import { setOpsFetch, type Policy, type Target } from './api';
import { StorageTab, TargetForm, daysFromDuration, durationFromDays, editTarget, isLocked, removeTarget, validateTarget } from './StorageTab';
import { opsBackend, type OpsBackend } from './testkit';

let be: OpsBackend;
const targets: Target[] = [
  { id: 'local', kind: 'local', mount_point: '/var/lib/csd' },
  { id: 'ssd', name: 'USB SSD', kind: 'ssd', mount_point: '/mnt/ssd', source: 'UUID=1' },
  { id: 'nas', kind: 'smb', mount_point: '/mnt/nas', source: '//192.0.2.20/csd', credential_ref: 'sec-1', read_only: true },
];
const policies: Policy[] = [
  { category: 'logs', max_age: '720h0m0s', quota_bytes: 4 * 2 ** 30, rotate_size: 64 * 2 ** 20, purge_above_disk_percent: 85, protected: false },
  { category: 'firmware', protected: true },
  { category: 'configs', protected: true },
];

function routes() {
  be.on('GET', '/storage/targets', () => ({ items: targets }));
  be.on('GET', '/storage/health', () => ({
    items: [
      { target_id: 'ssd', kind: 'ssd', mount_point: '/mnt/ssd', mounted: true, usage: { total: 1000, free: 100, avail: 100 }, used_percent: 90, status: 'degraded', message: 'above 85 %', checked_at: '2026-11-28T10:00:00Z' },
      { target_id: 'nas', kind: 'smb', mount_point: '/mnt/nas', mounted: false, usage: { total: 0, free: 0, avail: 0 }, used_percent: 0, status: 'failing', checked_at: '2026-11-28T10:00:00Z' },
    ],
  }));
  be.on('GET', '/storage/routes', () => ({ items: [{ category: 'logs', target_id: 'ssd' }] }));
  be.on('GET', '/storage/retention', () => ({ items: policies }));
  be.on('GET', '/secrets', () => ({ items: [{ id: 'sec-1', name: 'nas-cred' }] }));
}

beforeEach(() => {
  be = opsBackend();
  routes();
});
afterEach(() => {
  cleanup();
  setOpsFetch(null);
});

const Host = () => (
  <>
    <StorageTab />
    <DialogHost />
  </>
);

describe('storage helpers', () => {
  it('validates targets', () => {
    const ok: Target = { id: 'usb', kind: 'usb', mount_point: '/mnt/usb', source: 'LABEL=X' };
    expect(validateTarget(ok, targets, true)).toBeNull();
    expect(validateTarget({ ...ok, id: 'Bad ID' }, targets, true)).toMatch(/ID/);
    expect(validateTarget({ ...ok, id: 'ssd' }, targets, true)).toMatch(/exists/);
    expect(validateTarget({ ...ok, id: 'ssd' }, targets, false)).toBeNull();
    expect(validateTarget({ ...ok, mount_point: 'rel' }, targets, true)).toMatch(/absolute/);
    expect(validateTarget({ ...ok, source: ' ' }, targets, true)).toMatch(/Source/);
    expect(validateTarget({ ...ok, kind: 'smb', source: 'host/share' }, targets, true)).toMatch(/\/\/host\/share/);
    expect(validateTarget({ ...ok, kind: 'smb', source: '//h/s' }, targets, true)).toMatch(/vault/);
    expect(validateTarget({ ...ok, kind: 'smb', source: '//h/s', credential_ref: 'x' }, targets, true)).toBeNull();
    expect(validateTarget({ ...ok, kind: 'nfs', source: 'h/x' }, targets, true)).toMatch(/host:\/export/);
    expect(validateTarget({ ...ok, options: ['password=hunter2'] }, targets, true)).toMatch(/Credentials must not/);
    expect(validateTarget({ id: 'l2', kind: 'local', mount_point: '/x' }, targets, true)).toBeNull();
  });

  it('converts durations', () => {
    expect(daysFromDuration('720h0m0s')).toBe(30);
    expect(daysFromDuration(undefined)).toBe(0);
    expect(daysFromDuration('garbage')).toBe(0);
    expect(durationFromDays(2)).toBe('48h');
    expect(durationFromDays(0)).toBeUndefined();
    expect(isLocked({ category: 'uploads', protected: true })).toBe(true);
    expect(isLocked({ category: 'configs', protected: true })).toBe(false);
  });
});

describe('StorageTab', () => {
  it('renders targets with health and vault refs', async () => {
    render(<Host />);
    await screen.findByText('USB SSD');
    expect(screen.getByText('degraded')).toBeTruthy();
    expect(screen.getByText('not mounted')).toBeTruthy();
    expect(screen.getByText(/sec-1/)).toBeTruthy();
    expect(screen.getByText('RO')).toBeTruthy();
    expect(screen.getByText(/90.0 %/)).toBeTruthy();
    // local has no remove button
    expect(screen.getAllByText('Remove')).toHaveLength(2);
  });

  it('adds an SMB target with a vault reference only', async () => {
    be.on('POST', '/storage/targets', (b) => b);
    render(<Host />);
    await screen.findByText('USB SSD');
    fireEvent.click(screen.getByText('Add target'));
    await screen.findByText('Add storage target');
    fireEvent.change(screen.getByLabelText('Kind'), { target: { value: 'smb' } });
    expect(document.querySelector('input[type=password]')).toBeNull();
    expect(screen.getByText(/never entered here/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('ID'), { target: { value: 'share' } });
    fireEvent.input(screen.getByLabelText('Mount point'), { target: { value: '/var/lib/csd/mnt/share' } });
    fireEvent.input(screen.getByLabelText('Source'), { target: { value: '//192.0.2.30/x' } });
    const btn = within(screen.getByRole('dialog')).getAllByText('Add target').pop() as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText('Credential reference'), { target: { value: 'sec-1' } });
    fireEvent.input(screen.getByLabelText('Mount options'), { target: { value: 'vers=3.0, noatime' } });
    fireEvent.click(screen.getByLabelText('Read-only') ?? screen.getByText('Read-only'));
    fireEvent.click(btn);
    await waitFor(() => expect(be.calls.find((c) => c.method === 'POST')).toBeTruthy());
    expect(be.calls.find((c) => c.method === 'POST')!.body).toEqual({
      id: 'share',
      name: '',
      kind: 'smb',
      mount_point: '/var/lib/csd/mnt/share',
      source: '//192.0.2.30/x',
      credential_ref: 'sec-1',
      options: ['vers=3.0', 'noatime'],
      read_only: true,
    });
    await waitFor(() => expect(toasts.value.some((t) => /Added target share/.test(t.text))).toBe(true));
  });

  it('target form: text ref when vault list unavailable, nfs note, local hides source', async () => {
    let out: Target | null = null;
    render(<TargetForm initial={null} all={[]} secrets={[]} close={(t) => (out = t)} />);
    fireEvent.change(screen.getByLabelText('Kind'), { target: { value: 'smb' } });
    fireEvent.input(screen.getByLabelText('Credential reference'), { target: { value: 'v1' } });
    fireEvent.change(screen.getByLabelText('Kind'), { target: { value: 'nfs' } });
    expect(screen.getByText(/soft,timeo/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Kind'), { target: { value: 'local' } });
    expect(screen.queryByLabelText('Source')).toBeNull();
    fireEvent.input(screen.getByLabelText('ID'), { target: { value: 'l2' } });
    fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'L' } });
    fireEvent.click(screen.getByText('Add target'));
    expect(out).toMatchObject({ id: 'l2', kind: 'local', source: undefined, credential_ref: undefined });
    fireEvent.click(screen.getByText('Cancel'));
    expect(out).toBeNull();
  });

  it('edits and cancels; failing secret list falls back', async () => {
    be.on('GET', '/secrets', () => ({ status: 404, body: { error: { code: 'not_found', message: 'x' } } }));
    be.on('PUT', '/storage/targets/nas', (b) => b);
    const p = editTarget(targets[2]!, targets);
    await waitFor(() => expect(dialogs.value).toHaveLength(1));
    render(<DialogHost />);
    expect((screen.getByLabelText('Credential reference') as HTMLInputElement).value).toBe('sec-1');
    fireEvent.click(screen.getByText('Save target'));
    expect(await p).toBe(true);
    expect(be.calls.some((c) => c.method === 'PUT' && c.path === '/storage/targets/nas')).toBe(true);
    const p2 = editTarget(targets[1]!, targets);
    await answer(null);
    expect(await p2).toBe(false);
    be.on('PUT', '/storage/targets/ssd', () => ({ status: 409, body: { error: { code: 'conflict', message: 'busy' } } }));
    const p3 = editTarget(targets[1]!, targets);
    await answer({ ...targets[1]! });
    expect(await p3).toBe(false);
  });

  it('removes a target with migrate or orphan', async () => {
    be.on('DELETE', '/storage/targets/ssd', () => ({ status: 204 }));
    render(<DialogHost />);
    const p = removeTarget(targets[1]!, targets);
    await screen.findByText(/Remove storage target ssd/);
    fireEvent.change(screen.getByLabelText('Migrate to'), { target: { value: 'nas' } });
    fireEvent.click(screen.getByText('Remove target'));
    expect(await p).toBe(true);
    expect(be.calls.at(-1)!.path).toBe('/storage/targets/ssd');
    const p2 = removeTarget(targets[1]!, targets);
    await screen.findByText(/Remove storage target ssd/);
    fireEvent.click(screen.getByText(/Leave data on the medium/));
    fireEvent.click(screen.getByText('Remove target'));
    expect(await p2).toBe(true);
    const p3 = removeTarget(targets[1]!, targets);
    await screen.findByText(/Remove storage target ssd/);
    fireEvent.click(screen.getByText('Cancel'));
    expect(await p3).toBe(false);
    be.on('DELETE', '/storage/targets/ssd', () => ({ status: 409, body: { error: { code: 'conflict', message: 'x' } } }));
    const p4 = removeTarget(targets[1]!, targets);
    await answer({ orphan: true });
    expect(await p4).toBe(false);
  });

  it('edits routing; pcap cannot go to network storage', async () => {
    be.on('PUT', '/storage/routes', (b) => b);
    render(<Host />);
    await screen.findByText('USB SSD');
    const pcap = screen.getByLabelText('Target for pcap') as HTMLSelectElement;
    const nasOpt = [...pcap.options].find((o) => o.value === 'nas')!;
    expect(nasOpt.disabled).toBe(true);
    fireEvent.change(pcap, { target: { value: 'ssd' } });
    fireEvent.input(screen.getByLabelText('Subdirectory for pcap'), { target: { value: 'captures' } });
    fireEvent.click(screen.getByText('Discard'));
    expect(screen.queryByText('Save routing')).toBeNull();
    fireEvent.change(screen.getByLabelText('Target for pcap'), { target: { value: 'ssd' } });
    fireEvent.click(screen.getByText('Save routing'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT' && c.path === '/storage/routes')).toBe(true));
    const body = be.calls.find((c) => c.path === '/storage/routes' && c.method === 'PUT')!.body as { items: unknown[] };
    expect(body.items).toEqual([
      { category: 'logs', target_id: 'ssd' },
      { category: 'pcap', target_id: 'ssd' },
    ]);
  });

  it('retention: protected locked, edit, save, dry-run, apply', async () => {
    be.on('PUT', '/storage/retention', (b) => b);
    const report = (dry: boolean) => ({
      generated_at: '2026-11-28T10:00:00Z',
      dry_run: dry,
      actions: [{ path: '/mnt/ssd/logs/a.csl', category: 'logs', target_id: 'ssd', size: 2048, mtime: '2026-10-01T00:00:00Z', reason: 'max_age', done: !dry }, { path: '/mnt/ssd/logs/b.csl', category: 'logs', target_id: 'ssd', size: 1, mtime: '2026-10-01T00:00:00Z', reason: 'quota', error: dry ? undefined : 'EBUSY' }],
      freed_bytes: 2048,
      skipped_protected: 2,
      skipped_protected_bytes: 10,
      skipped_in_use: 1,
      truncated: ['/mnt/ssd/logs'],
      errors: ['stat failed'],
    });
    be.on('POST', '/storage/retention/run', (_b, u) => report(u.searchParams.get('dry_run') === '1'));
    render(<Host />);
    await screen.findByText('Retention policies');
    await screen.findByLabelText('logs max age days');
    expect((screen.getByLabelText('firmware protected') as HTMLInputElement).disabled).toBe(true);
    expect((screen.getByLabelText('configs protected') as HTMLInputElement).disabled).toBe(false);
    expect((screen.getByLabelText('firmware max age days') as HTMLInputElement).disabled).toBe(true);
    expect(screen.getAllByText('locked')).toHaveLength(1);
    expect((screen.getByLabelText('logs max age days') as HTMLInputElement).value).toBe('30');
    fireEvent.input(screen.getByLabelText('logs max age days'), { target: { value: '7' } });
    fireEvent.input(screen.getByLabelText('logs quota MiB'), { target: { value: '100' } });
    fireEvent.input(screen.getByLabelText('logs rotate MiB'), { target: { value: '0' } });
    fireEvent.input(screen.getByLabelText('logs purge above percent'), { target: { value: '150' } });
    fireEvent.click(screen.getByLabelText('configs protected'));
    expect((screen.getByText(/Plan \(dry run\)/).closest('button') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByText('Save policies'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT' && c.path === '/storage/retention')).toBe(true));
    const sent = (be.calls.find((c) => c.method === 'PUT' && c.path === '/storage/retention')!.body as { items: Policy[] }).items;
    expect(sent[0]).toEqual({ category: 'logs', max_age: '168h', quota_bytes: 100 * 2 ** 20, rotate_size: undefined, purge_above_disk_percent: 100, protected: false });
    expect(sent[2]!.protected).toBe(false);
    await waitFor(() => expect(screen.queryByText('Save policies')).toBeNull());

    fireEvent.click(screen.getByText(/Plan \(dry run\)/));
    await screen.findByText('Dry-run plan');
    expect(screen.getByText('/mnt/ssd/logs/a.csl')).toBeTruthy();
    expect(screen.getByText('stat failed')).toBeTruthy();
    expect(screen.getByText(/Listing truncated/)).toBeTruthy();
    fireEvent.click(screen.getByText('Apply plan'));
    await screen.findByText('Delete 2 files?');
    fireEvent.click(screen.getByText('Cancel'));
    await tick();
    expect(be.calls.filter((c) => c.path === '/storage/retention/run')).toHaveLength(1);
    fireEvent.click(screen.getByText('Apply plan'));
    await screen.findByText('Delete 2 files?');
    fireEvent.click(screen.getByText('Apply retention'));
    await screen.findByText('Retention result');
    expect(screen.getByText('deleted')).toBeTruthy();
    expect(screen.getByText('EBUSY')).toBeTruthy();
  });

  it('empty plan and discard', async () => {
    be.on('POST', '/storage/retention/run', () => ({ generated_at: '2026-11-28T10:00:00Z', dry_run: true, actions: null, freed_bytes: 0, skipped_protected: 0, skipped_protected_bytes: 0, skipped_in_use: 0 }));
    render(<Host />);
    await screen.findByLabelText('logs max age days');
    fireEvent.input(screen.getByLabelText('logs max age days'), { target: { value: '3' } });
    fireEvent.click(screen.getAllByText('Discard').pop()!);
    fireEvent.click(screen.getByText(/Plan \(dry run\)/));
    await screen.findByText('Nothing to delete.');
    expect(screen.queryByText('Apply plan')).toBeNull();
  });

  it('shows load errors', async () => {
    be.on('GET', '/storage/targets', () => ({ status: 500, body: { error: { code: 'internal', message: 'boom' } } }));
    be.on('GET', '/storage/routes', () => ({ status: 500, body: { error: { code: 'internal', message: 'boom' } } }));
    render(<Host />);
    await screen.findByText(/Could not load storage targets/);
    await screen.findByText(/Could not load routing/);
    fireEvent.click(screen.getByLabelText('Refresh storage'));
  });
});
