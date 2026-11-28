import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { toasts } from '../../state/toasts';
import { DialogHost } from '../../ui/dialogs';
import { normalizeUpdateStatus, setOpsFetch, type UpdateJob } from './api';
import { InspectView, JobView, UpdatesTab, applyBlockers, bundleVersion, compareVersions, isActive } from './UpdatesTab';
import { file, inspectResult, opsBackend, type OpsBackend } from './testkit';

let be: OpsBackend;
beforeEach(() => {
  be = opsBackend();
  be.on('GET', '/system/updates/status', () => ({ current_version: '1.4.2', previous_version: '1.4.1', rollback_available: true, job: null }));
  be.on('GET', '/system/updates/history', () => ({ items: [{ id: 'h1', at: '2026-11-01T10:00:00Z', from_version: '1.4.1', to_version: '1.4.2', result: 'committed', by: 'admin', message: 'ok' }] }));
  be.on('GET', '/system/updates/os-packages', () => ({
    items: [
      { name: 'openssl', installed: '3.0.15', candidate: '3.0.17', upgradable: true, security: true },
      { name: 'kernel', installed: '6.6.51', candidate: '6.6.62', upgradable: true, reboot_required: true },
      { name: 'tcpdump', installed: '4.99', upgradable: false },
    ],
  }));
});
afterEach(() => {
  cleanup();
  setOpsFetch(null);
  vi.useRealTimers();
});

const Host = () => (
  <>
    <UpdatesTab />
    <DialogHost />
  </>
);
const dlg = () => within(screen.getByRole('dialog'));

describe('update helpers', () => {
  it('compares versions', () => {
    expect(compareVersions('1.10.0', '1.9.2')).toBe(1);
    expect(compareVersions('v1.2', '1.2.0')).toBe(0);
    expect(compareVersions('1.2.0-rc1', '1.3')).toBe(-1);
  });
  it('fills current/previous from the install state or running version', () => {
    expect(normalizeUpdateStatus({ current_version: '', version: 'v1', install: { current: 'bbf06e3', previous: '3b07264' } } as never)).toMatchObject({ current_version: 'bbf06e3', previous_version: '3b07264', rollback_available: true });
    expect(normalizeUpdateStatus({ current_version: '', version: 'v1' } as never)).toMatchObject({ current_version: 'v1', previous_version: undefined, rollback_available: false });
    expect(normalizeUpdateStatus({ current_version: '1.0', rollback_available: false, previous_version: '0.9' })).toMatchObject({ current_version: '1.0', rollback_available: false });
  });
  it('derives blockers and version', () => {
    expect(applyBlockers(inspectResult())).toEqual([]);
    expect(applyBlockers(inspectResult({ signature: { status: 'untrusted', message: 'key X' } }))[0]).toMatch(/untrusted: key X/);
    expect(applyBlockers(inspectResult({ current_version: '1.2.0' }))[0]).toMatch(/Requires version 1.3.0/);
    expect(applyBlockers(inspectResult({ blockers: ['low space'] }))).toEqual(['low space']);
    const empty = inspectResult();
    empty.manifest.targets = [];
    expect(applyBlockers(empty)).toContain('Bundle has no targets');
    expect(bundleVersion(inspectResult())).toBe('1.5.0');
    expect(bundleVersion(empty)).toBe('—');
    const v = inspectResult();
    v.manifest.version = '2.0';
    expect(bundleVersion(v)).toBe('2.0');
    expect(isActive({ id: 'j', state: 'running' })).toBe(true);
    expect(isActive({ id: 'j', state: 'succeeded' })).toBe(false);
    expect(isActive(null)).toBe(false);
  });
});

describe('UpdatesTab', () => {
  it('upload → inspect → apply → progress → committed', async () => {
    be.on('POST', '/system/updates/upload', () => ({ status: 201, body: { bundle_id: 'b1' } }));
    be.on('POST', '/system/updates/b1/inspect', () => inspectResult({ current_version: undefined }));
    be.on('POST', '/system/updates/b1/apply', (b) => ({ status: 202, body: { id: 'j1', state: 'running', step: 'staged', progress: 0, confirmed: (b as { confirm: boolean }).confirm } }));
    let n = 0;
    const steps = ['backing_up', 'health_gate', 'committed'];
    be.on('GET', '/system/updates/jobs/j1', () => {
      const step = steps[Math.min(n++, 2)]!;
      if (n === 2) return { status: 503, body: { error: { code: 'unavailable', message: 'restarting' } } };
      return { id: 'j1', state: step === 'committed' ? 'succeeded' : 'running', step, progress: 0.5, backup_id: 'pre-1', health: [{ check: 'broker', status: 'ok' }] };
    });
    render(<Host />);
    await screen.findByText('Previous (rollback target)');
    expect(screen.getAllByText('1.4.2').length).toBeGreaterThan(0);
    expect(screen.getByText('openssl')).toBeTruthy();
    expect(screen.queryByText('tcpdump')).toBeNull();
    fireEvent.change(screen.getByLabelText('Update bundle'), { target: { files: [file('csd-bundle-1.tar')] } });
    fireEvent.click(screen.getByText('Upload and inspect'));
    await screen.findByLabelText('Bundle inspection');
    expect(screen.getByText(/running 1.4.2/)).toBeTruthy();
    expect(screen.getByText(/trusted · key KEY1/)).toBeTruthy();
    expect(screen.getByText('no (other arch)')).toBeTruthy();
    expect(screen.getByText('csd-app restarts')).toBeTruthy();
    vi.useFakeTimers({ shouldAdvanceTime: true });
    fireEvent.click(screen.getByText('Apply update…'));
    await screen.findByText('Install 1.5.0?');
    expect(screen.getByText(/pre-update backup/)).toBeTruthy();
    const ok = dlg().getByText('Back up and install').closest('button') as HTMLButtonElement;
    expect(ok.disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('confirmation text'), { target: { value: 'UPDATE' } });
    fireEvent.click(ok);
    await screen.findByLabelText('Update job');
    expect(be.calls.find((c) => c.path === '/system/updates/b1/apply')!.body).toEqual({ confirm: true });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2100);
    });
    await screen.findByText('pre-1', { exact: false });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2100);
    });
    await screen.findByText(/Connection lost/);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2100);
    });
    await screen.findByText('succeeded');
    expect(document.querySelector('[aria-current=step]')).toBeNull();
    fireEvent.click(screen.getByText('Close'));
    expect(screen.getByText('Upload and inspect')).toBeTruthy();
  });

  it('blocks untrusted bundles and discards', async () => {
    be.on('POST', '/system/updates/upload', () => ({ bundle_id: 'b2' }));
    be.on('POST', '/system/updates/b2/inspect', () => inspectResult({ bundle_id: 'b2', signature: { status: 'revoked' }, warnings: ['old'], manifest: { ...inspectResult().manifest, bundle_id: 'b2', breaking_schema: true } }));
    be.on('DELETE', '/system/updates/b2', () => ({ status: 204 }));
    render(<Host />);
    fireEvent.change(screen.getByLabelText('Update bundle'), { target: { files: [file('x.tar')] } });
    fireEvent.click(screen.getByText('Upload and inspect'));
    await screen.findByText(/Signature is revoked/);
    expect(screen.getByText('old')).toBeTruthy();
    expect((screen.getByText('Apply update…') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByText('Discard'));
    await screen.findByText('Upload and inspect');
    expect(be.calls.some((c) => c.method === 'DELETE')).toBe(true);
  });

  it('upload failure toasts', async () => {
    be.on('POST', '/system/updates/upload', () => ({ status: 413, body: { error: { code: 'resource_limit', message: 'bundle too large' } } }));
    render(<Host />);
    fireEvent.change(screen.getByLabelText('Update bundle'), { target: { files: [file('x.tar')] } });
    fireEvent.click(screen.getByText('Upload and inspect'));
    await waitFor(() => expect(toasts.value.some((t) => /bundle too large/.test(t.text))).toBe(true));
  });

  it('rolls back with reason and typed confirmation; resumes a running job', async () => {
    be.on('POST', '/system/updates/rollback', (b) => ({ id: 'r1', kind: 'rollback', state: 'running', step: 'activating', b }));
    be.on('GET', '/system/updates/jobs/r1', () => ({ id: 'r1', kind: 'rollback', state: 'rolled_back', step: 'rolled_back', health: [{ check: 'db', status: 'failing', message: 'locked' }] }));
    render(<Host />);
    await screen.findByText('Roll back to 1.4.1');
    fireEvent.click(screen.getByText('Roll back to 1.4.1'));
    await screen.findByText('Roll back to 1.4.1?');
    fireEvent.input(screen.getByRole('dialog').querySelector('input')!, { target: { value: 'broken' } });
    fireEvent.click(dlg().getByText('Continue'));
    await screen.findByText('Confirm rollback 1.4.2 → 1.4.1');
    fireEvent.input(screen.getByLabelText('confirmation text'), { target: { value: 'ROLLBACK' } });
    fireEvent.click(dlg().getByText('Roll back'));
    await screen.findByText('Rollback job');
    expect(be.calls.find((c) => c.path === '/system/updates/rollback')!.body).toEqual({ reason: 'broken', confirm: true });
    expect(document.querySelector('[aria-current=step]')!.textContent).toBe('Restarting services');
  });

  it('cancelling rollback does nothing', async () => {
    render(<Host />);
    await screen.findByText('Roll back to 1.4.1');
    fireEvent.click(screen.getByText('Roll back to 1.4.1'));
    await screen.findByText('Roll back to 1.4.1?');
    fireEvent.click(dlg().getByText('Cancel'));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(be.calls.some((c) => c.path === '/system/updates/rollback')).toBe(false);
  });

  it('resumes an active job from status', async () => {
    be.on('GET', '/system/updates/status', () => ({ current_version: '1.4.2', job: { id: 'j9', state: 'running', step: 'installing', progress: 40 } }));
    render(<Host />);
    await screen.findByLabelText('Update job');
    expect(screen.getByRole('meter').getAttribute('aria-valuenow')).toBe('40');
    expect((screen.getByText(/Roll back/).closest('button') as HTMLButtonElement).disabled).toBe(true);
  });

  it('upgrades OS packages with explicit confirm', async () => {
    be.on('POST', '/system/updates/os-packages/upgrade', (b) => ({ id: 'o1', state: 'succeeded', reboot_required: true, b, log: ['done'] }));
    render(<Host />);
    await screen.findByText('openssl');
    expect(screen.getByText('security')).toBeTruthy();
    const up = screen.getByText(/Upgrade selected/).closest('button') as HTMLButtonElement;
    expect(up.disabled).toBe(true);
    fireEvent.click(screen.getByLabelText('Upgrade openssl'));
    fireEvent.click(screen.getByLabelText('Upgrade openssl'));
    fireEvent.click(screen.getByText('Select all upgradable'));
    fireEvent.click(up);
    await screen.findByText('Upgrade 2 OS packages?');
    expect(screen.getByText(/no automatic rollback/)).toBeTruthy();
    expect(screen.getByText(/requires a reboot/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('confirmation text'), { target: { value: 'UPGRADE' } });
    fireEvent.click(dlg().getByText('Upgrade packages'));
    await screen.findByText('OS package upgrade job');
    expect(be.calls.find((c) => c.path === '/system/updates/os-packages/upgrade')!.body).toEqual({ packages: ['openssl', 'kernel'], confirm: true });
    expect(screen.getByText(/A reboot is required/)).toBeTruthy();
    expect(screen.getByText('done')).toBeTruthy();
    fireEvent.click(screen.getByText('only upgradable'));
    expect(screen.getByText('tcpdump')).toBeTruthy();
  });

  it('empty and error states', async () => {
    be.on('GET', '/system/updates/history', () => ({ items: [] }));
    be.on('GET', '/system/updates/os-packages', () => ({ items: [] }));
    be.on('GET', '/system/updates/status', () => ({ status: 500, body: { error: { code: 'internal', message: 'x' } } }));
    render(<Host />);
    await screen.findByText('No updates yet.');
    await screen.findByText(/All allowlisted packages/);
    await screen.findByText(/Could not load update status/);
    fireEvent.click(screen.getByLabelText('Refresh packages'));
  });

  it('job view states', () => {
    const j = (p: Partial<UpdateJob>): UpdateJob => ({ id: 'x', state: 'failed', ...p });
    render(<JobView job={j({ step: 'health_gate', message: 'gate failed' })} onUpdate={() => {}} onDone={() => {}} onClose={() => {}} />);
    expect(screen.getByText('gate failed')).toBeTruthy();
    cleanup();
    render(<JobView job={j({ state: 'rolled_back', step: 'rolling_back' })} onUpdate={() => {}} onDone={() => {}} onClose={() => {}} />);
    expect(screen.getByText(/previous release was restored/)).toBeTruthy();
    expect(document.querySelectorAll('.ops-step-fail').length).toBeGreaterThan(0);
    cleanup();
    render(<InspectView r={inspectResult({ manifest: { bundle_id: 'm', targets: [{ type: 'plugin', id: 'p', version: '1' }] } })} onApply={() => {}} onDiscard={() => {}} />);
    expect(screen.getByText('any')).toBeTruthy();
  });
});

describe('installed release card', () => {
  it('renders current and previous from the nested install state', async () => {
    be.on('GET', '/system/updates/status', () => ({ version: 'dev', install: { current: '3b07264', previous: 'bbf06e3' }, job: null }));
    render(<Host />);
    await screen.findByText('3b07264');
    expect(screen.getAllByText('bbf06e3').length).toBeGreaterThan(0);
  });
});
