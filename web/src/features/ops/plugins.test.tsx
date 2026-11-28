import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { toasts } from '../../state/toasts';
import { answer, tick } from '../../test/fakes';
import { DialogHost } from '../../ui/dialogs';
import { setOpsFetch, type PluginInfo } from './api';
import { PermissionReview, PluginsTab, escalates, installFromGit, limitsText, removePlugin, reviewAndApprove, signatureText, sortPermissions, updatePlugin } from './PluginsTab';
import { file, opsBackend, plugin, summary, type OpsBackend } from './testkit';

let be: OpsBackend;
beforeEach(() => {
  be = opsBackend();
});
afterEach(() => {
  cleanup();
  setOpsFetch(null);
});

const Host = () => (
  <>
    <PluginsTab />
    <DialogHost />
  </>
);
const dlg = () => within(screen.getByRole('dialog'));

const pending: PluginInfo = plugin({
  id: 'p2',
  name: 'Archiver',
  version: '0.3.0',
  status: 'update_pending_approval',
  previous_version: '0.2.0',
  signature: { signed: false, digest: 'cd', warning: 'unsigned' },
  pending_update: {
    version: '0.4.0',
    escalations: ['http.outbound:archive.example', 'secrets:tok'],
    permissions: summary({ permissions: [{ capability: 'filesystem', risk: 'medium', text: 'Read files/configs' }, { capability: 'http.outbound', risk: 'high', text: 'HTTP to archive.example' }, { capability: 'secrets', risk: 'high', text: 'Use secret tok' }] }),
    signature: { signed: false, digest: 'ef', warning: 'unsigned' },
  },
});

describe('plugin helpers', () => {
  it('escalation matching, sorting, text', () => {
    expect(escalates('secrets', ['secrets:tok'])).toBe(true);
    expect(escalates('secrets', ['secrets.read'])).toBe(true);
    expect(escalates('serial.read', ['serial.write'])).toBe(false);
    expect(escalates('shell', ['shell'])).toBe(true);
    expect(sortPermissions(summary().permissions!).map((p) => p.risk)).toEqual(['high', 'low']);
    expect(signatureText({ signed: true, digest: '', key_id: 'k' })).toBe('signed · key k');
    expect(signatureText({ signed: true, digest: '' })).toBe('signed');
    expect(signatureText({ signed: false, digest: '' })).toBe('unsigned');
    expect(signatureText({ signed: false, digest: '', warning: 'signed by untrusted key' })).toBe('signed by untrusted key');
    expect(limitsText(undefined)).toEqual([]);
    expect(limitsText({ memory_pages: 512, call_timeout: 2e9, max_instances: 1, host_call_budget: 1, kv_quota_bytes: 1024 })).toContain('call timeout 2000ms');
  });
});

describe('PermissionReview', () => {
  it('shows caps, paths, secrets, hosts, limits and requires ack for high risk', () => {
    let v: boolean | null = null;
    render(
      <PermissionReview
        r={{
          title: 'Install X?',
          name: 'X',
          version: '1.0.0',
          summary: summary({ warnings: ['w1'] }),
          signature: { signed: false, digest: 'aa', warning: 'signed by untrusted key' },
          capabilities: { filesystem: [{ path: 'exports', mode: 'rw' }], secrets: { names: ['tacacs'], read: true }, 'http.outbound': { hosts: ['hooks.example'] } },
          limits: { memory_pages: 512, call_timeout: '2s', max_instances: 1, host_call_budget: 256, kv_quota_bytes: 65536 },
          approveLabel: 'Install and approve',
        }}
        close={(x) => (v = x)}
      />,
    );
    expect(screen.getByText('files/exports')).toBeTruthy();
    expect(screen.getByText('tacacs')).toBeTruthy();
    expect(screen.getByText('may read plaintext')).toBeTruthy();
    expect(screen.getByText('hooks.example')).toBeTruthy();
    expect(screen.getByText('memory 32.0 MiB')).toBeTruthy();
    expect(screen.getByText(/w1/)).toBeTruthy();
    expect(screen.getAllByText(/signed by untrusted key/).length).toBeGreaterThan(0);
    const rows = within(screen.getByLabelText('Requested capabilities')).getAllByRole('row');
    expect(rows[1]!.textContent).toMatch(/high/);
    const btn = screen.getByText('Install and approve') as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    fireEvent.click(btn);
    expect(v).toBeNull();
    fireEvent.click(screen.getByLabelText('I have reviewed these permissions'));
    fireEvent.click(btn);
    expect(v).toBe(true);
    fireEvent.click(screen.getByText('Cancel'));
    expect(v).toBe(false);
  });

  it('low risk signed needs no ack; empty caps', () => {
    let v: boolean | null = null;
    render(
      <PermissionReview
        r={{ title: 't', name: 'n', version: '1', summary: summary({ permissions: [], max_risk: 'low', limits: ['l1'] }), signature: { signed: true, digest: '' }, capabilities: {}, approveLabel: 'Approve' }}
        close={(x) => (v = x)}
      />,
    );
    expect(screen.getByText(/No capabilities requested/)).toBeTruthy();
    expect(screen.getAllByText('none')).toHaveLength(3);
    expect(screen.getByText('l1')).toBeTruthy();
    fireEvent.click(screen.getByText('Approve'));
    expect(v).toBe(true);
  });
});

describe('PluginsTab', () => {
  it('lists plugins, toggles enable, rollback', async () => {
    let list = [plugin(), pending, plugin({ id: 'p3', name: 'Fresh', status: 'pending_approval', approved: false, enabled: false, error: 'boom', description: 'desc' })];
    be.on('GET', '/plugins', () => ({ items: list }));
    be.on('POST', '/plugins/p1/disable', () => {
      list = [plugin({ enabled: false, status: 'disabled' }), ...list.slice(1)];
      return list[0];
    });
    be.on('POST', '/plugins/p2/rollback', () => pending);
    render(<Host />);
    await screen.findByText('Archiver');
    expect(screen.getByText(/0.4.0 awaiting approval/)).toBeTruthy();
    expect(screen.getByText('prev 0.2.0')).toBeTruthy();
    expect(screen.getByText('boom')).toBeTruthy();
    expect((screen.getByLabelText('Enable Fresh') as HTMLInputElement).disabled).toBe(true);
    expect(screen.getAllByText('Review permissions')).toHaveLength(2);
    fireEvent.click(screen.getByLabelText('Enable Plug One'));
    await waitFor(() => expect(be.calls.some((c) => c.path === '/plugins/p1/disable')).toBe(true));
    await waitFor(() => expect((screen.getByLabelText('Enable Plug One') as HTMLInputElement).checked).toBe(false));
    fireEvent.click(screen.getByText('Rollback'));
    await screen.findByText('Roll back Archiver to 0.2.0?');
    fireEvent.click(dlg().getByText('Roll back'));
    await waitFor(() => expect(be.calls.some((c) => c.path === '/plugins/p2/rollback')).toBe(true));
  });

  it('approves a pending update with escalations highlighted', async () => {
    be.on('GET', '/plugins', () => ({ items: [pending] }));
    be.on('GET', '/plugins/p2/permissions', () => ({ plugin_id: 'p2', version: '0.3.0', approved: true, permissions: pending.permissions, signature: pending.signature, pending_update: pending.pending_update, requested: { secrets: { names: ['tok'] }, 'http.outbound': { hosts: ['archive.example'] } } }));
    be.on('POST', '/plugins/p2/approve', (b) => ({ ...pending, version: (b as { version: string }).version, pending_update: null }));
    render(<Host />);
    await screen.findByText('Archiver');
    fireEvent.click(screen.getByText('Review permissions'));
    await screen.findByText('Approve update for Archiver');
    expect(screen.getByText('0.3.0 → 0.4.0')).toBeTruthy();
    expect(screen.getByText(/requests 2 new permissions/)).toBeTruthy();
    expect(screen.getAllByText('NEW')).toHaveLength(2);
    expect(document.querySelectorAll('li.ops-escalated')).toHaveLength(2);
    fireEvent.click(screen.getByLabelText('I have reviewed these permissions'));
    fireEvent.click(dlg().getByText('Approve 0.4.0'));
    await waitFor(() => expect(be.calls.find((c) => c.path === '/plugins/p2/approve')!.body).toEqual({ version: '0.4.0' }));
    await waitFor(() => expect(toasts.value.some((t) => /Approved Archiver/.test(t.text))).toBe(true));
  });

  it('install from upload: inspect → review → install → approve', async () => {
    be.on('GET', '/plugins', () => ({ items: [] }));
    be.on('POST', '/plugins/inspect', () => ({
      manifest: { id: 'n1', name: 'New One', version: '0.1.0', capabilities: { 'serial.read': true }, limits: plugin().limits },
      permissions: summary({ max_risk: 'low', permissions: [{ capability: 'serial.read', risk: 'low', text: 'Read' }] }),
      signature: { signed: true, digest: 'x', key_id: 'k' },
    }));
    be.on('POST', '/plugins', () => ({ status: 201, body: plugin({ id: 'n1', name: 'New One', version: '0.1.0', approved: false, status: 'pending_approval', signature: { signed: true, digest: 'x', key_id: 'k' } }) }));
    be.on('POST', '/plugins/n1/approve', (b) => plugin({ id: 'n1', approved: true, version: (b as { version: string }).version }));
    render(<Host />);
    await screen.findByText('No plugins installed.');
    fireEvent.change(screen.getByLabelText('Plugin package'), { target: { files: [file('p.cspkg')] } });
    fireEvent.click(screen.getByText('Review and install'));
    await screen.findByText('Install New One?');
    expect(be.raw.map((r) => r.path)).toEqual(['/plugins/inspect']);
    fireEvent.click(dlg().getByText('Install and approve'));
    await waitFor(() => expect(be.calls.find((c) => c.path === '/plugins/n1/approve')!.body).toEqual({ version: '0.1.0' }));
    expect(be.raw.map((r) => r.path)).toEqual(['/plugins/inspect', '/plugins']);
  });

  it('install from upload re-reviews when the installed package differs', async () => {
    be.on('GET', '/plugins', () => ({ items: [] }));
    be.on('POST', '/plugins/inspect', () => ({ manifest: { id: 'n1', name: 'N', version: '1.0.0', capabilities: {}, limits: plugin().limits }, permissions: summary({ max_risk: 'low' }), signature: { signed: true, digest: 'aaa' } }));
    const other = plugin({ id: 'n1', name: 'N', version: '2.0.0', approved: false, status: 'pending_approval', signature: { signed: true, digest: 'bbb' } });
    be.on('POST', '/plugins', () => ({ status: 201, body: other }));
    be.on('GET', '/plugins/n1/permissions', () => ({ plugin_id: 'n1', version: '2.0.0', approved: false, permissions: summary({ max_risk: 'low', version: '2.0.0' }), signature: other.signature }));
    be.on('POST', '/plugins/n1/approve', (b) => ({ ...other, approved: true, b }));
    render(<Host />);
    fireEvent.change(screen.getByLabelText('Plugin package'), { target: { files: [file('p.cspkg')] } });
    fireEvent.click(screen.getByText('Review and install'));
    await screen.findByText('Install N?');
    fireEvent.click(dlg().getByText('Install and approve'));
    await screen.findByText('Approve N');
    expect(be.calls.some((c) => c.path === '/plugins/n1/approve')).toBe(false);
    expect(toasts.value.some((t) => /differs from the inspected/.test(t.text))).toBe(true);
    fireEvent.click(dlg().getByText('Approve permissions'));
    await waitFor(() => expect(be.calls.find((c) => c.path === '/plugins/n1/approve')!.body).toEqual({ version: '2.0.0' }));
  });

  it('install from upload cancelled installs nothing', async () => {
    be.on('GET', '/plugins', () => ({ items: [] }));
    be.on('POST', '/plugins/inspect', () => ({ manifest: { id: 'n1', name: 'N', version: '1', capabilities: {}, limits: plugin().limits }, permissions: summary(), signature: { signed: true, digest: '' } }));
    render(<Host />);
    fireEvent.change(screen.getByLabelText('Plugin package'), { target: { files: [file('p.cspkg')] } });
    fireEvent.click(screen.getByText('Review and install'));
    await screen.findByText('Install N?');
    fireEvent.click(dlg().getByText('Cancel'));
    await tick(10);
    expect(be.raw.map((r) => r.path)).toEqual(['/plugins/inspect']);
  });

  it('install from git then review', async () => {
    be.on('GET', '/plugins', () => ({ items: [] }));
    const fresh = plugin({ id: 'g1', name: 'Git One', approved: false, status: 'pending_approval' });
    be.on('POST', '/plugins/install-from-git', () => fresh);
    be.on('GET', '/plugins/g1/permissions', () => ({ plugin_id: 'g1', version: '1.0.0', approved: false, permissions: summary({ max_risk: 'low' }), signature: fresh.signature, granted: { 'serial.read': true } }));
    be.on('POST', '/plugins/g1/approve', () => ({ ...fresh, approved: true }));
    render(<Host />);
    const btn = screen.getByText('Install from Git') as HTMLButtonElement;
    fireEvent.input(screen.getByLabelText('Git URL'), { target: { value: 'http://insecure' } });
    expect(btn.disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('Git URL'), { target: { value: 'https://git.example/p.git' } });
    fireEvent.input(screen.getByLabelText('Git ref'), { target: { value: 'v1' } });
    fireEvent.click(btn);
    await screen.findByText('Approve Git One');
    expect(be.calls.find((c) => c.path === '/plugins/install-from-git')!.body).toEqual({ url: 'https://git.example/p.git', ref: 'v1' });
    fireEvent.click(dlg().getByText('Approve permissions'));
    await waitFor(() => expect(be.calls.some((c) => c.path === '/plugins/g1/approve')).toBe(true));
  });

  it('git install of already-approved plugin and failure', async () => {
    be.on('POST', '/plugins/install-from-git', () => plugin());
    expect((await installFromGit('https://x', ''))!.id).toBe('p1');
    be.on('POST', '/plugins/install-from-git', () => ({ status: 400, body: { error: { code: 'invalid_argument', message: 'bad' } } }));
    expect(await installFromGit('https://x', '')).toBeUndefined();
    be.on('GET', '/plugins/p1/permissions', () => ({ status: 500, body: { error: { code: 'internal', message: 'x' } } }));
    expect(await reviewAndApprove(plugin())).toBeUndefined();
  });

  it('update via file leads to review when escalating', async () => {
    be.on('POST', '/plugins/p1/update', () => ({ ...pending, id: 'p1' }));
    be.on('GET', '/plugins/p1/permissions', () => ({ plugin_id: 'p1', version: '0.3.0', approved: true, permissions: pending.permissions, signature: pending.signature, pending_update: pending.pending_update }));
    render(<DialogHost />);
    const p = updatePlugin(plugin());
    await screen.findByText('Update Plug One');
    const upd = dlg().getByText('Update') as HTMLButtonElement;
    expect(upd.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText('New package'), { target: { files: [file('n.cspkg')] } });
    fireEvent.click(upd);
    await screen.findByText(/Approve update for/);
    fireEvent.click(dlg().getByText('Cancel'));
    expect((await p)!.status).toBe('update_pending_approval');
    expect(be.raw.at(-1)!.path).toBe('/plugins/p1/update');
  });

  it('update via git without escalation; cancel', async () => {
    be.on('POST', '/plugins/p1/update', (b) => plugin({ version: '1.1.0', b } as Partial<PluginInfo>));
    render(<DialogHost />);
    const p = updatePlugin(plugin({ source: 'git+https://git.example/p.git@v1' }));
    await screen.findByText('Update Plug One');
    expect((screen.getByLabelText('Update repository URL') as HTMLInputElement).value).toBe('https://git.example/p.git');
    fireEvent.input(screen.getByLabelText('Update ref'), { target: { value: 'v1.1' } });
    fireEvent.click(dlg().getByText('Update'));
    expect((await p)!.version).toBe('1.1.0');
    expect(be.calls.find((c) => c.path === '/plugins/p1/update')!.body).toEqual({ url: 'https://git.example/p.git', ref: 'v1.1' });
    await waitFor(() => expect(toasts.value.some((t) => /Updated Plug One to 1.1.0/.test(t.text))).toBe(true));
    const p2 = updatePlugin(plugin());
    await answer(null);
    expect(await p2).toBeUndefined();
  });

  it('remove requires typing the id', async () => {
    be.on('DELETE', '/plugins/p1', () => ({ status: 204 }));
    render(<DialogHost />);
    const p = removePlugin(plugin());
    await screen.findByText('Remove Plug One?');
    fireEvent.input(screen.getByLabelText('confirmation text'), { target: { value: 'p1' } });
    fireEvent.click(dlg().getByText('Remove'));
    expect(await p).toBe(true);
    const p2 = removePlugin(plugin());
    await answer(false);
    expect(await p2).toBe(false);
  });

  it('list error', async () => {
    be.on('GET', '/plugins', () => ({ status: 503, body: { error: { code: 'unavailable', message: 'plugins off' } } }));
    render(<Host />);
    await screen.findByText(/plugins off/);
    fireEvent.click(screen.getByLabelText('Refresh plugins'));
  });
});
