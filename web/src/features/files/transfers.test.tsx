import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { answer } from '../../test/fakes';
import { DialogHost } from '../../ui/dialogs';
import { setupKit, type Kit } from './testkit';
import {
  credentialRef,
  defaultPort,
  emptyJobForm,
  emptyServiceForm,
  expiresIn,
  JobsPanel,
  percent,
  ServicesPanel,
  stateBadge,
  toRequest,
  toServerConfig,
  validateJob,
  validateService,
} from './Transfers';

let kit: Kit;
beforeEach(async () => {
  kit = await setupKit();
});
afterEach(cleanup);

const withDialogs = (n: preact.ComponentChildren) => (
  <>
    {n}
    <DialogHost />
  </>
);

describe('job form logic', () => {
  it('validates', () => {
    const f = { ...emptyJobForm(), host: '192.0.2.10', remote_path: '/a', local_path: 'firmware/a' };
    expect(validateJob(emptyJobForm())).toMatch(/Host/);
    expect(validateJob({ ...f, host: 'bad host!' })).toMatch(/Invalid host/);
    expect(validateJob({ ...f, port: '70000' })).toMatch(/Port/);
    expect(validateJob({ ...f, remote_path: '' })).toMatch(/Remote/);
    expect(validateJob({ ...f, local_path: '' })).toMatch(/Local path is/);
    expect(validateJob({ ...f, local_path: '/etc/x' })).toMatch(/relative/);
    expect(validateJob({ ...f, local_path: 'a.bin' })).toMatch(/category/);
    expect(validateJob({ ...f, bindKind: 'address', bind: 'eth0' })).toMatch(/local IP/);
    expect(validateJob({ ...f, bindKind: 'interface', bind: '' })).toMatch(/interface/);
    expect(validateJob({ ...f, protocol: 'sftp' })).toMatch(/fingerprint/);
    expect(validateJob({ ...f, timeout: 'soon' })).toMatch(/duration/);
    expect(validateJob(f)).toBeNull();
  });

  it('builds requests without secrets', () => {
    const f = { ...emptyJobForm(), protocol: 'sftp' as const, host: ' 192.0.2.10 ', port: '2222', remote_path: '/a', local_path: 'firmware/a', credential_ref: 'vault:x', username: ' admin ', bindKind: 'interface' as const, bind: 'lab0', timeout: '5m', overwrite: true, insecure_ignore_host_key: true };
    expect(toRequest(f)).toEqual({
      protocol: 'sftp',
      direction: 'get',
      host: '192.0.2.10',
      port: 2222,
      remote_path: '/a',
      local_path: 'firmware/a',
      overwrite: true,
      credential_ref: 'vault:x',
      username: 'admin',
      interface: 'lab0',
      insecure_ignore_host_key: true,
      timeout: '5m',
    });
    expect(toRequest({ ...f, insecure_ignore_host_key: false, host_key_fingerprint: 'SHA256:abc', bindKind: 'address', bind: '198.51.100.2' })).toMatchObject({ host_key_fingerprint: 'SHA256:abc', source_address: '198.51.100.2' });
    expect(percent({ bytes: 5, total: 10 })).toBe(50);
    expect(percent({ bytes: 5 })).toBeNull();
    expect(defaultPort('tftp')).toBe(69);
    expect(defaultPort('x')).toBe(0);
    expect(credentialRef({ id: '1', name: 'fgt-admin' })).toBe('vault:fgt-admin');
    render(<>{['succeeded', 'failed', 'canceled', 'queued'].map(stateBadge)}</>);
    expect(document.querySelectorAll('.st-ok,.st-err,.st-off,.st-warn').length).toBe(4);
  });
});

describe('service form logic', () => {
  it('validates', () => {
    const f = { ...emptyServiceForm(), name: 'fw', interfaces: ['lab0'] };
    expect(validateService({ ...f, name: 'bad name' })).toMatch(/Name/);
    expect(validateService(f, ['fw'])).toMatch(/exists/);
    expect(validateService({ ...f, root: '../x' })).toMatch(/Root/);
    expect(validateService({ ...f, interfaces: [] })).toMatch(/interface/);
    expect(validateService({ ...f, bindKind: 'addresses', addresses: '' })).toMatch(/at least one/);
    expect(validateService({ ...f, bindKind: 'addresses', addresses: 'host.example:69' })).toMatch(/must be an IP/);
    expect(validateService({ ...f, bindKind: 'addresses', addresses: '0.0.0.0:69' })).toMatch(/all interfaces/);
    expect(validateService({ ...f, bindKind: 'addresses', addresses: '192.0.2.1:69, [2001:db8::1]:69' })).toBeNull();
    expect(validateService({ ...f, port: '0' })).toMatch(/Port/);
    expect(validateService({ ...f, duration: 'x' })).toMatch(/auto-stop/);
    expect(validateService({ ...f, allow_upload: true, upload_quota_mib: '-1' })).toMatch(/Quota/);
    expect(validateService(f)).toBeNull();
    const u = { username: 'alice', password_ref: '', key: '', read_only: false };
    expect(validateService({ ...f, protocol: 'sftp' })).toMatch(/at least one user/);
    expect(validateService({ ...f, protocol: 'ftp' })).toMatch(/anonymous/);
    expect(validateService({ ...f, protocol: 'ftp', anonymous: true })).toBeNull();
    expect(validateService({ ...f, protocol: 'sftp', users: [{ ...u, username: 'a b' }] })).toMatch(/User names/);
    expect(validateService({ ...f, protocol: 'sftp', users: [u] })).toMatch(/password or an authorized key/);
    expect(validateService({ ...f, protocol: 'http', users: [u] })).toMatch(/needs a password$/);
    expect(validateService({ ...f, protocol: 'sftp', users: [{ ...u, key: 'ssh-ed25519 AAAA' }] })).toBeNull();
  });

  it('builds configs', () => {
    expect(toServerConfig({ ...emptyServiceForm(), name: 'w', protocol: 'http', bindKind: 'addresses', addresses: '192.0.2.1 198.51.100.1', port: '8080', allow_upload: true, upload_quota_mib: '2', anonymous: true, listing: true })).toEqual({
      name: 'w',
      protocol: 'http',
      root: 'firmware',
      persistent: false,
      bind: ['192.0.2.1', '198.51.100.1'],
      port: 8080,
      duration: '1h',
      allow_upload: true,
      upload_quota: 2 * 1024 * 1024,
      anonymous: true,
      listing: true,
    });
    expect(
      toServerConfig({
        ...emptyServiceForm(),
        name: 's',
        protocol: 'sftp',
        interfaces: ['lab0'],
        users: [
          { username: 'alice', password_ref: 'vault:a', key: ' ssh-ed25519 AAAA ', read_only: true },
          { username: 'bob', password_ref: '', key: 'k', read_only: false },
        ],
      }).users,
    ).toEqual([
      { username: 'alice', password_ref: 'vault:a', authorized_keys: ['ssh-ed25519 AAAA'], read_only: true },
      { username: 'bob', authorized_keys: ['k'] },
    ]);
    expect(toServerConfig({ ...emptyServiceForm(), name: 'a', bindKind: 'all', persistent: true })).toEqual({ name: 'a', protocol: 'tftp', root: 'firmware', persistent: true, allow_all_interfaces: true });
    const now = Date.parse('2026-01-01T00:00:00Z');
    expect(expiresIn({ name: 'x', protocol: 'tftp', state: 'running', expires_at: '2026-01-01T00:10:00Z' }, now)).toBe('10m 0s');
    expect(expiresIn({ name: 'x', protocol: 'tftp', state: 'running', expires_at: '2025-01-01T00:00:00Z' }, now)).toBe('expiring');
    expect(expiresIn({ name: 'x', protocol: 'tftp', state: 'stopped' }, now)).toBeNull();
  });
});

describe('jobs panel', () => {
  it('submits a job through the form, shows progress and finishes', async () => {
    render(withDialogs(<JobsPanel pollMs={5} />));
    await screen.findByText('No transfers yet.');
    fireEvent.click(screen.getByText('New transfer'));
    await screen.findByText('Start transfer');
    expect((screen.getByText('Start transfer') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText('Protocol'), { target: { value: 'sftp' } });
    fireEvent.change(screen.getByLabelText('Direction'), { target: { value: 'put' } });
    fireEvent.input(screen.getByLabelText('Host'), { target: { value: '192.0.2.10' } });
    fireEvent.input(screen.getByLabelText('Port'), { target: { value: '22' } });
    fireEvent.input(screen.getByLabelText('Remote path'), { target: { value: '/fw/image.out' } });
    fireEvent.input(screen.getByLabelText('Local path'), { target: { value: 'firmware/FGT60F-v7.4.3-build2573.out' } });
    await waitFor(() => expect(screen.getAllByRole('option', { name: /fgt-admin/ }).length).toBe(1));
    fireEvent.change(screen.getByLabelText('Credential'), { target: { value: 'vault:fgt-admin' } });
    fireEvent.input(screen.getByLabelText('Username'), { target: { value: 'admin' } });
    fireEvent.input(screen.getByLabelText('Host key fingerprint'), { target: { value: 'SHA256:abc' } });
    fireEvent.click(screen.getByLabelText('Ignore host key'));
    fireEvent.input(screen.getByLabelText('Timeout'), { target: { value: '10m' } });
    fireEvent.change(screen.getByLabelText('Source binding'), { target: { value: 'interface' } });
    fireEvent.change(screen.getByLabelText('Bind interface'), { target: { value: 'lab0' } });
    fireEvent.change(screen.getByLabelText('Source binding'), { target: { value: 'address' } });
    fireEvent.input(screen.getByLabelText('Source address'), { target: { value: '192.0.2.1' } });
    fireEvent.click(screen.getByLabelText('Overwrite local file'));
    fireEvent.click(screen.getByText('Start transfer'));
    await screen.findByText('/fw/image.out', { exact: false });
    const post = kit.calls.find((c) => c.method === 'POST' && c.path === '/transfers')!;
    expect(post.body).toMatchObject({ protocol: 'sftp', direction: 'put', credential_ref: 'vault:fgt-admin', source_address: '192.0.2.1', insecure_ignore_host_key: true });
    expect(JSON.stringify(post.body)).not.toMatch(/password/);
    await screen.findByText('succeeded', {}, { timeout: 2000 });
    expect(screen.getByText(/100%/)).toBeTruthy();
  });

  it('cancels a running job and handles cancel of the dialog', async () => {
    kit.mock.jobs.push({ id: 'x1', state: 'running', request: { protocol: 'tftp', direction: 'get', host: '192.0.2.10', remote_path: '/a', local_path: 'firmware/a' }, source: 'WEB', bytes: 1, total: 100, created_at: '2026-01-01T00:00:00Z', started_at: '2026-01-01T00:00:00Z' });
    render(withDialogs(<JobsPanel pollMs={100000} />));
    fireEvent.click(await screen.findByText('Cancel'));
    await screen.findByText('canceled');
    fireEvent.click(screen.getByText('New transfer'));
    await screen.findByText('Start transfer');
    await answer(null);
  });

  it('shows failures', async () => {
    kit.mock.jobs.push({ id: 'x2', state: 'failed', error: { code: 'unavailable', message: 'timeout waiting for data' }, request: { protocol: 'tftp', direction: 'get', host: '192.0.2.99', remote_path: '/a', local_path: 'firmware/a', interface: 'lab0' }, source: 'WEB', bytes: 0, total: 0, created_at: '2026-01-01T00:00:00Z' });
    render(<JobsPanel />);
    await screen.findByText('timeout waiting for data');
    expect(screen.getByText('via lab0')).toBeTruthy();
  });
});

describe('services panel', () => {
  it('creates a service via the form, then stops, starts and removes it', async () => {
    render(withDialogs(<ServicesPanel cats={[{ name: 'firmware', protected: true }]} pollMs={100000} />));
    await screen.findByText('fw-tftp');
    expect(screen.getByText(/stops in/)).toBeTruthy();
    fireEvent.click(screen.getByText('New service'));
    await screen.findByText('Create and start');
    fireEvent.input(screen.getByLabelText('Service name'), { target: { value: 'fw-http' } });
    fireEvent.change(screen.getByLabelText('Service protocol'), { target: { value: 'http' } });
    fireEvent.input(screen.getByLabelText('Root directory'), { target: { value: 'firmware' } });
    fireEvent.input(screen.getByLabelText('Service port'), { target: { value: '8080' } });
    await screen.findByText(/lab0/);
    fireEvent.click(screen.getByRole('button', { name: /lab0/ }));
    fireEvent.click(screen.getByRole('button', { name: /lab0/ }));
    fireEvent.click(screen.getByText('Addresses'));
    fireEvent.input(screen.getByLabelText('Bind addresses'), { target: { value: '192.0.2.1:8080' } });
    fireEvent.click(screen.getByText('All interfaces'));
    expect(screen.getByText(/Listens on every interface/)).toBeTruthy();
    fireEvent.click(screen.getByText('Interfaces'));
    fireEvent.click(screen.getByRole('button', { name: /lab0/ }));
    fireEvent.click(screen.getByLabelText('Persistent'));
    fireEvent.click(screen.getByLabelText('Temporary'));
    fireEvent.input(screen.getByLabelText('Auto-stop after'), { target: { value: '30m' } });
    fireEvent.click(screen.getByLabelText('Allow uploads'));
    fireEvent.input(screen.getByLabelText('Upload quota MiB'), { target: { value: '10' } });
    fireEvent.click(screen.getByLabelText('Anonymous read-only'));
    fireEvent.click(screen.getByLabelText('Directory listing'));
    fireEvent.click(screen.getByText('Create and start'));
    await screen.findByText('fw-http');
    const post = kit.calls.find((c) => c.method === 'POST' && c.path === '/transfer/services')!;
    expect(post.body).toMatchObject({ name: 'fw-http', protocol: 'http', interfaces: ['lab0'], port: 8080, duration: '30m', allow_upload: true, upload_quota: 10485760, anonymous: true, listing: true });
    expect(screen.getByText('192.0.2.1:8080')).toBeTruthy();
    fireEvent.click(screen.getAllByText('Stop')[1]!);
    await waitFor(() => expect(screen.getAllByText('Start').length).toBe(1));
    fireEvent.click(screen.getByText('Start'));
    await waitFor(() => expect(screen.getAllByText('Stop').length).toBe(2));
    fireEvent.click(screen.getByLabelText('Remove fw-http'));
    await answer(true);
    await waitFor(() => expect(screen.queryByText('fw-http')).toBeNull());
    fireEvent.click(screen.getByLabelText('Remove fw-tftp'));
    await answer(false);
    expect(screen.getByText('fw-tftp')).toBeTruthy();
  });

  it('adds SFTP users with vault password refs and keys', async () => {
    render(withDialogs(<ServicesPanel cats={[]} pollMs={100000} />));
    await screen.findByText('fw-tftp');
    fireEvent.click(screen.getByText('New service'));
    await screen.findByText('Create and start');
    fireEvent.input(screen.getByLabelText('Service name'), { target: { value: 'lab-sftp' } });
    fireEvent.change(screen.getByLabelText('Service protocol'), { target: { value: 'sftp' } });
    fireEvent.click(screen.getByText('Addresses'));
    fireEvent.input(screen.getByLabelText('Bind addresses'), { target: { value: '192.0.2.1:2222' } });
    expect(screen.getByText('SFTP needs at least one user')).toBeTruthy();
    fireEvent.click(screen.getByText('Add user'));
    fireEvent.click(screen.getByText('Add user'));
    fireEvent.click(screen.getByLabelText('Remove user 2'));
    fireEvent.input(screen.getByLabelText('User 1 name'), { target: { value: 'alice' } });
    await waitFor(() => expect(screen.getAllByRole('option', { name: 'fgt-admin' }).length).toBe(1));
    fireEvent.change(screen.getByLabelText('User 1 password'), { target: { value: 'vault:fgt-admin' } });
    fireEvent.input(screen.getByLabelText('User 1 authorized key'), { target: { value: 'ssh-ed25519 AAAAC3' } });
    fireEvent.click(screen.getByLabelText('User 1 read-only'));
    fireEvent.click(screen.getByText('Create and start'));
    await screen.findByText('lab-sftp');
    const post = kit.calls.find((c) => c.method === 'POST' && c.path === '/transfer/services')!;
    expect(post.body).toMatchObject({ users: [{ username: 'alice', password_ref: 'vault:fgt-admin', authorized_keys: ['ssh-ed25519 AAAAC3'], read_only: true }] });
  });

  it('cancels the form and shows empty state', async () => {
    kit.mock.services.clear();
    render(withDialogs(<ServicesPanel cats={[]} pollMs={100000} />));
    await screen.findByText(/No services/);
    fireEvent.click(screen.getByText('New service'));
    await screen.findByText('Create and start');
    fireEvent.change(screen.getByLabelText('Service protocol'), { target: { value: 'tftp' } });
    expect(screen.getByText(/TFTP has no authentication/)).toBeTruthy();
    await answer(null);
  });
});
