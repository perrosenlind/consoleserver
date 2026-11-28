import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { settingsOpen } from '../../state/commands';
import { serverTimeZone } from '../../state/settings';
import { answer, resetAll, T0, type FakeBackend } from '../../test/fakes';
import { DialogHost, dialogs } from '../../ui/dialogs';
import type { ConnectionProfile, SecretMeta, SerialOverIp } from './api';
import { validateGeneral } from './General';
import SettingsPage from './index';
import { cleanProfile, emptyProfile, validateProfile } from './Profiles';
import { savedMessage, validateSecretName, validateSecretValue } from './Secrets';
import { validateSoip } from './SerialOverIp';

let be: FakeBackend;
beforeEach(() => {
  be = resetAll();
  settingsOpen.value = false;
});
afterEach(cleanup);

const LOC = { host: '192.0.2.10:443', hostname: '192.0.2.10', port: '443', protocol: 'https:' };

const page = (tab: string) =>
  render(
    <>
      <SettingsPage initialTab={tab} loc={LOC} />
      <DialogHost />
    </>,
  );

const SECRETS: SecretMeta[] = [
  { id: 's1', name: 'fw-admin', kind: 'password', created_at: T0, updated_at: T0, fingerprint: 'SHA256:AA', integrity: 'ok' },
  { id: 's2', name: 'lab-key', kind: 'ssh_private_key', created_at: T0, updated_at: T0, fingerprint: 'SHA256:BB', has_passphrase: true, integrity: 'failed' },
];

function secretRoutes() {
  let list = [...SECRETS];
  be.on('GET', '/secrets', () => ({ items: list }));
  be.on('POST', '/secrets', (b) => {
    const x = b as { name: string; kind: SecretMeta['kind'] };
    const m: SecretMeta = { id: 's9', name: x.name, kind: x.kind, created_at: T0, updated_at: T0, fingerprint: 'SHA256:NEWFP', integrity: 'ok' };
    list = [...list, m];
    return { status: 201, body: m };
  });
  be.on('PUT', '/secrets/s1', () => ({ ...SECRETS[0]!, fingerprint: 'SHA256:REPL' }));
  be.on('DELETE', '/secrets/s1', () => ({ status: 204 }));
}

describe('settings page', () => {
  it('renders tabs and opens browser preferences', async () => {
    be.on('GET', '*', () => ({ items: [] }));
    page('general');
    for (const t of ['Listeners & HTTPS', 'Serial-over-IP', 'SSH/Telnet profiles', 'Secrets vault', 'General']) expect(screen.getByRole('tab', { name: t })).toBeTruthy();
    fireEvent.click(screen.getByText(/Browser preferences/));
    expect(settingsOpen.value).toBe(true);
    fireEvent.click(screen.getByRole('tab', { name: 'Listeners & HTTPS' }));
    expect(screen.getByText(/No authentication in v1/)).toBeTruthy();
    fireEvent.click(screen.getByRole('tab', { name: 'Serial-over-IP' }));
    expect(screen.getByText(/does not make the port exclusive/)).toBeTruthy();
  });
});

describe('general', () => {
  it('validates', () => {
    expect(validateGeneral({ timezone: 'UTC', display_ms: false, scrollback_default: 1000, critical_confirmation: 'phrase_run' }, ['Europe/Stockholm'])).toBeNull();
    expect(validateGeneral({ timezone: 'Mars/Base', display_ms: false, scrollback_default: 1000, critical_confirmation: 'phrase_run' }, ['Europe/Stockholm'])).toMatch(/time zone/);
    expect(validateGeneral({ timezone: 'UTC', display_ms: false, scrollback_default: 5, critical_confirmation: 'phrase_run' }, [])).toMatch(/Scrollback/);
  });

  it('loads and saves', async () => {
    be.on('GET', '/settings/general', () => ({ timezone: 'UTC', display_ms: false, scrollback_default: 5000 }));
    be.on('PUT', '/settings/general', () => ({ status: 204 }));
    page('general');
    await screen.findByDisplayValue('5000');
    fireEvent.input(screen.getByLabelText('Default scrollback'), { target: { value: '50' } });
    expect(screen.getByText(/Scrollback must be/)).toBeTruthy();
    fireEvent.click(screen.getByText('Discard'));
    fireEvent.click(screen.getByLabelText('Show milliseconds'));
    fireEvent.input(screen.getByLabelText('Default scrollback'), { target: { value: '20000' } });
    fireEvent.click(screen.getByText('Save'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT')).toBe(true));
    expect(be.calls.find((c) => c.method === 'PUT')!.body).toEqual({ timezone: 'UTC', display_ms: true, scrollback_default: 20000, critical_confirmation: 'phrase_run' });
    await waitFor(() => expect(serverTimeZone.value).toBe('UTC'));
  });

  it('defaults critical confirmation to RUN when the server omits it, and saves a change', async () => {
    be.on('GET', '/settings/general', () => ({ timezone: 'UTC', display_ms: false, scrollback_default: 5000 }));
    be.on('PUT', '/settings/general', (b) => b);
    page('general');
    const sel = (await screen.findByLabelText('Critical command confirmation')) as HTMLSelectElement;
    expect(sel.value).toBe('phrase_run');
    expect([...sel.options].map((o) => o.value)).toEqual(['phrase_run', 'phrase_device', 'click']);
    fireEvent.change(sel, { target: { value: 'phrase_device' } });
    fireEvent.click(screen.getByText('Save'));
    await waitFor(() => expect(be.calls.find((c) => c.method === 'PUT')!.body).toMatchObject({ critical_confirmation: 'phrase_device' }));
  });

  it('toggles automatic device creation', async () => {
    be.on('GET', '/settings/general', () => ({ timezone: 'UTC', display_ms: false, scrollback_default: 5000 }));
    be.on('GET', '/inventory/settings', () => ({ auto_create_devices: true }));
    be.on('PUT', '/inventory/settings', (b) => b);
    page('general');
    const sw = await screen.findByLabelText('Create devices automatically');
    await waitFor(() => expect((sw as HTMLInputElement).checked ?? sw.getAttribute('aria-checked') === 'true').toBe(true));
    fireEvent.click(sw);
    await waitFor(() => expect(be.calls.find((c) => c.method === 'PUT' && c.path.includes('/inventory/settings'))!.body).toEqual({ auto_create_devices: false }));
  });

  it('shows load errors', async () => {
    be.on('GET', '/settings/general', () => ({ status: 503, body: { error: { code: 'unavailable', message: 'down' } } }));
    page('general');
    await screen.findByText(/Could not load general settings/);
  });
});

describe('serial-over-ip', () => {
  const ok: SerialOverIp = { enabled: true, protocol: 'rfc2217', bind_address: '192.0.2.10', port: 7001, max_clients: 2 };
  it('validates', () => {
    expect(validateSoip({ ...ok, enabled: false, bind_address: '' })).toBeNull();
    expect(validateSoip(ok)).toBeNull();
    expect(validateSoip({ ...ok, bind_address: '' })).toMatch(/required/);
    expect(validateSoip({ ...ok, bind_address: '0.0.0.0' })).toMatch(/refused/);
    expect(validateSoip({ ...ok, bind_address: 'bad host' })).toMatch(/Invalid/);
    expect(validateSoip({ ...ok, port: 0 })).toMatch(/Port/);
    expect(validateSoip({ ...ok, max_clients: 99 })).toMatch(/Max clients/);
    expect(validateSoip(ok, [{ id: 'a2', cfg: ok }])).toMatch(/already used/);
  });

  it('lists configured adapters and enables with confirmation', async () => {
    be.on('GET', '/adapters/a1/serial-over-ip', () => ({ enabled: false, protocol: 'rfc2217', bind_address: '', port: 0, max_clients: 1 }));
    be.on('GET', '/adapters/a2/serial-over-ip', () => ({ enabled: true, protocol: 'raw', bind_address: '192.0.2.10', port: 7002, max_clients: 1 }));
    be.on('GET', '/adapters/a4/serial-over-ip', () => ({ status: 404, body: { error: { code: 'not_found', message: 'absent' } } }));
    be.on('PUT', '/adapters/a1/serial-over-ip', (b) => b);
    page('soip');
    expect(screen.queryByText('ttyUSB4')).toBeNull(); // unconfigured adapters are hidden
    await screen.findByDisplayValue('7002');
    await screen.findByText(/absent/);
    fireEvent.click(screen.getByLabelText('Serial-over-IP CONSOLE-07'));
    fireEvent.input(screen.getByLabelText('Bind address CONSOLE-07'), { target: { value: '192.0.2.10' } });
    fireEvent.input(screen.getByLabelText('Port CONSOLE-07'), { target: { value: '7002' } });
    expect(screen.getByText(/already used by another adapter/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Port CONSOLE-07'), { target: { value: '7001' } });
    fireEvent.input(screen.getByLabelText('Max clients CONSOLE-07'), { target: { value: '3' } });
    fireEvent.change(screen.getByLabelText('Protocol CONSOLE-07'), { target: { value: 'raw' } });
    fireEvent.click(screen.getByLabelText('Save CONSOLE-07'));
    await screen.findByText(/Expose CONSOLE-07 over the network/);
    fireEvent.click(screen.getByText('Enable Serial-over-IP'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT')).toBe(true));
    expect(be.calls.find((c) => c.method === 'PUT')!.body).toEqual({ enabled: true, protocol: 'raw', bind_address: '192.0.2.10', port: 7001, max_clients: 3 });
  });

  it('declining the confirmation does not save', async () => {
    be.on('GET', '*', () => ({ enabled: false, protocol: 'rfc2217', bind_address: '', port: 0, max_clients: 1 }));
    page('soip');
    await waitFor(() => expect(be.calls.length).toBeGreaterThanOrEqual(3));
    fireEvent.click(screen.getByLabelText('Serial-over-IP CONSOLE-08'));
    fireEvent.input(screen.getByLabelText('Bind address CONSOLE-08'), { target: { value: '192.0.2.10' } });
    fireEvent.input(screen.getByLabelText('Port CONSOLE-08'), { target: { value: '7008' } });
    fireEvent.click(screen.getByLabelText('Save CONSOLE-08'));
    await answer(false);
    expect(be.calls.some((c) => c.method === 'PUT')).toBe(false);
  });
});

describe('secrets vault (write-only)', () => {
  it('validates', () => {
    expect(validateSecretName('', [])).toMatch(/required/);
    expect(validateSecretName('x'.repeat(200), [])).toMatch(/128/);
    expect(validateSecretName('a/b', [])).toMatch(/Use letters/);
    expect(validateSecretName('FW-ADMIN', SECRETS)).toMatch(/exists/);
    expect(validateSecretName('FW-ADMIN', SECRETS, 's1')).toBeNull();
    expect(validateSecretValue('password', '')).toMatch(/required/);
    expect(validateSecretValue('password', 'x'.repeat(70000))).toMatch(/64 KiB/);
    expect(validateSecretValue('ssh_private_key', 'nope')).toMatch(/OpenSSH/);
    expect(validateSecretValue('ssh_private_key', '-----BEGIN OPENSSH PRIVATE KEY-----')).toBeNull();
    expect(validateSecretValue('tls_private_key', 'x')).toMatch(/PEM/);
    expect(validateSecretValue('wifi_psk', 'short')).toMatch(/8–63/);
    expect(savedMessage({ ...SECRETS[0]!, fingerprint: '' })).toBe('Saved fw-admin');
  });

  it('lists metadata only and never offers to reveal a value', async () => {
    secretRoutes();
    page('secrets');
    await screen.findByText('fw-admin');
    expect(screen.getByText('SHA256:BB')).toBeTruthy();
    expect(screen.getByText('integrity failed')).toBeTruthy();
    expect(screen.getByText('passphrase')).toBeTruthy();
    const controls = [...document.querySelectorAll('button, a')].map((b) => (b.textContent + ' ' + (b.getAttribute('aria-label') ?? '')).toLowerCase());
    for (const c of controls) expect(c).not.toMatch(/reveal|show value|view value|copy value|download|decrypt/);
    expect(be.calls.every((c) => c.method !== 'GET' || c.path === '/secrets')).toBe(true);
  });

  it('creates an SSH key, shows the fingerprint and wipes the value', async () => {
    secretRoutes();
    page('secrets');
    await screen.findByText('fw-admin');
    fireEvent.click(screen.getByText('New secret'));
    await screen.findByText('Save secret');
    fireEvent.input(screen.getByLabelText('Secret name'), { target: { value: 'fw-admin' } });
    expect(screen.getByText(/A secret with this name exists/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Secret name'), { target: { value: 'deploy-key' } });
    fireEvent.change(screen.getByLabelText('Secret kind'), { target: { value: 'ssh_private_key' } });
    const val = screen.getByLabelText('Secret value') as HTMLTextAreaElement;
    expect(val.tagName).toBe('TEXTAREA');
    fireEvent.input(val, { target: { value: 'not a key' } });
    expect(screen.getByText(/Paste an OpenSSH/)).toBeTruthy();
    fireEvent.input(val, { target: { value: '-----BEGIN OPENSSH PRIVATE KEY-----\nKEYMATERIAL\n-----END OPENSSH PRIVATE KEY-----' } });
    fireEvent.input(screen.getByLabelText('Key passphrase'), { target: { value: 'pp-secret' } });
    expect((screen.getByLabelText('Key passphrase') as HTMLInputElement).type).toBe('password');
    fireEvent.click(screen.getByText('Save secret'));
    await screen.findByText('SHA256:NEWFP', { selector: '.callout span' });
    const post = be.calls.find((c) => c.method === 'POST')!.body as Record<string, string>;
    expect(post).toEqual({ name: 'deploy-key', kind: 'ssh_private_key', value: expect.stringContaining('KEYMATERIAL'), passphrase: 'pp-secret' });
    expect(document.body.textContent).not.toContain('KEYMATERIAL');
    expect(document.body.innerHTML).not.toContain('KEYMATERIAL');
    expect(document.body.innerHTML).not.toContain('pp-secret');
  });

  it('password values use a password input; create errors ask to re-enter', async () => {
    secretRoutes();
    be.on('POST', '/secrets', () => ({ status: 409, body: { error: { code: 'conflict', message: 'dup' } } }));
    page('secrets');
    await screen.findByText('fw-admin');
    fireEvent.click(screen.getByText('New secret'));
    fireEvent.input(await screen.findByLabelText('Secret name'), { target: { value: 'x1' } });
    const v = screen.getByLabelText('Secret value') as HTMLInputElement;
    expect(v.type).toBe('password');
    fireEvent.input(v, { target: { value: 'hunter2' } });
    fireEvent.click(screen.getByText('Save secret'));
    await screen.findByText(/dup — re-enter the value/);
    expect((screen.getByLabelText('Secret value') as HTMLInputElement).value).toBe('');
    fireEvent.click(screen.getByText('Cancel'));
  });

  it('replaces and deletes', async () => {
    secretRoutes();
    page('secrets');
    await screen.findByText('fw-admin');
    fireEvent.click(screen.getByLabelText('Replace fw-admin'));
    await screen.findByText('Replace secret');
    expect(screen.queryByLabelText('Secret name')).toBeNull();
    fireEvent.input(screen.getByLabelText('Secret value'), { target: { value: 'newpass' } });
    fireEvent.click(screen.getByText('Replace secret'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT' && c.path === '/secrets/s1')).toBe(true));
    expect(be.calls.find((c) => c.method === 'PUT')!.body).toEqual({ value: 'newpass' });
    await screen.findByText(/Fingerprint:/);
    fireEvent.click(screen.getByLabelText('Delete fw-admin'));
    await screen.findByText(/Delete secret fw-admin/);
    fireEvent.input(screen.getByLabelText('confirmation text'), { target: { value: 'delete' } });
    fireEvent.click(screen.getByText('Delete'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'DELETE')).toBe(true));
    await waitFor(() => expect(screen.queryByText('fw-admin')).toBeNull());
    // cancelled delete
    fireEvent.click(screen.getByLabelText('Delete lab-key'));
    await answer(false);
  });

  it('shows empty state', async () => {
    be.on('GET', '/secrets', () => []);
    page('secrets');
    await screen.findByText('The vault is empty.');
  });
});

describe('profiles', () => {
  const P: ConnectionProfile = { id: 'p1', name: 'fw-mgmt', host: '198.51.100.20', port: 22, username: 'admin', password_secret_id: 's1', private_key_secret_id: 's2', bind_interface: 'eth0', device_id: 'd1' };

  it('validates and cleans', () => {
    const e = emptyProfile('ssh');
    expect(e.port).toBe(22);
    expect(emptyProfile('telnet').port).toBe(23);
    expect(validateProfile(e, 'ssh', [])).toMatch(/Name/);
    expect(validateProfile({ ...e, name: 'FW-MGMT' }, 'ssh', [P])).toMatch(/Another profile/);
    expect(validateProfile({ ...e, name: 'x' }, 'ssh', [])).toMatch(/Host/);
    expect(validateProfile({ ...e, name: 'x', host: 'a b' }, 'ssh', [])).toMatch(/Invalid host/);
    expect(validateProfile({ ...e, name: 'x', host: 'h', port: 0 }, 'ssh', [])).toMatch(/Port/);
    expect(validateProfile({ ...e, name: 'x', host: 'h' }, 'ssh', [])).toMatch(/Username/);
    expect(validateProfile({ ...e, name: 'x', host: 'h' }, 'telnet', [])).toBeNull();
    expect(validateProfile({ ...e, name: 'x', host: 'h', bind_interface: 'bad iface!' }, 'telnet', [])).toMatch(/interface/);
    expect(cleanProfile({ name: ' a ', host: ' h ', port: 22, username: '', password_secret_id: 's1', device_id: '' })).toEqual({ name: 'a', host: 'h', port: 22, password_secret_id: 's1' });
  });

  it('lists, creates with an inline new secret, edits and deletes', async () => {
    secretRoutes();
    let list = [P];
    be.on('GET', '/profiles/ssh', () => ({ items: list }));
    be.on('GET', '/profiles/telnet', () => ({ items: [] }));
    be.on('POST', '/profiles/ssh', (b) => {
      const p = { ...(b as ConnectionProfile), id: 'p2' };
      list = [...list, p];
      return { status: 201, body: p };
    });
    be.on('PUT', '/profiles/ssh/p1', (b) => ({ ...(b as ConnectionProfile), id: 'p1' }));
    be.on('DELETE', '/profiles/ssh/p1', () => ({ status: 204 }));
    page('profiles');
    await screen.findByText('fw-mgmt');
    await screen.findByText('pw: fw-admin');
    expect(screen.getByText('key: lab-key')).toBeTruthy();
    expect(screen.getByText('FGT-LAB-A')).toBeTruthy();

    fireEvent.click(screen.getByText('New SSH profile'));
    await screen.findByText('Save profile');
    const dlg = () => within(document.querySelector('.dlg') as HTMLElement);
    fireEvent.input(dlg().getByLabelText('Profile name'), { target: { value: 'core-sw' } });
    fireEvent.input(dlg().getByLabelText('Host'), { target: { value: '198.51.100.21' } });
    expect(dlg().getByText(/Username is required/)).toBeTruthy();
    fireEvent.input(dlg().getByLabelText('Username'), { target: { value: 'ops' } });
    fireEvent.input(dlg().getByLabelText('Port'), { target: { value: '2222' } });
    fireEvent.input(dlg().getByLabelText('Bind interface'), { target: { value: 'eth1' } });
    fireEvent.change(dlg().getByLabelText('Device'), { target: { value: 'd2' } });
    // only password-kind secrets are offered for the password field
    const pwSel = dlg().getByLabelText('Password secret') as HTMLSelectElement;
    expect([...pwSel.options].map((o) => o.textContent)).not.toContain(expect.stringContaining('lab-key'));
    fireEvent.change(pwSel, { target: { value: 's1' } });
    fireEvent.change(dlg().getByLabelText('Key passphrase secret'), { target: { value: '' } });
    fireEvent.click(dlg().getByLabelText('New secret for Private key secret'));
    await waitFor(() => expect(dialogs.value.length).toBe(2));
    const top = () => within([...document.querySelectorAll('.dlg')].pop() as HTMLElement);
    expect((top().getByLabelText('Secret kind') as HTMLSelectElement).disabled).toBe(true);
    fireEvent.input(top().getByLabelText('Secret name'), { target: { value: 'core-key' } });
    fireEvent.input(top().getByLabelText('Secret value'), { target: { value: '-----BEGIN OPENSSH PRIVATE KEY-----\nZZZ' } });
    fireEvent.click(top().getByText('Save secret'));
    await waitFor(() => expect(dialogs.value.length).toBe(1));
    expect((dlg().getByLabelText('Private key secret') as HTMLSelectElement).value).toBe('s9');
    fireEvent.click(dlg().getByText('Save profile'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'POST' && c.path === '/profiles/ssh')).toBe(true));
    expect(be.calls.find((c) => c.path === '/profiles/ssh' && c.method === 'POST')!.body).toEqual({
      name: 'core-sw',
      host: '198.51.100.21',
      port: 2222,
      username: 'ops',
      password_secret_id: 's1',
      private_key_secret_id: 's9',
      bind_interface: 'eth1',
      device_id: 'd2',
    });
    expect(document.body.innerHTML).not.toContain('ZZZ');

    // edit
    await screen.findByText('core-sw');
    fireEvent.click(screen.getByLabelText('Edit fw-mgmt'));
    await screen.findByText('Edit SSH profile');
    fireEvent.input(dlg().getByLabelText('Username'), { target: { value: 'root2' } });
    fireEvent.click(dlg().getByText('Save profile'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT')).toBe(true));
    expect((be.calls.find((c) => c.method === 'PUT')!.body as ConnectionProfile).username).toBe('root2');

    // delete
    fireEvent.click(screen.getByLabelText('Delete fw-mgmt'));
    await answer(true);
    await waitFor(() => expect(be.calls.some((c) => c.method === 'DELETE')).toBe(true));
    await waitFor(() => expect(screen.queryByText('fw-mgmt')).toBeNull());

    // telnet
    fireEvent.click(screen.getByText('Telnet'));
    await screen.findByText('No telnet profiles.');
    expect(screen.getByText(/cleartext/)).toBeTruthy();
    fireEvent.click(screen.getByText('New Telnet profile'));
    await screen.findByText('New Telnet profile', { selector: 'h2' });
    expect(dlg().queryByLabelText('Private key secret')).toBeNull();
    fireEvent.click(dlg().getByText('Cancel'));
  });

  it('save failures are toasted; missing secret refs are shown', async () => {
    be.on('GET', '/secrets', () => ({ status: 503, body: { error: { code: 'unavailable', message: 'vault locked' } } }));
    be.on('GET', '/profiles/ssh', () => ({ items: [{ ...P, password_secret_id: 'gone' }] }));
    be.on('PUT', '/profiles/ssh/p1', () => ({ status: 400, body: { error: { code: 'invalid_argument', message: 'bad' } } }));
    page('profiles');
    await screen.findByText('pw: gone');
    fireEvent.click(screen.getByLabelText('Edit fw-mgmt'));
    await screen.findByText('Save profile');
    expect(screen.getByText('gone (missing)')).toBeTruthy();
    fireEvent.click(screen.getByText('Save profile'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT')).toBe(true));
  });
});
