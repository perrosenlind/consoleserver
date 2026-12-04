import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { answer, resetAll, type FakeBackend } from '../../test/fakes';
import { DialogHost, dialogs } from '../../ui/dialogs';
import { setUploadFetch } from '../policy/lib/http';
import { isCurrentListener, isWildcardHost, listenersOf, listenerUrl, parseAddress, validateBind, validatePem, validatePort, type Listener, type LocationLike } from './api';
import { ListenersTab, PendingDialog, touchesCurrent, validateAcme } from './Listeners';

let be: FakeBackend;
beforeEach(() => {
  be = resetAll();
});
afterEach(() => {
  cleanup();
  setUploadFetch(null);
});

const LOC: LocationLike = { host: '192.0.2.10:443', hostname: '192.0.2.10', port: '443', protocol: 'https:' };
const LS: Listener[] = [
  { service: 'web', address: '192.0.2.10:443', tls: 'self-signed' },
  { service: 'mcp', address: '127.0.0.1:8443', tls: 'self-signed' },
];

const withHost = (ui: preact.ComponentChildren) =>
  render(
    <>
      {ui}
      <DialogHost />
    </>,
  );

function routes(pending?: { id: string; revert_at: string }) {
  let saved: Listener[] = LS;
  be.on('GET', '/settings/listeners', () => ({ listeners: saved }));
  be.on('PUT', '/settings/listeners', (b) => {
    saved = (b as { listeners: Listener[] }).listeners;
    return { listeners: saved, pending: (b as { confirm_within?: string }).confirm_within ? pending : undefined };
  });
  be.on('POST', '/settings/listeners/confirm', () => ({ status: 204 }));
  be.on('POST', '/settings/listeners/revert', () => ({ status: 204 }));
  be.on('GET', '/settings/acme', () => ({ directory_url: 'https://acme.example.org/dir', email: '', domains: [], challenge: 'http-01', enabled: false, status: 'disabled', last_error: 'boom' }));
  be.on('PUT', '/settings/acme', (b) => b);
}

describe('address helpers', () => {
  it('parses and validates bind addresses', () => {
    expect(parseAddress('192.0.2.1:443')).toEqual({ host: '192.0.2.1', port: 443 });
    expect(parseAddress('[2001:db8::1]:8443')).toEqual({ host: '[2001:db8::1]', port: 8443 });
    expect(parseAddress('[::]:80')).toEqual({ host: '[::]', port: 80 });
    expect(parseAddress('2001:db8::1:80')).toBeNull();
    expect(parseAddress('nohost')).toBeNull();
    expect(parseAddress('h:x')).toBeNull();
    expect(isWildcardHost('0.0.0.0')).toBe(true);
    expect(validateBind('192.0.2.1:443', false, false)).toBeNull();
    expect(validateBind('192.0.2.1:0', false, false)).toMatch(/1–65535/);
    expect(validateBind('192.0.2.1', false, false)).toMatch(/host:port/);
    expect(validateBind('0.0.0.0:443', false, false)).toMatch(/refused/);
    expect(validateBind(':443', false, false)).toMatch(/refused/);
    expect(validateBind('[::]:443', true, false)).toMatch(/acknowledgement/);
    expect(validateBind('0.0.0.0:443', true, true)).toBeNull();
    expect(validateBind('bad_host!:443', false, false)).toMatch(/Invalid host/);
    expect(validatePort(70000)).toMatch(/Port/);
    expect(validatePem('', 'cert')).toMatch(/required/);
    expect(validatePem('x', 'cert')).toMatch(/PEM certificate/);
    expect(validatePem('x', 'key')).toMatch(/private key/);
    expect(validatePem('-----BEGIN EC PRIVATE KEY-----', 'key')).toBeNull();
    expect(listenersOf(null)).toEqual([]);
    expect(listenersOf(LS)).toBe(LS);
    expect(listenersOf({ items: LS })).toBe(LS);
  });

  it('detects the current listener', () => {
    expect(isCurrentListener(LS[0]!, LOC)).toBe(true);
    expect(isCurrentListener(LS[1]!, LOC)).toBe(false);
    expect(isCurrentListener({ service: 'api', address: '0.0.0.0:443', tls: 'acme' }, LOC)).toBe(true);
    expect(isCurrentListener({ service: 'web', address: 'bad', tls: 'acme' }, LOC)).toBe(false);
    expect(isCurrentListener({ service: 'web', address: '192.0.2.10:80', tls: 'acme' }, { ...LOC, port: '', protocol: 'http:' })).toBe(true);
    expect(listenerUrl({ service: 'web', address: '0.0.0.0:8443', tls: 'acme' }, LOC)).toBe('https://192.0.2.10:8443/');
    expect(listenerUrl(LS[0]!, LOC)).toBe('https://192.0.2.10:443/');
    const rows = LS.map((l, i) => ({ ...l, key: i, ack: false, orig: i }));
    expect(touchesCurrent(LS, rows, LOC)).toBe(false);
    expect(touchesCurrent(LS, rows.slice(1), LOC)).toBe(true);
    expect(touchesCurrent(LS, [{ ...rows[0]!, tls: 'acme' }, rows[1]!], LOC)).toBe(true);
  });

  it('validates ACME', () => {
    const a = { directory_url: 'https://x.example.org/d', email: 'a@b.c', domains: ['csd.example.org'], challenge: 'http-01' as const, enabled: true };
    expect(validateAcme({ ...a, enabled: false, directory_url: '' })).toBeNull();
    expect(validateAcme(a)).toBeNull();
    expect(validateAcme({ ...a, directory_url: 'http://x' })).toMatch(/https/);
    expect(validateAcme({ ...a, ca_pem: 'garbage' })).toMatch(/PEM/);
    expect(validateAcme({ ...a, ca_pem: '-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----' })).toBeNull();
    expect(validateAcme({ ...a, ca_pem: '  ' })).toBeNull();
    expect(validateAcme({ ...a, email: 'bad' })).toMatch(/e-mail/);
    expect(validateAcme({ ...a, domains: [] })).toMatch(/domain/);
    expect(validateAcme({ ...a, domains: ['bad'] })).toMatch(/Invalid domain/);
    expect(validateAcme({ ...a, domains: ['*.example.org'] })).toMatch(/dns-01/);
    expect(validateAcme({ ...a, domains: ['*.example.org'], challenge: 'dns-01-hook' })).toBeNull();
  });
});

describe('listeners tab', () => {
  it('shows the no-auth warning and refuses wildcard binds without acknowledgement', async () => {
    routes();
    withHost(<ListenersTab loc={LOC} />);
    expect(screen.getByRole('alert').textContent).toMatch(/Exposure/);
    await screen.findByDisplayValue('127.0.0.1:8443');
    expect(screen.getByText('this connection')).toBeTruthy();
    const apply = screen.getByText('Apply listeners') as HTMLButtonElement;
    expect(apply.disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('Address 2'), { target: { value: '0.0.0.0:8443' } });
    expect(screen.getByText(/Binding to all interfaces is refused/)).toBeTruthy();
    expect(apply.disabled).toBe(true);
    fireEvent.click(screen.getByLabelText('Allow any 2'));
    expect(screen.getByText(/Tick the acknowledgement/)).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Acknowledge any 2'));
    expect(apply.disabled).toBe(false);
    fireEvent.click(apply);
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT' && c.path === '/settings/listeners')).toBe(true));
    const put = be.calls.find((c) => c.method === 'PUT')!.body as { listeners: Listener[]; confirm_within?: string };
    expect(put.confirm_within).toBeUndefined();
    expect(put.listeners[1]).toEqual({ service: 'mcp', address: '0.0.0.0:8443', tls: 'self-signed', allow_any: true });
  });

  it('adds, removes and discards rows', async () => {
    routes();
    withHost(<ListenersTab loc={LOC} />);
    await screen.findByDisplayValue('127.0.0.1:8443');
    fireEvent.click(screen.getByText('Add listener'));
    expect(screen.getByLabelText('Address 3')).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Service 3'), { target: { value: 'api' } });
    fireEvent.change(screen.getByLabelText('TLS 3'), { target: { value: 'acme' } });
    fireEvent.click(screen.getByLabelText('Remove listener 3'));
    expect(screen.queryByLabelText('Address 3')).toBeNull();
    fireEvent.click(screen.getByText('Discard'));
    fireEvent.click(screen.getByText('Reload'));
    await waitFor(() => expect(be.calls.filter((c) => c.path === '/settings/listeners').length).toBeGreaterThan(1));
  });

  it('changing the current listener applies with auto-revert and confirm', async () => {
    routes({ id: 'lc-1', revert_at: new Date(Date.now() + 120_000).toISOString() });
    withHost(<ListenersTab loc={LOC} />);
    await screen.findByDisplayValue('192.0.2.10:443');
    fireEvent.input(screen.getByLabelText('Address 1'), { target: { value: '192.0.2.11:443' } });
    fireEvent.click(screen.getByText('Apply listeners'));
    await screen.findByText(/Change the listener you are connected through/);
    fireEvent.click(screen.getByText('Apply with auto-revert'));
    await screen.findByText('Confirm listener change');
    const put = be.calls.find((c) => c.method === 'PUT')!.body as { confirm_within: string };
    expect(put.confirm_within).toBe('120s');
    expect(screen.getByRole('timer').textContent).toMatch(/m/);
    expect(screen.getByText('https://192.0.2.11:443/')).toBeTruthy();
    fireEvent.click(screen.getByText('Confirm'));
    await waitFor(() => expect(be.calls.some((c) => c.path === '/settings/listeners/confirm')).toBe(true));
    expect(be.calls.find((c) => c.path === '/settings/listeners/confirm')!.body).toEqual({ id: 'lc-1' });
  });

  it('cancelling the auto-revert confirmation sends nothing', async () => {
    routes();
    withHost(<ListenersTab loc={LOC} />);
    await screen.findByDisplayValue('192.0.2.10:443');
    fireEvent.click(screen.getByLabelText('Remove listener 1'));
    fireEvent.click(screen.getByText('Apply listeners'));
    await answer(false);
    expect(be.calls.some((c) => c.method === 'PUT')).toBe(false);
  });

  it('revert now and expiry', async () => {
    routes({ id: 'lc-2', revert_at: new Date(Date.now() + 60_000).toISOString() });
    withHost(<ListenersTab loc={LOC} />);
    await screen.findByDisplayValue('192.0.2.10:443');
    fireEvent.change(screen.getByLabelText('TLS 1'), { target: { value: 'uploaded' } });
    fireEvent.click(screen.getByText('Apply listeners'));
    await answer(true);
    await screen.findByText('Revert now');
    fireEvent.click(screen.getByText('Revert now'));
    await waitFor(() => expect(be.calls.some((c) => c.path === '/settings/listeners/revert')).toBe(true));
    await waitFor(() => expect(dialogs.value.length).toBe(0));
  });

  it('pending dialog shows expiry and errors', async () => {
    let v: string | null = null;
    render(<PendingDialog pending={{ id: 'x', revert_at: new Date(Date.now() - 1000).toISOString() }} url="https://192.0.2.1/" close={(x) => (v = x)} />);
    expect(screen.getByText(/reverted to the previous/)).toBeTruthy();
    fireEvent.click(screen.getByText('Close'));
    expect(v).toBe('expired');
    cleanup();
    be.on('POST', '/settings/listeners/confirm', () => ({ status: 404, body: { error: { code: 'not_found', message: 'gone' } } }));
    render(<PendingDialog pending={{ id: 'x', revert_at: new Date(Date.now() + 9000).toISOString(), confirm_url: 'https://192.0.2.2/c' }} url="u" close={() => {}} />);
    expect(screen.getByText('https://192.0.2.2/c')).toBeTruthy();
    fireEvent.click(screen.getByText('Confirm'));
    await screen.findByText(/gone/);
  });

  it('save errors are toasted and keep the draft', async () => {
    routes();
    be.on('PUT', '/settings/listeners', () => ({ status: 400, body: { error: { code: 'invalid_argument', message: 'nope' } } }));
    withHost(<ListenersTab loc={LOC} />);
    await screen.findByDisplayValue('127.0.0.1:8443');
    fireEvent.input(screen.getByLabelText('Address 2'), { target: { value: '127.0.0.1:9443' } });
    fireEvent.click(screen.getByText('Apply listeners'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT')).toBe(true));
    expect(screen.getByDisplayValue('127.0.0.1:9443')).toBeTruthy();
  });

  it('uploads cert+key as multipart and clears the key', async () => {
    routes();
    let sent: FormData | null = null;
    setUploadFetch(async (_u, init) => {
      sent = init!.body as FormData;
      return new Response(JSON.stringify({ subject: 'CN=csd.example.org', sans: ['csd.example.org'], not_after: '2027-01-01T00:00:00Z', fingerprint: 'AB:CD' }), { status: 201 });
    });
    withHost(<ListenersTab loc={LOC} />);
    const btn = screen.getByText('Upload certificate + key') as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('Certificate PEM'), { target: { value: 'garbage' } });
    expect(screen.getByText(/Expected a PEM certificate/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Certificate PEM'), { target: { value: '-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----' } });
    fireEvent.input(screen.getByLabelText('Private key PEM'), { target: { value: '-----BEGIN PRIVATE KEY-----\nSECRETKEY\n-----END PRIVATE KEY-----' } });
    expect(btn.disabled).toBe(false);
    fireEvent.click(btn);
    await screen.findByText('CN=csd.example.org');
    expect(screen.getByText('AB:CD')).toBeTruthy();
    expect(sent!.get('cert')).toBeTruthy();
    expect(sent!.get('key')).toBeTruthy();
    expect((screen.getByLabelText('Private key PEM') as HTMLTextAreaElement).value).toBe('');
    expect(document.body.textContent).not.toContain('SECRETKEY');
  });

  it('upload failure is shown', async () => {
    routes();
    setUploadFetch(async () => new Response(JSON.stringify({ error: { code: 'invalid_argument', message: 'key does not match' } }), { status: 400 }));
    withHost(<ListenersTab loc={LOC} />);
    fireEvent.input(screen.getByLabelText('Certificate PEM'), { target: { value: '-----BEGIN CERTIFICATE-----' } });
    fireEvent.input(screen.getByLabelText('Private key PEM'), { target: { value: '-----BEGIN PRIVATE KEY-----' } });
    fireEvent.click(screen.getByText('Upload certificate + key'));
    await screen.findByText(/key does not match/);
  });

  it('reads PEM files', async () => {
    routes();
    withHost(<ListenersTab loc={LOC} />);
    const f = new File(['-----BEGIN CERTIFICATE-----'], 'c.pem');
    fireEvent.change(screen.getByLabelText('Certificate file'), { target: { files: [f] } });
    await waitFor(() => expect((screen.getByLabelText('Certificate PEM') as HTMLTextAreaElement).value).toMatch(/BEGIN CERTIFICATE/));
    const k = new File(['-----BEGIN PRIVATE KEY-----'], 'k.pem');
    fireEvent.change(screen.getByLabelText('Private key file'), { target: { files: [k] } });
    await waitFor(() => expect((screen.getByLabelText('Private key PEM') as HTMLTextAreaElement).value).toMatch(/PRIVATE KEY/));
  });

  it('edits and saves ACME settings', async () => {
    routes();
    withHost(<ListenersTab loc={LOC} />);
    await screen.findByDisplayValue('https://acme.example.org/dir');
    expect(screen.getByText(/Last error: boom/)).toBeTruthy();
    fireEvent.click(screen.getByLabelText('ACME enabled'));
    expect(screen.getByText(/At least one domain/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('ACME domain'), { target: { value: 'csd.example.org' } });
    fireEvent.keyDown(screen.getByLabelText('ACME domain'), { key: 'Enter' });
    fireEvent.input(screen.getByLabelText('ACME e-mail'), { target: { value: 'ops@example.org' } });
    fireEvent.input(screen.getByLabelText('ACME directory URL'), { target: { value: 'https://acme.example.org/directory' } });
    fireEvent.change(screen.getByLabelText('ACME challenge'), { target: { value: 'dns-01-hook' } });
    fireEvent.click(screen.getByText('Save ACME settings'));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT' && c.path === '/settings/acme')).toBe(true));
    const b = be.calls.find((c) => c.path === '/settings/acme' && c.method === 'PUT')!.body as Record<string, unknown>;
    expect(b).toEqual({ directory_url: 'https://acme.example.org/directory', email: 'ops@example.org', domains: ['csd.example.org'], challenge: 'dns-01-hook', enabled: true });
  });
});
