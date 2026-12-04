import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { useEffect } from 'preact/hooks';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App, UserChip } from '../../App';
import { AuthGate, dismissAllDialogs } from '../../AuthGate';
import type { AuthUser, PasskeyItem } from '../../api/types';
import { authStatus, resetAuth, setMe } from '../../state/auth';
import { toasts } from '../../state/toasts';
import { currentView } from '../../state/workspace';
import { routeInput } from '../../terminal/registry';
import { answer, resetAll, TEST_ME, tick, type FakeBackend } from '../../test/fakes';
import { DialogHost, dialogs, openDialog } from '../../ui/dialogs';
import { ToastHost } from '../../ui/Toasts';
import { visibleViews } from '../../views/registry';
import { AccountView, EXPIRY_OPTIONS, grantableRoles, tokenSnippets, TokenReveal } from './AccountView';
import { LoginScreen, redirectUrl, splitProviders } from './LoginScreen';
import { ForcedPasskeyEnrollment, RestrictedScreen } from './RestrictedScreen';
import { AuthSettingsPanel, formatTimeout, POLICY_OPTIONS, settingsBody, showSecret, UsersView, validateUserForm } from './UsersView';

let be: FakeBackend;
const unauth = () => ({ status: 401, body: { error: { code: 'unauthenticated', message: 'bad' } } });
const err = (status: number, code: string, message: string, details?: Record<string, unknown>) => ({ status, body: { error: { code, message, details } } });
const opts = { publicKey: { challenge: 'AQID', allowCredentials: [] } };
const local = { id: 'local', kind: 'local', display_name: 'Local', type: 'password' };
const input = (label: string, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });

const assertion = {
  id: 'c',
  rawId: new Uint8Array([1]).buffer,
  type: 'public-key',
  getClientExtensionResults: () => ({}),
  response: { clientDataJSON: new Uint8Array([1]).buffer, authenticatorData: new Uint8Array([2]).buffer, signature: new Uint8Array([3]).buffer, userHandle: null },
};
const attestation = {
  id: 'n',
  rawId: new Uint8Array([1]).buffer,
  type: 'public-key',
  getClientExtensionResults: () => ({}),
  response: { clientDataJSON: new Uint8Array([1]).buffer, attestationObject: new Uint8Array([2]).buffer, getTransports: () => [] },
};
function stubCredentials(value: unknown, conditional = false) {
  Object.defineProperty(navigator, 'credentials', { value, configurable: true });
  vi.stubGlobal('PublicKeyCredential', class {
    static isConditionalMediationAvailable = async () => conditional;
  });
}

beforeEach(() => {
  be = resetAll();
  be.on('GET', '/auth/providers', () => ({ providers: [local], passkeys: { available: false, rp_id: '', reason: 'No relying party ID is configured.' } }));
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  delete (navigator as unknown as Record<string, unknown>)['credentials'];
  resetAll();
});

describe('LoginScreen', () => {
  beforeEach(() => resetAuth());

  it('signs in with a password', async () => {
    be.on('POST', '/auth/login', () => ({ status: 'ok', user: TEST_ME }));
    render(<LoginScreen />);
    const submit = screen.getByRole('button', { name: 'Sign in' });
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    input('Username', 'admin');
    input('Password', 'secret-secret');
    fireEvent.click(submit);
    await waitFor(() => expect(authStatus.value).toBe('authenticated'));
    expect(be.calls.find((c) => c.path === '/auth/login')!.body).toEqual({ username: 'admin', password: 'secret-secret' });
  });

  it('declares autocomplete="username webauthn" for conditional mediation', () => {
    render(<LoginScreen />);
    expect(screen.getByLabelText('Username').getAttribute('autocomplete')).toBe('username webauthn');
  });

  it('shows a generic message for bad credentials and stays signed out', async () => {
    be.on('POST', '/auth/login', unauth);
    render(<LoginScreen />);
    input('Username', 'admin');
    input('Password', 'nope');
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect((await screen.findByRole('alert')).textContent).toBe('Incorrect username or password.');
    expect(authStatus.value).toBe('unknown');
  });

  it('shows the lockout wait from 429 details.retry_after_s', async () => {
    be.on('POST', '/auth/login', () => err(429, 'resource_limit', 'locked', { retry_after_s: 45 }));
    render(<LoginScreen />);
    input('Username', 'admin');
    input('Password', 'x');
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect((await screen.findByRole('alert')).textContent).toMatch(/Try again in 45 s/);
  });

  it('runs the passkey second factor step when the server asks for it', async () => {
    const get = vi.fn().mockResolvedValue(assertion);
    stubCredentials({ get });
    be.on('POST', '/auth/login', () => ({ status: 'passkey_required', ceremony_id: 'cer', options: opts }));
    be.on('POST', '/auth/login/passkey/finish', () => ({ status: 'ok', user: TEST_ME }));
    render(<LoginScreen />);
    input('Username', 'admin');
    input('Password', 'secret-secret');
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    await screen.findByTestId('second-factor');
    await waitFor(() => expect(authStatus.value).toBe('authenticated'));
    expect(get).toHaveBeenCalledOnce();
    expect(be.calls.find((c) => c.path === '/auth/login/passkey/finish')!.body).toMatchObject({ ceremony_id: 'cer' });
  });

  it('second factor failure can be retried or abandoned', async () => {
    const get = vi.fn().mockRejectedValueOnce(Object.assign(new Error('x'), { name: 'NotAllowedError' })).mockResolvedValue(assertion);
    stubCredentials({ get });
    be.on('POST', '/auth/login', () => ({ status: 'passkey_required', ceremony_id: 'cer', options: opts }));
    be.on('POST', '/auth/login/passkey/finish', () => ({ status: 'ok', user: TEST_ME }));
    render(<LoginScreen />);
    input('Username', 'admin');
    input('Password', 'secret-secret');
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect((await screen.findByRole('alert')).textContent).toMatch(/cancelled or timed out/);
    fireEvent.click(screen.getByRole('button', { name: /Back/ }));
    expect(screen.queryByTestId('second-factor')).toBeNull();
    input('Password', 'secret-secret');
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    await waitFor(() => expect(authStatus.value).toBe('authenticated'));
  });

  it('explains unavailable passkeys and hides the passkey button', async () => {
    render(<LoginScreen />);
    expect((await screen.findByTestId('passkey-hint')).textContent).toMatch(/IP addresses cannot use passkeys/);
    expect(screen.queryByRole('button', { name: /passkey/ })).toBeNull();
  });

  it('offers "Sign in with a passkey" when available and signs in', async () => {
    be.on('GET', '/auth/providers', () => ({ providers: [local], passkeys: { available: true, rp_id: 'csd.example.net' } }));
    const get = vi.fn().mockResolvedValue(assertion);
    stubCredentials({ get });
    be.on('POST', '/auth/login/passkey/begin', () => ({ ceremony_id: 'c', options: opts }));
    be.on('POST', '/auth/login/passkey/finish', () => ({ status: 'ok', user: TEST_ME }));
    render(<LoginScreen />);
    fireEvent.click(await screen.findByRole('button', { name: /Sign in with a passkey/ }));
    await waitFor(() => expect(authStatus.value).toBe('authenticated'));
    expect(screen.queryByTestId('passkey-hint')).toBeNull();
  });

  it('starts conditional mediation and aborts it on unmount', async () => {
    be.on('GET', '/auth/providers', () => ({ providers: [local], passkeys: { available: true, rp_id: 'csd.example.net' } }));
    let signal: AbortSignal | undefined;
    const get = vi.fn().mockImplementation((o: { signal: AbortSignal }) => {
      signal = o.signal;
      return new Promise((_, reject) => o.signal.addEventListener('abort', () => reject(Object.assign(new Error('a'), { name: 'AbortError' }))));
    });
    stubCredentials({ get }, true);
    be.on('POST', '/auth/login/passkey/begin', () => ({ ceremony_id: 'c', options: opts }));
    const { unmount } = render(<LoginScreen />);
    await waitFor(() => expect(get).toHaveBeenCalled());
    expect((get.mock.calls[0]![0] as { mediation: string }).mediation).toBe('conditional');
    unmount();
    await waitFor(() => expect(signal!.aborted).toBe(true));
  });

  it('does not start conditional mediation when the browser lacks it', async () => {
    be.on('GET', '/auth/providers', () => ({ providers: [local], passkeys: { available: true, rp_id: 'x' } }));
    const get = vi.fn();
    stubCredentials({ get }, false);
    render(<LoginScreen />);
    await screen.findByRole('button', { name: /passkey/ });
    await tick(10);
    expect(get).not.toHaveBeenCalled();
  });

  it('renders a provider selector only for more than one password provider, and redirect buttons', async () => {
    const ldap = { id: 'corp', kind: 'ldap', display_name: 'Corporate', type: 'password' };
    const idp = { id: 'sso', kind: 'oidc', display_name: 'Company SSO', type: 'redirect' };
    be.on('GET', '/auth/providers', () => ({ providers: [local, ldap, idp], passkeys: { available: false } }));
    be.on('POST', '/auth/login', () => ({ status: 'ok', user: TEST_ME }));
    render(<LoginScreen />);
    const sel = (await screen.findByLabelText('Identity provider')) as HTMLSelectElement;
    expect(sel.options).toHaveLength(2);
    expect(screen.getByRole('link', { name: /Company SSO/ }).getAttribute('href')).toBe('/api/v1/auth/providers/sso/begin');
    fireEvent.change(sel, { target: { value: 'corp' } });
    input('Username', 'u');
    input('Password', 'p');
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    await waitFor(() => expect(authStatus.value).toBe('authenticated'));
    expect((be.calls.find((c) => c.path === '/auth/login')!.body as { provider: string }).provider).toBe('corp');
  });

  it('single local provider: no selector; helpers behave', () => {
    expect(splitProviders(null).password).toHaveLength(1);
    expect(splitProviders({ providers: [local], passkeys: { available: false } }).redirect).toHaveLength(0);
    expect(redirectUrl('a b')).toBe('/api/v1/auth/providers/a%20b/begin');
    render(<LoginScreen compact />);
    expect(screen.queryByLabelText('Identity provider')).toBeNull();
    expect(screen.getByText(/Signed out/)).toBeTruthy();
  });
});

describe('AuthGate', () => {
  function Probe({ log }: { log: string[] }) {
    useEffect(() => {
      log.push('mount');
      const t = setInterval(() => log.push('poll'), 1_000_000);
      return () => {
        clearInterval(t);
        log.push('unmount');
      };
    }, []);
    return <div data-testid="shell">shell</div>;
  }

  it('boots through /auth/me: authenticated shows the app', async () => {
    resetAuth();
    const ready = vi.fn();
    render(
      <AuthGate onAuthenticated={ready}>
        <div data-testid="shell" />
      </AuthGate>,
    );
    await screen.findByTestId('shell');
    await waitFor(() => expect(ready).toHaveBeenCalledOnce());
  });

  it('401 at startup shows the login screen', async () => {
    resetAuth();
    be.on('GET', '/auth/me', unauth);
    render(
      <AuthGate>
        <div data-testid="shell" />
      </AuthGate>,
    );
    await screen.findByRole('heading', { name: 'Sign in' });
    expect(screen.queryByTestId('shell')).toBeNull();
  });

  it('a 401 while signed in unmounts the shell (stopping its polling) and shows the login screen, then resumes after login', async () => {
    const log: string[] = [];
    const ready = vi.fn();
    render(
      <AuthGate onAuthenticated={ready}>
        <Probe log={log} />
      </AuthGate>,
    );
    await screen.findByTestId('shell');
    be.on('GET', '/adapters', unauth);
    await be.api.get('/adapters').catch(() => undefined);
    await screen.findByRole('heading', { name: 'Sign in' });
    await waitFor(() => expect(log).toEqual(['mount', 'unmount']));
    expect(screen.queryByTestId('shell')).toBeNull();

    be.on('POST', '/auth/login', () => ({ status: 'ok', user: TEST_ME }));
    input('Username', 'admin');
    input('Password', 'pw-pw-pw-pw');
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    await screen.findByTestId('shell');
    await waitFor(() => expect(log).toEqual(['mount', 'unmount', 'mount']));
    await waitFor(() => expect(ready).toHaveBeenCalledTimes(2));
  });

  it('dismisses open dialogs when the session is lost', async () => {
    render(
      <AuthGate>
        <DialogHost />
      </AuthGate>,
    );
    await tick(5);
    const p = openDialog<string>(() => <div>dlg</div>, 'dismissed');
    expect(dialogs.value).toHaveLength(1);
    be.on('GET', '/adapters', unauth);
    await be.api.get('/adapters').catch(() => undefined);
    expect(await p).toBe('dismissed');
    expect(dialogs.value).toHaveLength(0);
    dismissAllDialogs();
  });

  it('unknown status with a backend error offers Retry', async () => {
    resetAuth();
    be.on('GET', '/auth/me', () => err(503, 'unavailable', 'starting up'));
    render(
      <AuthGate>
        <div data-testid="shell" />
      </AuthGate>,
    );
    expect((await screen.findByText(/Cannot reach the server/)).textContent).toMatch(/starting up/);
    be.on('GET', '/auth/me', () => TEST_ME);
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await screen.findByTestId('shell');
  });

  it('popout shows a compact signed-out login', async () => {
    resetAuth();
    be.on('GET', '/auth/me', unauth);
    render(
      <AuthGate popout>
        <div data-testid="shell" />
      </AuthGate>,
    );
    await screen.findByText(/Signed out/);
  });

  it('restricted sessions get the restricted screen, not the shell', async () => {
    resetAuth();
    be.on('GET', '/auth/me', () => ({ ...TEST_ME, must_change_password: true }));
    render(
      <AuthGate>
        <div data-testid="shell" />
      </AuthGate>,
    );
    await screen.findByTestId('restricted');
    expect(screen.queryByTestId('shell')).toBeNull();
  });
});

describe('restricted flows', () => {
  it('forced password change validates, submits and continues to the app', async () => {
    setMe({ ...TEST_ME, must_change_password: true });
    be.on('POST', '/auth/me/password', () => ({ status: 204 }));
    render(<RestrictedScreen />);
    const submit = screen.getByRole('button', { name: 'Change password' }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    input('Current password', 'initial');
    input('New password', 'short');
    expect(screen.getByRole('alert').textContent).toMatch(/at least 10/);
    input('New password', 'admin-admin');
    input('Confirm new password', 'admin-admin-x');
    expect(screen.getByRole('alert').textContent).toMatch(/do not match/);
    input('New password', 'a-better-password');
    input('Confirm new password', 'a-better-password');
    expect(submit.disabled).toBe(false);
    be.on('GET', '/auth/me', () => TEST_ME);
    fireEvent.click(submit);
    await waitFor(() => expect(authStatus.value).toBe('authenticated'));
    expect(be.calls.find((c) => c.path === '/auth/me/password')!.body).toEqual({ current_password: 'initial', new_password: 'a-better-password' });
  });

  it('rejects a password equal to the username (case-insensitive)', () => {
    setMe({ ...TEST_ME, username: 'administrator', must_change_password: true });
    render(<RestrictedScreen />);
    input('Current password', 'initial');
    input('New password', 'ADMINISTRATOR');
    input('Confirm new password', 'ADMINISTRATOR');
    expect(screen.getByRole('alert').textContent).toMatch(/must not equal the username/);
    expect((screen.getByRole('button', { name: 'Change password' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('shows the server error when the current password is wrong', async () => {
    setMe({ ...TEST_ME, must_change_password: true });
    be.on('POST', '/auth/me/password', () => err(403, 'forbidden', 'current password is incorrect'));
    render(<RestrictedScreen />);
    input('Current password', 'wrong');
    input('New password', 'a-better-password');
    input('Confirm new password', 'a-better-password');
    fireEvent.click(screen.getByRole('button', { name: 'Change password' }));
    expect((await screen.findByRole('alert')).textContent).toMatch(/current password is incorrect/);
    expect(authStatus.value).toBe('restricted');
  });

  it('chains to passkey enrolment when the password was the first requirement, then continues', async () => {
    setMe({ ...TEST_ME, must_change_password: true });
    be.on('POST', '/auth/me/password', () => ({ status: 204 }));
    be.on('GET', '/auth/me', () => ({ ...TEST_ME, passkey_enrollment_required: true }));
    render(<RestrictedScreen />);
    input('Current password', 'initial');
    input('New password', 'a-better-password');
    input('Confirm new password', 'a-better-password');
    fireEvent.click(screen.getByRole('button', { name: 'Change password' }));
    await screen.findByRole('heading', { name: 'Register a passkey' });
    expect(authStatus.value).toBe('restricted');

    const create = vi.fn().mockResolvedValue(attestation);
    stubCredentials({ create });
    be.on('POST', '/auth/me/passkeys/begin', () => ({ ceremony_id: 'c', options: { publicKey: { challenge: 'AQ', user: { id: 'AQ', name: 'a', displayName: 'a' } } } }));
    be.on('POST', '/auth/me/passkeys/finish', () => ({ id: 'p', name: 'My passkey' }));
    be.on('GET', '/auth/me', () => TEST_ME);
    fireEvent.click(screen.getByRole('button', { name: 'Register passkey' }));
    await waitFor(() => expect(authStatus.value).toBe('authenticated'));
    expect(be.calls.find((c) => c.path === '/auth/me/passkeys/begin')!.body).toEqual({ name: 'My passkey' });
  });

  it('enrolment failure keeps the screen and explains', async () => {
    setMe({ ...TEST_ME, passkey_enrollment_required: true });
    stubCredentials({ create: vi.fn().mockRejectedValue(Object.assign(new Error('x'), { name: 'NotAllowedError' })) });
    be.on('POST', '/auth/me/passkeys/begin', () => ({ ceremony_id: 'c', options: { publicKey: { challenge: 'AQ', user: { id: 'AQ', name: 'a', displayName: 'a' } } } }));
    render(<ForcedPasskeyEnrollment />);
    fireEvent.click(screen.getByRole('button', { name: 'Register passkey' }));
    expect((await screen.findByRole('alert')).textContent).toMatch(/cancelled/);
    expect(screen.getByText(/No relying party ID is configured|IP addresses/)).toBeTruthy();
  });

  it('enrolment API error is shown via errorText', async () => {
    setMe({ ...TEST_ME, passkey_enrollment_required: true });
    be.on('POST', '/auth/me/passkeys/begin', () => err(409, 'conflict', 'not configured', { reason: 'passkeys_not_configured' }));
    render(<ForcedPasskeyEnrollment />);
    fireEvent.click(screen.getByRole('button', { name: 'Register passkey' }));
    expect((await screen.findByRole('alert')).textContent).toMatch(/not configured/);
  });

  it('Sign out is always available', async () => {
    setMe({ ...TEST_ME, must_change_password: true });
    be.on('POST', '/auth/logout', () => ({ status: 204 }));
    render(<RestrictedScreen />);
    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }));
    await waitFor(() => expect(authStatus.value).toBe('anonymous'));
  });

  it('renders nothing without an identity', () => {
    resetAuth();
    const { container } = render(<RestrictedScreen />);
    expect(container.textContent).toBe('');
  });
});

describe('AccountView', () => {
  const created = { id: 't1', name: 'ci', role: 'operator', created_at: '2026-01-01T00:00:00Z', token: 'csd_abcdefghijkl_SECRETSECRET' };

  beforeEach(() => {
    be.on('GET', '/auth/me/passkeys', () => ({ items: [] }));
    be.on('GET', '/auth/me/tokens', () => ({ items: [] }));
    be.on('GET', '/auth/me/sessions', () => ({ items: [] }));
  });

  it('shows the token exactly once with copy, warning, curl and MCP examples', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', Object.assign(Object.create(navigator), { clipboard: { writeText } }));
    let list: unknown[] = [];
    be.on('GET', '/auth/me/tokens', () => ({ items: list }));
    be.on('POST', '/auth/me/tokens', (b) => {
      list = [{ id: 't1', name: 'ci', role: (b as { role: string }).role, created_at: '2026-01-01T00:00:00Z' }];
      return created;
    });
    render(<AccountView />);
    input('Token name', 'ci');
    fireEvent.change(screen.getByLabelText('Token role'), { target: { value: 'operator' } });
    fireEvent.change(screen.getByLabelText('Token expiry'), { target: { value: '2' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create token' }));
    const reveal = await screen.findByTestId('token-reveal');
    expect(within(reveal).getByTestId('token-value').textContent).toBe(created.token);
    expect(reveal.textContent).toMatch(/shown only once/);
    expect(reveal.textContent).toContain(`curl -H 'Authorization: Bearer ${created.token}'`);
    expect(reveal.textContent).toContain('"mcpServers"');
    expect(be.calls.find((c) => c.method === 'POST' && c.path === '/auth/me/tokens')!.body).toEqual({ name: 'ci', role: 'operator', expires_in_days: 90 });
    fireEvent.click(within(reveal).getByRole('button', { name: /Copy$/ }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(created.token));
    // The list shows the token without its secret.
    await screen.findByRole('cell', { name: 'ci' });
    fireEvent.click(screen.getByRole('button', { name: 'I have saved the token' }));
    expect(screen.queryByTestId('token-reveal')).toBeNull();
    expect(document.body.textContent).not.toContain('SECRETSECRET');
  });

  it('create without expiry omits expires_in_days; a failed create shows an error toast', async () => {
    be.on('POST', '/auth/me/tokens', () => err(409, 'conflict', 'too many tokens'));
    render(
      <>
        <AccountView />
        <ToastHost />
      </>,
    );
    input('Token name', 'x');
    fireEvent.click(screen.getByRole('button', { name: 'Create token' }));
    await waitFor(() => expect(toasts.value.some((t) => /too many tokens/.test(t.text))).toBe(true));
    expect(be.calls.find((c) => c.method === 'POST' && c.path === '/auth/me/tokens')!.body).toEqual({ name: 'x', role: 'admin' });
    expect(screen.queryByTestId('token-reveal')).toBeNull();
  });

  it('token roles are limited to the user\'s own role', () => {
    setMe({ ...TEST_ME, role: 'operator' });
    render(<AccountView />);
    const opts = [...(screen.getByLabelText('Token role') as HTMLSelectElement).options].map((o) => o.value);
    expect(opts).toEqual(['viewer', 'operator']);
    expect(grantableRoles('viewer')).toEqual(['viewer']);
    expect(grantableRoles('admin')).toEqual(['viewer', 'operator', 'admin']);
    expect(EXPIRY_OPTIONS[0]!.days).toBeUndefined();
  });

  it('revokes a token after confirmation', async () => {
    be.on('GET', '/auth/me/tokens', () => ({ items: [{ id: 't9', name: 'old', role: 'viewer', created_at: '2026-01-01T00:00:00Z' }] }));
    be.on('DELETE', '/auth/me/tokens/t9', () => ({ status: 204 }));
    render(
      <>
        <AccountView />
        <DialogHost />
      </>,
    );
    fireEvent.click(await screen.findByRole('button', { name: 'Revoke' }));
    await answer(true);
    await waitFor(() => expect(be.calls.some((c) => c.method === 'DELETE' && c.path === '/auth/me/tokens/t9')).toBe(true));
  });

  it('lists sessions, marks the current one and only lets others be revoked', async () => {
    be.on('GET', '/auth/me/sessions', () => ({
      items: [
        { id: 's1', current: true, user_agent: 'Firefox', remote: '192.0.2.5', created_at: '2026-01-01T00:00:00Z' },
        { id: 's2', current: false, user_agent: 'Chrome', remote: '198.51.100.7', created_at: '2026-01-01T00:00:00Z' },
      ],
    }));
    be.on('DELETE', '/auth/me/sessions/s2', () => ({ status: 204 }));
    render(<AccountView />);
    await screen.findByText('this session');
    const revoke = screen.getAllByRole('button', { name: 'Revoke' });
    expect(revoke).toHaveLength(1);
    fireEvent.click(revoke[0]!);
    await answer(true);
    await waitFor(() => expect(be.calls.some((c) => c.method === 'DELETE' && c.path === '/auth/me/sessions/s2')).toBe(true));
  });

  it('changes the password and clears the form', async () => {
    be.on('POST', '/auth/me/password', () => ({ status: 204 }));
    render(<AccountView />);
    input('Current password', 'old-password-1');
    input('New password', 'new-password-12');
    input('Confirm new password', 'new-password-12');
    fireEvent.click(screen.getByRole('button', { name: 'Change password' }));
    await waitFor(() => expect(toasts.value.some((t) => /Password changed/.test(t.text))).toBe(true));
    expect((screen.getByLabelText('New password') as HTMLInputElement).value).toBe('');
  });

  it('passkeys: list, rename, delete with a fresh-session retry', async () => {
    const k: PasskeyItem = { id: 'p1', name: 'Laptop', created_at: '2026-01-01T00:00:00Z' };
    let name = k.name;
    be.on('GET', '/auth/me/passkeys', () => ({ items: [{ ...k, name }] }));
    be.on('PATCH', '/auth/me/passkeys/p1', (b) => ((name = (b as { name: string }).name), { ...k, name }));
    let tries = 0;
    be.on('DELETE', '/auth/me/passkeys/p1', () => (tries++ === 0 ? err(403, 'forbidden', 'session is not fresh', { reason: 'fresh_session_required' }) : { status: 204 }));
    be.on('POST', '/auth/me/reverify', () => ({ status: 204 }));
    render(
      <>
        <AccountView />
        <DialogHost />
      </>,
    );
    await screen.findByText('Laptop');
    fireEvent.click(screen.getByRole('button', { name: 'Rename' }));
    await answer('Work laptop');
    await screen.findByText('Work laptop');
    fireEvent.click(screen.getAllByRole('button', { name: 'Delete' })[0]!);
    await answer(true); // confirm
    await answer('my-password'); // reverify prompt
    await waitFor(() => expect(tries).toBe(2));
    expect(be.calls.find((c) => c.path === '/auth/me/reverify')!.body).toEqual({ password: 'my-password' });
  });

  it('passkeys: add flow and unavailable hint', async () => {
    be.on('GET', '/auth/providers', () => ({ providers: [local], passkeys: { available: true, rp_id: 'csd.example.net' } }));
    stubCredentials({ create: vi.fn().mockResolvedValue(attestation) });
    be.on('POST', '/auth/me/passkeys/begin', () => ({ ceremony_id: 'c', options: { publicKey: { challenge: 'AQ', user: { id: 'AQ', name: 'a', displayName: 'a' } } } }));
    be.on('POST', '/auth/me/passkeys/finish', () => ({ id: 'p2', name: 'Phone' }));
    render(<AccountView />);
    await waitFor(() => expect((screen.getByRole('button', { name: /Add passkey/ }) as HTMLButtonElement).disabled).toBe(false));
    input('New passkey name', 'Phone');
    fireEvent.click(screen.getByRole('button', { name: /Add passkey/ }));
    await waitFor(() => expect(be.calls.some((c) => c.path === '/auth/me/passkeys/finish')).toBe(true));
    expect(be.calls.find((c) => c.path === '/auth/me/passkeys/begin')!.body).toEqual({ name: 'Phone' });
  });

  it('passkeys: shows why they are unavailable and disables adding', async () => {
    render(<AccountView />);
    await screen.findByText(/IP addresses cannot use passkeys/);
    expect((screen.getByRole('button', { name: /Add passkey/ }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('hides the password card for users without a password', () => {
    setMe({ ...TEST_ME, has_password: false });
    render(<AccountView />);
    expect(screen.queryByRole('button', { name: 'Change password' })).toBeNull();
  });

  it('sign out button', async () => {
    be.on('POST', '/auth/logout', () => ({ status: 204 }));
    render(<AccountView />);
    fireEvent.click(screen.getAllByRole('button', { name: 'Sign out' })[0]!);
    await waitFor(() => expect(authStatus.value).toBe('anonymous'));
  });

  it('token snippets embed origin and token', () => {
    const s = tokenSnippets('https://csd.example.net', 'csd_x_y');
    expect(s.curl).toContain("-H 'Authorization: Bearer csd_x_y'");
    expect(JSON.parse(s.mcp).mcpServers.csd).toEqual({ type: 'http', url: 'https://csd.example.net/mcp', headers: { Authorization: 'Bearer csd_x_y' } });
  });

  it('TokenReveal done handler', () => {
    const done = vi.fn();
    render(<TokenReveal created={{ ...created, role: 'operator' }} onDone={done} />);
    fireEvent.click(screen.getByRole('button', { name: 'I have saved the token' }));
    expect(done).toHaveBeenCalled();
  });
});

describe('UsersView', () => {
  const user = (p: Partial<AuthUser> & { id: string; username: string }): AuthUser => ({
    display_name: '',
    role: 'operator',
    provider: 'local',
    has_password: true,
    must_change_password: false,
    passkey_count: 0,
    token_count: 0,
    disabled: false,
    ...p,
  });
  let users: AuthUser[];
  beforeEach(() => {
    users = [user({ id: 'u1', username: 'admin', role: 'admin' }), user({ id: 'u2', username: 'bob', passkey_count: 2, token_count: 1 })];
    be.on('GET', '/auth/users', () => ({ items: users }));
    be.on('GET', '/auth/settings', () => ({ webauthn: { rp_id: '', rp_display_name: 'csd', origins: [] }, policy: { require_passkey: 'off' }, session: { idle_timeout: '8h', max_lifetime: '168h' } }));
  });
  const view = () =>
    render(
      <>
        <UsersView />
        <DialogHost />
        <ToastHost />
      </>,
    );
  const rowOf = async (name: string) => {
    await screen.findByText('bob');
    const rows = screen.getAllByRole('row');
    return rows.find((r) => r.querySelector('td')?.textContent?.trim().split(' ')[0] === name) as HTMLElement;
  };

  it('lists users with status and prevents deleting yourself', async () => {
    view();
    const self = await rowOf('admin');
    expect(within(self).getByText('you')).toBeTruthy();
    expect((within(self).getByRole('button', { name: 'Delete' }) as HTMLButtonElement).disabled).toBe(true);
    const bob = await rowOf('bob');
    expect((within(bob).getByRole('button', { name: 'Remove passkeys' }) as HTMLButtonElement).disabled).toBe(false);
  });

  it('creates a user with a generated password and shows it once', async () => {
    be.on('POST', '/auth/users', () => ({ user: user({ id: 'u3', username: 'carol', must_change_password: true }), initial_password: 'Gen3rated-Pass' }));
    view();
    fireEvent.click(await screen.findByRole('button', { name: /New user/ }));
    input('Username', 'carol');
    fireEvent.change(screen.getByLabelText('Role'), { target: { value: 'viewer' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    const dlg = await screen.findByTestId('secret-dialog');
    expect(within(dlg).getByTestId('secret-value').textContent).toBe('Gen3rated-Pass');
    expect(dlg.textContent).toMatch(/only once/);
    expect(be.calls.find((c) => c.method === 'POST' && c.path === '/auth/users')!.body).toEqual({ username: 'carol', role: 'viewer' });
    fireEvent.click(within(dlg).getByRole('button', { name: 'Done' }));
    expect(screen.queryByTestId('secret-dialog')).toBeNull();
    expect(document.body.textContent).not.toContain('Gen3rated-Pass');
  });

  it('create form validates username and explicit password', async () => {
    view();
    fireEvent.click(await screen.findByRole('button', { name: /New user/ }));
    input('Username', 'bad name!');
    expect((screen.getByRole('button', { name: 'Create' }) as HTMLButtonElement).disabled).toBe(true);
    input('Username', 'dave');
    input('Initial password', 'short');
    expect(screen.getByText(/at least 10 characters/)).toBeTruthy();
    input('Initial password', 'long-enough-pass');
    expect((screen.getByRole('button', { name: 'Create' }) as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(dialogs.value).toHaveLength(0);
    expect(validateUserForm({ username: 'abcdefghij', display_name: '', role: 'viewer', password: 'ABCDEFGHIJ' }, true)).toMatch(/must not equal the username/);
    expect(validateUserForm({ username: '', display_name: '', role: 'viewer', password: '' }, false)).toBeNull();
  });

  it('edits display name and role (sends only changes)', async () => {
    be.on('PATCH', '/auth/users/u2', (b) => ({ ...users[1], ...(b as object) }));
    view();
    fireEvent.click(within(await rowOf('bob')).getByRole('button', { name: 'Edit' }));
    input('Display name', 'Bob B');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PATCH')).toBe(true));
    expect(be.calls.find((c) => c.method === 'PATCH')!.body).toEqual({ display_name: 'Bob B' });
  });

  it('disables (with confirmation) and enables a user', async () => {
    be.on('PATCH', '/auth/users/u2', (b) => ({ ...users[1], ...(b as object) }));
    view();
    fireEvent.click(within(await rowOf('bob')).getByRole('button', { name: 'Disable' }));
    await answer(true);
    await waitFor(() => expect(be.calls.find((c) => c.method === 'PATCH')?.body).toEqual({ disabled: true }));
    users[1] = { ...users[1]!, disabled: true };
    cleanup();
    view();
    fireEvent.click(within(await rowOf('bob')).getByRole('button', { name: 'Enable' }));
    await waitFor(() => expect(be.calls.filter((c) => c.method === 'PATCH').at(-1)!.body).toEqual({ disabled: false }));
  });

  it('surfaces the last-admin 409 conflict', async () => {
    be.on('PATCH', '/auth/users/u1', () => err(409, 'conflict', 'cannot disable the last enabled admin'));
    view();
    fireEvent.click(within(await rowOf('admin')).getByRole('button', { name: 'Disable' }));
    await answer(true);
    await waitFor(() => expect(toasts.value.some((t) => /last enabled admin/.test(t.text))).toBe(true));
  });

  it('resets a password and shows the generated one', async () => {
    be.on('POST', '/auth/users/u2/password', () => ({ initial_password: 'Reset-Pass-123' }));
    view();
    fireEvent.click(within(await rowOf('bob')).getByRole('button', { name: 'Reset password' }));
    await answer(true);
    expect((await screen.findByTestId('secret-value')).textContent).toBe('Reset-Pass-123');
  });

  it('removes passkeys after confirmation; reports none', async () => {
    be.on('GET', '/auth/users/u2/passkeys', () => ({ items: [{ id: 'k1', name: 'A' }, { id: 'k2', name: 'B' }] }));
    be.on('DELETE', '/auth/users/u2/passkeys/k1', () => ({ status: 204 }));
    be.on('DELETE', '/auth/users/u2/passkeys/k2', () => ({ status: 204 }));
    view();
    fireEvent.click(within(await rowOf('bob')).getByRole('button', { name: 'Remove passkeys' }));
    await answer(true);
    await waitFor(() => expect(be.calls.filter((c) => c.method === 'DELETE')).toHaveLength(2));

    be.on('GET', '/auth/users/u2/passkeys', () => ({ items: [] }));
    fireEvent.click(within(await rowOf('bob')).getByRole('button', { name: 'Remove passkeys' }));
    await waitFor(() => expect(toasts.value.some((t) => /has no passkeys/.test(t.text))).toBe(true));
  });

  it('deleting a user requires typing the username', async () => {
    be.on('DELETE', '/auth/users/u2', () => ({ status: 204 }));
    view();
    fireEvent.click(within(await rowOf('bob')).getByRole('button', { name: 'Delete' }));
    const confirm = (await screen.findByRole('button', { name: 'Delete user' })) as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('confirmation text'), { target: { value: 'bob' } });
    expect(confirm.disabled).toBe(false);
    fireEvent.click(confirm);
    await waitFor(() => expect(be.calls.some((c) => c.method === 'DELETE' && c.path === '/auth/users/u2')).toBe(true));
  });

  it('shows a load error', async () => {
    be.on('GET', '/auth/users', () => err(403, 'forbidden', 'requires admin role', { required_role: 'admin' }));
    view();
    expect((await screen.findByRole('alert')).textContent).toMatch(/requires admin role/);
  });

  it('showSecret resolves on Done', async () => {
    render(<DialogHost />);
    const p = showSecret('t', 'abc', 'note');
    fireEvent.click(await screen.findByRole('button', { name: 'Done' }));
    await p;
  });
});

describe('Authentication settings', () => {
  const settings = (rp: string) => ({ webauthn: { rp_id: rp, rp_display_name: 'csd', origins: ['https://csd.example.net'] }, policy: { require_passkey: 'off' }, session: { idle_timeout: '8h', max_lifetime: '168h' } });
  const panel = () =>
    render(
      <>
        <AuthSettingsPanel />
        <DialogHost />
        <ToastHost />
      </>,
    );
  const usersWith = (n: number) => () => ({ items: [{ id: 'u1', username: 'a', role: 'admin', passkey_count: n, token_count: 0, disabled: false }] });

  it('shows session timeouts read-only', async () => {
    be.on('GET', '/auth/settings', () => settings('csd.example.net'));
    be.on('GET', '/auth/users', usersWith(0));
    panel();
    await waitFor(() => expect(screen.getByTestId('session-timeouts').textContent).toMatch(/Idle timeout: 8h · Maximum lifetime: 168h/));
  });

  it('saves policy and RP changes without confirmation when no passkeys exist', async () => {
    be.on('GET', '/auth/settings', () => settings(''));
    be.on('GET', '/auth/users', usersWith(0));
    be.on('PUT', '/auth/settings', (b) => ({ ...(b as object), session: { idle_timeout: '8h', max_lifetime: '168h' } }));
    panel();
    const rp = await screen.findByLabelText('Relying party ID');
    fireEvent.input(rp, { target: { value: ' csd.example.net ' } });
    fireEvent.change(screen.getByLabelText('Second factor policy'), { target: { value: 'admins' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT')).toBe(true));
    const body = be.calls.find((c) => c.method === 'PUT')!.body as Record<string, unknown>;
    expect(body.confirm_invalidate).toBeUndefined();
    expect(body.session).toBeUndefined();
    expect(body.policy).toEqual({ require_passkey: 'admins' });
    expect((body.webauthn as { rp_id: string }).rp_id).toBe('csd.example.net');
    await waitFor(() => expect(toasts.value.some((t) => /saved/.test(t.text))).toBe(true));
  });

  it('changing the RP ID with existing passkeys needs explicit confirmation and sends confirm_invalidate', async () => {
    be.on('GET', '/auth/settings', () => settings('old.example.net'));
    be.on('GET', '/auth/users', usersWith(3));
    be.on('PUT', '/auth/settings', (b) => b);
    panel();
    fireEvent.input(await screen.findByLabelText('Relying party ID'), { target: { value: 'new.example.net' } });
    await screen.findByText(/invalidates 3 registered passkeys/);
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await screen.findByRole('button', { name: 'Change RP ID' });
    expect(be.calls.some((c) => c.method === 'PUT')).toBe(false);
    fireEvent.input(screen.getByLabelText('confirmation text'), { target: { value: 'INVALIDATE' } });
    fireEvent.click(screen.getByRole('button', { name: 'Change RP ID' }));
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT')).toBe(true));
    expect((be.calls.find((c) => c.method === 'PUT')!.body as { confirm_invalidate: boolean }).confirm_invalidate).toBe(true);
  });

  it('cancelling the confirmation sends nothing', async () => {
    be.on('GET', '/auth/settings', () => settings('old.example.net'));
    be.on('GET', '/auth/users', usersWith(1));
    panel();
    fireEvent.input(await screen.findByLabelText('Relying party ID'), { target: { value: 'new.example.net' } });
    await screen.findByText(/invalidates 1 registered passkey;/);
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await answer(false);
    await tick(5);
    expect(be.calls.some((c) => c.method === 'PUT')).toBe(false);
  });

  it('a server 409 on an unconfirmed RP change is confirmed and retried', async () => {
    be.on('GET', '/auth/settings', () => settings('old.example.net'));
    be.on('GET', '/auth/users', usersWith(0)); // the UI could not see the passkeys
    let n = 0;
    be.on('PUT', '/auth/settings', (b) => (n++ === 0 ? err(409, 'conflict', 'passkeys would be invalidated') : b));
    panel();
    fireEvent.input(await screen.findByLabelText('Relying party ID'), { target: { value: 'new.example.net' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await screen.findByRole('button', { name: 'Change RP ID' });
    fireEvent.input(screen.getByLabelText('confirmation text'), { target: { value: 'INVALIDATE' } });
    fireEvent.click(screen.getByRole('button', { name: 'Change RP ID' }));
    await waitFor(() => expect(n).toBe(2));
    expect((be.calls.filter((c) => c.method === 'PUT')[1]!.body as { confirm_invalidate: boolean }).confirm_invalidate).toBe(true);
  });

  it('save errors are toasted; revert discards the draft', async () => {
    be.on('GET', '/auth/settings', () => settings('csd.example.net'));
    be.on('GET', '/auth/users', usersWith(0));
    be.on('PUT', '/auth/settings', () => err(400, 'invalid_argument', 'rp_id must be a hostname'));
    panel();
    fireEvent.input(await screen.findByLabelText('Relying party ID'), { target: { value: '192.0.2.1' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(toasts.value.some((t) => /rp_id must be a hostname/.test(t.text))).toBe(true));
    fireEvent.click(screen.getByRole('button', { name: 'Revert' }));
    expect((screen.getByLabelText('Relying party ID') as HTMLInputElement).value).toBe('csd.example.net');
  });

  it('helpers', () => {
    expect(formatTimeout(28800)).toBe('8 h');
    expect(formatTimeout(90)).toBe('90 s');
    expect(formatTimeout('8h')).toBe('8h');
    expect(formatTimeout(undefined)).toBe('n/a');
    expect(POLICY_OPTIONS.map((o) => o.value)).toEqual(['off', 'admins', 'all']);
    const s = settingsBody({ webauthn: { rp_id: 'a', rp_display_name: 'b', origins: [' x ', ''] }, policy: { require_passkey: 'all' }, session: { idle_timeout: 1, max_lifetime: 2 } }, true);
    expect(s).toEqual({ webauthn: { rp_id: 'a', rp_display_name: 'b', origins: ['x'] }, policy: { require_passkey: 'all' }, confirm_invalidate: true });
  });
});

describe('role-aware UI', () => {
  it('Users & Access is only visible to admins', () => {
    expect(visibleViews(true).some((v) => v.id === 'users')).toBe(true);
    expect(visibleViews(false).some((v) => v.id === 'users')).toBe(false);
    expect(visibleViews(false).some((v) => v.id === 'account')).toBe(true);
  });

  it('sidebar hides Users for operators, shows it for admins, and shows the user chip', async () => {
    be.on('GET', '/adapters', () => ({ items: [] }));
    setMe({ ...TEST_ME, role: 'operator', username: 'op', display_name: '' });
    const { unmount } = render(<App />);
    expect(screen.queryByRole('button', { name: /Users & Access/ })).toBeNull();
    expect(screen.getByText('op')).toBeTruthy();
    unmount();
    setMe(TEST_ME);
    render(<App />);
    expect(screen.getByRole('button', { name: /Users & Access/ })).toBeTruthy();
  });

  it('a non-admin who navigates to users sees a placeholder, not the page', () => {
    be.on('GET', '/adapters', () => ({ items: [] }));
    setMe({ ...TEST_ME, role: 'viewer' });
    currentView.value = 'users';
    render(<App />);
    expect(screen.queryByRole('tab', { name: 'Authentication' })).toBeNull();
    currentView.value = 'terminals';
  });

  it('UserChip navigates to Account and signs out; renders nothing when anonymous', async () => {
    be.on('POST', '/auth/logout', () => ({ status: 204 }));
    const { container, unmount } = render(<UserChip />);
    fireEvent.click(screen.getByTitle('Account'));
    expect(currentView.value).toBe('account');
    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }));
    await waitFor(() => expect(authStatus.value).toBe('anonymous'));
    unmount();
    const r = render(<UserChip />);
    expect(r.container.textContent).toBe('');
    expect(container).toBeTruthy();
    currentView.value = 'terminals';
  });

  it('viewers cannot send terminal input (routeInput drops it with a notice)', () => {
    setMe({ ...TEST_ME, role: 'viewer' });
    routeInput('pane-x', new Uint8Array([97]));
    expect(toasts.value.some((t) => /Read-only/.test(t.text))).toBe(true);
  });
});

describe('ApiClient 403 required_role toast via attempt()', () => {
  it('uses the "requires <role> role" text', async () => {
    const { attempt } = await import('../../state/toasts');
    be.on('POST', '/devices', () => err(403, 'forbidden', 'forbidden', { required_role: 'operator' }));
    await attempt(() => be.api.post('/devices', {}), 'Save');
    expect(toasts.value.at(-1)!.text).toBe('Save: requires operator role');
  });
});
