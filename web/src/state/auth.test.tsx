import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, errorText } from '../api/client';
import type { Me } from '../api/types';
import { resetAll, TEST_ME, tick, answer, type FakeBackend } from '../test/fakes';
import { dialogs } from '../ui/dialogs';
import { refreshAll } from './data';
import {
  authBootError,
  authStatus,
  bootAuth,
  canWriteTerminal,
  finishSecondFactor,
  formatWait,
  handleUnauthenticated,
  isAdmin,
  listenAuthChannel,
  loginErrorText,
  me,
  needsFresh,
  passkeyLogin,
  passwordLogin,
  probeAuth,
  providersAvailableText,
  refreshMe,
  registerPasskey,
  resetAuth,
  setMe,
  signOut,
  validateNewPassword,
  withFresh,
} from './auth';

let be: FakeBackend;
const unauth = () => ({ status: 401, body: { error: { code: 'unauthenticated', message: 'no session' } } });
const forbidden = (details: Record<string, unknown>, message = 'nope') => ({ status: 403, body: { error: { code: 'forbidden', message, details } } });
const opts = { publicKey: { challenge: 'AQID', allowCredentials: [] } };

function stubCredentials(value: unknown) {
  Object.defineProperty(navigator, 'credentials', { value, configurable: true });
  vi.stubGlobal('PublicKeyCredential', class {});
}
const assertion = {
  id: 'c',
  rawId: new Uint8Array([1]).buffer,
  type: 'public-key',
  getClientExtensionResults: () => ({}),
  response: { clientDataJSON: new Uint8Array([1]).buffer, authenticatorData: new Uint8Array([2]).buffer, signature: new Uint8Array([3]).buffer, userHandle: null },
};

beforeEach(() => {
  be = resetAll();
});
afterEach(() => {
  vi.unstubAllGlobals();
  delete (navigator as unknown as Record<string, unknown>)['credentials'];
  resetAll();
});

describe('status transitions', () => {
  it('setMe derives authenticated vs restricted', () => {
    setMe({ ...TEST_ME });
    expect(authStatus.value).toBe('authenticated');
    setMe({ ...TEST_ME, must_change_password: true });
    expect(authStatus.value).toBe('restricted');
    setMe({ ...TEST_ME, passkey_enrollment_required: true });
    expect(authStatus.value).toBe('restricted');
    expect(isAdmin.value).toBe(true);
  });

  it('roles drive isAdmin and terminal write access', () => {
    setMe({ ...TEST_ME, role: 'viewer' });
    expect(isAdmin.value).toBe(false);
    expect(canWriteTerminal.value).toBe(false);
    setMe({ ...TEST_ME, role: 'operator' });
    expect(canWriteTerminal.value).toBe(true);
    resetAuth();
    expect(canWriteTerminal.value).toBe(true);
  });

  it('bootAuth: 200 authenticates, 401 goes anonymous, other errors stay unknown with a message', async () => {
    resetAuth();
    await bootAuth();
    expect(authStatus.value).toBe('authenticated');

    resetAuth();
    be.on('GET', '/auth/me', unauth);
    await bootAuth();
    expect(authStatus.value).toBe('anonymous');
    expect(me.value).toBeNull();

    resetAuth();
    be.on('GET', '/auth/me', () => ({ status: 503, body: { error: { code: 'unavailable', message: 'starting' } } }));
    await bootAuth();
    expect(authStatus.value).toBe('unknown');
    expect(authBootError.value).toMatch(/starting/);
  });

  it('bootAuth restricted when /auth/me carries a restriction flag', async () => {
    resetAuth();
    be.on('GET', '/auth/me', () => ({ ...TEST_ME, must_change_password: true }));
    await bootAuth();
    expect(authStatus.value).toBe('restricted');
  });

  it('refreshMe updates status after a restriction clears, and returns null on failure', async () => {
    setMe({ ...TEST_ME, must_change_password: true });
    expect((await refreshMe())?.username).toBe('admin');
    expect(authStatus.value).toBe('authenticated');
    be.on('GET', '/auth/me', unauth);
    expect(await refreshMe()).toBeNull();
    expect(authStatus.value).toBe('anonymous');
    resetAuth();
    be.on('GET', '/auth/me', () => ({ status: 503, body: { error: { code: 'unavailable', message: 'down' } } }));
    expect(await refreshMe()).toBeNull();
    expect(authBootError.value).toMatch(/down/);
  });

  it('signOut posts logout and goes anonymous even when the call fails', async () => {
    be.on('POST', '/auth/logout', () => ({ status: 204 }));
    await signOut();
    expect(be.calls.some((c) => c.method === 'POST' && c.path === '/auth/logout')).toBe(true);
    expect(authStatus.value).toBe('anonymous');
    setMe(TEST_ME);
    be.on('POST', '/auth/logout', unauth);
    await signOut();
    expect(authStatus.value).toBe('anonymous');
  });
});

describe('global 401 handling', () => {
  it('any API 401 flips to anonymous; several parallel 401s are idempotent', async () => {
    be.on('GET', '/adapters', unauth);
    be.on('GET', '/devices', unauth);
    be.on('GET', '/groups', unauth);
    be.on('GET', '/sessions', unauth);
    be.on('GET', '/system/info', unauth);
    const flips: string[] = [];
    const stop = authStatus.subscribe((s) => flips.push(s));
    await refreshAll();
    stop();
    expect(authStatus.value).toBe('anonymous');
    expect(flips.filter((s) => s === 'anonymous')).toHaveLength(1);
  });

  it('401 maps to the unauthenticated code even without an error envelope', async () => {
    be.on('GET', '/adapters', () => ({ status: 401, body: undefined }));
    await expect(be.api.get('/adapters')).rejects.toMatchObject({ code: 'unauthenticated', status: 401 });
    expect(authStatus.value).toBe('anonymous');
  });

  it('credential-check endpoints do not sign the user out on 401', async () => {
    be.on('POST', '/auth/login', unauth);
    be.on('POST', '/auth/me/password', unauth);
    be.on('POST', '/auth/me/reverify', unauth);
    await expect(be.api.post('/auth/login', {})).rejects.toBeInstanceOf(ApiError);
    await expect(be.api.post('/auth/me/password', {})).rejects.toBeInstanceOf(ApiError);
    await expect(be.api.post('/auth/me/reverify', {})).rejects.toBeInstanceOf(ApiError);
    expect(authStatus.value).toBe('authenticated');
  });

  it('403 password_change_required / passkey_enrollment_required re-reads /auth/me into the restricted flow', async () => {
    be.on('GET', '/adapters', () => forbidden({ reason: 'password_change_required' }));
    be.on('GET', '/auth/me', () => ({ ...TEST_ME, must_change_password: true }));
    await expect(be.api.get('/adapters')).rejects.toMatchObject({ reason: 'password_change_required' });
    await tick(5);
    expect(authStatus.value).toBe('restricted');

    setMe(TEST_ME);
    be.on('GET', '/adapters', () => forbidden({ reason: 'passkey_enrollment_required' }));
    be.on('GET', '/auth/me', () => ({ ...TEST_ME, passkey_enrollment_required: true }));
    await expect(be.api.get('/adapters')).rejects.toBeInstanceOf(ApiError);
    await tick(5);
    expect(authStatus.value).toBe('restricted');
  });

  it('role denial stays a normal error and reads "requires <role> role"', async () => {
    be.on('POST', '/devices', () => forbidden({ required_role: 'operator' }));
    let err: unknown;
    try {
      await be.api.post('/devices', {});
    } catch (e) {
      err = e;
    }
    expect(authStatus.value).toBe('authenticated');
    expect(errorText(err)).toBe('requires operator role');
    expect((err as ApiError).requiredRole).toBe('operator');
    expect(errorText(new ApiError(403, { code: 'forbidden', message: 'plain' }))).toBe('forbidden: plain');
  });

  it('probeAuth only probes while authenticated and is throttled', async () => {
    be.on('GET', '/auth/me', unauth);
    probeAuth(1_000_000);
    probeAuth(1_000_100); // throttled
    await tick(5);
    expect(be.calls.filter((c) => c.path === '/auth/me')).toHaveLength(1);
    expect(authStatus.value).toBe('anonymous');
    const n = be.calls.length;
    probeAuth(9_000_000); // not authenticated any more
    expect(be.calls.length).toBe(n);
  });

  it('handleUnauthenticated is a no-op when already anonymous', () => {
    handleUnauthenticated();
    handleUnauthenticated();
    expect(authStatus.value).toBe('anonymous');
  });
});

describe('login flows', () => {
  it('password login ok sets the user', async () => {
    resetAuth();
    be.on('POST', '/auth/login', (b) => ({ status: 'ok', user: { ...TEST_ME, username: (b as { username: string }).username } }));
    const r = await passwordLogin('  bob ', 'pw-pw-pw-pw');
    expect(r.kind).toBe('ok');
    expect(me.value?.username).toBe('bob');
    expect(authStatus.value).toBe('authenticated');
    expect(be.calls.at(-1)!.body).toEqual({ username: 'bob', password: 'pw-pw-pw-pw' });
  });

  it('sends the provider when chosen', async () => {
    be.on('POST', '/auth/login', () => ({ status: 'ok', user: TEST_ME }));
    await passwordLogin('a', 'b', 'local');
    expect((be.calls.at(-1)!.body as { provider: string }).provider).toBe('local');
  });

  it('passkey_required returns the ceremony without creating a session; finishing completes it', async () => {
    resetAuth();
    be.on('POST', '/auth/login', () => ({ status: 'passkey_required', ceremony_id: 'cer1', options: opts }));
    const r = await passwordLogin('admin', 'pw-pw-pw-pw');
    expect(r.kind).toBe('second_factor');
    expect(authStatus.value).toBe('unknown');
    if (r.kind !== 'second_factor') throw new Error('unreachable');

    const get = vi.fn().mockResolvedValue(assertion);
    stubCredentials({ get });
    be.on('POST', '/auth/login/passkey/finish', () => ({ status: 'ok', user: TEST_ME }));
    await finishSecondFactor(r.ceremony);
    const fin = be.calls.at(-1)!;
    expect(fin.path).toBe('/auth/login/passkey/finish');
    expect((fin.body as { ceremony_id: string }).ceremony_id).toBe('cer1');
    expect((fin.body as { credential: { rawId: string } }).credential.rawId).toBe('AQ');
    expect(authStatus.value).toBe('authenticated');
  });

  it('passwordless login runs begin -> get -> finish; conditional mediation passes the flag', async () => {
    resetAuth();
    const get = vi.fn().mockResolvedValue(assertion);
    stubCredentials({ get });
    be.on('POST', '/auth/login/passkey/begin', () => ({ ceremony_id: 'c2', options: opts }));
    be.on('POST', '/auth/login/passkey/finish', () => ({ status: 'ok', user: TEST_ME }));
    await passkeyLogin({ conditional: true });
    expect((get.mock.calls[0]![0] as { mediation: string }).mediation).toBe('conditional');
    expect(authStatus.value).toBe('authenticated');
  });

  it('login error texts: bad credentials, lockout, configuration, network', () => {
    expect(loginErrorText(new ApiError(401, { code: 'unauthenticated', message: 'x' }))).toBe('Incorrect username or password.');
    expect(loginErrorText(new ApiError(429, { code: 'resource_limit', message: 'x', details: { retry_after_s: 30 } }))).toBe('Too many attempts. Try again in 30 s.');
    expect(loginErrorText(new ApiError(429, { code: 'resource_limit', message: 'x', details: { retry_after_s: 600 } }))).toBe('Too many attempts. Try again in 10 min.');
    expect(loginErrorText(new ApiError(429, { code: 'resource_limit', message: 'x' }))).toBe('Too many attempts. Try again later.');
    expect(loginErrorText(new ApiError(409, { code: 'conflict', message: 'x', details: { reason: 'passkeys_not_configured' } }))).toMatch(/not configured/);
    expect(loginErrorText(new ApiError(0, { code: 'unavailable', message: 'net' }))).toBe('Cannot reach the server.');
    expect(loginErrorText(new Error('weird'))).toBe('weird');
    expect(formatWait(1.2)).toBe('2 s');
  });

  it('explains why passkeys are unavailable', () => {
    expect(providersAvailableText(null)).toBeNull();
    expect(providersAvailableText({ providers: [], passkeys: { available: true, rp_id: 'x' } })).toBeNull();
    const t = providersAvailableText({ providers: [], passkeys: { available: false, rp_id: '', reason: 'No RP ID configured.' } });
    expect(t).toMatch(/No RP ID configured/);
    expect(t).toMatch(/IP addresses cannot use passkeys/);
    expect(providersAvailableText({ providers: [], passkeys: { available: false } })).toMatch(/hostname/);
  });
});

describe('password policy', () => {
  it.each([
    ['short', 'short', 'admin', /at least 10/],
    ['x'.repeat(257), 'x'.repeat(257), 'admin', /at most 256/],
    ['Administrator', 'Administrator', 'administrator', /username/],
    ['long-enough-1', 'different-123', 'admin', /do not match/],
  ])('rejects %s', (pw, conf, user, re) => {
    expect(validateNewPassword(pw, conf, user)).toMatch(re);
  });
  it('accepts a valid password', () => {
    expect(validateNewPassword('long-enough-1', 'long-enough-1', 'admin')).toBeNull();
  });
});

describe('fresh sessions', () => {
  const stale = (msg = 'session not fresh') => new ApiError(403, { code: 'forbidden', message: msg, details: { reason: 'fresh_session_required' } });
  it('needsFresh recognises reasons and messages, not other 403s', () => {
    expect(needsFresh(stale())).toBe(true);
    expect(needsFresh(new ApiError(403, { code: 'forbidden', message: 'please re-verify' }))).toBe(true);
    expect(needsFresh(new ApiError(403, { code: 'forbidden', message: 'requires admin role', details: { required_role: 'admin' } }))).toBe(false);
    expect(needsFresh(new ApiError(401, { code: 'unauthenticated', message: 'fresh' }))).toBe(false);
    expect(needsFresh(new Error('fresh'))).toBe(false);
  });

  it('withFresh passes through success and non-fresh errors', async () => {
    expect(await withFresh(async () => 5)).toBe(5);
    await expect(
      withFresh(async () => {
        throw new Error('other');
      }),
    ).rejects.toThrow('other');
  });

  it('withFresh asks for the password, reverifies and retries once', async () => {
    be.on('POST', '/auth/me/reverify', () => ({ status: 204 }));
    let n = 0;
    const p = withFresh(async () => {
      if (n++ === 0) throw stale();
      return 'done';
    });
    await answer('my-password');
    expect(await p).toBe('done');
    const rv = be.calls.find((c) => c.path === '/auth/me/reverify')!;
    expect(rv.body).toEqual({ password: 'my-password' });
    expect(n).toBe(2);
  });

  it('withFresh resolves undefined when the password prompt is cancelled', async () => {
    const p = withFresh(async () => {
      throw stale();
    });
    await answer(null);
    expect(await p).toBeUndefined();
    expect(dialogs.value).toHaveLength(0);
  });
});

describe('registerPasskey', () => {
  it('begin -> create -> finish', async () => {
    const create = vi.fn().mockResolvedValue({
      id: 'n',
      rawId: new Uint8Array([1]).buffer,
      type: 'public-key',
      getClientExtensionResults: () => ({}),
      response: { clientDataJSON: new Uint8Array([1]).buffer, attestationObject: new Uint8Array([2]).buffer, getTransports: () => [] },
    });
    stubCredentials({ create });
    be.on('POST', '/auth/me/passkeys/begin', () => ({ ceremony_id: 'c9', options: { publicKey: { challenge: 'AQ', user: { id: 'AQ', name: 'a', displayName: 'a' } } } }));
    be.on('POST', '/auth/me/passkeys/finish', () => ({ id: 'p1', name: 'Laptop' }));
    const k = await registerPasskey(' Laptop ');
    expect(k.id).toBe('p1');
    expect(be.calls.find((c) => c.path === '/auth/me/passkeys/begin')!.body).toEqual({ name: 'Laptop' });
  });
});

describe('auth channel', () => {
  it('follows login/logout messages from other windows', async () => {
    const sent: { onmessage?: (e: { data: unknown }) => void }[] = [];
    class FakeBC {
      onmessage?: (e: { data: unknown }) => void;
      constructor() {
        sent.push(this);
      }
      postMessage() {}
      close() {}
    }
    vi.stubGlobal('BroadcastChannel', FakeBC);
    const stop = listenAuthChannel();
    sent[0]!.onmessage!({ data: { t: 'logout' } });
    expect(authStatus.value).toBe('anonymous');
    sent[0]!.onmessage!({ data: { t: 'login' } });
    await tick(5);
    expect(authStatus.value).toBe('authenticated');
    sent[0]!.onmessage!({ data: null });
    stop();
  });
  it('is inert without BroadcastChannel', () => {
    vi.stubGlobal('BroadcastChannel', undefined);
    expect(() => listenAuthChannel()()).not.toThrow();
  });
});

describe('Me typing', () => {
  it('TEST_ME is a valid Me', () => {
    const m: Me = TEST_ME;
    expect(m.role).toBe('admin');
  });
});
