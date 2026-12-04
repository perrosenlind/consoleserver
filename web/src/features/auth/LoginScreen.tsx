// Full-screen sign-in: password (+ optional passkey second factor), passwordless
// passkey button and conditional-mediation autofill. Replaces the shell while signed out.

import { useEffect, useRef, useState } from 'preact/hooks';
import { authApi } from '../../api/auth';
import { API_BASE, ApiError } from '../../api/client';
import type { AuthProvider, AuthProviders, CeremonyStart } from '../../api/types';
import { conditionalMediationAvailable, isAbort, passkeysSupported, webauthnErrorText } from '../../api/webauthn';
import { finishSecondFactor, loginErrorText, passkeyLogin, passwordLogin, providersAvailableText } from '../../state/auth';
import { Icon } from '../../ui/Icon';

export function splitProviders(p: AuthProviders | null): { password: AuthProvider[]; redirect: AuthProvider[] } {
  const list = p?.providers ?? [{ id: 'local', kind: 'local', display_name: 'Local', type: 'password' }];
  return { password: list.filter((x) => x.type === 'password'), redirect: list.filter((x) => x.type !== 'password') };
}

export function redirectUrl(id: string): string {
  return `${API_BASE}/auth/providers/${encodeURIComponent(id)}/begin`;
}

const MAX_AUTOFILL_RESTARTS = 3;

export function LoginScreen({ compact = false }: { compact?: boolean }) {
  const [providers, setProviders] = useState<AuthProviders | null>(null);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [provider, setProvider] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [second, setSecond] = useState<CeremonyStart | null>(null);
  const [autofill, setAutofill] = useState(0);
  const pending = useRef<AbortController | null>(null);
  const alive = useRef(true);

  const abortPending = () => {
    pending.current?.abort();
    pending.current = null;
  };

  useEffect(() => {
    alive.current = true;
    authApi
      .providers()
      .then((p) => alive.current && setProviders(p))
      .catch(() => undefined);
    return () => {
      alive.current = false;
      abortPending();
    };
  }, []);

  const passkeysOk = !!providers?.passkeys.available && passkeysSupported();
  const { password: pwProviders, redirect } = splitProviders(providers);

  // Conditional mediation (passkey autofill on the username field). One request may be pending at a time.
  useEffect(() => {
    if (!passkeysOk || second) return;
    let cancelled = false;
    const ac = new AbortController();
    void (async () => {
      if (!(await conditionalMediationAvailable()) || cancelled) return;
      pending.current = ac;
      try {
        await passkeyLogin({ signal: ac.signal, conditional: true });
      } catch (e) {
        if (cancelled || isAbort(e)) return;
        // The ceremony may have expired (5 min) or the server refused: start over a few times.
        if (e instanceof ApiError && autofill < MAX_AUTOFILL_RESTARTS) setAutofill((n) => n + 1);
      }
    })();
    return () => {
      cancelled = true;
      ac.abort();
    };
  }, [passkeysOk, !!second, autofill]);

  const runSecondFactor = async (c: CeremonyStart) => {
    setBusy(true);
    setError(null);
    const ac = new AbortController();
    pending.current = ac;
    try {
      await finishSecondFactor(c, ac.signal);
    } catch (e) {
      if (!isAbort(e) && alive.current) setError(e instanceof ApiError ? loginErrorText(e) : webauthnErrorText(e));
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  const submit = async (e: Event) => {
    e.preventDefault();
    if (busy || !username.trim() || !password) return;
    abortPending();
    setBusy(true);
    setError(null);
    try {
      const r = await passwordLogin(username, password, provider || (pwProviders.length > 1 ? pwProviders[0]?.id : undefined));
      if (r.kind === 'second_factor' && alive.current) {
        setPassword('');
        setSecond(r.ceremony);
        setBusy(false);
        void runSecondFactor(r.ceremony);
        return;
      }
    } catch (err) {
      if (alive.current) setError(loginErrorText(err));
    }
    if (alive.current) setBusy(false);
  };

  const usePasskey = async () => {
    if (busy) return;
    abortPending();
    setBusy(true);
    setError(null);
    const ac = new AbortController();
    pending.current = ac;
    try {
      await passkeyLogin({ signal: ac.signal });
    } catch (err) {
      if (!isAbort(err) && alive.current) setError(err instanceof ApiError ? loginErrorText(err) : webauthnErrorText(err));
    } finally {
      if (alive.current) {
        setBusy(false);
        if (passkeysOk) setAutofill((n) => n + 1); // re-arm autofill after the explicit ceremony
      }
    }
  };

  const cancelSecond = () => {
    abortPending();
    setSecond(null);
    setError(null);
    setBusy(false);
  };

  const hint = providersAvailableText(providers);

  return (
    <div class={`auth-screen${compact ? ' compact' : ''}`}>
      <div class="auth-card">
        <div class="auth-brand">
          <span class="brand-mark">▍</span>
          <span>csd</span>
        </div>
        {compact && <p class="muted small">Signed out. Sign in here or in the main window.</p>}
        {second ? (
          <div class="auth-step" data-testid="second-factor">
            <h1>Use your passkey</h1>
            <p class="muted">This account requires a passkey as a second factor. Follow your browser or security key prompt.</p>
            {error && (
              <div class="field-error" role="alert">
                {error}
              </div>
            )}
            <div class="auth-actions">
              <button type="button" class="btn" onClick={cancelSecond}>
                Back
              </button>
              <button type="button" class="btn btn-primary" disabled={busy} onClick={() => void runSecondFactor(second)}>
                <Icon name="lock" /> {busy ? 'Waiting…' : 'Try again'}
              </button>
            </div>
          </div>
        ) : (
          <form class="auth-step" onSubmit={submit}>
            <h1>Sign in</h1>
            {pwProviders.length > 1 && (
              <label class="field">
                <span>Identity provider</span>
                <select value={provider || pwProviders[0]?.id} onChange={(e) => setProvider((e.target as HTMLSelectElement).value)} aria-label="Identity provider">
                  {pwProviders.map((p) => (
                    <option value={p.id}>{p.display_name}</option>
                  ))}
                </select>
              </label>
            )}
            <label class="field">
              <span>Username</span>
              <input
                name="username"
                autoFocus
                autoComplete="username webauthn"
                autoCapitalize="none"
                spellcheck={false}
                value={username}
                onInput={(e) => setUsername((e.target as HTMLInputElement).value)}
                aria-label="Username"
              />
            </label>
            <label class="field">
              <span>Password</span>
              <input name="password" type="password" autoComplete="current-password" value={password} onInput={(e) => setPassword((e.target as HTMLInputElement).value)} aria-label="Password" />
            </label>
            {error && (
              <div class="field-error" role="alert">
                {error}
              </div>
            )}
            <button type="submit" class="btn btn-primary auth-submit" disabled={busy || !username.trim() || !password}>
              {busy ? 'Signing in…' : 'Sign in'}
            </button>
            {passkeysOk && (
              <button type="button" class="btn auth-submit" disabled={busy} onClick={() => void usePasskey()}>
                <Icon name="lock" /> Sign in with a passkey
              </button>
            )}
            {hint && (
              <p class="muted small auth-hint" data-testid="passkey-hint">
                {hint}
              </p>
            )}
            {redirect.map((p) => (
              <a class="btn auth-submit" href={redirectUrl(p.id)}>
                Sign in with {p.display_name}
              </a>
            ))}
          </form>
        )}
      </div>
    </div>
  );
}
