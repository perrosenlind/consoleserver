// Screens for a session that may not use the app yet: forced password change and
// forced passkey enrolment (ADR-028 §2, §7). The server re-checks every request.

import { useEffect, useState } from 'preact/hooks';
import { authApi } from '../../api/auth';
import { errorText } from '../../api/client';
import type { AuthProviders } from '../../api/types';
import { passkeysSupported, webauthnErrorText } from '../../api/webauthn';
import { me, MIN_PASSWORD, providersAvailableText, refreshMe, registerPasskey, signOut, validateNewPassword } from '../../state/auth';
import { toast } from '../../state/toasts';

export function ForcedPasswordChange({ username }: { username: string }) {
  const [cur, setCur] = useState('');
  const [pw, setPw] = useState('');
  const [conf, setConf] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const invalid = cur ? validateNewPassword(pw, conf, username) : 'Enter your current password.';
  const submit = async (e: Event) => {
    e.preventDefault();
    if (invalid || busy) return;
    setBusy(true);
    setError(null);
    try {
      await authApi.changePassword(cur, pw);
      toast('Password changed', 'success');
      await refreshMe();
    } catch (err) {
      setError(errorText(err));
    }
    setBusy(false);
  };
  return (
    <form class="auth-step" onSubmit={submit}>
      <h1>Choose a new password</h1>
      <p class="muted">You must set your own password before continuing. At least {MIN_PASSWORD} characters, and not your username.</p>
      <label class="field">
        <span>Current password</span>
        <input type="password" autoFocus autoComplete="current-password" value={cur} onInput={(e) => setCur((e.target as HTMLInputElement).value)} aria-label="Current password" />
      </label>
      <label class="field">
        <span>New password</span>
        <input type="password" autoComplete="new-password" value={pw} onInput={(e) => setPw((e.target as HTMLInputElement).value)} aria-label="New password" />
      </label>
      <label class="field">
        <span>Confirm new password</span>
        <input type="password" autoComplete="new-password" value={conf} onInput={(e) => setConf((e.target as HTMLInputElement).value)} aria-label="Confirm new password" />
      </label>
      {(error || (pw && invalid)) && (
        <div class="field-error" role="alert">
          {error ?? invalid}
        </div>
      )}
      <button type="submit" class="btn btn-primary auth-submit" disabled={!!invalid || busy}>
        {busy ? 'Saving…' : 'Change password'}
      </button>
    </form>
  );
}

export function ForcedPasskeyEnrollment() {
  const [name, setName] = useState('My passkey');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [providers, setProviders] = useState<AuthProviders | null>(null);
  useEffect(() => {
    authApi
      .providers()
      .then(setProviders)
      .catch(() => undefined);
  }, []);
  const hint = providersAvailableText(providers);
  const submit = async (e: Event) => {
    e.preventDefault();
    if (busy || !name.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await registerPasskey(name);
      toast('Passkey registered', 'success');
      await refreshMe();
    } catch (err) {
      setError(typeof (err as { code?: unknown })?.code === 'string' ? errorText(err) : webauthnErrorText(err));
    }
    setBusy(false);
  };
  return (
    <form class="auth-step" onSubmit={submit}>
      <h1>Register a passkey</h1>
      <p class="muted">Your administrator requires a passkey (WebAuthn) for this account. Register one to continue.</p>
      {!passkeysSupported() && <div class="field-error">This browser or page does not support passkeys (they need HTTPS with a trusted certificate).</div>}
      <label class="field">
        <span>Passkey name</span>
        <input autoFocus value={name} maxLength={64} onInput={(e) => setName((e.target as HTMLInputElement).value)} aria-label="Passkey name" />
      </label>
      {error && (
        <div class="field-error" role="alert">
          {error}
        </div>
      )}
      {hint && <p class="muted small">{hint}</p>}
      <button type="submit" class="btn btn-primary auth-submit" disabled={busy || !name.trim()}>
        {busy ? 'Waiting for your authenticator…' : 'Register passkey'}
      </button>
    </form>
  );
}

/** Chains the two restricted steps: password first, then passkey. */
export function RestrictedScreen() {
  const m = me.value;
  if (!m) return null;
  return (
    <div class="auth-screen">
      <div class="auth-card" data-testid="restricted">
        <div class="auth-brand">
          <span class="brand-mark">▍</span>
          <span>csd</span>
          <span class="muted small">{m.username}</span>
        </div>
        {m.must_change_password ? <ForcedPasswordChange username={m.username} /> : <ForcedPasskeyEnrollment />}
        <button type="button" class="btn btn-sm auth-link" onClick={() => void signOut()}>
          Sign out
        </button>
      </div>
    </div>
  );
}
