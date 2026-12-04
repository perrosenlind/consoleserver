// Authentication state (ADR-028): who is signed in, whether the session is usable, and the
// login / second-factor flows. The UI shell is gated on `authStatus` (AuthGate.tsx), so a
// flip to 'anonymous' unmounts the shell, which stops every poll and stream reconnect loop.

import { computed, signal } from '@preact/signals';
import { authApi } from '../api/auth';
import { ApiError, authEvents, errorText } from '../api/client';
import type { AuthProviders, CeremonyStart, LoginResult, Me, PasskeyItem, Role } from '../api/types';
import { createCredential, getAssertion } from '../api/webauthn';
import { promptDialog } from '../ui/dialogs';

/** unknown = startup probe pending/failed; restricted = must change password or enrol a passkey first. */
export type AuthStatus = 'unknown' | 'anonymous' | 'authenticated' | 'restricted';

export const me = signal<Me | null>(null);
export const authStatus = signal<AuthStatus>('unknown');
/** Set when the startup probe failed for a reason other than 401 (backend down, network). */
export const authBootError = signal<string | null>(null);

export const role = computed<Role | null>(() => me.value?.role ?? null);
export const isAdmin = computed(() => me.value?.role === 'admin');
/** Viewers cannot type into terminals (the server enforces it too). */
export const canWriteTerminal = computed(() => me.value === null || me.value.role !== 'viewer');

export const AUTH_CHANNEL = 'csd-auth';

export function resetAuth(): void {
  me.value = null;
  authStatus.value = 'unknown';
  authBootError.value = null;
}

function post(t: 'login' | 'logout'): void {
  if (typeof BroadcastChannel !== 'function') return;
  const ch = new BroadcastChannel(AUTH_CHANNEL);
  ch.postMessage({ t });
  ch.close();
}

/** Records a (re)validated identity and derives the status from the restriction flags. */
export function setMe(m: Me): void {
  me.value = m;
  authBootError.value = null;
  authStatus.value = m.must_change_password || m.passkey_enrollment_required ? 'restricted' : 'authenticated';
}

/** Idempotent: one poll fires several requests and all of them may report 401. */
export function handleUnauthenticated(): void {
  if (authStatus.value === 'anonymous') return;
  me.value = null;
  authBootError.value = null;
  authStatus.value = 'anonymous';
}

/** Startup probe (and re-probe after another window signed in/out). */
export async function bootAuth(): Promise<void> {
  try {
    setMe(await authApi.me());
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) {
      handleUnauthenticated();
      return;
    }
    // Backend down / unexpected: do not pretend to be signed out; let the user retry.
    authBootError.value = errorText(e);
  }
}

/** Re-read /auth/me (after a password change or passkey enrolment, which clear restrictions server-side). */
export async function refreshMe(): Promise<Me | null> {
  try {
    const m = await authApi.me();
    setMe(m);
    return m;
  } catch (e) {
    if (!(e instanceof ApiError && e.status === 401)) authBootError.value = errorText(e);
    return null;
  }
}

export async function signOut(): Promise<void> {
  try {
    await authApi.logout();
  } catch {
    /* the cookie may already be gone */
  }
  handleUnauthenticated();
  post('logout');
}

/** Routes the client-side restricted flow from a 403 on any request. */
authEvents.onUnauthenticated = handleUnauthenticated;
authEvents.onRestricted = () => void refreshMe();

let lastProbe = 0;
/**
 * A browser cannot read the HTTP status of a rejected WebSocket upgrade (it only sees close 1006), so
 * a stream that keeps failing to reconnect asks /auth/me whether the session is still valid. A 401
 * there flips to anonymous through the normal hook. Throttled to one probe per 10 s.
 */
export function probeAuth(now = Date.now()): void {
  if (authStatus.value !== 'authenticated' || now - lastProbe < 10_000) return;
  lastProbe = now;
  void authApi.me().catch(() => undefined);
}
authEvents.probe = () => probeAuth();

/** Opens a BroadcastChannel so other windows (pop-outs) follow a login/logout. */
export function listenAuthChannel(): () => void {
  if (typeof BroadcastChannel !== 'function') return () => {};
  const ch = new BroadcastChannel(AUTH_CHANNEL);
  ch.onmessage = (ev) => {
    const t = (ev.data as { t?: string } | null)?.t;
    if (t === 'login') void bootAuth();
    else if (t === 'logout') handleUnauthenticated();
  };
  return () => ch.close();
}

// ---- login flows -----------------------------------------------------------

export type LoginOutcome = { kind: 'ok'; user: Me } | { kind: 'second_factor'; ceremony: CeremonyStart };

function accept(user: Me): Me {
  setMe(user);
  post('login');
  return user;
}

export async function passwordLogin(username: string, password: string, provider?: string): Promise<LoginOutcome> {
  const r: LoginResult = await authApi.login(username.trim(), password, provider);
  if (r.status === 'passkey_required') return { kind: 'second_factor', ceremony: { ceremony_id: r.ceremony_id, options: r.options } };
  return { kind: 'ok', user: accept(r.user) };
}

/** Second-factor step after a password login: assert with the returned options, then finish. */
export async function finishSecondFactor(c: CeremonyStart, signal?: AbortSignal): Promise<Me> {
  const credential = await getAssertion(c.options as { publicKey: Record<string, unknown> }, { signal });
  const r = await authApi.passkeyLoginFinish(c.ceremony_id, credential);
  return accept(r.user);
}

/** Passwordless login, explicit button or conditional mediation (autofill). */
export async function passkeyLogin(opts: { signal?: AbortSignal; conditional?: boolean } = {}): Promise<Me> {
  const c = await authApi.passkeyLoginBegin();
  const credential = await getAssertion(c.options as { publicKey: Record<string, unknown> }, opts);
  const r = await authApi.passkeyLoginFinish(c.ceremony_id, credential);
  return accept(r.user);
}

/** User-facing text for a failed login attempt. */
export function loginErrorText(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 429) {
      const s = e.details?.['retry_after_s'];
      return typeof s === 'number' && s > 0 ? `Too many attempts. Try again in ${formatWait(s)}.` : 'Too many attempts. Try again later.';
    }
    if (e.status === 401) return 'Incorrect username or password.';
    if (e.reason === 'passkeys_not_configured') return 'Passkeys are not configured on this server.';
    if (e.status === 0) return 'Cannot reach the server.';
  }
  return errorText(e);
}

export function formatWait(seconds: number): string {
  const s = Math.ceil(seconds);
  if (s < 90) return `${s} s`;
  return `${Math.ceil(s / 60)} min`;
}

export function providersAvailableText(p: AuthProviders | null): string | null {
  if (!p || p.passkeys.available) return null;
  const why = p.passkeys.reason?.trim();
  return (
    'Passkeys are unavailable. ' +
    (why ? why.replace(/\.?$/, '. ') : '') +
    'They need a hostname and a trusted HTTPS certificate; IP addresses cannot use passkeys.'
  );
}

// ---- password policy --------------------------------------------------------

export const MIN_PASSWORD = 10;
export const MAX_PASSWORD = 256;

/** Mirrors the server policy (ADR-028 §2); null = acceptable. */
export function validateNewPassword(pw: string, confirm: string, username: string): string | null {
  if (pw.length < MIN_PASSWORD) return `Use at least ${MIN_PASSWORD} characters.`;
  if (pw.length > MAX_PASSWORD) return `Use at most ${MAX_PASSWORD} characters.`;
  if (username && pw.toLowerCase() === username.toLowerCase()) return 'The password must not equal the username.';
  if (pw !== confirm) return 'The passwords do not match.';
  return null;
}

// ---- fresh-session actions ---------------------------------------------------

/** 403 saying the session was not recently verified (exact reason string is not fixed by the ADR). */
export function needsFresh(e: unknown): boolean {
  if (!(e instanceof ApiError) || e.code !== 'forbidden') return false;
  const r = e.reason ?? '';
  return ['fresh_session_required', 'reverify_required', 'fresh_required', 'reauth_required'].includes(r) || /fresh|re-?verif|re-?auth/i.test(e.message);
}

/**
 * Runs `fn`; when the server wants a fresh session, asks for the password, calls
 * /auth/me/reverify and retries once. Resolves undefined when the user cancels.
 */
export async function withFresh<T>(fn: () => Promise<T>): Promise<T | undefined> {
  try {
    return await fn();
  } catch (e) {
    if (!needsFresh(e)) throw e;
  }
  const pw = await promptDialog({
    title: 'Confirm your identity',
    label: 'Password',
    password: true,
    confirmLabel: 'Verify',
    body: <p>This action needs a recently verified session. Enter your password to continue.</p>,
    validate: (v) => (v ? null : 'Enter your password'),
  });
  if (pw === null) return undefined;
  await authApi.reverify(pw);
  return fn();
}

/** Registers a new passkey for the signed-in user (begin -> navigator.credentials.create -> finish). */
export async function registerPasskey(name: string, signal?: AbortSignal): Promise<PasskeyItem> {
  const c = await authApi.passkeyBegin(name.trim());
  const credential = await createCredential(c.options as { publicKey: Record<string, unknown> }, signal);
  return authApi.passkeyFinish(c.ceremony_id, credential);
}
