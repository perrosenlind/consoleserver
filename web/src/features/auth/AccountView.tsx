// "Account": the signed-in user's own password, passkeys, API tokens and sessions.

import { useEffect, useState } from 'preact/hooks';
import { authApi } from '../../api/auth';
import { errorText } from '../../api/client';
import { ROLES, type AuthProviders, type Role, type TokenCreated } from '../../api/types';
import { passkeysSupported, webauthnErrorText } from '../../api/webauthn';
import { me, providersAvailableText, registerPasskey, signOut, validateNewPassword, withFresh } from '../../state/auth';
import { attempt, toast } from '../../state/toasts';
import { copyText } from '../../terminal/clipboard';
import { confirmDialog, promptDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatDateTime, relativeTime } from '../../util/format';
import { useLoad } from '../policy/lib/hooks';
import { EmptyRow, ErrorCallout, SectionHead } from '../policy/lib/ui';

const when = (v?: string) => (v ? formatDateTime(v) : 'never');
const ago = (v?: string) => (v ? relativeTime(v) : 'never');

/** Roles a user may grant to a token: at most their own. */
export function grantableRoles(own: Role): Role[] {
  return ROLES.filter((r) => ROLES.indexOf(r) <= ROLES.indexOf(own));
}

export const EXPIRY_OPTIONS: { label: string; days: number | undefined }[] = [
  { label: 'Never expires', days: undefined },
  { label: '30 days', days: 30 },
  { label: '90 days', days: 90 },
  { label: '1 year', days: 365 },
];

/** Copy-paste examples for a freshly created token. */
export function tokenSnippets(origin: string, token: string): { curl: string; mcp: string } {
  return {
    curl: `curl -H 'Authorization: Bearer ${token}' ${origin}/api/v1/sessions`,
    mcp: JSON.stringify({ mcpServers: { csd: { type: 'http', url: `${origin}/mcp`, headers: { Authorization: `Bearer ${token}` } } } }, null, 2),
  };
}

export function AccountView() {
  const m = me.value;
  if (!m) return null;
  return (
    <div class="view">
      <header class="view-head">
        <h1>Account</h1>
        <span class="muted">
          {m.display_name && m.display_name !== m.username ? `${m.display_name} · ` : ''}
          {m.username}
        </span>
        <span class={`badge${m.role === 'admin' ? ' badge-warn' : ''}`}>{m.role}</span>
        <span class="spacer" />
        <button class="btn btn-sm" onClick={() => void signOut()}>
          Sign out
        </button>
      </header>
      {m.has_password && <PasswordCard username={m.username} />}
      <PasskeysCard />
      <TokensCard role={m.role} />
      <SessionsCard />
    </div>
  );
}

function PasswordCard({ username }: { username: string }) {
  const [cur, setCur] = useState('');
  const [pw, setPw] = useState('');
  const [conf, setConf] = useState('');
  const [busy, setBusy] = useState(false);
  const invalid = cur ? validateNewPassword(pw, conf, username) : 'Enter your current password.';
  const save = async (e: Event) => {
    e.preventDefault();
    if (invalid || busy) return;
    setBusy(true);
    const ok = await attempt(() => authApi.changePassword(cur, pw).then(() => true), 'Change password');
    setBusy(false);
    if (ok) {
      toast('Password changed. Your other sessions were signed out.', 'success');
      setCur('');
      setPw('');
      setConf('');
    }
  };
  return (
    <section class="card">
      <SectionHead title="Password" sub="At least 10 characters, not your username." />
      <form onSubmit={save} class="form-grid">
        <label class="field">
          <span>Current password</span>
          <input type="password" autoComplete="current-password" value={cur} onInput={(e) => setCur((e.target as HTMLInputElement).value)} aria-label="Current password" />
        </label>
        <span />
        <label class="field">
          <span>New password</span>
          <input type="password" autoComplete="new-password" value={pw} onInput={(e) => setPw((e.target as HTMLInputElement).value)} aria-label="New password" />
        </label>
        <label class="field">
          <span>Confirm new password</span>
          <input type="password" autoComplete="new-password" value={conf} onInput={(e) => setConf((e.target as HTMLInputElement).value)} aria-label="Confirm new password" />
        </label>
        {pw && invalid && <div class="field-error">{invalid}</div>}
        <div>
          <button class="btn btn-primary" type="submit" disabled={!!invalid || busy}>
            Change password
          </button>
        </div>
      </form>
    </section>
  );
}

function PasskeysCard() {
  const ld = useLoad(() => authApi.passkeys(), []);
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [providers, setProviders] = useState<AuthProviders | null>(null);
  useEffect(() => {
    authApi
      .providers()
      .then(setProviders)
      .catch(() => undefined);
  }, []);
  const hint = providersAvailableText(providers);
  const usable = !hint && passkeysSupported();

  const add = async (e: Event) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    try {
      await registerPasskey(name || `Passkey ${ld.data.length + 1}`);
      toast('Passkey registered', 'success');
      setName('');
      await ld.reload();
    } catch (err) {
      toast(typeof (err as { code?: unknown })?.code === 'string' ? errorText(err) : webauthnErrorText(err), 'error');
    }
    setBusy(false);
  };
  const rename = async (id: string, cur: string) => {
    const n = await promptDialog({ title: 'Rename passkey', label: 'Name', initial: cur, confirmLabel: 'Rename', validate: (v) => (v.trim() ? null : 'Name is required') });
    if (n === null) return;
    if (await attempt(() => authApi.renamePasskey(id, n.trim()), 'Rename passkey')) await ld.reload();
  };
  const remove = async (id: string, nm: string) => {
    if (!(await confirmDialog({ title: `Delete passkey "${nm}"?`, body: <p>You will no longer be able to sign in with it.</p>, confirmLabel: 'Delete', danger: true }))) return;
    const r = await attempt(() => withFresh(() => authApi.deletePasskey(id).then(() => true)), 'Delete passkey');
    if (r) {
      toast('Passkey deleted', 'success');
      await ld.reload();
    }
  };
  return (
    <section class="card">
      <SectionHead title="Passkeys" sub="Sign in without a password, or as a second factor." />
      <ErrorCallout error={ld.error} what="passkeys" />
      <table class="table compact">
        <thead>
          <tr>
            <th>Name</th>
            <th>Added</th>
            <th>Last used</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {ld.data.length === 0 && <EmptyRow cols={4} text="No passkeys registered." />}
          {ld.data.map((p) => (
            <tr key={p.id}>
              <td>
                {p.name}
                {p.backup_state && (
                  <span class="badge" title="Synced across your devices">
                    synced
                  </span>
                )}
              </td>
              <td>{when(p.created_at)}</td>
              <td>{ago(p.last_used_at)}</td>
              <td class="actions">
                <button class="btn btn-xs" onClick={() => void rename(p.id, p.name)}>
                  Rename
                </button>{' '}
                <button class="btn btn-xs btn-danger" onClick={() => void remove(p.id, p.name)}>
                  Delete
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {hint && <p class="muted small">{hint}</p>}
      <form onSubmit={add} class="inline-form">
        <input placeholder="Name, e.g. Laptop" value={name} maxLength={64} onInput={(e) => setName((e.target as HTMLInputElement).value)} aria-label="New passkey name" disabled={!usable} />
        <button class="btn btn-primary" type="submit" disabled={!usable || busy}>
          <Icon name="plus" /> {busy ? 'Waiting for authenticator…' : 'Add passkey'}
        </button>
      </form>
    </section>
  );
}

/** One-time display of a new token; the value is only ever held in this component's props. */
export function TokenReveal({ created, onDone }: { created: TokenCreated; onDone: () => void }) {
  const origin = typeof location !== 'undefined' ? location.origin : '';
  const sn = tokenSnippets(origin, created.token);
  const copy = async (text: string, what: string) => toast((await copyText(text)) ? `${what} copied` : 'Copy failed: select the text manually', 'info');
  return (
    <div class="card card-attn" data-testid="token-reveal" role="alert">
      <SectionHead title={`Token "${created.name}" created`} />
      <p class="callout callout-warn">Copy this token now. It is shown only once and cannot be retrieved later.</p>
      <div class="token-row">
        <code class="token-value" data-testid="token-value">
          {created.token}
        </code>
        <button class="btn btn-sm" onClick={() => void copy(created.token, 'Token')}>
          <Icon name="copy" /> Copy
        </button>
      </div>
      <h3 class="dlg-sub">REST / scripts</h3>
      <pre class="snippet">{sn.curl}</pre>
      <h3 class="dlg-sub">MCP client configuration</h3>
      <pre class="snippet">{sn.mcp}</pre>
      <div class="dlg-actions">
        <button class="btn btn-sm" onClick={() => void copy(sn.mcp, 'MCP config')}>
          Copy MCP config
        </button>
        <button class="btn btn-primary btn-sm" onClick={onDone}>
          I have saved the token
        </button>
      </div>
    </div>
  );
}

function TokensCard({ role }: { role: Role }) {
  const ld = useLoad(() => authApi.tokens(), []);
  const [name, setName] = useState('');
  const [tokRole, setTokRole] = useState<Role>(role);
  const [expiry, setExpiry] = useState(0);
  const [created, setCreated] = useState<TokenCreated | null>(null);
  const [busy, setBusy] = useState(false);
  const roles = grantableRoles(role);

  const create = async (e: Event) => {
    e.preventDefault();
    if (!name.trim() || busy) return;
    setBusy(true);
    const days = EXPIRY_OPTIONS[expiry]?.days;
    const r = await attempt(() => authApi.createToken({ name: name.trim(), role: tokRole, ...(days ? { expires_in_days: days } : {}) }), 'Create token');
    setBusy(false);
    if (!r) return;
    setCreated(r);
    setName('');
    await ld.reload();
  };
  const revoke = async (id: string, nm: string) => {
    if (!(await confirmDialog({ title: `Revoke token "${nm}"?`, body: <p>Clients using it will stop working immediately.</p>, confirmLabel: 'Revoke', danger: true }))) return;
    if ((await attempt(() => authApi.revokeToken(id).then(() => true), 'Revoke token')) !== undefined) await ld.reload();
  };
  return (
    <section class="card">
      <SectionHead title="API tokens" sub="Bearer credentials for REST, scripts and MCP clients. Effective role is the lower of the token and your own." />
      {created && <TokenReveal created={created} onDone={() => setCreated(null)} />}
      <ErrorCallout error={ld.error} what="tokens" />
      <table class="table compact">
        <thead>
          <tr>
            <th>Name</th>
            <th>Role</th>
            <th>Created</th>
            <th>Expires</th>
            <th>Last used</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {ld.data.length === 0 && <EmptyRow cols={6} text="No API tokens." />}
          {ld.data.map((t) => (
            <tr key={t.id}>
              <td>{t.name}</td>
              <td>{t.role}</td>
              <td>{when(t.created_at)}</td>
              <td>{t.expires_at ? when(t.expires_at) : 'never'}</td>
              <td>{ago(t.last_used_at)}</td>
              <td class="actions">
                <button class="btn btn-xs btn-danger" onClick={() => void revoke(t.id, t.name)}>
                  Revoke
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <form onSubmit={create} class="inline-form">
        <input placeholder="Token name, e.g. ci-runner" value={name} maxLength={64} onInput={(e) => setName((e.target as HTMLInputElement).value)} aria-label="Token name" />
        <select value={tokRole} onChange={(e) => setTokRole((e.target as HTMLSelectElement).value as Role)} aria-label="Token role">
          {roles.map((r) => (
            <option value={r}>{r}</option>
          ))}
        </select>
        <select value={expiry} onChange={(e) => setExpiry(Number((e.target as HTMLSelectElement).value))} aria-label="Token expiry">
          {EXPIRY_OPTIONS.map((o, i) => (
            <option value={i}>{o.label}</option>
          ))}
        </select>
        <button class="btn btn-primary" type="submit" disabled={!name.trim() || busy}>
          Create token
        </button>
      </form>
    </section>
  );
}

function SessionsCard() {
  const ld = useLoad(() => authApi.sessions(), []);
  const revoke = async (id: string) => {
    if (!(await confirmDialog({ title: 'Sign out this session?', confirmLabel: 'Sign out', danger: true }))) return;
    if ((await attempt(() => authApi.revokeSession(id).then(() => true), 'Revoke session')) !== undefined) await ld.reload();
  };
  return (
    <section class="card">
      <SectionHead title="Active sessions" sub="Browsers currently signed in as you.">
        <button class="btn btn-xs" onClick={() => void ld.reload()}>
          <Icon name="refresh" /> Refresh
        </button>
      </SectionHead>
      <ErrorCallout error={ld.error} what="sessions" />
      <table class="table compact">
        <thead>
          <tr>
            <th>Browser</th>
            <th>From</th>
            <th>Method</th>
            <th>Signed in</th>
            <th>Last seen</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {ld.data.length === 0 && <EmptyRow cols={6} text="No sessions." />}
          {ld.data.map((s) => (
            <tr key={s.id}>
              <td class="trunc" title={s.user_agent}>
                {s.user_agent || 'unknown'} {s.current && <span class="badge badge-new">this session</span>}
              </td>
              <td>{s.remote || ''}</td>
              <td>{s.auth_method || ''}</td>
              <td>{when(s.created_at)}</td>
              <td>{ago(s.last_seen_at)}</td>
              <td class="actions">
                {s.current ? null : (
                  <button class="btn btn-xs btn-danger" onClick={() => void revoke(s.id)}>
                    Revoke
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
