// Admin: user management and authentication settings (ADR-028 §9). Visible to admins only;
// the server enforces the role regardless.

import { useState } from 'preact/hooks';
import { authApi } from '../../api/auth';
import { ApiError, errorText } from '../../api/client';
import { ROLES, type AuthSettings, type AuthUser, type RequirePasskey, type Role } from '../../api/types';
import { me } from '../../state/auth';
import { useSubTab } from '../../state/route';
import { attempt, toast, toastError } from '../../state/toasts';
import { copyText } from '../../terminal/clipboard';
import { confirmDialog, openDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatDateTime, relativeTime } from '../../util/format';
import { useLoad } from '../policy/lib/hooks';
import { EmptyRow, ErrorCallout, SectionHead, StringList, Tabs, type TabDef } from '../policy/lib/ui';

const TABS: TabDef[] = [
  { id: 'users', label: 'Users' },
  { id: 'authentication', label: 'Authentication' },
];
const TAB_IDS = TABS.map((t) => t.id);

export function UsersView() {
  const [tab, setTab] = useSubTab(TAB_IDS, 'users');
  return (
    <div class="view">
      <header class="view-head">
        <h1>Users &amp; Access</h1>
      </header>
      <Tabs tabs={TABS} active={tab} onChange={setTab} label="Users and access sections" />
      {tab === 'users' && <UsersTab />}
      {tab === 'authentication' && <AuthSettingsPanel />}
    </div>
  );
}

// ---- dialogs -----------------------------------------------------------------

/** Shows a generated password exactly once. */
export function showSecret(title: string, secret: string, note: string): Promise<void> {
  return openDialog<void>(
    (close) => (
      <div data-testid="secret-dialog">
        <h2 class="dlg-title">{title}</h2>
        <div class="dlg-body">
          <p class="callout callout-warn">{note} It is shown only once.</p>
          <div class="token-row">
            <code class="token-value" data-testid="secret-value">
              {secret}
            </code>
            <button class="btn btn-sm" onClick={() => void copyText(secret).then((ok) => toast(ok ? 'Copied' : 'Copy failed: select the text manually', 'info'))}>
              <Icon name="copy" /> Copy
            </button>
          </div>
        </div>
        <div class="dlg-actions">
          <button class="btn btn-primary" onClick={() => close()}>
            Done
          </button>
        </div>
      </div>
    ),
    undefined,
  );
}

export interface UserFormValue {
  username: string;
  display_name: string;
  role: Role;
  password: string;
}

export function validateUserForm(v: UserFormValue, creating: boolean): string | null {
  if (creating && !/^[A-Za-z0-9._@-]{1,64}$/.test(v.username)) return 'Username: 1-64 letters, digits or . _ @ -';
  if (creating && v.password) {
    if (v.password.length < 10) return 'Password must be at least 10 characters (or leave blank to generate one).';
    if (v.password.toLowerCase() === v.username.toLowerCase()) return 'The password must not equal the username.';
  }
  return null;
}

function UserForm({ initial, creating, close }: { initial: UserFormValue; creating: boolean; close: (v: UserFormValue | null) => void }) {
  const [v, setV] = useState(initial);
  const err = validateUserForm(v, creating);
  const set = (p: Partial<UserFormValue>) => setV({ ...v, ...p });
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (!err) close(v);
      }}
    >
      <h2 class="dlg-title">{creating ? 'New user' : `Edit ${initial.username}`}</h2>
      <label class="field">
        <span>Username</span>
        <input autoFocus={creating} disabled={!creating} value={v.username} onInput={(e) => set({ username: (e.target as HTMLInputElement).value.trim() })} aria-label="Username" />
      </label>
      <label class="field">
        <span>Display name</span>
        <input autoFocus={!creating} value={v.display_name} onInput={(e) => set({ display_name: (e.target as HTMLInputElement).value })} aria-label="Display name" />
      </label>
      <label class="field">
        <span>Role</span>
        <select value={v.role} onChange={(e) => set({ role: (e.target as HTMLSelectElement).value as Role })} aria-label="Role">
          {[...ROLES].reverse().map((r) => (
            <option value={r}>{r}</option>
          ))}
        </select>
      </label>
      {creating && (
        <label class="field">
          <span>Initial password (blank = generate one; the user must change it at first sign-in)</span>
          <input type="password" autoComplete="new-password" value={v.password} onInput={(e) => set({ password: (e.target as HTMLInputElement).value })} aria-label="Initial password" />
        </label>
      )}
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close(null)}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err}>
          {creating ? 'Create' : 'Save'}
        </button>
      </div>
    </form>
  );
}

function userFormDialog(initial: UserFormValue, creating: boolean): Promise<UserFormValue | null> {
  return openDialog<UserFormValue | null>((close) => <UserForm initial={initial} creating={creating} close={close} />, null);
}

// ---- users tab ---------------------------------------------------------------

export async function createUser(reload: () => Promise<void>): Promise<void> {
  const v = await userFormDialog({ username: '', display_name: '', role: 'operator', password: '' }, true);
  if (!v) return;
  const r = await attempt(() => authApi.createUser({ username: v.username, display_name: v.display_name || undefined, role: v.role, ...(v.password ? { password: v.password } : {}) }), 'Create user');
  if (!r) return;
  toast(`User ${r.user.username} created`, 'success');
  await reload();
  if (r.initial_password) await showSecret(`Initial password for ${r.user.username}`, r.initial_password, 'Give this to the user; they must change it at first sign-in.');
}

export async function editUser(u: AuthUser, reload: () => Promise<void>): Promise<void> {
  const v = await userFormDialog({ username: u.username, display_name: u.display_name, role: u.role, password: '' }, false);
  if (!v) return;
  const patch: { display_name?: string; role?: Role } = {};
  if (v.display_name !== u.display_name) patch.display_name = v.display_name;
  if (v.role !== u.role) patch.role = v.role;
  if (Object.keys(patch).length === 0) return;
  if (await attempt(() => authApi.patchUser(u.id, patch), `Update ${u.username}`)) {
    toast('User updated', 'success');
    await reload();
  }
}

export async function setDisabled(u: AuthUser, disabled: boolean, reload: () => Promise<void>): Promise<void> {
  if (disabled) {
    const ok = await confirmDialog({ title: `Disable ${u.username}?`, body: <p>Their sessions and API tokens stop working immediately.</p>, confirmLabel: 'Disable', danger: true });
    if (!ok) return;
  }
  if (await attempt(() => authApi.patchUser(u.id, { disabled }), `${disabled ? 'Disable' : 'Enable'} ${u.username}`)) await reload();
}

export async function resetPassword(u: AuthUser, reload: () => Promise<void>): Promise<void> {
  const ok = await confirmDialog({
    title: `Reset password for ${u.username}?`,
    body: <p>A new random password is generated, all their sessions are signed out and they must change it at next sign-in.</p>,
    confirmLabel: 'Reset password',
    danger: true,
  });
  if (!ok) return;
  const r = await attempt(() => authApi.resetPassword(u.id), 'Reset password');
  if (!r) return;
  await reload();
  if (r.initial_password) await showSecret(`New password for ${u.username}`, r.initial_password, 'Give this to the user.');
}

export async function deleteUser(u: AuthUser, reload: () => Promise<void>): Promise<void> {
  const ok = await confirmDialog({
    title: `Delete ${u.username}?`,
    body: <p>Removes the user with all passkeys, API tokens and sessions. This cannot be undone.</p>,
    confirmLabel: 'Delete user',
    danger: true,
    typeToConfirm: u.username,
  });
  if (!ok) return;
  if ((await attempt(() => authApi.deleteUser(u.id).then(() => true), `Delete ${u.username}`)) !== undefined) {
    toast(`User ${u.username} deleted`, 'success');
    await reload();
  }
}

export async function removePasskeys(u: AuthUser, reload: () => Promise<void>): Promise<void> {
  let list;
  try {
    list = await authApi.userPasskeys(u.id);
  } catch (e) {
    toastError(e, 'Load passkeys');
    return;
  }
  if (list.length === 0) {
    toast(`${u.username} has no passkeys`, 'info');
    return;
  }
  const ok = await confirmDialog({
    title: `Remove all ${list.length} passkey${list.length === 1 ? '' : 's'} of ${u.username}?`,
    body: <p>{list.map((p) => p.name).join(', ')}. The user will have to register new ones.</p>,
    confirmLabel: 'Remove passkeys',
    danger: true,
  });
  if (!ok) return;
  for (const p of list) {
    if ((await attempt(() => authApi.deleteUserPasskey(u.id, p.id).then(() => true), 'Remove passkey')) === undefined) break;
  }
  await reload();
}

function UsersTab() {
  const ld = useLoad(() => authApi.users(), []);
  const reload = () => ld.reload();
  return (
    <section class="card">
      <SectionHead title="Users" sub="Local accounts. Roles: admin (everything), operator (use consoles and tools), viewer (read only).">
        <button class="btn btn-primary btn-sm" onClick={() => void createUser(reload)}>
          <Icon name="plus" /> New user
        </button>
      </SectionHead>
      <ErrorCallout error={ld.error} what="users" />
      <table class="table compact">
        <thead>
          <tr>
            <th>Username</th>
            <th>Name</th>
            <th>Role</th>
            <th>Status</th>
            <th>Passkeys</th>
            <th>Tokens</th>
            <th>Last sign-in</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {ld.data.length === 0 && <EmptyRow cols={8} text={ld.loading ? 'Loading…' : 'No users.'} />}
          {ld.data.map((u) => {
            const self = u.id === me.value?.id;
            return (
              <tr key={u.id} class={u.disabled ? 'absent' : ''}>
                <td>
                  {u.username} {self && <span class="badge badge-new">you</span>}
                </td>
                <td>{u.display_name}</td>
                <td>{u.role}</td>
                <td>
                  {u.disabled ? <span class="badge badge-err">disabled</span> : u.must_change_password ? <span class="badge badge-warn">must change password</span> : 'active'}
                </td>
                <td>{u.passkey_count}</td>
                <td>{u.token_count}</td>
                <td>{u.last_login_at ? relativeTime(u.last_login_at) : 'never'}</td>
                <td class="actions">
                  <button class="btn btn-xs" onClick={() => void editUser(u, reload)}>
                    Edit
                  </button>{' '}
                  <button class="btn btn-xs" onClick={() => void setDisabled(u, !u.disabled, reload)}>
                    {u.disabled ? 'Enable' : 'Disable'}
                  </button>{' '}
                  <button class="btn btn-xs" onClick={() => void resetPassword(u, reload)}>
                    Reset password
                  </button>{' '}
                  <button class="btn btn-xs" disabled={u.passkey_count === 0} onClick={() => void removePasskeys(u, reload)}>
                    Remove passkeys
                  </button>{' '}
                  <button class="btn btn-xs btn-danger" disabled={self} title={self ? 'You cannot delete yourself' : ''} onClick={() => void deleteUser(u, reload)}>
                    Delete
                  </button>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}

// ---- authentication settings -------------------------------------------------

export const POLICY_OPTIONS: { value: RequirePasskey; label: string }[] = [
  { value: 'off', label: 'Off: passkeys optional' },
  { value: 'admins', label: 'Administrators must use a passkey as second factor' },
  { value: 'all', label: 'Everyone must use a passkey as second factor' },
];

const EMPTY: AuthSettings = { webauthn: { rp_id: '', rp_display_name: '', origins: [] }, policy: { require_passkey: 'off' } };

export function formatTimeout(v: string | number | undefined): string {
  if (v === undefined || v === '') return 'n/a';
  if (typeof v === 'string') return v;
  const h = v / 3600;
  return Number.isInteger(h) ? `${h} h` : `${v} s`;
}

/** Builds the PUT body: the read-only session block is never sent. */
export function settingsBody(s: AuthSettings, confirm: boolean): AuthSettings {
  return { webauthn: { ...s.webauthn, origins: s.webauthn.origins.map((o) => o.trim()).filter(Boolean) }, policy: s.policy, ...(confirm ? { confirm_invalidate: true } : {}) };
}

const INVALIDATE_TEXT = 'INVALIDATE';

export function AuthSettingsPanel() {
  const ld = useLoad(async () => ({ ...EMPTY, ...(await authApi.settings()) }), EMPTY);
  const users = useLoad(() => authApi.users(), []);
  const [draft, setDraft] = useState<AuthSettings | null>(null);
  const [busy, setBusy] = useState(false);
  const s = draft ?? ld.data;
  const set = (p: Partial<AuthSettings['webauthn']>) => setDraft({ ...s, webauthn: { ...s.webauthn, ...p } });
  const totalPasskeys = users.data.reduce((n, u) => n + u.passkey_count, 0);
  const rpChanged = s.webauthn.rp_id.trim() !== ld.data.webauthn.rp_id;
  const needsConfirm = rpChanged && ld.data.webauthn.rp_id !== '' && totalPasskeys > 0;

  const confirmInvalidate = () =>
    confirmDialog({
      title: 'Changing the relying party ID invalidates all passkeys',
      body: (
        <p>
          Passkeys are bound to the RP ID. {totalPasskeys} registered passkey{totalPasskeys === 1 ? '' : 's'} will stop working and users must register new ones.
        </p>
      ),
      confirmLabel: 'Change RP ID',
      danger: true,
      typeToConfirm: INVALIDATE_TEXT,
    });

  const save = async () => {
    let confirmed = false;
    if (needsConfirm) {
      if (!(await confirmInvalidate())) return;
      confirmed = true;
    }
    setBusy(true);
    const body = { ...s, webauthn: { ...s.webauthn, rp_id: s.webauthn.rp_id.trim() } };
    try {
      let r: AuthSettings;
      try {
        r = await authApi.putSettings(settingsBody(body, confirmed));
      } catch (e) {
        // The server may know about passkeys we could not see (e.g. the user list failed to load).
        if (!(e instanceof ApiError && e.status === 409 && rpChanged && !confirmed && e.reason !== 'passkeys_not_configured')) throw e;
        if (!(await confirmInvalidate())) return;
        r = await authApi.putSettings(settingsBody(body, true));
      }
      ld.set({ ...EMPTY, ...r, session: r?.session ?? ld.data.session });
      setDraft(null);
      toast('Authentication settings saved', 'success');
      await users.reload();
    } catch (e) {
      toast(`Save authentication settings: ${errorText(e)}`, 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <section class="card">
        <SectionHead title="Passkeys (WebAuthn)" sub="Passkeys need a hostname (never an IP address) and an HTTPS certificate the browser trusts. localhost works for development." />
        <ErrorCallout error={ld.error} what="authentication settings" />
        <div class="form-grid">
          <label class="field">
            <span>Relying party ID (hostname)</span>
            <input value={s.webauthn.rp_id} placeholder="csd.example.net" onInput={(e) => set({ rp_id: (e.target as HTMLInputElement).value })} aria-label="Relying party ID" />
          </label>
          <label class="field">
            <span>Display name</span>
            <input value={s.webauthn.rp_display_name} onInput={(e) => set({ rp_display_name: (e.target as HTMLInputElement).value })} aria-label="Relying party display name" />
          </label>
          <div style="grid-column: 1 / -1">
            <div class="muted small">Allowed origins (empty = derived from the RP ID and listener ports)</div>
            <StringList values={s.webauthn.origins} onChange={(origins) => set({ origins })} placeholder="https://csd.example.net" label="Allowed origins" />
          </div>
          {needsConfirm && (
            <div class="callout callout-warn" style="grid-column: 1 / -1">
              Changing the RP ID invalidates {totalPasskeys} registered passkey{totalPasskeys === 1 ? '' : 's'}; you will be asked to confirm.
            </div>
          )}
          {!s.webauthn.rp_id.trim() && <div class="muted small">With an empty RP ID passkeys are unavailable and only password sign-in works.</div>}
        </div>
      </section>
      <section class="card">
        <SectionHead title="Second factor policy" />
        <label class="field">
          <span>Require a passkey</span>
          <select value={s.policy.require_passkey} onChange={(e) => setDraft({ ...s, policy: { require_passkey: (e.target as HTMLSelectElement).value as RequirePasskey } })} aria-label="Second factor policy">
            {POLICY_OPTIONS.map((o) => (
              <option value={o.value}>{o.label}</option>
            ))}
          </select>
        </label>
        <p class="muted small">Affected users with a passkey must present it after the password. Affected users without one must register one at their next sign-in.</p>
      </section>
      <section class="card">
        <SectionHead title="Session lifetime" sub="Read-only here; set app.auth in config.yaml." />
        <div class="muted" data-testid="session-timeouts">
          Idle timeout: {formatTimeout(ld.data.session?.idle_timeout)} · Maximum lifetime: {formatTimeout(ld.data.session?.max_lifetime)}
        </div>
      </section>
      <div class="dlg-actions" style="justify-content:flex-start">
        <button class="btn btn-primary" disabled={!draft || busy} onClick={() => void save()}>
          Save
        </button>
        <button class="btn" disabled={!draft || busy} onClick={() => setDraft(null)}>
          Revert
        </button>
      </div>
    </>
  );
}
