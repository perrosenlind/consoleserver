// Secrets vault UI. WRITE-ONLY by design (§71): secrets can be created,
// replaced and deleted; only metadata is ever listed. There is deliberately no
// way to reveal, copy or download a stored value.

import { useState } from 'preact/hooks';
import { errorText } from '../../api/client';
import { effectiveTimeZone } from '../../state/settings';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog, openDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatDateTime } from '../../util/format';
import { useLoad } from '../policy/lib/hooks';
import { ErrorCallout, SectionHead } from '../policy/lib/ui';
import { SECRET_KINDS, settingsApi, type SecretKind, type SecretMeta } from './api';

export const KIND_LABEL: Record<SecretKind, string> = {
  password: 'Password',
  ssh_private_key: 'SSH private key',
  token: 'API token',
  wifi_psk: 'Wi-Fi passphrase',
  tls_private_key: 'TLS private key',
  generic: 'Generic',
};

const multiline = (k: SecretKind) => k === 'ssh_private_key' || k === 'tls_private_key';

export function validateSecretName(n: string, existing: SecretMeta[], selfId?: string): string | null {
  const v = n.trim();
  if (!v) return 'Name is required';
  if (v.length > 128) return 'At most 128 characters';
  if (!/^[A-Za-z0-9._:\- ]+$/.test(v)) return 'Use letters, digits, space, . _ : -';
  if (existing.some((s) => s.id !== selfId && s.name.toLowerCase() === v.toLowerCase())) return 'A secret with this name exists';
  return null;
}

export function validateSecretValue(kind: SecretKind, v: string): string | null {
  if (!v) return 'Value is required';
  if (v.length > 64 * 1024) return 'At most 64 KiB';
  if (kind === 'ssh_private_key' && !/-----BEGIN (OPENSSH|RSA|EC|DSA|ENCRYPTED)? ?PRIVATE KEY-----/.test(v)) return 'Paste an OpenSSH/PEM private key';
  if (kind === 'tls_private_key' && !/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(v)) return 'Paste a PEM private key';
  if (kind === 'wifi_psk' && (v.length < 8 || v.length > 63)) return 'WPA passphrase must be 8–63 characters';
  return null;
}

interface FormProps {
  mode: 'create' | 'replace';
  existing: SecretMeta[];
  target?: SecretMeta;
  kind?: SecretKind;
  lockKind?: boolean;
  close: (v: SecretMeta | null) => void;
}

/** Create/replace form. The value lives only in this form's state and is wiped on submit. */
export function SecretForm({ mode, existing, target, kind: k0, lockKind, close }: FormProps) {
  const [name, setName] = useState(target?.name ?? '');
  const [kind, setKind] = useState<SecretKind>(target?.kind ?? k0 ?? 'password');
  const [value, setValue] = useState('');
  const [pass, setPass] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const nameErr = mode === 'create' ? validateSecretName(name, existing) : null;
  const valErr = value ? validateSecretValue(kind, value) : 'Value is required';
  const submit = async (e: Event) => {
    e.preventDefault();
    if (nameErr || valErr) return;
    const v = value;
    const p = pass;
    setValue('');
    setPass('');
    setBusy(true);
    setErr(null);
    try {
      const r =
        mode === 'create'
          ? await settingsApi.createSecret({ name: name.trim(), kind, value: v, ...(p ? { passphrase: p } : {}) })
          : await settingsApi.replaceSecret(target!.id, v, p || undefined);
      close(r ?? { ...target!, updated_at: new Date().toISOString() });
    } catch (x) {
      setErr(errorText(x) + ' — re-enter the value to retry');
    } finally {
      setBusy(false);
    }
  };
  return (
    <form onSubmit={submit} autocomplete="off">
      <h2 class="dlg-title">{mode === 'create' ? 'New secret' : `Replace ${target?.name}`}</h2>
      <div class="dlg-body">
        <p class="small muted">Secrets are write-only: once saved, the value can be used, replaced or deleted, but never displayed again.</p>
        {mode === 'create' && (
          <div class="form-grid">
            <label class="field">
              <span>Name</span>
              <input value={name} aria-label="Secret name" autoFocus onInput={(e) => setName(e.currentTarget.value)} />
              {name && nameErr && <div class="field-error">{nameErr}</div>}
            </label>
            <label class="field">
              <span>Kind</span>
              <select value={kind} aria-label="Secret kind" disabled={lockKind} onChange={(e) => setKind(e.currentTarget.value as SecretKind)}>
                {SECRET_KINDS.map((x) => (
                  <option value={x}>{KIND_LABEL[x]}</option>
                ))}
              </select>
            </label>
          </div>
        )}
        <label class="field">
          <span>{mode === 'replace' ? 'New value' : 'Value'}</span>
          {multiline(kind) ? (
            <textarea
              class="pa-textarea"
              rows={7}
              value={value}
              spellcheck={false}
              autocomplete="off"
              aria-label="Secret value"
              placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
              onInput={(e) => setValue(e.currentTarget.value)}
            />
          ) : (
            <input type="password" value={value} autocomplete="new-password" aria-label="Secret value" onInput={(e) => setValue(e.currentTarget.value)} />
          )}
          {value && valErr && <div class="field-error">{valErr}</div>}
        </label>
        {kind === 'ssh_private_key' && (
          <label class="field">
            <span>Key passphrase (optional)</span>
            <input type="password" value={pass} autocomplete="new-password" aria-label="Key passphrase" onInput={(e) => setPass(e.currentTarget.value)} />
          </label>
        )}
        {err && <div class="field-error">{err}</div>}
      </div>
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close(null)}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={busy || !!nameErr || !!valErr}>
          {mode === 'create' ? 'Save secret' : 'Replace secret'}
        </button>
      </div>
    </form>
  );
}

/** Opens the create form; resolves to the new secret's metadata or null. */
export function createSecretDialog(existing: SecretMeta[], kind?: SecretKind, lockKind = false): Promise<SecretMeta | null> {
  return openDialog<SecretMeta | null>((close) => <SecretForm mode="create" existing={existing} kind={kind} lockKind={lockKind} close={close} />, null);
}

export function replaceSecretDialog(s: SecretMeta, existing: SecretMeta[]): Promise<SecretMeta | null> {
  return openDialog<SecretMeta | null>((close) => <SecretForm mode="replace" existing={existing} target={s} close={close} />, null);
}

export function savedMessage(m: SecretMeta): string {
  return `Saved ${m.name}${m.fingerprint ? ` — fingerprint ${m.fingerprint}` : ''}`;
}

export function SecretsTab() {
  const ld = useLoad(() => settingsApi.listSecrets(), [] as SecretMeta[]);
  const [saved, setSaved] = useState<SecretMeta | null>(null);
  const tz = effectiveTimeZone();
  const afterSave = (m: SecretMeta | null) => {
    if (!m) return;
    setSaved(m);
    toast(savedMessage(m), 'success');
    void ld.reload();
  };
  const remove = async (s: SecretMeta) => {
    const ok = await confirmDialog({
      title: `Delete secret ${s.name}?`,
      body: 'Profiles, notification targets or listeners that reference it will stop working. This cannot be undone.',
      confirmLabel: 'Delete',
      danger: true,
      typeToConfirm: 'DELETE',
    });
    if (!ok) return;
    const r = await attempt(() => settingsApi.deleteSecret(s.id).then(() => true), 'Delete secret');
    if (r) {
      toast(`Deleted ${s.name}`, 'success');
      ld.set(ld.data.filter((x) => x.id !== s.id));
      if (saved?.id === s.id) setSaved(null);
    }
  };
  return (
    <section class="card">
      <SectionHead title="Secrets vault" sub="Encrypted on this host. Write-only: values are never shown (§71).">
        <button class="btn btn-sm btn-primary" onClick={async () => afterSave(await createSecretDialog(ld.data))}>
          <Icon name="plus" /> New secret
        </button>
      </SectionHead>
      <ErrorCallout error={ld.error} what="secrets" />
      {saved && (
        <div class="callout callout-info" role="status">
          Saved <b>{saved.name}</b> ({KIND_LABEL[saved.kind] ?? saved.kind}). Fingerprint: <span class="mono">{saved.fingerprint || '—'}</span>
          {saved.kind === 'ssh_private_key' && <span class="muted"> — compare with `ssh-keygen -lf` on the source key.</span>}
        </div>
      )}
      <table class="table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Kind</th>
            <th>Fingerprint</th>
            <th>Created</th>
            <th>Updated</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {ld.data.map((s) => (
            <tr key={s.id}>
              <td>
                <b>{s.name}</b>
                {s.integrity === 'failed' && <span class="badge badge-err">integrity failed</span>}
                {s.has_passphrase && <span class="badge">passphrase</span>}
              </td>
              <td class="small">{KIND_LABEL[s.kind] ?? s.kind}</td>
              <td class="mono small">{s.fingerprint || '—'}</td>
              <td class="small nowrap">{formatDateTime(s.created_at, tz)}</td>
              <td class="small nowrap">{formatDateTime(s.updated_at, tz)}</td>
              <td class="actions nowrap">
                <button class="btn btn-xs" aria-label={`Replace ${s.name}`} onClick={async () => afterSave(await replaceSecretDialog(s, ld.data))}>
                  Replace
                </button>{' '}
                <button class="icon-btn danger" aria-label={`Delete ${s.name}`} onClick={() => remove(s)}>
                  <Icon name="trash" />
                </button>
              </td>
            </tr>
          ))}
          {ld.data.length === 0 && !ld.loading && (
            <tr>
              <td colSpan={6} class="muted">
                The vault is empty.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </section>
  );
}
