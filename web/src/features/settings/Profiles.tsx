import { useState } from 'preact/hooks';
import { errorText } from '../../api/client';
import { devices, devicesById } from '../../state/data';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog, openDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { useLoad } from '../policy/lib/hooks';
import { ErrorCallout, SectionHead } from '../policy/lib/ui';
import { settingsApi, validatePort, type ConnectionProfile, type ProfileInput, type ProfileKind, type SecretKind, type SecretMeta } from './api';
import { createSecretDialog, savedMessage } from './Secrets';

export const DEFAULT_PORT: Record<ProfileKind, number> = { ssh: 22, telnet: 23 };

export function emptyProfile(kind: ProfileKind): ProfileInput {
  return { name: '', host: '', port: DEFAULT_PORT[kind], username: '' };
}

export function validateProfile(p: ProfileInput, kind: ProfileKind, all: ConnectionProfile[], selfId?: string): string | null {
  if (!p.name.trim()) return 'Name is required';
  if (all.some((x) => x.id !== selfId && x.name.toLowerCase() === p.name.trim().toLowerCase())) return 'Another profile has this name';
  const h = p.host.trim();
  if (!h) return 'Host is required';
  if (!/^(\[?[0-9A-Fa-f:.]+\]?|[A-Za-z0-9.-]+)$/.test(h)) return 'Invalid host';
  const pe = validatePort(p.port);
  if (pe) return pe;
  if (kind === 'ssh' && !p.username?.trim()) return 'Username is required for SSH';
  if (p.bind_interface && !/^[A-Za-z0-9._-]{1,15}$/.test(p.bind_interface)) return 'Invalid interface name';
  return null;
}

/** Strip empty optional fields so the server never gets "" secret refs. */
export function cleanProfile(p: ProfileInput): ProfileInput {
  const out: ProfileInput = { name: p.name.trim(), host: p.host.trim(), port: p.port };
  for (const k of ['username', 'password_secret_id', 'private_key_secret_id', 'key_passphrase_secret_id', 'bind_interface', 'device_id'] as const) {
    const v = p[k]?.trim();
    if (v) out[k] = v;
  }
  return out;
}

export function SecretPicker({
  value,
  onChange,
  secrets,
  kinds,
  newKind,
  label,
  onCreated,
}: {
  value?: string;
  onChange: (id: string | undefined) => void;
  secrets: SecretMeta[];
  kinds: SecretKind[];
  newKind: SecretKind;
  label: string;
  onCreated: (m: SecretMeta) => void;
}) {
  const opts = secrets.filter((s) => kinds.includes(s.kind));
  const missing = value && !secrets.some((s) => s.id === value);
  return (
    <div class="pa-row">
      <select value={value ?? ''} aria-label={label} onChange={(e) => onChange(e.currentTarget.value || undefined)}>
        <option value="">— none —</option>
        {missing && <option value={value}>{value} (missing)</option>}
        {opts.map((s) => (
          <option value={s.id}>
            {s.name} {s.fingerprint ? `(${s.fingerprint.slice(0, 20)})` : ''}
          </option>
        ))}
      </select>
      <button
        type="button"
        class="btn btn-xs"
        aria-label={`New secret for ${label}`}
        onClick={async () => {
          const m = await createSecretDialog(secrets, newKind, true);
          if (m) {
            onCreated(m);
            onChange(m.id);
            toast(savedMessage(m), 'success');
          }
        }}
      >
        <Icon name="plus" /> New…
      </button>
    </div>
  );
}

export function ProfileForm({
  kind,
  initial,
  all,
  secrets: s0,
  selfId,
  close,
}: {
  kind: ProfileKind;
  initial: ProfileInput;
  all: ConnectionProfile[];
  secrets: SecretMeta[];
  selfId?: string;
  close: (v: ProfileInput | null) => void;
}) {
  const [p, setP] = useState<ProfileInput>(initial);
  const [secrets, setSecrets] = useState(s0);
  const set = (x: Partial<ProfileInput>) => setP({ ...p, ...x });
  const err = validateProfile(p, kind, all, selfId);
  const added = (m: SecretMeta) => setSecrets((cur) => [...cur, m]);
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (!err) close(cleanProfile(p));
      }}
    >
      <h2 class="dlg-title">
        {selfId ? 'Edit' : 'New'} {kind === 'ssh' ? 'SSH' : 'Telnet'} profile
      </h2>
      <div class="dlg-body form-grid">
        <label class="field">
          <span>Name</span>
          <input value={p.name} aria-label="Profile name" autoFocus onInput={(e) => set({ name: e.currentTarget.value })} />
        </label>
        <label class="field">
          <span>Host / IP</span>
          <input class="mono" value={p.host} placeholder="198.51.100.20" aria-label="Host" onInput={(e) => set({ host: e.currentTarget.value })} />
        </label>
        <label class="field">
          <span>Port</span>
          <input type="number" min={1} max={65535} value={p.port} aria-label="Port" onInput={(e) => set({ port: Number(e.currentTarget.value) })} />
        </label>
        <label class="field">
          <span>Username</span>
          <input value={p.username ?? ''} aria-label="Username" autocomplete="off" onInput={(e) => set({ username: e.currentTarget.value })} />
        </label>
        <div class="field">
          <span>Password (vault secret)</span>
          <SecretPicker
            value={p.password_secret_id}
            secrets={secrets}
            kinds={['password', 'generic']}
            newKind="password"
            label="Password secret"
            onCreated={added}
            onChange={(id) => setP((cur) => ({ ...cur, password_secret_id: id }))}
          />
        </div>
        {kind === 'ssh' && (
          <>
            <div class="field">
              <span>Private key (vault secret)</span>
              <SecretPicker
                value={p.private_key_secret_id}
                secrets={secrets}
                kinds={['ssh_private_key']}
                newKind="ssh_private_key"
                label="Private key secret"
                onCreated={added}
                onChange={(id) => setP((cur) => ({ ...cur, private_key_secret_id: id }))}
              />
            </div>
            <div class="field">
              <span>Key passphrase (vault secret, if not stored with the key)</span>
              <SecretPicker
                value={p.key_passphrase_secret_id}
                secrets={secrets}
                kinds={['password', 'generic']}
                newKind="password"
                label="Key passphrase secret"
                onCreated={added}
                onChange={(id) => setP((cur) => ({ ...cur, key_passphrase_secret_id: id }))}
              />
            </div>
          </>
        )}
        <label class="field">
          <span>Bind interface (optional)</span>
          <input class="mono" value={p.bind_interface ?? ''} placeholder="eth0" aria-label="Bind interface" onInput={(e) => set({ bind_interface: e.currentTarget.value })} />
        </label>
        <label class="field">
          <span>Device</span>
          <select value={p.device_id ?? ''} aria-label="Device" onChange={(e) => set({ device_id: e.currentTarget.value || undefined })}>
            <option value="">— none —</option>
            {devices.value.map((d) => (
              <option value={d.id}>{d.name}</option>
            ))}
          </select>
        </label>
        {err && <div class="field-error">{err}</div>}
      </div>
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close(null)}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err}>
          Save profile
        </button>
      </div>
    </form>
  );
}

export function ProfilesTab() {
  const [kind, setKind] = useState<ProfileKind>('ssh');
  const ld = useLoad(() => settingsApi.listProfiles(kind), [] as ConnectionProfile[], [kind]);
  const sec = useLoad(() => settingsApi.listSecrets(), [] as SecretMeta[]);
  const secName = (id?: string) => (id ? (sec.data.find((s) => s.id === id)?.name ?? id) : '');

  const edit = async (cur?: ConnectionProfile) => {
    const secrets = await settingsApi.listSecrets().catch(() => sec.data);
    const initial: ProfileInput = cur ? (({ id: _i, ...rest }) => rest)(cur) : emptyProfile(kind);
    const v = await openDialog<ProfileInput | null>(
      (close) => <ProfileForm kind={kind} initial={initial} all={ld.data} secrets={secrets} selfId={cur?.id} close={close} />,
      null,
      { wide: true },
    );
    if (!v) return;
    try {
      const r = cur ? await settingsApi.updateProfile(kind, cur.id, v) : await settingsApi.createProfile(kind, v);
      toast(`Saved profile ${r?.name ?? v.name}`, 'success');
    } catch (e) {
      toast(`Save profile: ${errorText(e)}`, 'error');
    }
    void ld.reload();
    void sec.reload();
  };
  const remove = async (p: ConnectionProfile) => {
    const ok = await confirmDialog({ title: `Delete profile ${p.name}?`, body: 'Referenced secrets are kept in the vault.', confirmLabel: 'Delete', danger: true });
    if (!ok) return;
    const r = await attempt(() => settingsApi.deleteProfile(kind, p.id).then(() => true), 'Delete profile');
    if (r) ld.set(ld.data.filter((x) => x.id !== p.id));
  };

  return (
    <section class="card">
      <SectionHead title="SSH / Telnet profiles" sub="Credentials are vault references; the server resolves them (§29)">
        <div class="seg small" role="tablist" aria-label="Profile kind">
          <button class={kind === 'ssh' ? 'on' : ''} onClick={() => setKind('ssh')}>
            SSH
          </button>
          <button class={kind === 'telnet' ? 'on' : ''} onClick={() => setKind('telnet')}>
            Telnet
          </button>
        </div>
        <button class="btn btn-sm btn-primary" onClick={() => edit()}>
          <Icon name="plus" /> New {kind === 'ssh' ? 'SSH' : 'Telnet'} profile
        </button>
      </SectionHead>
      {kind === 'telnet' && <div class="callout callout-warn small">Telnet sends credentials and console traffic in cleartext. Use only on isolated lab networks.</div>}
      <ErrorCallout error={ld.error} what="profiles" />
      <table class="table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Target</th>
            <th>User</th>
            <th>Credentials</th>
            <th>Device</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {ld.data.map((p) => (
            <tr key={p.id}>
              <td>
                <b>{p.name}</b>
              </td>
              <td class="mono small">
                {p.host}:{p.port}
                {p.bind_interface && <span class="muted"> via {p.bind_interface}</span>}
              </td>
              <td class="small">{p.username}</td>
              <td class="small">
                {p.password_secret_id && <span class="badge">pw: {secName(p.password_secret_id)}</span>}
                {p.private_key_secret_id && <span class="badge">key: {secName(p.private_key_secret_id)}</span>}
                {!p.password_secret_id && !p.private_key_secret_id && <span class="muted">none</span>}
              </td>
              <td class="small">{p.device_id ? (devicesById.value.get(p.device_id)?.name ?? p.device_id) : ''}</td>
              <td class="actions nowrap">
                <button class="icon-btn" aria-label={`Edit ${p.name}`} onClick={() => edit(p)}>
                  <Icon name="edit" />
                </button>
                <button class="icon-btn danger" aria-label={`Delete ${p.name}`} onClick={() => remove(p)}>
                  <Icon name="trash" />
                </button>
              </td>
            </tr>
          ))}
          {ld.data.length === 0 && !ld.loading && (
            <tr>
              <td colSpan={6} class="muted">
                No {kind} profiles.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </section>
  );
}
