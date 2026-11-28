// Transfers tab: client jobs (§61) and transfer services (§60).

import { useEffect, useState } from 'preact/hooks';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog, openDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatBytes, formatDuration, parseGoDuration, relativeTime } from '../../util/format';
import { listInterfaces, listSecrets, transferApi } from './api';
import type {
  Category,
  NetInterface,
  SecretMeta,
  ServerConfig,
  ServiceProtocol,
  ServiceStatus,
  TransferJob,
  TransferProtocol,
  TransferRequest,
} from './types';

export const CLIENT_PROTOCOLS: TransferProtocol[] = ['tftp', 'ftp', 'ftps', 'ftps-implicit', 'sftp', 'scp'];
export const SERVICE_PROTOCOLS: ServiceProtocol[] = ['tftp', 'http', 'https', 'ftp', 'ftps', 'ftps-implicit', 'sftp'];
const DEFAULT_PORT: Record<string, number> = { tftp: 69, ftp: 21, ftps: 21, 'ftps-implicit': 990, sftp: 22, scp: 22, http: 80, https: 443 };
export const defaultPort = (p: string) => DEFAULT_PORT[p] ?? 0;
const isSsh = (p: string) => p === 'sftp' || p === 'scp';
const IP_RE = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]*)$/;

/** Credential refs are `vault:<secret name>` (transfer API.md). */
export const credentialRef = (s: SecretMeta) => `vault:${s.name}`;

export function percent(j: { bytes?: number; total?: number }): number | null {
  if (!j.total || j.total <= 0) return null;
  return Math.min(100, Math.round(((j.bytes ?? 0) / j.total) * 100));
}

export const activeJob = (j: TransferJob) => j.state === 'queued' || j.state === 'running';

// ---- client job form ----

export interface JobFormState {
  protocol: TransferProtocol;
  direction: 'get' | 'put';
  host: string;
  port: string;
  remote_path: string;
  local_path: string;
  overwrite: boolean;
  credential_ref: string;
  username: string;
  bindKind: 'none' | 'interface' | 'address';
  bind: string;
  host_key_fingerprint: string;
  insecure_ignore_host_key: boolean;
  timeout: string;
}

export const emptyJobForm = (): JobFormState => ({
  protocol: 'tftp',
  direction: 'get',
  host: '',
  port: '',
  remote_path: '',
  local_path: '',
  overwrite: false,
  credential_ref: '',
  username: '',
  bindKind: 'none',
  bind: '',
  host_key_fingerprint: '',
  insecure_ignore_host_key: false,
  timeout: '',
});

export function validateJob(f: JobFormState): string | null {
  if (!f.host.trim()) return 'Host is required';
  if (!IP_RE.test(f.host.trim()) && !/^[a-zA-Z0-9.-]+$/.test(f.host.trim())) return 'Invalid host';
  if (f.port && !(Number(f.port) > 0 && Number(f.port) < 65536)) return 'Port must be 1–65535';
  if (!f.remote_path.trim()) return 'Remote path is required';
  if (!f.local_path.trim()) return 'Local path is required';
  if (f.local_path.startsWith('/') || f.local_path.split('/').includes('..')) return 'Local path must be relative to the files root';
  if (!f.local_path.includes('/')) return 'Local path must be inside a category (e.g. firmware/image.out)';
  if (f.bindKind === 'address' && !IP_RE.test(f.bind.trim())) return 'Source address must be a local IP';
  if (f.bindKind === 'interface' && !f.bind) return 'Pick an interface';
  if (isSsh(f.protocol) && !f.host_key_fingerprint.trim() && !f.insecure_ignore_host_key) return 'SSH needs a host key fingerprint (or explicitly ignore it)';
  if (f.timeout && Number.isNaN(parseGoDuration(f.timeout))) return 'Timeout must be a duration like 30m';
  return null;
}

export function toRequest(f: JobFormState): TransferRequest {
  const r: TransferRequest = {
    protocol: f.protocol,
    direction: f.direction,
    host: f.host.trim(),
    remote_path: f.remote_path.trim(),
    local_path: f.local_path.trim(),
    overwrite: f.overwrite || undefined,
  };
  if (f.port) r.port = Number(f.port);
  if (f.credential_ref) r.credential_ref = f.credential_ref;
  if (f.username.trim()) r.username = f.username.trim();
  if (f.bindKind === 'interface') r.interface = f.bind;
  if (f.bindKind === 'address') r.source_address = f.bind.trim();
  if (isSsh(f.protocol)) {
    if (f.insecure_ignore_host_key) r.insecure_ignore_host_key = true;
    else r.host_key_fingerprint = f.host_key_fingerprint.trim();
  }
  if (f.timeout) r.timeout = f.timeout;
  return r;
}

function BindPicker({ kind, value, ifaces, set }: { kind: JobFormState['bindKind']; value: string; ifaces: NetInterface[]; set: (k: JobFormState['bindKind'], v: string) => void }) {
  return (
    <div class="row">
      <select class="mini-select" value={kind} onChange={(e) => set(e.currentTarget.value as JobFormState['bindKind'], '')} aria-label="Source binding">
        <option value="none">default route</option>
        <option value="interface">interface</option>
        <option value="address">source address</option>
      </select>
      {kind === 'interface' && (
        <select value={value} onChange={(e) => set(kind, e.currentTarget.value)} aria-label="Bind interface">
          <option value="">— interface —</option>
          {ifaces.map((i) => (
            <option value={i.name}>
              {i.name}
              {i.addresses.length ? ` (${i.addresses.join(', ')})` : ''}
            </option>
          ))}
        </select>
      )}
      {kind === 'address' && (
        <>
          <input class="mono" list="fx-local-addrs" value={value} placeholder="198.51.100.2" onInput={(e) => set(kind, e.currentTarget.value)} aria-label="Source address" />
          <datalist id="fx-local-addrs">
            {ifaces.flatMap((i) => i.addresses).map((a) => (
              <option value={a} />
            ))}
          </datalist>
        </>
      )}
    </div>
  );
}

export function JobForm({ close, secrets, ifaces }: { close: (r: TransferRequest | null) => void; secrets: SecretMeta[]; ifaces: NetInterface[] }) {
  const [f, setF] = useState<JobFormState>(emptyJobForm());
  const set = (p: Partial<JobFormState>) => setF({ ...f, ...p });
  const err = validateJob(f);
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (!err) close(toRequest(f));
      }}
    >
      <h2 class="dlg-title">New transfer</h2>
      <div class="form-grid fx-form">
        <label class="field">
          <span>Protocol</span>
          <select value={f.protocol} onChange={(e) => set({ protocol: e.currentTarget.value as TransferProtocol })} aria-label="Protocol">
            {CLIENT_PROTOCOLS.map((p) => (
              <option value={p}>{p.toUpperCase()}</option>
            ))}
          </select>
        </label>
        <label class="field">
          <span>Direction</span>
          <select value={f.direction} onChange={(e) => set({ direction: e.currentTarget.value as 'get' | 'put' })} aria-label="Direction">
            <option value="get">get (equipment → csd)</option>
            <option value="put">put (csd → equipment)</option>
          </select>
        </label>
        <label class="field">
          <span>Host</span>
          <input class="mono" value={f.host} placeholder="192.0.2.10" onInput={(e) => set({ host: e.currentTarget.value })} aria-label="Host" />
        </label>
        <label class="field">
          <span>Port</span>
          <input class="mono" value={f.port} placeholder={String(defaultPort(f.protocol))} onInput={(e) => set({ port: e.currentTarget.value })} aria-label="Port" />
        </label>
        <label class="field">
          <span>Remote path</span>
          <input class="mono" value={f.remote_path} placeholder="/fw/image.out" onInput={(e) => set({ remote_path: e.currentTarget.value })} aria-label="Remote path" />
        </label>
        <label class="field">
          <span>Local path (files root)</span>
          <input class="mono" value={f.local_path} placeholder="firmware/image.out" onInput={(e) => set({ local_path: e.currentTarget.value })} aria-label="Local path" />
        </label>
        {f.protocol !== 'tftp' && (
          <>
            <label class="field">
              <span>Credential (vault)</span>
              <select value={f.credential_ref} onChange={(e) => set({ credential_ref: e.currentTarget.value })} aria-label="Credential">
                <option value="">{f.protocol.startsWith('ftp') ? '— anonymous —' : '— none —'}</option>
                {secrets.map((s) => (
                  <option value={credentialRef(s)}>
                    {s.name}
                    {s.kind ? ` (${s.kind})` : ''}
                  </option>
                ))}
              </select>
            </label>
            <label class="field">
              <span>Username (overrides credential)</span>
              <input value={f.username} onInput={(e) => set({ username: e.currentTarget.value })} aria-label="Username" />
            </label>
          </>
        )}
        {isSsh(f.protocol) && (
          <label class="field">
            <span>Host key fingerprint</span>
            <input class="mono" value={f.host_key_fingerprint} placeholder="SHA256:…" disabled={f.insecure_ignore_host_key} onInput={(e) => set({ host_key_fingerprint: e.currentTarget.value })} aria-label="Host key fingerprint" />
            <label class="check small warn-text">
              <input type="checkbox" checked={f.insecure_ignore_host_key} onChange={(e) => set({ insecure_ignore_host_key: e.currentTarget.checked })} aria-label="Ignore host key" />
              ignore host key (insecure)
            </label>
          </label>
        )}
        <label class="field">
          <span>Timeout</span>
          <input class="mono" value={f.timeout} placeholder="30m" onInput={(e) => set({ timeout: e.currentTarget.value })} aria-label="Timeout" />
        </label>
      </div>
      <label class="field">
        <span>Bind local side</span>
        <BindPicker kind={f.bindKind} value={f.bind} ifaces={ifaces} set={(bindKind, bind) => set({ bindKind, bind })} />
      </label>
      <label class="check">
        <input type="checkbox" checked={f.overwrite} onChange={(e) => set({ overwrite: e.currentTarget.checked })} aria-label="Overwrite local file" />
        overwrite existing local file
      </label>
      <p class="muted small">Credentials are referenced from the vault; secret values never leave the server.</p>
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close(null)}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err}>
          Start transfer
        </button>
      </div>
    </form>
  );
}

export async function newTransfer(): Promise<TransferJob | undefined> {
  const [secrets, ifaces] = await Promise.all([listSecrets(), listInterfaces()]);
  const r = await openDialog<TransferRequest | null>((close) => <JobForm close={close} secrets={secrets} ifaces={ifaces} />, null, { wide: true });
  if (!r) return undefined;
  return attempt(() => transferApi.submit(r), 'Start transfer');
}

export function stateBadge(s: string) {
  const cls = s === 'succeeded' || s === 'running' ? 'st-ok' : s === 'failed' ? 'st-err' : s === 'canceled' || s === 'stopped' ? 'st-off' : 'st-warn';
  return (
    <span class="fx-state">
      <span class={`dot ${cls}`} /> {s}
    </span>
  );
}

export function JobsPanel({ pollMs = 1500 }: { pollMs?: number }) {
  const [jobs, setJobs] = useState<TransferJob[]>([]);
  const [rev, setRev] = useState(0);
  const anyActive = jobs.some(activeJob);
  useEffect(() => {
    let dead = false;
    transferApi.jobs().then(
      (j) => !dead && setJobs(j),
      () => {},
    );
    return () => {
      dead = true;
    };
  }, [rev]);
  useEffect(() => {
    if (!anyActive) return;
    const t = setInterval(() => setRev((r) => r + 1), pollMs);
    return () => clearInterval(t);
  }, [anyActive, pollMs]);
  const cancel = async (j: TransferJob) => {
    if ((await attempt(() => transferApi.cancel(j.id).then(() => true), 'Cancel transfer')) === true) setRev((r) => r + 1);
  };
  return (
    <section class="card">
      <header class="row">
        <h2>Transfers to/from equipment</h2>
        <span class="spacer" />
        <button
          class="btn btn-sm btn-primary"
          onClick={async () => {
            if (await newTransfer()) setRev((r) => r + 1);
          }}
        >
          <Icon name="plus" /> New transfer
        </button>
      </header>
      <table class="table">
        <thead>
          <tr>
            <th>Protocol</th>
            <th>Remote</th>
            <th>Local</th>
            <th>State</th>
            <th>Progress</th>
            <th>Started</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {jobs.map((j) => {
            const pct = percent(j);
            return (
              <tr key={j.id}>
                <td class="mono small">
                  {j.request.protocol.toUpperCase()} {j.request.direction}
                </td>
                <td class="mono small">
                  {j.request.host}:{j.request.remote_path}
                  {(j.request.interface || j.request.source_address) && <div class="muted">via {j.request.interface ?? j.request.source_address}</div>}
                </td>
                <td class="mono small">{j.request.local_path}</td>
                <td>
                  {stateBadge(j.state)}
                  {j.error && <div class="err small">{j.error.message}</div>}
                </td>
                <td class="fx-progress-cell">
                  <progress max={100} value={pct ?? (j.state === 'succeeded' ? 100 : undefined)} aria-label={`Progress ${j.id}`} />
                  <span class="small">
                    {formatBytes(j.bytes ?? 0)}
                    {j.total ? ` / ${formatBytes(j.total)}` : ''}
                    {pct !== null ? ` · ${pct}%` : ''}
                  </span>
                </td>
                <td class="small nowrap">{j.started_at ? relativeTime(j.started_at) : '—'}</td>
                <td class="actions">
                  {activeJob(j) && (
                    <button class="btn btn-xs" onClick={() => cancel(j)}>
                      Cancel
                    </button>
                  )}
                </td>
              </tr>
            );
          })}
          {jobs.length === 0 && (
            <tr>
              <td colSpan={7} class="muted">
                No transfers yet.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </section>
  );
}

// ---- services ----

export interface ServiceFormState {
  name: string;
  protocol: ServiceProtocol;
  root: string;
  bindKind: 'interfaces' | 'addresses' | 'all';
  interfaces: string[];
  addresses: string;
  port: string;
  allow_upload: boolean;
  upload_quota_mib: string;
  persistent: boolean;
  duration: string;
  anonymous: boolean;
  listing: boolean;
  users: UserRow[];
}

export interface UserRow {
  username: string;
  password_ref: string;
  key: string;
  read_only: boolean;
}

export const emptyServiceForm = (): ServiceFormState => ({
  name: '',
  protocol: 'tftp',
  root: 'firmware',
  bindKind: 'interfaces',
  interfaces: [],
  addresses: '',
  port: '',
  allow_upload: false,
  upload_quota_mib: '',
  persistent: false,
  duration: '1h',
  anonymous: false,
  listing: false,
  users: [],
});

export function validateService(f: ServiceFormState, existing: string[] = []): string | null {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$/.test(f.name)) return 'Name: letters, digits, - and _ (max 63)';
  if (existing.includes(f.name)) return 'A service with this name exists';
  if (!f.root.trim() || f.root.startsWith('/') || f.root.split('/').includes('..')) return 'Root must be a path inside the files root';
  if (f.bindKind === 'interfaces' && f.interfaces.length === 0) return 'Pick at least one interface';
  if (f.bindKind === 'addresses') {
    const a = f.addresses.split(/[\s,]+/).filter(Boolean);
    if (a.length === 0) return 'Enter at least one bind address';
    for (const x of a) {
      const host = x.startsWith('[') ? x.slice(1, x.indexOf(']')) : x.includes(':') && x.split(':').length === 2 ? x.split(':')[0]! : x;
      if (!IP_RE.test(host)) return `Bind address ${x} must be an IP (host names are refused)`;
      if (host === '0.0.0.0' || host === '::') return 'Use "all interfaces" to bind a wildcard address';
    }
  }
  if (f.port && !(Number(f.port) > 0 && Number(f.port) < 65536)) return 'Port must be 1–65535';
  if (!f.persistent && (!f.duration || Number.isNaN(parseGoDuration(f.duration)))) return 'Temporary services need an auto-stop duration like 1h';
  if (f.allow_upload && f.upload_quota_mib && !(Number(f.upload_quota_mib) >= 0)) return 'Quota must be a number of MiB';
  if (f.protocol === 'sftp' && f.users.length === 0) return 'SFTP needs at least one user';
  if (f.protocol !== 'tftp' && f.users.length === 0 && !f.anonymous) return 'Add a user or allow anonymous read-only access';
  for (const u of f.users) {
    if (!/^[a-zA-Z0-9._-]{1,64}$/.test(u.username)) return 'User names: letters, digits, . _ -';
    if (!u.password_ref && !(f.protocol === 'sftp' && u.key.trim())) return `User ${u.username} needs a password${f.protocol === 'sftp' ? ' or an authorized key' : ''}`;
  }
  return null;
}

export function toServerConfig(f: ServiceFormState): ServerConfig {
  const c: ServerConfig = { name: f.name, protocol: f.protocol, root: f.root.trim(), persistent: f.persistent };
  if (f.bindKind === 'interfaces') c.interfaces = f.interfaces;
  if (f.bindKind === 'addresses') c.bind = f.addresses.split(/[\s,]+/).filter(Boolean);
  if (f.bindKind === 'all') c.allow_all_interfaces = true;
  if (f.port) c.port = Number(f.port);
  if (!f.persistent) c.duration = f.duration;
  if (f.allow_upload) {
    c.allow_upload = true;
    if (f.upload_quota_mib) c.upload_quota = Math.round(Number(f.upload_quota_mib) * 1024 * 1024);
  }
  if (f.anonymous) c.anonymous = true;
  if (f.listing) c.listing = true;
  if (f.protocol !== 'tftp' && f.users.length) {
    c.users = f.users.map((u) => ({
      username: u.username,
      ...(u.password_ref ? { password_ref: u.password_ref } : {}),
      ...(f.protocol === 'sftp' && u.key.trim() ? { authorized_keys: [u.key.trim()] } : {}),
      ...(u.read_only ? { read_only: true } : {}),
    }));
  }
  return c;
}

function UsersEditor({ users, sftp, secrets, set }: { users: UserRow[]; sftp: boolean; secrets: SecretMeta[]; set: (u: UserRow[]) => void }) {
  const upd = (i: number, p: Partial<UserRow>) => set(users.map((u, j) => (j === i ? { ...u, ...p } : u)));
  return (
    <div class="fx-users">
      {users.map((u, i) => (
        <div class="row fx-user" key={i}>
          <input value={u.username} placeholder="username" onInput={(e) => upd(i, { username: e.currentTarget.value })} aria-label={`User ${i + 1} name`} />
          <select value={u.password_ref} onChange={(e) => upd(i, { password_ref: e.currentTarget.value })} aria-label={`User ${i + 1} password`}>
            <option value="">— no password —</option>
            {secrets.map((s) => (
              <option value={credentialRef(s)}>{s.name}</option>
            ))}
          </select>
          {sftp && <input class="mono" value={u.key} placeholder="ssh-ed25519 AAAA…" onInput={(e) => upd(i, { key: e.currentTarget.value })} aria-label={`User ${i + 1} authorized key`} />}
          <label class="check small">
            <input type="checkbox" checked={u.read_only} onChange={(e) => upd(i, { read_only: e.currentTarget.checked })} aria-label={`User ${i + 1} read-only`} />
            read-only
          </label>
          <button type="button" class="icon-btn" aria-label={`Remove user ${i + 1}`} onClick={() => set(users.filter((_, j) => j !== i))}>
            <Icon name="x" />
          </button>
        </div>
      ))}
      <button type="button" class="btn btn-xs" onClick={() => set([...users, { username: '', password_ref: '', key: '', read_only: false }])}>
        <Icon name="plus" /> Add user
      </button>
      <p class="muted small">Passwords are vault references; the service fetches them at login.</p>
    </div>
  );
}

export function ServiceForm({ close, ifaces, cats, existing, secrets = [] }: { close: (c: ServerConfig | null) => void; ifaces: NetInterface[]; cats: Category[]; existing: string[]; secrets?: SecretMeta[] }) {
  const [f, setF] = useState<ServiceFormState>(emptyServiceForm());
  const set = (p: Partial<ServiceFormState>) => setF({ ...f, ...p });
  const err = validateService(f, existing);
  const toggleIface = (n: string) => set({ interfaces: f.interfaces.includes(n) ? f.interfaces.filter((x) => x !== n) : [...f.interfaces, n] });
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (!err) close(toServerConfig(f));
      }}
    >
      <h2 class="dlg-title">New transfer service</h2>
      <div class="form-grid fx-form">
        <label class="field">
          <span>Name</span>
          <input value={f.name} placeholder="fw-tftp" onInput={(e) => set({ name: e.currentTarget.value })} aria-label="Service name" />
        </label>
        <label class="field">
          <span>Protocol</span>
          <select value={f.protocol} onChange={(e) => set({ protocol: e.currentTarget.value as ServiceProtocol })} aria-label="Service protocol">
            {SERVICE_PROTOCOLS.map((p) => (
              <option value={p}>{p.toUpperCase()}</option>
            ))}
          </select>
        </label>
        <label class="field">
          <span>Root directory</span>
          <input class="mono" list="fx-roots" value={f.root} onInput={(e) => set({ root: e.currentTarget.value })} aria-label="Root directory" />
          <datalist id="fx-roots">
            {cats.map((c) => (
              <option value={c.name} />
            ))}
          </datalist>
        </label>
        <label class="field">
          <span>Port</span>
          <input class="mono" value={f.port} placeholder={String(defaultPort(f.protocol))} onInput={(e) => set({ port: e.currentTarget.value })} aria-label="Service port" />
        </label>
      </div>
      <fieldset class="fx-fieldset">
        <legend>Bind</legend>
        <div class="seg fx-seg">
          <button type="button" class={f.bindKind === 'interfaces' ? 'on' : ''} onClick={() => set({ bindKind: 'interfaces' })}>
            Interfaces
          </button>
          <button type="button" class={f.bindKind === 'addresses' ? 'on' : ''} onClick={() => set({ bindKind: 'addresses' })}>
            Addresses
          </button>
          <button type="button" class={f.bindKind === 'all' ? 'on' : ''} onClick={() => set({ bindKind: 'all' })}>
            All interfaces
          </button>
        </div>
        {f.bindKind === 'interfaces' && (
          <div class="chips">
            {ifaces.length === 0 && <span class="muted small">No interfaces reported; use Addresses.</span>}
            {ifaces.map((i) => (
              <button type="button" class={`chip ${f.interfaces.includes(i.name) ? 'on' : ''}`} onClick={() => toggleIface(i.name)} aria-pressed={f.interfaces.includes(i.name)}>
                {i.name}
                {i.addresses[0] ? ` ${i.addresses[0]}` : ''}
              </button>
            ))}
          </div>
        )}
        {f.bindKind === 'addresses' && <input class="mono" value={f.addresses} placeholder="192.0.2.1:69, 198.51.100.1" onInput={(e) => set({ addresses: e.currentTarget.value })} aria-label="Bind addresses" />}
        {f.bindKind === 'all' && <div class="callout callout-warn small">Listens on every interface, including uplinks. Prefer binding the lab interface.</div>}
      </fieldset>
      <fieldset class="fx-fieldset">
        <legend>Lifetime</legend>
        <label class="check">
          <input type="radio" name="life" checked={!f.persistent} onChange={() => set({ persistent: false })} aria-label="Temporary" />
          temporary, auto-stop after
          <input class="mono fx-narrow" value={f.duration} disabled={f.persistent} onInput={(e) => set({ duration: e.currentTarget.value })} aria-label="Auto-stop after" />
        </label>
        <label class="check">
          <input type="radio" name="life" checked={f.persistent} onChange={() => set({ persistent: true })} aria-label="Persistent" />
          persistent (restored at boot)
        </label>
      </fieldset>
      <fieldset class="fx-fieldset">
        <legend>Access</legend>
        <label class="check">
          <input type="checkbox" checked={f.allow_upload} onChange={(e) => set({ allow_upload: e.currentTarget.checked })} aria-label="Allow uploads" />
          allow uploads (also delete/rename/mkdir)
        </label>
        {f.allow_upload && (
          <label class="check">
            upload quota (MiB, 0 = unlimited)
            <input class="mono fx-narrow" value={f.upload_quota_mib} placeholder="0" onInput={(e) => set({ upload_quota_mib: e.currentTarget.value })} aria-label="Upload quota MiB" />
          </label>
        )}
        {f.protocol !== 'tftp' && f.protocol !== 'sftp' && (
          <label class="check">
            <input type="checkbox" checked={f.anonymous} onChange={(e) => set({ anonymous: e.currentTarget.checked })} aria-label="Anonymous read-only" />
            anonymous read-only access
          </label>
        )}
        {(f.protocol === 'http' || f.protocol === 'https') && (
          <label class="check">
            <input type="checkbox" checked={f.listing} onChange={(e) => set({ listing: e.currentTarget.checked })} aria-label="Directory listing" />
            directory listing
          </label>
        )}
        {f.protocol === 'tftp' && <p class="muted small">TFTP has no authentication: anyone who can reach the bound address can read the root.</p>}
      </fieldset>
      {f.protocol !== 'tftp' && (
        <fieldset class="fx-fieldset">
          <legend>Users</legend>
          <UsersEditor users={f.users} sftp={f.protocol === 'sftp'} secrets={secrets} set={(users) => set({ users })} />
        </fieldset>
      )}
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close(null)}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err}>
          Create and start
        </button>
      </div>
    </form>
  );
}

export function expiresIn(s: ServiceStatus, now = Date.now()): string | null {
  if (!s.expires_at || s.state !== 'running') return null;
  const ms = new Date(s.expires_at).getTime() - now;
  return ms > 0 ? formatDuration(ms) : 'expiring';
}

export function ServicesPanel({ cats, pollMs = 5000 }: { cats: Category[]; pollMs?: number }) {
  const [svcs, setSvcs] = useState<ServiceStatus[]>([]);
  const [rev, setRev] = useState(0);
  const bump = () => setRev((r) => r + 1);
  useEffect(() => {
    let dead = false;
    transferApi.services().then(
      (s) => !dead && setSvcs(s),
      () => {},
    );
    return () => {
      dead = true;
    };
  }, [rev]);
  useEffect(() => {
    const t = setInterval(bump, pollMs);
    return () => clearInterval(t);
  }, [pollMs]);
  const create = async () => {
    const [ifaces, secrets] = await Promise.all([listInterfaces(), listSecrets()]);
    const c = await openDialog<ServerConfig | null>((close) => <ServiceForm close={close} ifaces={ifaces} cats={cats} existing={svcs.map((s) => s.name)} secrets={secrets} />, null, { wide: true });
    if (!c) return;
    if (await attempt(() => transferApi.createService(c), 'Create service')) {
      toast(`Service ${c.name} created`, 'success');
      bump();
    }
  };
  const act = async (s: ServiceStatus, a: 'start' | 'stop' | 'delete') => {
    if (a === 'delete' && !(await confirmDialog({ title: `Remove service ${s.name}?`, body: 'The service is stopped and its configuration removed.', confirmLabel: 'Remove', danger: true }))) return;
    const fn: () => Promise<unknown> = a === 'start' ? () => transferApi.startService(s.name) : a === 'stop' ? () => transferApi.stopService(s.name) : () => transferApi.deleteService(s.name).then(() => true);
    if ((await attempt(fn, `${a} ${s.name}`)) !== undefined) bump();
  };
  return (
    <section class="card">
      <header class="row">
        <h2>Transfer services</h2>
        <span class="spacer" />
        <button class="btn btn-sm btn-primary" onClick={create}>
          <Icon name="plus" /> New service
        </button>
      </header>
      <table class="table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Protocol</th>
            <th>Root</th>
            <th>Listening</th>
            <th>State</th>
            <th>Lifetime</th>
            <th class="num">Down / Up</th>
            <th class="num">Uploaded</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {svcs.map((s) => {
            const exp = expiresIn(s);
            return (
              <tr key={s.name}>
                <td class="strong">{s.name}</td>
                <td class="mono small">{s.protocol.toUpperCase()}</td>
                <td class="mono small">{s.config?.root ?? '—'}</td>
                <td class="mono small">{s.listening?.join(', ') || (s.config?.interfaces?.length ? s.config.interfaces.join(', ') : '—')}</td>
                <td>
                  {stateBadge(s.state)}
                  {s.error && <div class="err small">{s.error}</div>}
                </td>
                <td class="small">
                  {s.persistent ? <span class="badge">persistent</span> : <span class="badge badge-warn">temporary</span>}
                  {exp && <div class="muted">stops in {exp}</div>}
                  {s.config?.allow_upload && <div class="muted">uploads on</div>}
                </td>
                <td class="num small">
                  {s.downloads ?? 0} / {s.uploads ?? 0}
                </td>
                <td class="num small">
                  {formatBytes(s.bytes_uploaded ?? 0)}
                  {s.upload_quota ? ` / ${formatBytes(s.upload_quota)}` : ''}
                </td>
                <td class="actions nowrap">
                  {s.state === 'running' ? (
                    <button class="btn btn-xs" onClick={() => act(s, 'stop')}>
                      Stop
                    </button>
                  ) : (
                    <button class="btn btn-xs" onClick={() => act(s, 'start')}>
                      Start
                    </button>
                  )}
                  <button class="icon-btn" title="Remove" aria-label={`Remove ${s.name}`} onClick={() => act(s, 'delete')}>
                    <Icon name="trash" />
                  </button>
                </td>
              </tr>
            );
          })}
          {svcs.length === 0 && (
            <tr>
              <td colSpan={9} class="muted">
                No services. Start a temporary TFTP/HTTP server to stage firmware for devices.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </section>
  );
}

export function TransfersTab({ cats }: { cats: Category[] }) {
  return (
    <div class="fx-stack">
      <JobsPanel />
      <ServicesPanel cats={cats} />
    </div>
  );
}
