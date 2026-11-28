// Plugins (§73–§75): list, upload / install from Git, a permission review
// screen before every approval (capabilities with risk, filesystem paths,
// secret names, HTTP hosts, limits; escalations on update highlighted),
// enable/disable, update, rollback, remove, signature status.

import { useState } from 'preact/hooks';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog, openDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatBytes } from '../../util/format';
import { ops, type Capabilities, type Permission, type PermissionSummary, type PluginInfo, type PluginLimits, type Risk, type SignatureStatus } from './api';
import { Empty, FilePick, LoadError, attemptOk, Status, When, toneFor, useLoad } from './ui';

const RISK_ORDER: Record<Risk, number> = { high: 0, medium: 1, low: 2 };

/** Does escalation string e ("filesystem:exports:rw", "secrets:tacacs") belong to capability c? */
export function escalates(c: string, escalations: string[]): boolean {
  return escalations.some((e) => e === c || e.startsWith(c + ':') || e.startsWith(c + '.'));
}

export function sortPermissions(ps: Permission[]): Permission[] {
  return [...ps].sort((a, b) => (RISK_ORDER[a.risk] ?? 3) - (RISK_ORDER[b.risk] ?? 3) || a.capability.localeCompare(b.capability));
}

export function signatureText(s: SignatureStatus): string {
  if (s.signed) return `signed${s.key_id ? ` · key ${s.key_id}` : ''}`;
  return s.warning || 'unsigned';
}

export function limitsText(l: PluginLimits | undefined): string[] {
  if (!l) return [];
  const timeout = typeof l.call_timeout === 'number' ? `${Math.round(l.call_timeout / 1e6)}ms` : l.call_timeout;
  return [`memory ${formatBytes(l.memory_pages * 65536)}`, `call timeout ${timeout}`, `max instances ${l.max_instances}`, `host-call budget ${l.host_call_budget}/call`, `KV quota ${formatBytes(l.kv_quota_bytes)}`];
}

export interface ReviewInput {
  title: string;
  name: string;
  version: string;
  summary: PermissionSummary;
  signature: SignatureStatus;
  capabilities?: Capabilities | null;
  limits?: PluginLimits;
  escalations?: string[];
  fromVersion?: string;
  approveLabel: string;
}

/** Opens the permission review; resolves true only on explicit approval. */
export function reviewPermissions(r: ReviewInput): Promise<boolean> {
  return openDialog<boolean>((close) => <PermissionReview r={r} close={close} />, false, { wide: true });
}

export function PermissionReview({ r, close }: { r: ReviewInput; close: (v: boolean) => void }) {
  const esc = r.escalations ?? [];
  const perms = sortPermissions(r.summary.permissions ?? []);
  const needsAck = r.summary.max_risk === 'high' || !r.signature.signed || esc.length > 0;
  const [ack, setAck] = useState(false);
  const caps = r.capabilities;
  const limits = r.limits ? limitsText(r.limits) : (r.summary.limits ?? []);
  const warnings = [...new Set([...(r.summary.warnings ?? []), ...(r.signature.signed ? [] : [r.signature.warning || 'unsigned'])])];
  return (
    <form
      aria-label="Permission review"
      onSubmit={(e) => {
        e.preventDefault();
        if (!needsAck || ack) close(true);
      }}
    >
      <h2 class="dlg-title">{r.title}</h2>
      <div class="dlg-body">
        <div class="kv">
          <div>
            <b>{r.name}</b> <span class="mono">{r.fromVersion ? `${r.fromVersion} → ${r.version}` : r.version}</span>
          </div>
          <div>
            <span class="muted">Overall risk</span> <Status tone={toneFor(r.summary.max_risk)}>{r.summary.max_risk}</Status>
          </div>
          <div>
            <span class="muted">Signature</span> <Status tone={r.signature.signed ? 'ok' : 'err'}>{signatureText(r.signature)}</Status>
          </div>
        </div>
        {r.signature.digest && <div class="mono small muted">sha256 {r.signature.digest}</div>}
        {warnings.map((w) => (
          <div class="callout callout-warn small" key={w}>
            <Icon name="warn" /> {w}
          </div>
        ))}
        {esc.length > 0 && (
          <div class="callout callout-err small" role="alert">
            <b>
              <Icon name="warn" /> This update requests {esc.length} new permission{esc.length === 1 ? '' : 's'}:
            </b>{' '}
            <span class="mono">{esc.join(', ')}</span>
          </div>
        )}
        <h3>Capabilities</h3>
        {perms.length === 0 ? (
          <Empty>No capabilities requested (pure computation).</Empty>
        ) : (
          <table class="table compact" aria-label="Requested capabilities">
            <thead>
              <tr>
                <th>Risk</th>
                <th>Capability</th>
                <th>What it allows</th>
              </tr>
            </thead>
            <tbody>
              {perms.map((p) => {
                const isNew = escalates(p.capability, esc);
                return (
                  <tr key={p.capability + p.text} class={isNew ? 'ops-escalated' : ''}>
                    <td>
                      <Status tone={toneFor(p.risk)}>{p.risk}</Status>
                    </td>
                    <td class="mono">
                      {p.capability} {isNew && <span class="badge badge-err">NEW</span>}
                    </td>
                    <td>{p.text}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
        {caps && (
          <div class="ops-grid3 small">
            <div>
              <h4>Filesystem paths</h4>
              {(caps.filesystem ?? []).length === 0 ? (
                <span class="muted">none</span>
              ) : (
                <ul class="mono">
                  {caps.filesystem!.map((f) => (
                    <li key={f.path} class={escalates(`filesystem:${f.path}`, esc) ? 'ops-escalated' : ''}>
                      files/{f.path} <b>({f.mode})</b>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <div>
              <h4>Secrets</h4>
              {!caps.secrets || caps.secrets.names.length === 0 ? (
                <span class="muted">none</span>
              ) : (
                <>
                  <ul class="mono">
                    {caps.secrets.names.map((n) => (
                      <li key={n} class={escalates(`secrets:${n}`, esc) ? 'ops-escalated' : ''}>
                        {n}
                      </li>
                    ))}
                  </ul>
                  {caps.secrets.read ? <Status tone="err">may read plaintext</Status> : <span class="muted">use only, no plaintext</span>}
                </>
              )}
            </div>
            <div>
              <h4>HTTP hosts</h4>
              {!caps['http.outbound'] || caps['http.outbound'].hosts.length === 0 ? (
                <span class="muted">none</span>
              ) : (
                <ul class="mono">
                  {caps['http.outbound'].hosts.map((h) => (
                    <li key={h} class={escalates(`http.outbound:${h}`, esc) ? 'ops-escalated' : ''}>
                      {h}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
        <h4>Limits</h4>
        <ul class="small">
          {limits.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
        {needsAck && (
          <label class="check callout callout-warn">
            <input type="checkbox" checked={ack} onChange={(e) => setAck((e.currentTarget as HTMLInputElement).checked)} aria-label="I have reviewed these permissions" />
            <span>I have reviewed these permissions{!r.signature.signed ? ' and accept that this plugin is not signed by a trusted key' : ''}.</span>
          </label>
        )}
      </div>
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close(false)}>
          Cancel
        </button>
        <button type="submit" class={`btn ${r.summary.max_risk === 'high' || esc.length ? 'btn-danger' : 'btn-primary'}`} disabled={needsAck && !ack}>
          {r.approveLabel}
        </button>
      </div>
    </form>
  );
}

// ---------------------------------------------------------------- flows

/** Review the installed plugin's (or its pending update's) permissions, then approve. */
export async function reviewAndApprove(p: PluginInfo): Promise<PluginInfo | undefined> {
  const perm = await attempt(() => ops.pluginPermissions(p.id), 'Load permissions');
  if (!perm) return undefined;
  const pu = perm.pending_update ?? p.pending_update;
  const ok = await reviewPermissions(
    pu
      ? {
          title: `Approve update for ${p.name}`,
          name: p.name,
          version: pu.version,
          fromVersion: p.version,
          summary: pu.permissions,
          signature: pu.signature,
          escalations: pu.escalations ?? [],
          capabilities: perm.requested,
          approveLabel: `Approve ${pu.version}`,
        }
      : {
          title: `Approve ${p.name}`,
          name: p.name,
          version: perm.version,
          summary: perm.permissions,
          signature: perm.signature,
          // Detail panels need the requested capabilities; `granted` would mislabel old grants as requests.
          capabilities: perm.requested,
          limits: p.limits,
          approveLabel: 'Approve permissions',
        },
  );
  if (!ok) return undefined;
  const r = await attempt(() => ops.approvePlugin(p.id, pu ? pu.version : perm.version), 'Approve');
  if (r) toast(`Approved ${p.name}`, 'success');
  return r;
}

export async function installFromFile(file: File): Promise<PluginInfo | undefined> {
  const insp = await attempt(() => ops.inspectPlugin(file), 'Inspect plugin');
  if (!insp) return undefined;
  const ok = await reviewPermissions({
    title: `Install ${insp.manifest.name}?`,
    name: insp.manifest.name,
    version: insp.manifest.version,
    summary: insp.permissions,
    signature: insp.signature,
    capabilities: insp.manifest.capabilities,
    limits: insp.manifest.limits,
    approveLabel: 'Install and approve',
  });
  if (!ok) return undefined;
  const info = await attempt(() => ops.installPlugin(file), 'Install plugin');
  if (!info) return undefined;
  if (info.approved) return info;
  // Approve only what was reviewed: if the installed package differs from the
  // inspected one, show the review again for what the server actually holds.
  if (info.version !== insp.manifest.version || info.signature.digest !== insp.signature.digest) {
    toast(`Installed package differs from the inspected one; review its permissions`, 'warning');
    return (await reviewAndApprove(info)) ?? info;
  }
  const r = await attempt(() => ops.approvePlugin(info.id, info.version), 'Approve');
  if (r) toast(`Installed ${info.name} ${info.version} (disabled until enabled)`, 'success');
  return r ?? info;
}

export async function installFromGit(url: string, ref: string): Promise<PluginInfo | undefined> {
  const info = await attempt(() => ops.installFromGit(url, ref), 'Install from Git');
  if (!info) return undefined;
  toast(`Fetched ${info.name} ${info.version}; review its permissions to approve`, 'info');
  if (info.approved) return info;
  return (await reviewAndApprove(info)) ?? info;
}

export async function removePlugin(p: PluginInfo): Promise<boolean> {
  const ok = await confirmDialog({ title: `Remove ${p.name}?`, body: <p>The plugin, its retained previous version and its private data are deleted.</p>, danger: true, confirmLabel: 'Remove', typeToConfirm: p.id });
  if (!ok) return false;
  if (!(await attemptOk(() => ops.removePlugin(p.id), 'Remove plugin'))) return false;
  toast(`Removed ${p.name}`, 'success');
  return true;
}

export async function updatePlugin(p: PluginInfo): Promise<PluginInfo | undefined> {
  const how = await openDialog<{ file?: File; url?: string; ref?: string } | null>((close) => <UpdateBody p={p} close={close} />, null);
  if (!how) return undefined;
  const info = await attempt(() => (how.file ? ops.updatePluginFile(p.id, how.file) : ops.updatePluginGit(p.id, how.url!, how.ref ?? '')), 'Update plugin');
  if (!info) return undefined;
  if (info.status === 'update_pending_approval' || info.pending_update) {
    toast(`${p.name} update requests new permissions; review to approve`, 'warning');
    return (await reviewAndApprove(info)) ?? info;
  }
  toast(`Updated ${p.name} to ${info.version}`, 'success');
  return info;
}

function UpdateBody({ p, close }: { p: PluginInfo; close: (v: { file?: File; url?: string; ref?: string } | null) => void }) {
  const [file, setFile] = useState<File | null>(null);
  const isGit = (p.source ?? '').startsWith('git');
  const [url, setUrl] = useState(isGit ? (p.source ?? '').replace(/^git\+?:?/, '').split('@')[0] ?? '' : '');
  const [ref, setRef] = useState('');
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        close(file ? { file } : { url, ref });
      }}
    >
      <h2 class="dlg-title">Update {p.name}</h2>
      <div class="dlg-body">
        <FilePick label="New package" accept=".cspkg,.tar.gz,.tgz,.zip" onFile={setFile} />
        <p class="muted small">or from Git:</p>
        <label class="field">
          <span>Repository URL</span>
          <input aria-label="Update repository URL" value={url} onInput={(e) => setUrl((e.currentTarget as HTMLInputElement).value)} placeholder="https://…" />
        </label>
        <label class="field">
          <span>Ref</span>
          <input aria-label="Update ref" value={ref} onInput={(e) => setRef((e.currentTarget as HTMLInputElement).value)} placeholder="v1.2.0" />
        </label>
        <p class="small muted">If the new version requests more permissions, it waits for your approval and the current version keeps running.</p>
      </div>
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close(null)}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!file && !/^https:\/\//.test(url)}>
          Update
        </button>
      </div>
    </form>
  );
}

// ---------------------------------------------------------------- view

export function PluginsTab() {
  const list = useLoad(() => ops.plugins());
  const [file, setFile] = useState<File | null>(null);
  const [git, setGit] = useState({ url: '', ref: '' });
  const [busy, setBusy] = useState(false);
  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    try {
      await fn();
    } finally {
      setBusy(false);
      void list.reload();
    }
  };
  const gitOk = /^https:\/\/[^\s]+$/.test(git.url);
  return (
    <div>
      <section class="card" aria-labelledby="ops-pi-h">
        <h2 id="ops-pi-h">Install plugin</h2>
        <p class="muted small">Plugins run isolated (WASM) with only the capabilities you approve. You always see the requested permissions before approval.</p>
        <div class="ops-row">
          <FilePick label="Plugin package" accept=".cspkg,.tar.gz,.tgz,.zip" onFile={setFile} disabled={busy} />
          <button class="btn" disabled={!file || busy} onClick={() => file && void run(() => installFromFile(file))}>
            Review and install
          </button>
          <span class="muted small">or</span>
          <label class="field">
            <span>Git URL (https)</span>
            <input aria-label="Git URL" value={git.url} onInput={(e) => setGit({ ...git, url: (e.currentTarget as HTMLInputElement).value })} placeholder="https://git.example/plugin.git" />
          </label>
          <label class="field">
            <span>Ref</span>
            <input aria-label="Git ref" value={git.ref} onInput={(e) => setGit({ ...git, ref: (e.currentTarget as HTMLInputElement).value })} placeholder="v1.0.0" />
          </label>
          <button class="btn" disabled={!gitOk || busy} onClick={() => void run(() => installFromGit(git.url, git.ref))}>
            Install from Git
          </button>
        </div>
      </section>
      <section class="card flush" aria-labelledby="ops-pl-h">
        <div class="ops-pad ops-toolbar">
          <h2 id="ops-pl-h">Installed plugins</h2>
          <span class="spacer" />
          <button class="btn btn-sm" aria-label="Refresh plugins" onClick={() => void list.reload()}>
            <Icon name="refresh" />
          </button>
        </div>
        <div class="ops-pad">
          <LoadError err={list.err} what="plugins" />
        </div>
        {(list.data ?? []).length === 0 && !list.err ? (
          <Empty>No plugins installed.</Empty>
        ) : (
          <table class="table">
            <thead>
              <tr>
                <th>Plugin</th>
                <th>Version</th>
                <th>Status</th>
                <th>Risk</th>
                <th>Signature</th>
                <th>Enabled</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {(list.data ?? []).map((p) => (
                <PluginRow key={p.id} p={p} busy={busy} run={run} />
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}

function PluginRow({ p, busy, run }: { p: PluginInfo; busy: boolean; run: (fn: () => Promise<unknown>) => Promise<void> }) {
  const pending = p.status === 'pending_approval' || p.status === 'update_pending_approval' || !p.approved;
  return (
    <tr>
      <td>
        <b>{p.name}</b> <span class="mono muted small">{p.id}</span>
        {p.description && <div class="muted small">{p.description}</div>}
        {p.error && <div class="small warn-text">{p.error}</div>}
        <div class="muted small">
          {(p.extension_points ?? []).join(', ')} · installed <When v={p.installed_at} />
        </div>
      </td>
      <td class="mono">
        {p.version}
        {p.pending_update && <div class="small warn-text">→ {p.pending_update.version} awaiting approval</div>}
        {p.previous_version && <div class="small muted">prev {p.previous_version}</div>}
      </td>
      <td>
        <Status tone={toneFor(p.status)}>{p.status.replace(/_/g, ' ')}</Status>
      </td>
      <td>
        <Status tone={toneFor(p.permissions.max_risk)}>{p.permissions.max_risk}</Status>
      </td>
      <td>
        <Status tone={p.signature.signed ? 'ok' : 'err'} title={p.signature.digest}>
          {signatureText(p.signature)}
        </Status>
      </td>
      <td>
        <label class="switch" title={pending ? 'Approve permissions first' : p.enabled ? 'Disable' : 'Enable'}>
          <input
            type="checkbox"
            aria-label={`Enable ${p.name}`}
            checked={p.enabled}
            disabled={busy || (!p.approved && !p.enabled)}
            onChange={() => void run(() => attempt(() => (p.enabled ? ops.disablePlugin(p.id) : ops.enablePlugin(p.id)), p.enabled ? 'Disable' : 'Enable'))}
          />
          <span />
        </label>
      </td>
      <td class="actions">
        {pending && (
          <button class="btn btn-xs btn-primary" disabled={busy} onClick={() => void run(() => reviewAndApprove(p))}>
            Review permissions
          </button>
        )}{' '}
        <button class="btn btn-xs" disabled={busy} onClick={() => void run(() => updatePlugin(p))}>
          Update
        </button>{' '}
        {p.previous_version && (
          <button
            class="btn btn-xs"
            disabled={busy}
            onClick={() =>
              void run(async () => {
                if (await confirmDialog({ title: `Roll back ${p.name} to ${p.previous_version}?`, confirmLabel: 'Roll back' })) await attempt(() => ops.rollbackPlugin(p.id), 'Rollback');
              })
            }
          >
            Rollback
          </button>
        )}{' '}
        <button class="btn btn-xs btn-danger" disabled={busy} onClick={() => void run(() => removePlugin(p))} aria-label={`Remove ${p.name}`}>
          <Icon name="trash" />
        </button>
      </td>
    </tr>
  );
}
