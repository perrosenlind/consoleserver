// Storage & Retention (§67, §68): targets (local/USB/SSD/SMB/NFS), per-category
// routing, target health, retention policies and dry-run → apply.

import { useState } from 'preact/hooks';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog, openDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatBytes, parseGoDuration } from '../../util/format';
import {
  CATEGORIES,
  FORCED_PROTECTED,
  TARGET_KINDS,
  ops,
  type Policy,
  type RetentionReport,
  type Route,
  type SecretRef,
  type Target,
  type TargetHealth,
  type TargetKind,
} from './api';
import { Empty, LoadError, attemptOk, Meter, Status, When, toneFor, useLoad } from './ui';

const KIND_LABEL: Record<TargetKind, string> = { local: 'Local (SD card)', usb: 'USB storage', ssd: 'External SSD', smb: 'SMB / CIFS share', nfs: 'NFS export' };
const KIND_SOURCE_HINT: Record<TargetKind, string> = {
  local: '',
  usb: 'LABEL=CSDDATA or UUID=…',
  ssd: 'UUID=…',
  smb: '//192.0.2.20/share',
  nfs: '192.0.2.21:/export/csd',
};
/** pcap rings must not go to network storage (doc 12 §1.1). */
export const LOCAL_ONLY_KINDS: Record<string, TargetKind[]> = { pcap: ['local', 'usb', 'ssd'] };

export function validateTarget(t: Target, existing: Target[], isNew: boolean): string | null {
  if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(t.id)) return 'ID: 1–32 lowercase letters, digits, - or _';
  if (isNew && existing.some((x) => x.id === t.id)) return `ID "${t.id}" already exists`;
  if (!t.mount_point.startsWith('/')) return 'Mount point must be an absolute path';
  if (t.kind !== 'local' && !t.source?.trim()) return 'Source is required';
  if (t.kind === 'smb' && !/^\/\/[^/]+\/.+/.test(t.source ?? '')) return 'SMB source must look like //host/share';
  if (t.kind === 'nfs' && !/^[^:/]+:\/.*/.test(t.source ?? '')) return 'NFS source must look like host:/export';
  if (t.kind === 'smb' && !t.credential_ref) return 'SMB needs a credential from the secrets vault';
  for (const o of t.options ?? []) if (/^(pass(word)?|username|user|credentials)=/i.test(o)) return 'Credentials must not be put in mount options; use a vault secret reference';
  return null;
}

export function daysFromDuration(d: string | undefined): number {
  if (!d) return 0;
  const ms = parseGoDuration(d);
  return Number.isFinite(ms) ? Math.round((ms / 86_400_000) * 100) / 100 : 0;
}

export function durationFromDays(days: number): string | undefined {
  return days > 0 ? `${Math.round(days * 24)}h` : undefined;
}

const MIB = 1024 * 1024;

export function StorageTab() {
  const targets = useLoad(() => ops.targets());
  const health = useLoad(() => ops.storageHealth(), 15000);
  const routes = useLoad(() => ops.routes());
  const policies = useLoad(() => ops.retention());
  const reloadAll = () => {
    void targets.reload();
    void health.reload();
    void routes.reload();
  };
  return (
    <div>
      <TargetsCard targets={targets.data ?? []} health={health.data ?? []} err={targets.err ?? health.err} onChange={reloadAll} />
      <RoutesCard targets={targets.data ?? []} routes={routes.data} err={routes.err} onSaved={(r) => routes.set(r)} />
      <RetentionCard policies={policies.data} err={policies.err} onSaved={(p) => policies.set(p)} />
    </div>
  );
}

// ---------------------------------------------------------------- targets

function TargetsCard({ targets, health, err, onChange }: { targets: Target[]; health: TargetHealth[]; err: string | null; onChange: () => void }) {
  const byId = new Map(health.map((h) => [h.target_id, h]));
  return (
    <section class="card flush" aria-labelledby="ops-tg-h">
      <div class="ops-pad ops-toolbar">
        <h2 id="ops-tg-h">Storage targets</h2>
        <span class="spacer" />
        <button class="btn btn-sm" onClick={() => void editTarget(null, targets).then((ok) => ok && onChange())}>
          <Icon name="plus" /> Add target
        </button>
        <button class="btn btn-sm" onClick={onChange} aria-label="Refresh storage">
          <Icon name="refresh" />
        </button>
      </div>
      <div class="ops-pad">
        <LoadError err={err} what="storage targets" />
      </div>
      <table class="table">
        <thead>
          <tr>
            <th>ID</th>
            <th>Kind</th>
            <th>Source</th>
            <th>Mount point</th>
            <th>Health</th>
            <th style={{ width: '22%' }}>Usage</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {targets.map((t) => {
            const h = byId.get(t.id);
            return (
              <tr key={t.id}>
                <td>
                  <b>{t.name || t.id}</b> <span class="mono muted small">{t.id}</span>
                  {t.read_only && <span class="badge badge-ro">RO</span>}
                </td>
                <td>{t.kind}</td>
                <td class="mono small">
                  {t.source ?? '—'}
                  {t.credential_ref && (
                    <span class="muted" title="Credential is a vault reference; the secret itself is never shown">
                      {' '}
                      <Icon name="lock" size={11} /> {t.credential_ref}
                    </span>
                  )}
                </td>
                <td class="mono small">{t.mount_point}</td>
                <td>
                  {h ? (
                    <Status tone={toneFor(h.status)} title={h.message}>
                      {h.mounted ? h.status : 'not mounted'}
                    </Status>
                  ) : (
                    <span class="muted">—</span>
                  )}
                  {h?.message && <div class="muted small">{h.message}</div>}
                </td>
                <td>
                  {h && h.mounted ? (
                    <>
                      <Meter value={h.used_percent} label={`${t.id} used`} tone={toneFor(h.status)} />
                      <span class="small mono">
                        {h.used_percent.toFixed(1)} % · {formatBytes(h.usage.avail)} free of {formatBytes(h.usage.total)}
                      </span>
                    </>
                  ) : (
                    <span class="muted small">—</span>
                  )}
                </td>
                <td class="actions">
                  <button class="btn btn-xs" onClick={() => void editTarget(t, targets).then((ok) => ok && onChange())}>
                    <Icon name="edit" /> Edit
                  </button>{' '}
                  {t.kind !== 'local' && (
                    <button class="btn btn-xs btn-danger" onClick={() => void removeTarget(t, targets).then((ok) => ok && onChange())}>
                      <Icon name="trash" /> Remove
                    </button>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {targets.length === 0 && !err && <Empty>No targets configured.</Empty>}
    </section>
  );
}

export async function removeTarget(t: Target, all: Target[]): Promise<boolean> {
  const choice = await openDialog<{ migrate_to?: string; orphan?: boolean } | null>((close) => <RemoveTargetBody t={t} all={all} close={close} />, null);
  if (!choice) return false;
  if (!(await attemptOk(() => ops.deleteTarget(t.id, choice), 'Remove target'))) return false;
  toast(`Removed target ${t.id}`, 'success');
  return true;
}

function RemoveTargetBody({ t, all, close }: { t: Target; all: Target[]; close: (v: { migrate_to?: string; orphan?: boolean } | null) => void }) {
  const others = all.filter((x) => x.id !== t.id);
  const [mode, setMode] = useState<'migrate' | 'orphan'>('migrate');
  const [to, setTo] = useState(others[0]?.id ?? '');
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        close(mode === 'migrate' ? { migrate_to: to } : { orphan: true });
      }}
    >
      <h2 class="dlg-title">Remove storage target {t.id}?</h2>
      <div class="dlg-body">
        <p>Writers drain first. Choose what happens to data that is still on the target.</p>
        <label class="check">
          <input type="radio" name="rm" checked={mode === 'migrate'} onChange={() => setMode('migrate')} disabled={others.length === 0} /> Migrate data to
          <select aria-label="Migrate to" value={to} onChange={(e) => setTo((e.currentTarget as HTMLSelectElement).value)} disabled={mode !== 'migrate'}>
            {others.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name || o.id}
              </option>
            ))}
          </select>
        </label>
        <label class="check">
          <input type="radio" name="rm" checked={mode === 'orphan'} onChange={() => setMode('orphan')} /> Leave data on the medium (marked orphaned)
        </label>
      </div>
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close(null)}>
          Cancel
        </button>
        <button type="submit" class="btn btn-danger" disabled={mode === 'migrate' && !to}>
          Remove target
        </button>
      </div>
    </form>
  );
}

/** Opens the target form; resolves true when saved. */
export async function editTarget(t: Target | null, all: Target[]): Promise<boolean> {
  let secrets: SecretRef[] = [];
  try {
    secrets = await ops.secrets();
  } catch {
    secrets = []; // vault listing unavailable: the ref can still be typed
  }
  const out = await openDialog<Target | null>((close) => <TargetForm initial={t} all={all} secrets={secrets} close={close} />, null, { wide: true });
  if (!out) return false;
  const r = await attempt(() => (t ? ops.updateTarget(out) : ops.createTarget(out)), t ? 'Update target' : 'Add target');
  if (r === undefined) return false;
  toast(`${t ? 'Updated' : 'Added'} target ${out.id}`, 'success');
  return true;
}

export function TargetForm({ initial, all, secrets, close }: { initial: Target | null; all: Target[]; secrets: SecretRef[]; close: (t: Target | null) => void }) {
  const [t, setT] = useState<Target>(initial ?? { id: '', name: '', kind: 'usb', mount_point: '/var/lib/csd/mnt/', source: '', options: ['noatime'] });
  const [opts, setOpts] = useState((initial?.options ?? ['noatime']).join(','));
  const full: Target = {
    ...t,
    source: t.kind === 'local' ? undefined : t.source,
    credential_ref: t.kind === 'smb' ? t.credential_ref : undefined,
    options: opts
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  };
  const err = validateTarget(full, all, !initial);
  const set = (p: Partial<Target>) => setT({ ...t, ...p });
  const inp = (k: keyof Target) => (e: Event) => set({ [k]: (e.currentTarget as HTMLInputElement).value } as Partial<Target>);
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (!err) close(full);
      }}
    >
      <h2 class="dlg-title">{initial ? `Edit target ${initial.id}` : 'Add storage target'}</h2>
      <div class="form-grid">
        <label class="field">
          <span>Kind</span>
          <select value={t.kind} disabled={!!initial} onChange={(e) => set({ kind: (e.currentTarget as HTMLSelectElement).value as TargetKind })} aria-label="Kind">
            {TARGET_KINDS.map((k) => (
              <option key={k} value={k}>
                {KIND_LABEL[k]}
              </option>
            ))}
          </select>
        </label>
        <label class="field">
          <span>ID</span>
          <input value={t.id} disabled={!!initial} onInput={inp('id')} aria-label="ID" placeholder="usb" />
        </label>
        <label class="field">
          <span>Name</span>
          <input value={t.name ?? ''} onInput={inp('name')} aria-label="Name" placeholder="USB stick" />
        </label>
        <label class="field">
          <span>Mount point</span>
          <input class="mono" value={t.mount_point} onInput={inp('mount_point')} aria-label="Mount point" />
        </label>
        {t.kind !== 'local' && (
          <label class="field">
            <span>Source</span>
            <input class="mono" value={t.source ?? ''} onInput={inp('source')} aria-label="Source" placeholder={KIND_SOURCE_HINT[t.kind]} />
          </label>
        )}
        {t.kind !== 'local' && (
          <label class="field">
            <span>Mount options (comma separated)</span>
            <input class="mono" value={opts} onInput={(e) => setOpts((e.currentTarget as HTMLInputElement).value)} aria-label="Mount options" />
          </label>
        )}
        {t.kind === 'smb' && (
          <label class="field">
            <span>Credential (secrets vault reference)</span>
            {secrets.length > 0 ? (
              <select value={t.credential_ref ?? ''} onChange={(e) => set({ credential_ref: (e.currentTarget as HTMLSelectElement).value || undefined })} aria-label="Credential reference">
                <option value="">— choose a vault secret —</option>
                {secrets.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} ({s.id})
                  </option>
                ))}
              </select>
            ) : (
              <input class="mono" value={t.credential_ref ?? ''} onInput={(e) => set({ credential_ref: (e.currentTarget as HTMLInputElement).value || undefined })} aria-label="Credential reference" placeholder="vault secret id" />
            )}
          </label>
        )}
        <label class="check">
          <input type="checkbox" checked={!!t.read_only} onChange={(e) => set({ read_only: (e.currentTarget as HTMLInputElement).checked })} /> Read-only
        </label>
      </div>
      {t.kind === 'smb' && (
        <p class="callout callout-info small">
          <Icon name="lock" /> Usernames and passwords are never entered here. Store the SMB credential in the secrets vault and pick its reference; it is passed write-only to the agent.
        </p>
      )}
      {t.kind === 'nfs' && <p class="muted small">NFS mounts use soft,timeo=50,retrans=2 so a dead server never hangs writers.</p>}
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close(null)}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err}>
          {initial ? 'Save target' : 'Add target'}
        </button>
      </div>
    </form>
  );
}

// ---------------------------------------------------------------- routing

function RoutesCard({ targets, routes, err, onSaved }: { targets: Target[]; routes: Route[] | null; err: string | null; onSaved: (r: Route[]) => void }) {
  const [draft, setDraft] = useState<Route[] | null>(null);
  const cur = draft ?? routes ?? [];
  const byCat = new Map(cur.map((r) => [r.category, r]));
  const rows = CATEGORIES.map((c) => byCat.get(c) ?? { category: c, target_id: '' });
  const set = (c: string, p: Partial<Route>) => setDraft(rows.map((r) => (r.category === c ? { ...r, ...p } : r)).filter((r) => r.target_id));
  return (
    <section class="card" aria-labelledby="ops-rt-h">
      <div class="ops-toolbar">
        <h2 id="ops-rt-h">Category routing</h2>
        <span class="spacer" />
        {draft && (
          <>
            <button class="btn btn-sm" onClick={() => setDraft(null)}>
              Discard
            </button>
            <button
              class="btn btn-sm btn-primary"
              onClick={async () => {
                const r = await attempt(() => ops.putRoutes(draft), 'Save routing');
                if (r !== undefined) {
                  onSaved(r.length ? r : draft);
                  setDraft(null);
                  toast('Routing saved', 'success');
                }
              }}
            >
              Save routing
            </button>
          </>
        )}
      </div>
      <LoadError err={err} what="routing" />
      <p class="muted small">The database, PKI and vault always stay on local storage. Consider routing logs and pcap to an SSD to spare the SD card.</p>
      <table class="table compact">
        <thead>
          <tr>
            <th>Category</th>
            <th>Target</th>
            <th>Subdirectory</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => {
            const allowed = LOCAL_ONLY_KINDS[r.category];
            return (
              <tr key={r.category}>
                <td>{r.category}</td>
                <td>
                  <select aria-label={`Target for ${r.category}`} value={r.target_id} onChange={(e) => set(r.category, { target_id: (e.currentTarget as HTMLSelectElement).value })}>
                    <option value="">(default: local)</option>
                    {targets.map((t) => (
                      <option key={t.id} value={t.id} disabled={!!allowed && !allowed.includes(t.kind)}>
                        {t.name || t.id} ({t.kind})
                      </option>
                    ))}
                  </select>
                  {allowed && <span class="muted small"> no network storage</span>}
                </td>
                <td>
                  <input class="mono" aria-label={`Subdirectory for ${r.category}`} value={r.subdir ?? ''} placeholder={r.category} onInput={(e) => set(r.category, { subdir: (e.currentTarget as HTMLInputElement).value || undefined })} />
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}

// ---------------------------------------------------------------- retention

export function isLocked(p: Policy): boolean {
  return FORCED_PROTECTED.has(p.category);
}

function RetentionCard({ policies, err, onSaved }: { policies: Policy[] | null; err: string | null; onSaved: (p: Policy[]) => void }) {
  const [draft, setDraft] = useState<Policy[] | null>(null);
  const [report, setReport] = useState<RetentionReport | null>(null);
  const [busy, setBusy] = useState(false);
  const cur = draft ?? policies ?? [];
  const set = (c: string, p: Partial<Policy>) => setDraft(cur.map((x) => (x.category === c ? { ...x, ...p } : x)));
  const num = (e: Event) => {
    const v = Number((e.currentTarget as HTMLInputElement).value);
    return Number.isFinite(v) && v > 0 ? v : 0;
  };
  const plan = async () => {
    setBusy(true);
    const r = await attempt(() => ops.runRetention(true), 'Retention dry run');
    setBusy(false);
    if (r) setReport(r);
  };
  const apply = async () => {
    if (!report) return;
    const n = report.actions?.length ?? 0;
    const ok = await confirmDialog({
      title: `Delete ${n} file${n === 1 ? '' : 's'}?`,
      body: (
        <p>
          Retention will delete up to {formatBytes(report.freed_bytes)} of disposable data. The plan is recomputed when applied, so files that changed since the dry run may differ. Protected categories are never purged.
        </p>
      ),
      confirmLabel: 'Apply retention',
      danger: true,
    });
    if (!ok) return;
    setBusy(true);
    const r = await attempt(() => ops.runRetention(false), 'Apply retention');
    setBusy(false);
    if (r) {
      setReport(r);
      toast(`Retention freed ${formatBytes(r.freed_bytes)}`, 'success');
    }
  };
  return (
    <section class="card" aria-labelledby="ops-rp-h">
      <div class="ops-toolbar">
        <h2 id="ops-rp-h">Retention policies</h2>
        <span class="spacer" />
        {draft && (
          <>
            <button class="btn btn-sm" onClick={() => setDraft(null)}>
              Discard
            </button>
            <button
              class="btn btn-sm btn-primary"
              onClick={async () => {
                const r = await attempt(() => ops.putRetention(draft), 'Save retention');
                if (r !== undefined) {
                  onSaved(r.length ? r : draft);
                  setDraft(null);
                  setReport(null);
                  toast('Retention policies saved', 'success');
                }
              }}
            >
              Save policies
            </button>
          </>
        )}
        <button class="btn btn-sm" disabled={busy || !!draft} onClick={() => void plan()} title={draft ? 'Save policies first' : undefined}>
          <Icon name="search" /> Plan (dry run)
        </button>
      </div>
      <LoadError err={err} what="retention policies" />
      <p class="muted small">Empty or 0 disables a rule. Firmware and uploads are always protected; protected categories are never purged.</p>
      <table class="table compact">
        <thead>
          <tr>
            <th>Category</th>
            <th>Max age (days)</th>
            <th>Quota (MiB)</th>
            <th>Rotate at (MiB)</th>
            <th>Purge above disk %</th>
            <th>Protected</th>
          </tr>
        </thead>
        <tbody>
          {cur.map((p) => {
            const locked = isLocked(p);
            const dis = p.protected;
            return (
              <tr key={p.category} class={p.protected ? 'ops-protected' : ''}>
                <td>
                  {p.category}
                  {locked && (
                    <span class="badge badge-ro" title="Always protected; cannot be changed">
                      <Icon name="lock" size={10} /> locked
                    </span>
                  )}
                </td>
                <td>
                  <input type="number" min={0} aria-label={`${p.category} max age days`} disabled={dis} value={daysFromDuration(p.max_age) || ''} onInput={(e) => set(p.category, { max_age: durationFromDays(num(e)) })} />
                </td>
                <td>
                  <input type="number" min={0} aria-label={`${p.category} quota MiB`} value={p.quota_bytes ? Math.round(p.quota_bytes / MIB) : ''} onInput={(e) => set(p.category, { quota_bytes: num(e) * MIB || undefined })} />
                </td>
                <td>
                  <input type="number" min={0} aria-label={`${p.category} rotate MiB`} value={p.rotate_size ? Math.round(p.rotate_size / MIB) : ''} onInput={(e) => set(p.category, { rotate_size: num(e) * MIB || undefined })} />
                </td>
                <td>
                  <input type="number" min={0} max={100} aria-label={`${p.category} purge above percent`} disabled={dis} value={p.purge_above_disk_percent || ''} onInput={(e) => set(p.category, { purge_above_disk_percent: Math.min(100, num(e)) || undefined })} />
                </td>
                <td>
                  <input type="checkbox" aria-label={`${p.category} protected`} checked={p.protected} disabled={locked} onChange={(e) => set(p.category, { protected: (e.currentTarget as HTMLInputElement).checked })} />
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {report && <RetentionReportView report={report} busy={busy} onApply={() => void apply()} />}
    </section>
  );
}

const REASON: Record<string, string> = { max_age: 'age', quota: 'quota', disk_pressure: 'disk pressure' };

export function RetentionReportView({ report, busy, onApply }: { report: RetentionReport; busy: boolean; onApply: () => void }) {
  const acts = report.actions ?? [];
  return (
    <div class="ops-report" aria-label={report.dry_run ? 'Retention plan' : 'Retention result'}>
      <div class="ops-toolbar">
        <h3>{report.dry_run ? 'Dry-run plan' : 'Retention result'}</h3>
        <span class="muted small">
          <When v={report.generated_at} /> · {acts.length} file{acts.length === 1 ? '' : 's'} · {formatBytes(report.freed_bytes)} {report.dry_run ? 'would be freed' : 'freed'} · {report.skipped_protected} protected skipped ({formatBytes(report.skipped_protected_bytes)}) · {report.skipped_in_use} in use skipped
        </span>
        <span class="spacer" />
        {report.dry_run && acts.length > 0 && (
          <button class="btn btn-sm btn-danger" disabled={busy} onClick={onApply}>
            <Icon name="trash" /> Apply plan
          </button>
        )}
      </div>
      {(report.errors ?? []).map((e) => (
        <div class="callout callout-err small" key={e}>
          {e}
        </div>
      ))}
      {(report.truncated ?? []).length > 0 && <div class="callout callout-warn small">Listing truncated for: {report.truncated!.join(', ')}</div>}
      {acts.length === 0 ? (
        <Empty>Nothing to delete.</Empty>
      ) : (
        <div class="ops-scroll">
          <table class="table compact">
            <thead>
              <tr>
                <th>Path</th>
                <th>Category</th>
                <th>Target</th>
                <th class="num">Size</th>
                <th>Modified</th>
                <th>Reason</th>
                {!report.dry_run && <th>Result</th>}
              </tr>
            </thead>
            <tbody>
              {acts.map((a) => (
                <tr key={a.path}>
                  <td class="mono small">{a.path}</td>
                  <td>{a.category}</td>
                  <td>{a.target_id}</td>
                  <td class="num">{formatBytes(a.size)}</td>
                  <td>
                    <When v={a.mtime} />
                  </td>
                  <td>{REASON[a.reason] ?? a.reason}</td>
                  {!report.dry_run && <td>{a.error ? <Status tone="err">{a.error}</Status> : a.done ? <Status tone="ok">deleted</Status> : <Status tone="off">skipped</Status>}</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
