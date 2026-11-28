// Updates (§77, §78): upload a signed bundle → inspect (version, targets,
// signature trust, min_from_version) → apply (pre-update backup) → job
// progress → health-gated result; history; rollback; OS packages.

import { useEffect, useRef, useState } from 'preact/hooks';
import { errorText } from '../../api/client';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog, promptDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatBytes } from '../../util/format';
import { ops, type InspectResult, type OsPackage, type UpdateJob } from './api';
import { Empty, FilePick, LoadError, Meter, Status, When, toneFor, useLoad, type Tone } from './ui';

export const JOB_POLL_MS = 2000;

export const STEPS: { id: string; label: string }[] = [
  { id: 'staged', label: 'Verified' },
  { id: 'backing_up', label: 'Pre-update backup' },
  { id: 'installing', label: 'Installing' },
  { id: 'activating', label: 'Restarting services' },
  { id: 'health_gate', label: 'Health gate' },
  { id: 'committed', label: 'Committed' },
];

export function isActive(j: UpdateJob | null | undefined): boolean {
  return !!j && (j.state === 'queued' || j.state === 'running');
}

/** Compare dotted versions numerically ("1.10.0" > "1.9.2"); pre-release suffixes are ignored. */
export function compareVersions(a: string, b: string): number {
  const pa = a.replace(/^v/, '').split(/[-+]/)[0]!.split('.').map((x) => Number(x) || 0);
  const pb = b.replace(/^v/, '').split(/[-+]/)[0]!.split('.').map((x) => Number(x) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}

export function bundleVersion(r: InspectResult): string {
  return r.manifest.version ?? r.manifest.targets.find((t) => t.type === 'core')?.version ?? r.manifest.targets[0]?.version ?? '—';
}

/** Everything that prevents apply, client- and server-side. */
export function applyBlockers(r: InspectResult): string[] {
  const out = [...(r.blockers ?? [])];
  if (r.signature.status !== 'trusted') out.push(`Signature is ${r.signature.status}${r.signature.message ? `: ${r.signature.message}` : ''}; only bundles signed by a trusted key can be installed`);
  const min = r.manifest.requires?.min_from_version;
  if (min && r.current_version && compareVersions(r.current_version, min) < 0) out.push(`Requires version ${min} or newer; this device runs ${r.current_version}`);
  if (r.manifest.targets.length === 0) out.push('Bundle has no targets');
  return out;
}

const TRUST_TONE: Record<string, Tone> = { trusted: 'ok', untrusted: 'err', revoked: 'err', invalid: 'err', unsigned: 'err' };

export function UpdatesTab() {
  const status = useLoad(() => ops.updateStatus());
  const history = useLoad(() => ops.updateHistory());
  const [job, setJob] = useState<UpdateJob | null>(null);
  useEffect(() => {
    if (!job && isActive(status.data?.job)) setJob(status.data!.job!);
  }, [status.data]);
  const done = () => {
    void status.reload();
    void history.reload();
  };
  const rollback = async () => {
    const s = status.data;
    if (!s?.previous_version) return;
    const reason = await promptDialog({
      title: `Roll back to ${s.previous_version}?`,
      body: <p>Services restart in order (app, broker, agent only if changed). Consoles stay up except for a short gap if the agent restarts.</p>,
      label: 'Reason (recorded in the audit log)',
      validate: (v) => (v.trim().length < 3 ? 'Enter a reason' : null),
      confirmLabel: 'Continue',
    });
    if (reason === null) return;
    const ok = await confirmDialog({ title: `Confirm rollback ${s.current_version} → ${s.previous_version}`, danger: true, typeToConfirm: 'ROLLBACK', confirmLabel: 'Roll back' });
    if (!ok) return;
    const j = await attempt(() => ops.rollback(reason.trim()), 'Rollback');
    if (j) setJob(j);
  };
  const s = status.data;
  return (
    <div>
      <section class="card" aria-labelledby="ops-up-h">
        <div class="ops-toolbar">
          <h2 id="ops-up-h">Installed release</h2>
          <span class="spacer" />
          <button class="btn btn-sm" disabled={!s?.previous_version || s.rollback_available === false || isActive(job)} onClick={() => void rollback()}>
            <Icon name="refresh" /> Roll back{s?.previous_version ? ` to ${s.previous_version}` : ''}
          </button>
        </div>
        <LoadError err={status.err} what="update status" />
        {s && (
          <div class="kv">
            <div>
              <span class="muted">Current</span> <b class="mono">{s.current_version}</b>
            </div>
            <div>
              <span class="muted">Previous (rollback target)</span> <span class="mono">{s.previous_version ?? '—'}</span>
            </div>
          </div>
        )}
      </section>
      {job ? <JobView job={job} onUpdate={setJob} onDone={done} onClose={() => setJob(null)} /> : <BundleFlow onStarted={setJob} currentVersion={s?.current_version} />}
      <OsPackagesCard onStarted={setJob} busy={isActive(job)} />
      <section class="card flush" aria-labelledby="ops-uh-h">
        <h2 id="ops-uh-h" class="ops-pad">
          Update history
        </h2>
        <div class="ops-pad">
          <LoadError err={history.err} what="update history" />
        </div>
        {(history.data ?? []).length === 0 ? (
          <Empty>No updates yet.</Empty>
        ) : (
          <table class="table compact">
            <thead>
              <tr>
                <th>When</th>
                <th>Kind</th>
                <th>From</th>
                <th>To</th>
                <th>Result</th>
                <th>By</th>
                <th>Message</th>
              </tr>
            </thead>
            <tbody>
              {(history.data ?? []).map((h) => (
                <tr key={h.id}>
                  <td>
                    <When v={h.at} />
                  </td>
                  <td>{h.kind ?? 'core'}</td>
                  <td class="mono">{h.from_version ?? '—'}</td>
                  <td class="mono">{h.to_version ?? '—'}</td>
                  <td>
                    <Status tone={toneFor(h.result)}>{h.result}</Status>
                  </td>
                  <td class="small">{h.by ?? '—'}</td>
                  <td class="small">{h.message ?? ''}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}

function BundleFlow({ onStarted, currentVersion }: { onStarted: (j: UpdateJob) => void; currentVersion?: string }) {
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [insp, setInsp] = useState<InspectResult | null>(null);
  const upload = async () => {
    if (!file) return;
    setBusy(true);
    const r = await attempt(async () => {
      const up = await ops.uploadBundle(file);
      return ops.inspectBundle(up.bundle_id);
    }, 'Upload bundle');
    setBusy(false);
    if (r) setInsp({ ...r, current_version: r.current_version ?? currentVersion });
  };
  const discard = async () => {
    if (insp) await attempt(() => ops.discardBundle(insp.bundle_id), 'Discard bundle');
    setInsp(null);
  };
  const apply = async () => {
    if (!insp) return;
    const ok = await confirmDialog({
      title: `Install ${bundleVersion(insp)}?`,
      body: (
        <>
          <p>
            <Icon name="info" /> A full <b>pre-update backup</b> of the configuration and a copy of the database are taken first. If the backup fails, the update is aborted and nothing changes.
          </p>
          <p>
            Services restart in this order: csd-app (UI blip), csd-broker (sessions resume), csd-agent last and only if it changed. The update commits only when the health gate passes
            {insp.manifest.health_gate?.timeout ? ` within ${insp.manifest.health_gate.timeout}` : ''}; otherwise it rolls back automatically.
          </p>
          {insp.manifest.breaking_schema && (
            <p class="warn-text">
              <Icon name="warn" /> This release changes the database schema. A later rollback restores the pre-update database copy and loses changes made after the update.
            </p>
          )}
        </>
      ),
      confirmLabel: 'Back up and install',
      typeToConfirm: 'UPDATE',
    });
    if (!ok) return;
    const j = await attempt(() => ops.applyBundle(insp.bundle_id), 'Apply update');
    if (j) onStarted(j);
  };
  return (
    <section class="card" aria-labelledby="ops-ub-h">
      <h2 id="ops-ub-h">Install from signed bundle</h2>
      <p class="muted small">Air-gapped updates: upload a csd-bundle-*.tar. It is cryptographically verified before anything is installed.</p>
      {!insp && (
        <div class="ops-row">
          <FilePick label="Update bundle" accept=".tar" onFile={setFile} disabled={busy} />
          <button class="btn" disabled={!file || busy} onClick={() => void upload()}>
            {busy ? 'Uploading and verifying…' : 'Upload and inspect'}
          </button>
        </div>
      )}
      {insp && <InspectView r={insp} onApply={() => void apply()} onDiscard={() => void discard()} />}
    </section>
  );
}

export function InspectView({ r, onApply, onDiscard }: { r: InspectResult; onApply: () => void; onDiscard: () => void }) {
  const m = r.manifest;
  const blockers = applyBlockers(r);
  return (
    <div class="ops-report" aria-label="Bundle inspection">
      <div class="kv">
        <div>
          <span class="muted">Version</span> <b class="mono">{bundleVersion(r)}</b>
        </div>
        <div>
          <span class="muted">Bundle</span> <span class="mono small">{m.bundle_id}</span>
        </div>
        {m.channel && (
          <div>
            <span class="muted">Channel</span> {m.channel}
            {m.release_seq !== undefined ? ` #${m.release_seq}` : ''}
          </div>
        )}
        {m.created_at && (
          <div>
            <span class="muted">Built</span> <When v={m.created_at} />
          </div>
        )}
        <div>
          <span class="muted">Min from version</span> <span class="mono">{m.requires?.min_from_version ?? '—'}</span>
          {r.current_version && <span class="muted small"> (running {r.current_version})</span>}
        </div>
        <div>
          <span class="muted">Signature</span>{' '}
          <Status tone={TRUST_TONE[r.signature.status] ?? 'err'}>
            {r.signature.status}
            {r.signature.key_id ? ` · key ${r.signature.key_id}` : ''}
          </Status>
        </div>
      </div>
      <table class="table compact">
        <thead>
          <tr>
            <th>Target</th>
            <th>ID / component</th>
            <th>Version</th>
            <th>Arch</th>
            <th class="num">Size</th>
            <th>Applies</th>
          </tr>
        </thead>
        <tbody>
          {m.targets.map((t, i) => (
            <tr key={i} class={t.applicable === false ? 'absent' : ''}>
              <td>{t.type}</td>
              <td class="mono small">{t.id ?? t.component ?? '—'}</td>
              <td class="mono">{t.version}</td>
              <td class="mono small">{t.arch ?? 'any'}</td>
              <td class="num">{t.size ? formatBytes(t.size) : '—'}</td>
              <td>{t.applicable === false ? <span class="muted">no (other arch)</span> : 'yes'}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {(r.impact ?? []).length > 0 && (
        <ul class="small">
          {r.impact!.map((x) => (
            <li key={x}>{x}</li>
          ))}
        </ul>
      )}
      {m.notes && <pre class="ops-notes small">{m.notes}</pre>}
      {(r.warnings ?? []).map((w) => (
        <div class="callout callout-warn small" key={w}>
          {w}
        </div>
      ))}
      {blockers.map((b) => (
        <div class="callout callout-err small" key={b} role="alert">
          {b}
        </div>
      ))}
      <div class="dlg-actions">
        <button class="btn" onClick={onDiscard}>
          Discard
        </button>
        <button class="btn btn-primary" disabled={blockers.length > 0} onClick={onApply}>
          Apply update…
        </button>
      </div>
    </div>
  );
}

export function JobView({ job, onUpdate, onDone, onClose }: { job: UpdateJob; onUpdate: (j: UpdateJob) => void; onDone: () => void; onClose: () => void }) {
  const [lost, setLost] = useState<string | null>(null);
  const finished = useRef(!isActive(job));
  useEffect(() => {
    if (!isActive(job)) return;
    const t = setTimeout(async () => {
      try {
        const j = await ops.updateJob(job.id);
        setLost(null);
        onUpdate(j);
        if (!isActive(j) && !finished.current) {
          finished.current = true;
          onDone();
        }
      } catch (e) {
        // csd-app restarts during activation: keep polling.
        setLost(errorText(e));
        onUpdate({ ...job });
      }
    }, JOB_POLL_MS);
    return () => clearTimeout(t);
  }, [job]);
  const idx = STEPS.findIndex((s) => s.id === job.step);
  const rolledBack = job.state === 'rolled_back' || job.step === 'rolled_back' || job.step === 'rolling_back';
  const tone: Tone = job.state === 'succeeded' ? 'ok' : rolledBack ? 'warn' : job.state === 'failed' ? 'err' : 'info';
  return (
    <section class="card card-attn" aria-label="Update job">
      <div class="ops-toolbar">
        <h2>{job.kind === 'os' ? 'OS package upgrade' : job.kind === 'rollback' ? 'Rollback' : 'Update'} job</h2>
        <Status tone={tone}>{job.state}</Status>
        <span class="spacer" />
        {!isActive(job) && (
          <button class="btn btn-sm" onClick={onClose}>
            Close
          </button>
        )}
      </div>
      {lost && isActive(job) && <div class="callout callout-warn small">Connection lost ({lost}). Services are probably restarting; still polling…</div>}
      {job.kind !== 'os' && (
        <ol class="ops-steps">
          {STEPS.map((s, i) => {
            const st = rolledBack && i >= Math.max(idx, 4) ? 'fail' : idx < 0 ? 'todo' : i < idx || (i === idx && !isActive(job)) ? 'done' : i === idx ? 'now' : 'todo';
            return (
              <li key={s.id} class={`ops-step-${st}`} aria-current={st === 'now' ? 'step' : undefined}>
                {s.label}
              </li>
            );
          })}
        </ol>
      )}
      {typeof job.progress === 'number' && isActive(job) && <Meter value={job.progress * (job.progress <= 1 ? 100 : 1)} label="Update progress" tone="info" />}
      {job.message && <p>{job.message}</p>}
      {job.backup_id && <p class="small muted">Pre-update backup: <span class="mono">{job.backup_id}</span></p>}
      {(job.health ?? []).length > 0 && (
        <table class="table compact" aria-label="Health gate">
          <thead>
            <tr>
              <th>Check</th>
              <th>Status</th>
              <th>Message</th>
            </tr>
          </thead>
          <tbody>
            {job.health!.map((h) => (
              <tr key={h.check}>
                <td>{h.check}</td>
                <td>
                  <Status tone={toneFor(h.status)}>{h.status}</Status>
                </td>
                <td class="small">{h.message ?? ''}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {rolledBack && !isActive(job) && <div class="callout callout-warn">The health gate failed and the previous release was restored.</div>}
      {job.reboot_required && <div class="callout callout-info small">A reboot is required to finish (kernel or firmware changed). Use System → Reboot.</div>}
      {(job.log ?? []).length > 0 && <pre class="ops-notes small">{job.log!.join('\n')}</pre>}
    </section>
  );
}

function OsPackagesCard({ onStarted, busy }: { onStarted: (j: UpdateJob) => void; busy: boolean }) {
  const pk = useLoad(() => ops.osPackages());
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [onlyUp, setOnlyUp] = useState(true);
  const list = (pk.data ?? []).filter((p) => !onlyUp || p.upgradable);
  const upgradable = (pk.data ?? []).filter((p) => p.upgradable);
  const toggle = (n: string) => setSel((s) => (s.has(n) ? new Set([...s].filter((x) => x !== n)) : new Set([...s, n])));
  const upgrade = async () => {
    const names = [...sel];
    const pkgs = (pk.data ?? []).filter((p) => sel.has(p.name));
    const ok = await confirmDialog({
      title: `Upgrade ${names.length} OS package${names.length === 1 ? '' : 's'}?`,
      body: (
        <>
          <ul class="mono small">
            {pkgs.map((p) => (
              <li key={p.name}>
                {p.name} {p.installed} → {p.candidate}
              </li>
            ))}
          </ul>
          <p class="warn-text">
            <Icon name="warn" /> OS packages have no automatic rollback. The pre-update configuration backup still applies.
          </p>
          {pkgs.some((p: OsPackage) => p.reboot_required) && <p>At least one package requires a reboot afterwards.</p>}
        </>
      ),
      confirmLabel: 'Upgrade packages',
      danger: true,
      typeToConfirm: 'UPGRADE',
    });
    if (!ok) return;
    const j = await attempt(() => ops.upgradeOs(names), 'OS upgrade');
    if (j) {
      setSel(new Set());
      onStarted({ kind: 'os', ...j });
      toast('OS upgrade started', 'info');
    }
  };
  return (
    <section class="card flush" aria-labelledby="ops-os-h">
      <div class="ops-pad ops-toolbar">
        <h2 id="ops-os-h">OS packages</h2>
        <span class="muted small">{upgradable.length} upgradable</span>
        <label class="check small">
          <input type="checkbox" checked={onlyUp} onChange={(e) => setOnlyUp((e.currentTarget as HTMLInputElement).checked)} /> only upgradable
        </label>
        <span class="spacer" />
        <button class="btn btn-sm" onClick={() => setSel(new Set(upgradable.map((p) => p.name)))} disabled={upgradable.length === 0}>
          Select all upgradable
        </button>
        <button class="btn btn-sm btn-primary" disabled={sel.size === 0 || busy} onClick={() => void upgrade()}>
          Upgrade selected ({sel.size})
        </button>
        <button class="btn btn-sm" aria-label="Refresh packages" onClick={() => void pk.reload()}>
          <Icon name="refresh" />
        </button>
      </div>
      <div class="ops-pad">
        <LoadError err={pk.err} what="OS packages" />
      </div>
      {list.length === 0 ? (
        <Empty>{onlyUp ? 'All allowlisted packages are up to date.' : 'No packages.'}</Empty>
      ) : (
        <table class="table compact">
          <thead>
            <tr>
              <th />
              <th>Package</th>
              <th>Installed</th>
              <th>Candidate</th>
              <th>Notes</th>
            </tr>
          </thead>
          <tbody>
            {list.map((p) => (
              <tr key={p.name}>
                <td>{p.upgradable && <input type="checkbox" aria-label={`Upgrade ${p.name}`} checked={sel.has(p.name)} onChange={() => toggle(p.name)} />}</td>
                <td class="mono">{p.name}</td>
                <td class="mono small">{p.installed}</td>
                <td class="mono small">{p.candidate ?? '—'}</td>
                <td>
                  {p.security && <span class="badge badge-err">security</span>} {p.reboot_required && <span class="badge badge-warn">reboot</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
