// Backup & Restore (§70, §71): configuration export by section and import
// with a per-section dry-run diff, merge/replace, then apply.
//
// Policy: the web UI never exports secrets, not even encrypted. Vault
// material leaves the device only through `csdctl` run locally (write-only
// vault semantics, §71). On import, sealed secrets in an archive are skipped.

import { useState } from 'preact/hooks';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { ops, saveBlob, type ImportMode, type ImportReport } from './api';
import { Empty, FilePick, LoadError, Status, When, useLoad } from './ui';

export function SecretsPolicyNote() {
  return (
    <div class="callout callout-info small" role="note">
      <b>
        <Icon name="lock" /> Secrets are not included.
      </b>{' '}
      Backups made here contain configuration and <i>references</i> to vault secrets (SSH keys, passwords, tokens), never the secrets themselves, not even encrypted. The vault is write-only: stored secrets can be used and replaced but never read back through the Web UI or API. To move secrets to another device, run <code class="mono">csdctl backup export --include-secrets</code> on the device itself, which seals them with an export passphrase you type locally. After a restore here, re-enter or re-import the referenced secrets.
    </div>
  );
}

export function BackupTab() {
  return (
    <div>
      <ExportCard />
      <ImportCard />
    </div>
  );
}

function ExportCard() {
  const secs = useLoad(() => ops.backupSections());
  const [picked, setPicked] = useState<Set<string> | null>(null);
  const [busy, setBusy] = useState(false);
  const all = secs.data ?? [];
  const sel = picked ?? new Set(all.map((s) => s.name));
  const toggle = (n: string) => {
    const s = new Set(sel);
    if (s.has(n)) s.delete(n);
    else s.add(n);
    setPicked(s);
  };
  const run = async () => {
    setBusy(true);
    const everything = all.length === 0 || sel.size === all.length;
    const d = await attempt(() => ops.exportBackup(everything ? [] : [...sel]), 'Export backup');
    setBusy(false);
    if (d) {
      saveBlob(d);
      toast(`Backup downloaded (${d.filename})`, 'success');
    }
  };
  return (
    <section class="card" aria-labelledby="ops-bx-h">
      <h2 id="ops-bx-h">Export configuration</h2>
      <SecretsPolicyNote />
      <LoadError err={secs.err} what="backup sections (exporting all sections still works)" />
      {all.length > 0 && (
        <>
          <div class="ops-toolbar small">
            <span class="muted">Sections</span>
            <button class="link" onClick={() => setPicked(new Set(all.map((s) => s.name)))}>
              all
            </button>
            <button class="link" onClick={() => setPicked(new Set())}>
              none
            </button>
          </div>
          <div class="ops-checks">
            {all.map((s) => (
              <label class="check" key={s.name} title={s.description}>
                <input type="checkbox" checked={sel.has(s.name)} onChange={() => toggle(s.name)} /> {s.name}
                {s.description && <span class="muted small"> {s.description}</span>}
              </label>
            ))}
          </div>
        </>
      )}
      <div class="dlg-actions">
        <button class="btn btn-primary" disabled={busy || (all.length > 0 && sel.size === 0)} onClick={() => void run()}>
          <Icon name="download" /> Export {all.length > 0 && sel.size !== all.length ? `${sel.size} section${sel.size === 1 ? '' : 's'}` : 'all sections'}
        </button>
      </div>
    </section>
  );
}

function ImportCard() {
  const [file, setFile] = useState<File | null>(null);
  const [mode, setMode] = useState<ImportMode>('merge');
  const [preview, setPreview] = useState<ImportReport | null>(null);
  const [result, setResult] = useState<ImportReport | null>(null);
  const [skip, setSkip] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const reset = () => {
    setPreview(null);
    setResult(null);
    setSkip(new Set());
  };
  const chosen = preview ? preview.sections.filter((s) => !s.skipped && !skip.has(s.name)).map((s) => s.name) : [];
  const dry = async () => {
    if (!file) return;
    setBusy(true);
    setResult(null);
    const r = await attempt(() => ops.importBackup(file, { mode, dry_run: true }), 'Import preview');
    setBusy(false);
    if (r) {
      setPreview(r);
      setSkip(new Set());
    }
  };
  const apply = async () => {
    if (!file || !preview) return;
    const removed = preview.sections.filter((s) => chosen.includes(s.name)).reduce((n, s) => n + s.removed, 0);
    const ok = await confirmDialog({
      title: `Restore ${chosen.length} section${chosen.length === 1 ? '' : 's'} (${mode})?`,
      body: (
        <>
          <p>An automatic pre-restore backup of the current configuration is taken first.</p>
          {mode === 'replace' && (
            <p class="warn-text">
              <Icon name="warn" /> Replace makes each selected section exactly equal to the backup{removed ? `; ${removed} existing item${removed === 1 ? '' : 's'} will be removed` : ''}.
            </p>
          )}
          <p class="muted small">Network changes that affect the management interface go through the auto-revert change set.</p>
        </>
      ),
      confirmLabel: 'Restore',
      danger: mode === 'replace',
      typeToConfirm: mode === 'replace' ? 'REPLACE' : undefined,
    });
    if (!ok) return;
    setBusy(true);
    const r = await attempt(() => ops.importBackup(file, { mode, dry_run: false, sections: chosen }), 'Restore');
    setBusy(false);
    if (r) {
      setResult(r);
      toast('Configuration restored', 'success');
    }
  };
  const shown = result ?? preview;
  return (
    <section class="card" aria-labelledby="ops-bi-h">
      <h2 id="ops-bi-h">Import / restore</h2>
      <div class="ops-row">
        <FilePick
          label="Backup archive"
          accept=".zip,.csdbak"
          onFile={(f) => {
            setFile(f);
            reset();
          }}
        />
        <fieldset class="ops-fieldset">
          <legend class="small muted">Mode</legend>
          <label class="check">
            <input
              type="radio"
              name="imode"
              checked={mode === 'merge'}
              onChange={() => {
                setMode('merge');
                reset();
              }}
            />{' '}
            Merge <span class="muted small">add and update; keep items missing from the backup</span>
          </label>
          <label class="check">
            <input
              type="radio"
              name="imode"
              checked={mode === 'replace'}
              onChange={() => {
                setMode('replace');
                reset();
              }}
            />{' '}
            Replace <span class="muted small">make sections exactly equal to the backup</span>
          </label>
        </fieldset>
        <button class="btn" disabled={!file || busy} onClick={() => void dry()}>
          <Icon name="search" /> Preview changes (dry run)
        </button>
      </div>
      {shown && <ImportReportView report={shown} skip={skip} onToggle={result ? undefined : (n) => setSkip((s) => (s.has(n) ? new Set([...s].filter((x) => x !== n)) : new Set([...s, n])))} />}
      {preview && !result && (
        <div class="dlg-actions">
          <button class="btn btn-primary" disabled={busy || chosen.length === 0} onClick={() => void apply()}>
            Apply restore
          </button>
        </div>
      )}
    </section>
  );
}

export function ImportReportView({ report, skip, onToggle }: { report: ImportReport; skip: Set<string>; onToggle?: (name: string) => void }) {
  const m = report.manifest;
  return (
    <div class="ops-report" aria-label={report.dry_run ? 'Import preview' : 'Import result'}>
      <div class="kv small">
        <div>
          <span class="muted">Created</span> <When v={m.created_at} />
        </div>
        <div>
          <span class="muted">Product</span> <span class="mono">{m.product_version || '—'}</span>
        </div>
        <div>
          <span class="muted">Format</span> <span class="mono">v{m.format_version}</span>
          {report.migrated_from ? <span class="muted"> (migrated from v{report.migrated_from})</span> : null}
        </div>
        <div>
          <span class="muted">Mode</span> {report.mode}
        </div>
        <div>{report.dry_run ? <Status tone="info">dry run — nothing changed</Status> : <Status tone="ok">applied</Status>}</div>
      </div>
      {m.secrets_included && (
        <div class="callout callout-warn small">
          <Icon name="lock" /> This archive contains sealed secrets. They are not restored through the Web UI; use <code class="mono">csdctl backup import</code> on the device to restore them.
        </div>
      )}
      {report.sections.length === 0 ? (
        <Empty>No sections in archive.</Empty>
      ) : (
        <table class="table compact">
          <thead>
            <tr>
              {onToggle && <th>Restore</th>}
              <th>Section</th>
              <th class="num">Added</th>
              <th class="num">Changed</th>
              <th class="num">Removed</th>
              <th class="num">Unchanged</th>
              <th>Note</th>
            </tr>
          </thead>
          <tbody>
            {report.sections.map((s) => (
              <tr key={s.name} class={s.skipped ? 'absent' : ''}>
                {onToggle && (
                  <td>
                    <input type="checkbox" aria-label={`Restore ${s.name}`} disabled={s.skipped} checked={!s.skipped && !skip.has(s.name)} onChange={() => onToggle(s.name)} />
                  </td>
                )}
                <td>{s.name}</td>
                <td class="num">{s.added ? <b class="ops-add">+{s.added}</b> : 0}</td>
                <td class="num">{s.changed ? <b class="ops-chg">~{s.changed}</b> : 0}</td>
                <td class="num">{s.removed ? <b class="ops-del">−{s.removed}</b> : 0}</td>
                <td class="num muted">{s.unchanged}</td>
                <td class="small">
                  {s.skipped ? 'skipped (unknown section)' : ''}
                  {s.note}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
