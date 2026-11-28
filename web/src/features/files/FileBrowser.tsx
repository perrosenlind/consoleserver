// File manager (§57): category tree, listing, upload, ops, trash, checksums.

import { useEffect, useRef, useState } from 'preact/hooks';
import { ApiError, errorText } from '../../api/client';
import { attempt, toast } from '../../state/toasts';
import { copyText } from '../../terminal/clipboard';
import { confirmDialog, openDialog, promptDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatBytes, formatDateTime } from '../../util/format';
import { filesApi, joinPath, SHA256_RE, TEXT_MAX_BYTES, uploadFile, type UploadHandle } from './api';
import { currentDir, openDiff, openInEditor, parentDir } from './store';
import type { Category, Checksums, Entry, TrashItem } from './types';

/** Validates a single path component (no separators, no traversal, no internal names). */
export function validateName(v: string): string | null {
  const s = v.trim();
  if (!s) return 'Name is required';
  if (s.includes('/') || s.includes('\\')) return 'Use a name, not a path';
  if (s === '.' || s === '..') return 'Invalid name';
  if (s.startsWith('.csd-')) return 'Reserved name';
  if (new TextEncoder().encode(s).length > 255) return 'Name too long';
  return null;
}

/** Validates a destination path relative to the files root. */
export function validatePath(v: string): string | null {
  const s = v.trim();
  if (!s) return 'Path is required';
  if (s.startsWith('/')) return 'Path must be relative to the files root';
  if (s.split('/').some((c) => c === '..' || c === '' || c.startsWith('.csd-'))) return 'Invalid path component';
  if (!s.includes('/')) return 'Files must live inside a category';
  return null;
}

const TEXT_LANGS = new Set(['yaml', 'json', 'toml', 'ini', 'xml', 'html', 'markdown', 'shell', 'python', 'javascript', 'typescript', 'lua', 'go', 'csv', 'tcl', 'config', 'log', 'jinja', 'routeros', 'sql', 'makefile', 'dockerfile']);
const TEXT_EXT = /\.(txt|conf|cfg|rsc|log|sh|py|json|ya?ml|toml|ini|md|csv|xml|j2|tcl)$/i;

export function isEditable(e: Entry): boolean {
  if (e.dir) return false;
  return (!!e.language && TEXT_LANGS.has(e.language)) || (e.language === 'plaintext' && TEXT_EXT.test(e.name)) || (!e.language && TEXT_EXT.test(e.name));
}

export function crumbs(dir: string): { name: string; path: string }[] {
  const out = [{ name: 'files', path: '' }];
  let acc = '';
  for (const part of dir.split('/').filter(Boolean)) {
    acc = acc ? `${acc}/${part}` : part;
    out.push({ name: part, path: acc });
  }
  return out;
}

// ---- checksums panel ----

export function ChecksumPanel({ path, close }: { path: string; close: () => void }) {
  const [c, setC] = useState<Checksums | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    filesApi.checksum(path, ['sha256', 'md5', 'sha1']).then(setC, (e: unknown) => setErr(errorText(e)));
  }, [path]);
  const row = (label: string, v: string | undefined) => (
    <tr>
      <td class="muted">{label}</td>
      <td class="mono small fx-hash">{v ?? '…'}</td>
      <td>
        <button
          type="button"
          class="icon-btn"
          title={`Copy ${label}`}
          aria-label={`Copy ${label}`}
          disabled={!v}
          onClick={async () => {
            if (v && (await copyText(v))) toast(`${label} copied`, 'success');
          }}
        >
          <Icon name="copy" />
        </button>
      </td>
    </tr>
  );
  return (
    <div>
      <h2 class="dlg-title">Checksums</h2>
      <p class="mono small">{path}</p>
      {err ? (
        <div class="callout callout-err">{err}</div>
      ) : (
        <table class="table">
          <tbody>
            {row('SHA-256', c?.sha256)}
            {row('MD5', c?.md5)}
            {row('SHA-1', c?.sha1)}
          </tbody>
        </table>
      )}
      <p class="muted small">MD5 and SHA-1 are shown only to match vendor firmware portals; verify with SHA-256.</p>
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={close}>
          Close
        </button>
      </div>
    </div>
  );
}

export function showChecksums(path: string): Promise<void> {
  return openDialog<void>((close) => <ChecksumPanel path={path} close={() => close()} />, undefined, { wide: true });
}

// ---- operations ----

export async function mkdirIn(dir: string): Promise<boolean> {
  const name = await promptDialog({ title: 'New folder', label: `In ${dir || 'files root'}`, validate: validateName });
  if (name === null) return false;
  return (await attempt(() => filesApi.mkdir(joinPath(dir, name.trim())), 'Create folder')) !== undefined;
}

export async function renameEntry(e: Entry): Promise<boolean> {
  const name = await promptDialog({ title: `Rename ${e.name}`, label: 'New name', initial: e.name, validate: (v) => validateName(v) ?? (v.trim() === e.name ? 'Name unchanged' : null) });
  if (name === null) return false;
  return (await attempt(() => filesApi.move(e.path, joinPath(parentDir(e.path), name.trim())), 'Rename')) !== undefined;
}

export async function moveEntry(e: Entry): Promise<boolean> {
  const to = await promptDialog({ title: `Move ${e.name}`, label: 'Destination path (relative to files root)', initial: e.path, validate: (v) => validatePath(v) ?? (v.trim() === e.path ? 'Path unchanged' : null) });
  if (to === null) return false;
  return (await attempt(() => filesApi.move(e.path, to.trim()), 'Move')) !== undefined;
}

export async function deleteEntry(e: Entry): Promise<boolean> {
  const ok = await confirmDialog({
    title: `Move ${e.name} to trash?`,
    body: e.dir ? 'The folder and everything in it go to the trash. You can restore it from the trash view.' : 'You can restore it from the trash view.',
    confirmLabel: 'Move to trash',
    danger: true,
  });
  if (!ok) return false;
  return (await attempt(() => filesApi.remove(e.path, { recursive: e.dir }).then(() => true), 'Delete')) === true;
}

// ---- uploads ----

export interface UploadRow {
  id: number;
  name: string;
  loaded: number;
  total: number;
  state: 'running' | 'done' | 'error';
  error?: string;
  sha256?: string;
  handle?: UploadHandle;
}

let uploadSeq = 1;

export function useUploads(onDone: () => void) {
  const [rows, setRows] = useState<UploadRow[]>([]);
  const patch = (id: number, p: Partial<UploadRow>) => setRows((rs) => rs.map((r) => (r.id === id ? { ...r, ...p } : r)));
  const start = (dir: string, files: File[], opts: { overwrite: boolean; expectedSha256?: string }) => {
    for (const file of files) {
      const id = uploadSeq++;
      const handle = uploadFile({
        dir,
        file,
        overwrite: opts.overwrite,
        expectedSha256: files.length === 1 ? opts.expectedSha256 : undefined,
        onProgress: (loaded, total) => patch(id, { loaded, total }),
      });
      setRows((rs) => [...rs, { id, name: file.name, loaded: 0, total: file.size, state: 'running', handle }]);
      handle.promise.then(
        (r) => {
          patch(id, { state: 'done', loaded: file.size, sha256: r.sha256, handle: undefined });
          onDone();
        },
        (e: unknown) => {
          let msg = errorText(e);
          if (e instanceof ApiError && e.code === 'invalid_argument' && typeof e.details?.sha256 === 'string') msg = `checksum mismatch (got ${e.details.sha256})`;
          if (e instanceof ApiError && e.code === 'conflict') msg = 'file exists (enable overwrite)';
          patch(id, { state: 'error', error: msg, handle: undefined });
        },
      );
    }
  };
  const clear = () => setRows((rs) => rs.filter((r) => r.state === 'running'));
  return { rows, start, clear };
}

function UploadList({ rows, clear }: { rows: UploadRow[]; clear: () => void }) {
  if (rows.length === 0) return null;
  return (
    <div class="fx-uploads">
      <div class="row small">
        <b>Uploads</b>
        <span class="spacer" />
        <button class="btn btn-xs" onClick={clear}>
          Clear finished
        </button>
      </div>
      {rows.map((r) => (
        <div class={`fx-upload fx-up-${r.state}`} key={r.id}>
          <span class="mono small fx-up-name">{r.name}</span>
          <progress max={r.total || 1} value={r.loaded} aria-label={`Upload ${r.name}`} />
          <span class="small">
            {r.state === 'running' && `${Math.round((r.loaded / (r.total || 1)) * 100)}%`}
            {r.state === 'done' && <span title={r.sha256}>done · {r.sha256?.slice(0, 12)}</span>}
            {r.state === 'error' && <span class="err">{r.error}</span>}
          </span>
          {r.state === 'running' && (
            <button class="btn btn-xs" onClick={() => r.handle?.abort()}>
              Cancel
            </button>
          )}
        </div>
      ))}
    </div>
  );
}

// ---- tree ----

function TreeNode({ path, label, badge, depth, cwd, go }: { path: string; label: string; badge?: preact.ComponentChildren; depth: number; cwd: string; go: (p: string) => void }) {
  const inPath = cwd === path || cwd.startsWith(path + '/');
  const [open, setOpen] = useState(inPath);
  const [kids, setKids] = useState<Entry[] | null>(null);
  useEffect(() => {
    if (inPath) setOpen(true);
  }, [inPath]);
  useEffect(() => {
    if (open) filesApi.list(path).then((l) => setKids(l.filter((e) => e.dir)), () => setKids([]));
  }, [open, path, cwd]);
  return (
    <div class="fx-tree-node">
      <div class={`side-item fx-tree-item${cwd === path ? ' on' : ''}`} style={{ paddingLeft: `${8 + depth * 12}px` }} onClick={() => go(path)}>
        <button
          type="button"
          class={`twisty${open ? ' open' : ''}`}
          aria-label={`${open ? 'Collapse' : 'Expand'} ${label}`}
          onClick={(e) => {
            e.stopPropagation();
            setOpen(!open);
          }}
        >
          <Icon name="chevron" size={10} />
        </button>
        <Icon name="folder" />
        <span>{label}</span>
        {badge}
      </div>
      {open && kids?.map((k) => <TreeNode key={k.path} path={k.path} label={k.name} depth={depth + 1} cwd={cwd} go={go} />)}
    </div>
  );
}

export function CategoryTree({ cats, cwd, go }: { cats: Category[]; cwd: string; go: (p: string) => void }) {
  return (
    <nav class="fx-tree" aria-label="File categories">
      {cats.map((c) => (
        <TreeNode
          key={c.name}
          path={c.name}
          label={c.name}
          depth={0}
          cwd={cwd}
          go={go}
          badge={
            c.protected ? (
              <span class="badge badge-ro fx-protected" title="Protected: retention never purges this category">
                <Icon name="lock" size={10} /> protected
              </span>
            ) : undefined
          }
        />
      ))}
    </nav>
  );
}

// ---- trash ----

export function TrashView({ onChange }: { onChange: () => void }) {
  const [items, setItems] = useState<TrashItem[] | null>(null);
  const load = () => filesApi.trash().then(setItems, () => setItems([]));
  useEffect(() => void load(), []);
  const restore = async (t: TrashItem) => {
    if ((await attempt(() => filesApi.restore(t.id), 'Restore')) !== undefined) {
      toast(`Restored ${t.path}`, 'success');
      await load();
      onChange();
    }
  };
  const empty = async () => {
    if (!(await confirmDialog({ title: 'Empty trash?', body: 'Items in the trash are deleted permanently.', confirmLabel: 'Empty trash', danger: true }))) return;
    const r = await attempt(() => filesApi.emptyTrash(), 'Empty trash');
    if (r !== undefined) {
      toast(`Removed ${r?.removed ?? 0} item(s)`, 'success');
      await load();
    }
  };
  return (
    <section class="card grow">
      <header class="row">
        <h2>Trash</h2>
        <span class="spacer" />
        <button class="btn btn-sm btn-danger" disabled={!items?.length} onClick={empty}>
          <Icon name="trash" /> Empty trash
        </button>
      </header>
      <table class="table">
        <thead>
          <tr>
            <th>Original path</th>
            <th>Deleted</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {items?.map((t) => (
            <tr key={t.id}>
              <td class="mono">{t.path}</td>
              <td class="small">{formatDateTime(t.deleted_at)}</td>
              <td class="actions">
                <button class="btn btn-xs" onClick={() => restore(t)}>
                  Restore
                </button>
              </td>
            </tr>
          ))}
          {items && items.length === 0 && (
            <tr>
              <td colSpan={3} class="muted">
                Trash is empty.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </section>
  );
}

// ---- browser ----

export function FileBrowser() {
  const cwd = currentDir.value;
  const [cats, setCats] = useState<Category[]>([]);
  const [entries, setEntries] = useState<Entry[] | null>(null);
  const [listErr, setListErr] = useState<string | null>(null);
  const [hashes, setHashes] = useState<Record<string, string>>({});
  const [showTrash, setShowTrash] = useState(false);
  const [drag, setDrag] = useState(false);
  const [overwrite, setOverwrite] = useState(false);
  const [expected, setExpected] = useState('');
  const [rev, setRev] = useState(0);
  const fileInput = useRef<HTMLInputElement>(null);
  const refresh = () => setRev((r) => r + 1);
  const uploads = useUploads(refresh);
  const go = (p: string) => {
    currentDir.value = p;
    setShowTrash(false);
  };

  useEffect(() => {
    filesApi.categories().then(setCats, (e: unknown) => setListErr(errorText(e)));
  }, []);
  useEffect(() => {
    let dead = false;
    setListErr(null);
    filesApi.list(cwd).then(
      (l) => !dead && setEntries(l),
      (e: unknown) => !dead && (setEntries([]), setListErr(errorText(e))),
    );
    return () => {
      dead = true;
    };
  }, [cwd, rev]);

  const atRoot = cwd === '';
  const expectedErr = expected.trim() && !SHA256_RE.test(expected.trim()) ? 'SHA-256 must be 64 hex characters' : null;
  const doUpload = (files: File[]) => {
    if (atRoot) {
      toast('Pick a category first: files must live inside a category', 'warning');
      return;
    }
    if (expectedErr) {
      toast(expectedErr, 'warning');
      return;
    }
    if (files.length > 1 && expected.trim()) toast('Expected SHA-256 applies to single-file uploads only; ignored', 'warning');
    uploads.start(cwd, files, { overwrite, expectedSha256: expected.trim() || undefined });
  };
  const hash = async (e: Entry) => {
    const c = await attempt(() => filesApi.checksum(e.path), 'Checksum');
    if (c?.sha256) setHashes((h) => ({ ...h, [e.path]: c.sha256! }));
  };
  const after = (ok: boolean) => ok && refresh();
  const cat = cats.find((c) => c.name === cwd.split('/')[0]);
  const list = (entries ?? []).slice().sort((a, b) => Number(b.dir) - Number(a.dir) || a.name.localeCompare(b.name, undefined, { numeric: true }));

  return (
    <div class="view-split fx-browser">
      <aside class="card side-list fx-side">
        <header class="row">
          <h2>Categories</h2>
        </header>
        <CategoryTree cats={cats} cwd={cwd} go={go} />
        <button class={`side-item fx-trash-item${showTrash ? ' on' : ''}`} onClick={() => setShowTrash(true)}>
          <Icon name="trash" /> Trash
        </button>
      </aside>
      {showTrash ? (
        <TrashView onChange={refresh} />
      ) : (
        <section
          class={`card grow fx-drop${drag ? ' fx-dragging' : ''}`}
          onDragOver={(e) => {
            e.preventDefault();
            setDrag(true);
          }}
          onDragLeave={() => setDrag(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDrag(false);
            const fl = e.dataTransfer?.files;
            if (fl?.length) doUpload(Array.from(fl));
          }}
          data-testid="drop-zone"
        >
          <header class="row fx-toolbar">
            <nav class="fx-crumbs" aria-label="Path">
              {crumbs(cwd).map((c, i) => (
                <>
                  {i > 0 && <span class="muted">/</span>}
                  <button class="link" onClick={() => go(c.path)}>
                    {c.name}
                  </button>
                </>
              ))}
            </nav>
            {cat?.protected && (
              <span class="badge badge-ro" title="Protected: retention never purges this category">
                <Icon name="lock" size={10} /> protected
              </span>
            )}
            <span class="spacer" />
            <button class="btn btn-sm" disabled={atRoot} onClick={async () => after(await mkdirIn(cwd))}>
              <Icon name="plus" /> Folder
            </button>
            <button class="btn btn-sm btn-primary" disabled={atRoot} onClick={() => fileInput.current?.click()}>
              <Icon name="download" /> Upload
            </button>
            <button class="icon-btn" title="Refresh" onClick={refresh}>
              <Icon name="refresh" />
            </button>
            <input
              ref={fileInput}
              type="file"
              multiple
              hidden
              aria-label="Upload files"
              onChange={(e) => {
                const fl = e.currentTarget.files;
                if (fl?.length) doUpload(Array.from(fl));
                e.currentTarget.value = '';
              }}
            />
          </header>
          {!atRoot && (
            <div class="row small fx-upload-opts">
              <label class="check">
                <input type="checkbox" checked={overwrite} onChange={(e) => setOverwrite(e.currentTarget.checked)} aria-label="Overwrite existing" />
                overwrite existing
              </label>
              <label class="fx-expected">
                <span class="muted">expected SHA-256 (optional)</span>
                <input class="mono" value={expected} placeholder="64 hex chars from the vendor portal" onInput={(e) => setExpected(e.currentTarget.value)} aria-label="Expected SHA-256" />
              </label>
              {expectedErr && <span class="field-error">{expectedErr}</span>}
              <span class="muted">Drop files here to upload into {cwd}</span>
            </div>
          )}
          <UploadList rows={uploads.rows} clear={uploads.clear} />
          {listErr && <div class="callout callout-err">{listErr}</div>}
          <table class="table fx-list">
            <thead>
              <tr>
                <th>Name</th>
                <th class="num">Size</th>
                <th>Modified</th>
                <th>SHA-256</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {!atRoot && (
                <tr>
                  <td colSpan={5}>
                    <button class="link" onClick={() => go(parentDir(cwd))}>
                      ..
                    </button>
                  </td>
                </tr>
              )}
              {list.map((e) => (
                <tr key={e.path}>
                  <td>
                    {e.dir ? (
                      <button class="link strong" onClick={() => go(e.path)}>
                        <Icon name="folder" /> {e.name}
                      </button>
                    ) : (
                      <span class="mono">{e.name}</span>
                    )}
                    {e.symlink && <span class="badge">link</span>}
                    {atRoot && e.protected && (
                      <span class="badge badge-ro">
                        <Icon name="lock" size={10} /> protected
                      </span>
                    )}
                  </td>
                  <td class="num small">{e.dir ? '' : formatBytes(e.size)}</td>
                  <td class="small nowrap">{formatDateTime(e.mod_time)}</td>
                  <td class="mono small">
                    {e.dir ? null : hashes[e.path] ? (
                      <span title={hashes[e.path]}>{hashes[e.path]!.slice(0, 16)}…</span>
                    ) : (
                      <button class="btn btn-xs" onClick={() => hash(e)} aria-label={`Compute SHA-256 of ${e.name}`}>
                        compute
                      </button>
                    )}
                  </td>
                  <td class="actions nowrap">
                    {!e.dir && (
                      <>
                        {isEditable(e) && (
                          <button
                            class="icon-btn"
                            title={e.size > TEXT_MAX_BYTES ? 'Too large to edit (5 MiB cap)' : 'Edit'}
                            aria-label={`Edit ${e.name}`}
                            disabled={e.size > TEXT_MAX_BYTES}
                            onClick={() => openInEditor(e.path)}
                          >
                            <Icon name="macro" />
                          </button>
                        )}
                        {isEditable(e) && (
                          <button class="icon-btn" title="Diff with…" aria-label={`Diff ${e.name}`} onClick={() => openDiff({ path: e.path })}>
                            <Icon name="splitRow" />
                          </button>
                        )}
                        <a class="icon-btn" title="Download" aria-label={`Download ${e.name}`} href={filesApi.downloadUrl(e.path)} download={e.name}>
                          <Icon name="download" />
                        </a>
                        <button class="icon-btn" title="Checksums" aria-label={`Checksums ${e.name}`} onClick={() => showChecksums(e.path)}>
                          <Icon name="identify" />
                        </button>
                      </>
                    )}
                    {!atRoot && (
                      <>
                        <button class="icon-btn" title="Rename" aria-label={`Rename ${e.name}`} onClick={async () => after(await renameEntry(e))}>
                          <Icon name="edit" />
                        </button>
                        <button class="icon-btn" title="Move" aria-label={`Move ${e.name}`} onClick={async () => after(await moveEntry(e))}>
                          <Icon name="popout" />
                        </button>
                        <button class="icon-btn" title="Move to trash" aria-label={`Delete ${e.name}`} onClick={async () => after(await deleteEntry(e))}>
                          <Icon name="trash" />
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
              {entries && list.length === 0 && (
                <tr>
                  <td colSpan={5} class="muted">
                    {atRoot ? 'No categories.' : 'Empty folder. Drop files here or use Upload.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}

