// Text editor tab (§58): CodeMirror (lazy), save with ETag, conflict resolution.

import { useEffect, useRef, useState } from 'preact/hooks';
import { ApiError, errorText } from '../../api/client';
import { toast } from '../../state/toasts';
import { openDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatBytes } from '../../util/format';
import { filesApi, TEXT_MAX_BYTES } from './api';
import type { EditorHandle } from './cm';
import { CodeEditor } from './CodeEditor';
import { DiffPanel } from './DiffView';
import { langFor, type Lang } from './lang';
import { editorBuffer, editorPath, filesTab, openDiff } from './store';
import type { TextFile } from './types';

export type ConflictChoice = 'overwrite' | 'reload' | 'cancel';

export function ConflictBody({ server, mine, path, close }: { server: string | null; mine: string; path: string; close: (c: ConflictChoice) => void }) {
  return (
    <div>
      <h2 class="dlg-title">
        <Icon name="warn" /> {path} changed on the server
      </h2>
      <div class="dlg-body">
        {server === null ? (
          <p>The file was deleted or can no longer be read on the server. Overwriting re-creates it with your text.</p>
        ) : (
          <>
            <p>Someone saved this file after you opened it. Compare the server version (left) with your edits (right) and choose:</p>
            <DiffPanel left={{ text: server, label: 'server' }} right={{ text: mine, label: 'your edits' }} />
          </>
        )}
      </div>
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close('cancel')}>
          Keep editing
        </button>
        <button type="button" class="btn" onClick={() => close('reload')} disabled={server === null}>
          Discard mine, load server version
        </button>
        <button type="button" class="btn btn-danger" onClick={() => close('overwrite')}>
          Overwrite server with mine
        </button>
      </div>
    </div>
  );
}

export function resolveConflict(path: string, server: string | null, mine: string): Promise<ConflictChoice> {
  return openDialog<ConflictChoice>((close) => <ConflictBody path={path} server={server} mine={mine} close={close} />, 'cancel', { wide: true });
}

export function TextEditor({ path }: { path: string }) {
  const [file, setFile] = useState<TextFile | null>(null);
  const [text, setText] = useState('');
  const [err, setErr] = useState<{ msg: string; tooLarge: boolean } | null>(null);
  const [saving, setSaving] = useState(false);
  const [rev, setRev] = useState(0);
  const [lang, setLang] = useState<Lang>('plaintext');
  const handle = useRef<EditorHandle | null>(null);
  const dirty = !!file && text !== file.content;

  const apply = (f: TextFile) => {
    setFile(f);
    setText(f.content);
    setLang(langFor(f.language, f.path));
    setRev((r) => r + 1);
  };

  useEffect(() => {
    let dead = false;
    setFile(null);
    setErr(null);
    filesApi.loadText(path).then(
      (f) => !dead && apply(f),
      (e: unknown) => {
        if (dead) return;
        const tooLarge = e instanceof ApiError && (e.code === 'resource_limit' || (e.code === 'invalid_argument' && /large|size|5 ?MiB|UTF-8|NUL|binary/i.test(e.message)));
        setErr({ msg: errorText(e), tooLarge });
      },
    );
    return () => {
      dead = true;
    };
  }, [path]);

  useEffect(() => {
    editorBuffer.value = file ? { path, content: text, dirty } : null;
  }, [text, file]);

  const save = async (etag?: string): Promise<void> => {
    if (!file || saving) return;
    const content = handle.current?.getValue() ?? text;
    if (new TextEncoder().encode(content).length > TEXT_MAX_BYTES) {
      toast('Text is larger than the 5 MiB editor cap; not saved', 'error');
      return;
    }
    setSaving(true);
    try {
      const saved = await filesApi.saveText(path, content, etag ?? file.etag);
      setFile(saved);
      setText(saved.content);
      toast(`Saved ${path}`, 'success');
    } catch (e) {
      if (e instanceof ApiError && (e.code === 'conflict' || e.code === 'not_found')) {
        let server: TextFile | null = null;
        try {
          server = await filesApi.loadText(path);
        } catch {
          server = null;
        }
        setSaving(false);
        const choice = await resolveConflict(path, server?.content ?? null, content);
        if (choice === 'overwrite') {
          const cur = typeof e.details?.current_etag === 'string' ? e.details.current_etag : server?.etag;
          // Deleted on the server → create-only write (no etag); else match the current etag.
          if (server === null) {
            setFile({ ...file, etag: '' });
            await saveCreate(content);
          } else await save(cur ?? '*');
        } else if (choice === 'reload' && server) apply(server);
        return;
      }
      toast(`Save ${path}: ${errorText(e)}`, 'error');
    } finally {
      setSaving(false);
    }
  };

  const saveCreate = async (content: string) => {
    try {
      const saved = await filesApi.saveText(path, content);
      setFile(saved);
      setText(saved.content);
      toast(`Saved ${path}`, 'success');
    } catch (e) {
      toast(`Save ${path}: ${errorText(e)}`, 'error');
    }
  };

  if (err) {
    return (
      <section class="card grow">
        <h2 class="mono">{path}</h2>
        {err.tooLarge ? (
          <div class="callout callout-warn">
            This file cannot be edited in the browser: the editor accepts UTF-8 text up to {formatBytes(TEXT_MAX_BYTES)}. Download it instead.
            <div class="small muted">{err.msg}</div>
          </div>
        ) : (
          <div class="callout callout-err">{err.msg}</div>
        )}
        <a class="btn btn-sm" href={filesApi.downloadUrl(path)} download>
          <Icon name="download" /> Download
        </a>
      </section>
    );
  }

  return (
    <section class="card grow fx-editor-card">
      <header class="row">
        <h2 class="mono">{path}</h2>
        {dirty && <span class="badge badge-warn">modified</span>}
        <span class="spacer" />
        <select class="mini-select" value={lang} onChange={(e) => setLang(e.currentTarget.value as Lang)} aria-label="Syntax">
          {(['config', 'shell', 'python', 'json', 'yaml', 'toml', 'ini', 'plaintext'] as Lang[]).map((l) => (
            <option value={l}>{l}</option>
          ))}
        </select>
        <button class="btn btn-sm" onClick={() => handle.current?.openSearch()} title="Search and replace (Mod-F)">
          <Icon name="search" /> Find / replace
        </button>
        <button class="btn btn-sm" disabled={!file} onClick={() => openDiff({ path, label: `${path} (saved)` }, { text, label: 'editor buffer' })}>
          <Icon name="splitRow" /> Diff vs saved
        </button>
        <button class="btn btn-sm btn-primary" disabled={!file || !dirty || saving} onClick={() => save()}>
          {saving ? 'Saving…' : 'Save'}
        </button>
      </header>
      {!file ? (
        <p class="muted">Loading {path}…</p>
      ) : (
        <>
          <CodeEditor value={text} language={lang} revision={rev} onChange={setText} onSave={() => void save()} onReady={(h) => (handle.current = h)} />
          <div class="small muted fx-editor-foot">
            {formatBytes(new TextEncoder().encode(text).length)} of {formatBytes(TEXT_MAX_BYTES)} max · ETag <span class="mono">{file.etag}</span>
          </div>
        </>
      )}
    </section>
  );
}

export function EditorTab() {
  const path = editorPath.value;
  if (!path) {
    return (
      <section class="card grow placeholder">
        <Icon name="edit" size={24} />
        <h2>No file open</h2>
        <p class="muted">Open a text file from the browser (configs, scripts, JSON, YAML…).</p>
        <button class="btn btn-sm" onClick={() => (filesTab.value = 'browse')}>
          Browse files
        </button>
      </section>
    );
  }
  return <TextEditor key={path} path={path} />;
}
