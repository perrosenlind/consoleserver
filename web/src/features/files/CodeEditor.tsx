// Lazy CodeMirror host. The cm chunk is fetched on first mount only.

import { useEffect, useRef, useState } from 'preact/hooks';
import type { CreateOpts, EditorHandle } from './cm';
import type { Lang } from './lang';

export type EditorModule = { createEditor(o: CreateOpts): EditorHandle };

let loader: () => Promise<EditorModule> = () => import('./cm');
let cached: Promise<EditorModule> | null = null;

/** Tests swap the loader (and reset the cache). */
export function setEditorLoader(f: () => Promise<EditorModule>): void {
  loader = f;
  cached = null;
}

export function loadEditor(): Promise<EditorModule> {
  cached ??= loader().catch((e) => {
    cached = null;
    throw e;
  });
  return cached;
}

export interface CodeEditorProps {
  value: string;
  language: Lang;
  readOnly?: boolean;
  onChange?: (v: string) => void;
  onSave?: () => void;
  /** Receives the handle once the editor is ready (null on unmount). */
  onReady?: (h: EditorHandle | null) => void;
  /** Bump to force the document to `value` (e.g. after reload from server). */
  revision?: number;
}

export function CodeEditor(p: CodeEditorProps) {
  const host = useRef<HTMLDivElement>(null);
  const handle = useRef<EditorHandle | null>(null);
  const cb = useRef(p);
  cb.current = p;
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading');
  const [err, setErr] = useState('');

  useEffect(() => {
    let dead = false;
    loadEditor().then(
      (m) => {
        if (dead || !host.current) return;
        handle.current = m.createEditor({
          parent: host.current,
          value: cb.current.value,
          language: cb.current.language,
          readOnly: cb.current.readOnly,
          onChange: (v) => cb.current.onChange?.(v),
          onSave: () => cb.current.onSave?.(),
        });
        setState('ready');
        cb.current.onReady?.(handle.current);
      },
      (e: unknown) => {
        if (dead) return;
        setErr(String((e as Error)?.message ?? e));
        setState('error');
      },
    );
    return () => {
      dead = true;
      handle.current?.destroy();
      handle.current = null;
      cb.current.onReady?.(null);
    };
  }, []);

  useEffect(() => {
    handle.current?.setLanguage(p.language);
  }, [p.language, state]);

  useEffect(() => {
    const h = handle.current;
    if (h && h.getValue() !== p.value) h.setValue(p.value);
  }, [p.revision]);

  return (
    <div class="fx-editor">
      {state === 'loading' && <div class="muted small fx-pad">Loading editor…</div>}
      {state === 'error' && (
        <div class="callout callout-err">
          Editor failed to load ({err}). Plain text fallback:
          <textarea class="fx-fallback mono" value={p.value} readOnly={p.readOnly} onInput={(e) => p.onChange?.(e.currentTarget.value)} aria-label="Editor fallback" />
        </div>
      )}
      <div ref={host} class="fx-editor-host" data-state={state} />
    </div>
  );
}
