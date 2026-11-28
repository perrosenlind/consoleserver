// Two-way YAML/JSON source view. Valid edits update the graph (debounced);
// graph edits re-render the text while the user is not typing.

import { useEffect, useRef, useState } from 'preact/hooks';
import { fromSource, SourceError, toSource, type SourceFormat } from '../source';
import type { EditorStore } from '../store';

export function SourceView({ store, format, onFormat, debounceMs = 400 }: { store: EditorStore; format: SourceFormat; onFormat: (f: SourceFormat) => void; debounceMs?: number }) {
  const def = store.def.value;
  const [text, setText] = useState(() => toSource(def, format));
  const [error, setError] = useState<{ msg: string; line?: number } | null>(null);
  const editing = useRef(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const lastApplied = useRef<string>(JSON.stringify(def));

  // external changes (undo, canvas edits, format switch) re-render the text
  useEffect(() => {
    const j = JSON.stringify(def);
    if (editing.current && j === lastApplied.current) return;
    if (!editing.current || j !== lastApplied.current) {
      setText(toSource(def, format));
      setError(null);
      lastApplied.current = j;
    }
  }, [def, format]);

  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);

  const commit = (t: string) => {
    try {
      const next = fromSource(t, format);
      setError(null);
      const j = JSON.stringify(next);
      if (j !== JSON.stringify(store.def.value)) {
        lastApplied.current = j;
        store.apply(() => next, 'source');
      }
    } catch (e) {
      const se = e as SourceError;
      setError({ msg: se.message, line: se.line });
    }
  };

  return (
    <div class="wfe-source">
      <div class="wfe-source-bar" role="toolbar" aria-label="Source format">
        <div class="wfe-seg" role="radiogroup" aria-label="Format">
          {(['yaml', 'json'] as const).map((f) => (
            <button type="button" role="radio" aria-checked={format === f} class={`wfe-seg-btn${format === f ? ' on' : ''}`} onClick={() => onFormat(f)}>
              {f.toUpperCase()}
            </button>
          ))}
        </div>
        <span class="spacer" />
        {error ? (
          <span class="wfe-err small" role="alert">
            {error.line ? `Line ${error.line}: ` : ''}
            {error.msg.replace(/^line \d+: /, '')}
          </span>
        ) : (
          <span class="muted small">In sync with the graph</span>
        )}
      </div>
      <textarea
        class={`wfe-source-text mono${error ? ' wfe-invalid' : ''}`}
        spellcheck={false}
        aria-label={`Workflow source (${format.toUpperCase()})`}
        aria-invalid={!!error}
        value={text}
        onFocus={() => (editing.current = true)}
        onBlur={() => {
          editing.current = false;
          if (timer.current) {
            clearTimeout(timer.current);
            timer.current = null;
            commit(text);
          }
          store.seal();
        }}
        onInput={(e) => {
          const t = (e.target as HTMLTextAreaElement).value;
          setText(t);
          if (timer.current) clearTimeout(timer.current);
          timer.current = setTimeout(() => {
            timer.current = null;
            commit(t);
          }, debounceMs);
        }}
        onKeyDown={(e) => {
          if (e.key === 'Tab' && !e.shiftKey) {
            e.preventDefault();
            const el = e.target as HTMLTextAreaElement;
            const s = el.selectionStart;
            const v = el.value.slice(0, s) + '  ' + el.value.slice(el.selectionEnd);
            setText(v);
            requestAnimationFrame(() => el.setSelectionRange(s + 2, s + 2));
          }
        }}
      />
    </div>
  );
}
