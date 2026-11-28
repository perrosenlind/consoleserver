// Diff tab: pick two files, or a file vs the editor buffer / pasted text.

import { useEffect, useState } from 'preact/hooks';
import { filesApi } from './api';
import { DiffPanel } from './DiffView';
import { diffPreset, editorBuffer, parentDir } from './store';
import type { DiffSide, Entry } from './types';

export type SourceKind = 'file' | 'buffer' | 'text';

export interface SourceState {
  kind: SourceKind;
  path: string;
  text: string;
}

export function sideFrom(s: SourceState): DiffSide | null {
  if (s.kind === 'file') return s.path.trim() ? { path: s.path.trim() } : null;
  if (s.kind === 'buffer') {
    const b = editorBuffer.value;
    return b ? { text: b.content, label: `${b.path} (editor${b.dirty ? ', unsaved' : ''})` } : null;
  }
  return { text: s.text, label: 'pasted text' };
}

export function initialSource(side?: DiffSide): SourceState {
  if (side?.path) return { kind: 'file', path: side.path, text: '' };
  if (side?.text !== undefined) {
    if (side.label?.includes('editor')) return { kind: 'buffer', path: '', text: '' };
    return { kind: 'text', path: '', text: side.text };
  }
  return { kind: 'file', path: '', text: '' };
}

/** Path input with suggestions from the typed directory. */
export function FilePathInput({ value, onChange, label }: { value: string; onChange: (v: string) => void; label: string }) {
  const [opts, setOpts] = useState<Entry[]>([]);
  const dir = value.endsWith('/') ? value.replace(/\/$/, '') : parentDir(value);
  useEffect(() => {
    let dead = false;
    filesApi.list(dir).then(
      (l) => !dead && setOpts(l),
      () => !dead && setOpts([]),
    );
    return () => {
      dead = true;
    };
  }, [dir]);
  const id = `fx-dl-${label.replace(/\W+/g, '-')}`;
  return (
    <>
      <input class="mono" list={id} value={value} placeholder="configs/fgt-lab-a/running.conf" onInput={(e) => onChange(e.currentTarget.value)} aria-label={label} />
      <datalist id={id}>
        {opts.map((e) => (
          <option value={e.dir ? e.path + '/' : e.path} />
        ))}
      </datalist>
    </>
  );
}

function SourcePicker({ name, s, set }: { name: string; s: SourceState; set: (s: SourceState) => void }) {
  const buf = editorBuffer.value;
  return (
    <div class="fx-source">
      <div class="seg fx-seg">
        <button type="button" class={s.kind === 'file' ? 'on' : ''} onClick={() => set({ ...s, kind: 'file' })}>
          File
        </button>
        <button type="button" class={s.kind === 'buffer' ? 'on' : ''} disabled={!buf} onClick={() => set({ ...s, kind: 'buffer' })} title={buf ? buf.path : 'No file open in the editor'}>
          Editor buffer
        </button>
        <button type="button" class={s.kind === 'text' ? 'on' : ''} onClick={() => set({ ...s, kind: 'text' })}>
          Paste
        </button>
      </div>
      {s.kind === 'file' && <FilePathInput label={`${name} file`} value={s.path} onChange={(path) => set({ ...s, path })} />}
      {s.kind === 'buffer' && <div class="mono small">{buf ? `${buf.path}${buf.dirty ? ' (unsaved changes)' : ''}` : 'No file open in the editor.'}</div>}
      {s.kind === 'text' && <textarea class="mono" rows={4} value={s.text} onInput={(e) => set({ ...s, text: e.currentTarget.value })} aria-label={`${name} text`} />}
    </div>
  );
}

export function DiffTab() {
  const preset = diffPreset.value;
  const [l, setL] = useState<SourceState>(initialSource(preset?.left));
  const [r, setR] = useState<SourceState>(initialSource(preset?.right));
  const [shown, setShown] = useState<{ left: DiffSide; right: DiffSide } | null>(null);
  useEffect(() => {
    setL(initialSource(preset?.left));
    setR(initialSource(preset?.right));
    const left = preset?.left;
    const right = preset?.right;
    setShown(left && right ? { left, right } : null);
  }, [preset]);
  const left = sideFrom(l);
  const right = sideFrom(r);
  return (
    <section class="card grow">
      <header class="row">
        <h2>Diff</h2>
      </header>
      <div class="fx-diff-pick">
        <SourcePicker name="Left" s={l} set={setL} />
        <SourcePicker name="Right" s={r} set={setR} />
      </div>
      <div class="row">
        <button class="btn btn-sm btn-primary" disabled={!left || !right} onClick={() => left && right && setShown({ left, right })}>
          Compare
        </button>
        <button
          class="btn btn-sm"
          onClick={() => {
            setL(r);
            setR(l);
            if (shown) setShown({ left: shown.right, right: shown.left });
          }}
        >
          Swap
        </button>
      </div>
      {shown && <DiffPanel left={shown.left} right={shown.right} />}
    </section>
  );
}
