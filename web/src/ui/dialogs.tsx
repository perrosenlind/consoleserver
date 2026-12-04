// In-app modal dialogs. Never use window.alert/confirm/prompt: they block the
// event loop (and with it the terminal streams) and look out of place.

import { signal } from '@preact/signals';
import type { ComponentChildren } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';

export interface DialogEntry {
  id: number;
  render: (close: (v: unknown) => void) => ComponentChildren;
  resolve: (v: unknown) => void;
  dismissValue: unknown;
  wide?: boolean;
}

export const dialogs = signal<DialogEntry[]>([]);
let nextId = 1;

export function openDialog<T>(render: (close: (v: T) => void) => ComponentChildren, dismissValue: T, opts: { wide?: boolean } = {}): Promise<T> {
  return new Promise<T>((resolve) => {
    const id = nextId++;
    const entry: DialogEntry = {
      id,
      render: render as DialogEntry['render'],
      resolve: (v) => {
        dialogs.value = dialogs.value.filter((d) => d.id !== id);
        resolve(v as T);
      },
      dismissValue,
      wide: opts.wide,
    };
    dialogs.value = [...dialogs.value, entry];
  });
}

export function closeTopDialog(): void {
  const top = dialogs.value[dialogs.value.length - 1];
  top?.resolve(top.dismissValue);
}

export interface ConfirmOpts {
  title: string;
  body?: ComponentChildren;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  /** Require typing this word to enable the confirm button. */
  typeToConfirm?: string;
}

export function confirmDialog(o: ConfirmOpts): Promise<boolean> {
  return openDialog<boolean>((close) => <ConfirmBody {...o} close={close} />, false);
}

function ConfirmBody(o: ConfirmOpts & { close: (v: boolean) => void }) {
  const [typed, setTyped] = useState('');
  const ok = !o.typeToConfirm || typed.trim().toUpperCase() === o.typeToConfirm.toUpperCase();
  const btn = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!o.typeToConfirm) btn.current?.focus();
  }, []);
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (ok) o.close(true);
      }}
    >
      <h2 class="dlg-title">{o.title}</h2>
      {o.body && <div class="dlg-body">{o.body}</div>}
      {o.typeToConfirm && (
        <label class="field">
          <span>
            Type <b>{o.typeToConfirm}</b> to confirm
          </span>
          <input autoFocus value={typed} onInput={(e) => setTyped((e.target as HTMLInputElement).value)} aria-label="confirmation text" />
        </label>
      )}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => o.close(false)}>
          {o.cancelLabel ?? 'Cancel'}
        </button>
        <button ref={btn} type="submit" class={`btn ${o.danger ? 'btn-danger' : 'btn-primary'}`} disabled={!ok}>
          {o.confirmLabel ?? 'OK'}
        </button>
      </div>
    </form>
  );
}

export interface PromptOpts {
  title: string;
  label?: string;
  initial?: string;
  placeholder?: string;
  confirmLabel?: string;
  multiline?: boolean;
  /** Mask the input (passwords). */
  password?: boolean;
  body?: ComponentChildren;
  validate?: (v: string) => string | null;
}

/** Resolves to the entered string, or null when cancelled. */
export function promptDialog(o: PromptOpts): Promise<string | null> {
  return openDialog<string | null>((close) => <PromptBody {...o} close={close} />, null);
}

function PromptBody(o: PromptOpts & { close: (v: string | null) => void }) {
  const [v, setV] = useState(o.initial ?? '');
  const err = o.validate?.(v) ?? null;
  const onInput = (e: Event) => setV((e.currentTarget as HTMLInputElement | HTMLTextAreaElement).value);
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (!err) o.close(v);
      }}
    >
      <h2 class="dlg-title">{o.title}</h2>
      {o.body && <div class="dlg-body">{o.body}</div>}
      <label class="field">
        {o.label && <span>{o.label}</span>}
        {o.multiline ? (
          <textarea
            autoFocus
            rows={6}
            value={v}
            placeholder={o.placeholder}
            onInput={onInput}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && !err) {
                e.preventDefault();
                o.close(v);
              }
            }}
          />
        ) : (
          o.password ? (
          <input autoFocus type="password" autoComplete="current-password" value={v} placeholder={o.placeholder} onInput={onInput} />
        ) : (
          <input autoFocus value={v} placeholder={o.placeholder} onInput={onInput} />
        )
        )}
      </label>
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => o.close(null)}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err}>
          {o.confirmLabel ?? 'OK'}
        </button>
      </div>
    </form>
  );
}

export function DialogHost() {
  const list = dialogs.value;
  useEffect(() => {
    if (list.length === 0) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        closeTopDialog();
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [list.length]);
  if (list.length === 0) return null;
  return (
    <>
      {list.map((d) => (
        <div class="dlg-backdrop" key={d.id} onMouseDown={(e) => e.target === e.currentTarget && d.resolve(d.dismissValue)}>
          <div class={`dlg${d.wide ? ' dlg-wide' : ''}`} role="dialog" aria-modal="true">
            {d.render(d.resolve)}
          </div>
        </div>
      ))}
    </>
  );
}
