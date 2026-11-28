// Small form controls shared by the inspector, inputs editor, macro and
// schedule editors. All controls are labelled and keyboard operable.

import type { ComponentChildren } from 'preact';
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { durationError, strictDurationError } from '../duration';
import { applySuggestion, completionContext, suggest, type Scope, type Suggestion } from '../template';

let uid = 0;
export function useId(prefix = 'wfe'): string {
  const r = useRef<string>('');
  if (!r.current) r.current = `${prefix}-${++uid}`;
  return r.current;
}

export function Field(p: { label: string; error?: string | null; hint?: string; required?: boolean; children: (id: string) => ComponentChildren; wide?: boolean }) {
  const id = useId();
  return (
    <div class={`wfe-field${p.error ? ' wfe-invalid' : ''}${p.wide ? ' wfe-wide' : ''}`}>
      <label for={id} class={`wfe-label${p.required ? ' wfe-req' : ''}`}>
        {p.label}
      </label>
      {p.children(id)}
      {p.error ? (
        <div class="wfe-err" role="alert" id={id + '-err'}>
          {p.error}
        </div>
      ) : p.hint ? (
        <div class="wfe-hint">{p.hint}</div>
      ) : null}
    </div>
  );
}

export function Toggle(p: { id?: string; checked: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <button
      id={p.id}
      type="button"
      role="switch"
      aria-checked={p.checked}
      aria-label={p.label}
      disabled={p.disabled}
      class={`wfe-toggle${p.checked ? ' on' : ''}`}
      onClick={() => p.onChange(!p.checked)}
    >
      <span class="wfe-knob" />
    </button>
  );
}

export function Select(p: { id?: string; value: string; options: (string | { value: string; label: string })[]; onChange: (v: string) => void; label?: string; disabled?: boolean }) {
  return (
    <select id={p.id} class="wfe-input" value={p.value} aria-label={p.label} disabled={p.disabled} onChange={(e) => p.onChange((e.target as HTMLSelectElement).value)}>
      {p.options.map((o) => (typeof o === 'string' ? <option value={o}>{o || '—'}</option> : <option value={o.value}>{o.label}</option>))}
    </select>
  );
}

export const DURATION_PRESETS = ['5s', '30s', '1m', '5m', '15m', '1h'];

export function DurationInput(p: { id?: string; value: string; onInput: (v: string) => void; label?: string; placeholder?: string; onBlur?: () => void; lenient?: boolean }) {
  const listId = useId('dur');
  // default strict (contracts.Duration fields); lenient = catalog params, which also accept seconds
  const err = p.lenient ? durationError(p.value) : strictDurationError(p.value);
  return (
    <>
      <input
        id={p.id}
        class="wfe-input mono"
        list={listId}
        value={p.value}
        aria-label={p.label}
        aria-invalid={!!err}
        placeholder={p.placeholder ?? 'e.g. 30s, 5m, 1h30m'}
        onInput={(e) => p.onInput((e.target as HTMLInputElement).value)}
        onBlur={p.onBlur}
      />
      <datalist id={listId}>
        {DURATION_PRESETS.map((d) => (
          <option value={d} />
        ))}
      </datalist>
    </>
  );
}

/**
 * Text/textarea with ${...} autocompletion. In "expression" mode the whole
 * value is an expression (conditions); otherwise completion triggers inside ${.
 */
export function TemplateInput(p: {
  id?: string;
  value: string;
  onInput: (v: string) => void;
  scope: Scope;
  mode?: 'template' | 'expression';
  multiline?: boolean;
  placeholder?: string;
  label?: string;
  onBlur?: () => void;
}) {
  const ref = useRef<HTMLInputElement & HTMLTextAreaElement>(null);
  const [cursor, setCursor] = useState<number | null>(null);
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const listId = useId('ac');
  const mode = p.mode ?? 'template';
  const ctx = cursor === null ? null : completionContext(p.value, cursor, mode);
  const items: Suggestion[] = useMemo(() => (ctx && open ? suggest(p.scope, ctx.path).slice(0, 50) : []), [ctx?.path, ctx?.start, open, p.scope]);
  useEffect(() => setActive(0), [ctx?.path]);
  const show = open && items.length > 0;

  const sync = () => {
    const el = ref.current;
    if (el) setCursor(el.selectionStart ?? el.value.length);
  };
  const accept = (s: Suggestion) => {
    if (!ctx || cursor === null) return;
    const r = applySuggestion(p.value, cursor, ctx, s);
    p.onInput(r.text);
    setCursor(r.cursor);
    requestAnimationFrame(() => {
      const el = ref.current;
      if (el) {
        el.focus();
        el.setSelectionRange(r.cursor, r.cursor);
      }
    });
  };
  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key === ' ' && e.ctrlKey) {
      e.preventDefault();
      setOpen(true);
      sync();
      return;
    }
    if (!show) return;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActive((a) => (a + 1) % items.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActive((a) => (a - 1 + items.length) % items.length);
    } else if (e.key === 'Enter' || e.key === 'Tab') {
      e.preventDefault();
      accept(items[active]!);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      setOpen(false);
    }
  };
  const common = {
    id: p.id,
    ref,
    class: 'wfe-input mono',
    value: p.value,
    placeholder: p.placeholder,
    role: 'combobox',
    'aria-label': p.label,
    'aria-autocomplete': 'list' as const,
    'aria-expanded': show,
    'aria-controls': listId,
    'aria-activedescendant': show ? `${listId}-${active}` : undefined,
    spellcheck: false,
    onInput: (e: Event) => {
      const el = e.currentTarget as HTMLInputElement;
      p.onInput(el.value);
      setCursor(el.selectionStart ?? el.value.length);
      setOpen(true);
    },
    onKeyDown,
    onKeyUp: (e: KeyboardEvent) => {
      if (['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) sync();
    },
    onClick: sync,
    onBlur: () => {
      setTimeout(() => setOpen(false), 120);
      p.onBlur?.();
    },
  };
  return (
    <div class="wfe-ac">
      {p.multiline ? <textarea rows={3} {...(common as {})} /> : <input {...(common as {})} />}
      {show && (
        <ul class="wfe-ac-list" role="listbox" id={listId}>
          {items.map((s, i) => (
            <li
              id={`${listId}-${i}`}
              role="option"
              aria-selected={i === active}
              class={`wfe-ac-item${i === active ? ' on' : ''}${s.ancestor === false ? ' dim' : ''}`}
              onMouseDown={(e) => {
                e.preventDefault();
                accept(s);
              }}
            >
              <span class={`wfe-ac-kind k-${s.kind}`}>{s.kind[0]}</span>
              <span class="mono">{s.label}</span>
              {s.detail && <span class="wfe-ac-detail">{s.detail}</span>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** Editable list of strings. */
export function StringList(p: { value: string[]; onChange: (v: string[]) => void; label: string; placeholder?: string; options?: string[] }) {
  const [draft, setDraft] = useState('');
  const add = () => {
    const v = draft.trim();
    if (!v) return;
    p.onChange([...p.value, v]);
    setDraft('');
  };
  const listId = useId('sl');
  return (
    <div class="wfe-list" aria-label={p.label} role="group">
      {p.value.map((v, i) => (
        <span class="wfe-chip">
          <span class="mono">{v}</span>
          <button type="button" class="wfe-chip-x" aria-label={`Remove ${v}`} onClick={() => p.onChange(p.value.filter((_, j) => j !== i))}>
            ×
          </button>
        </span>
      ))}
      <input
        class="wfe-input wfe-chip-input mono"
        list={p.options ? listId : undefined}
        value={draft}
        placeholder={p.placeholder ?? 'add…'}
        aria-label={`Add to ${p.label}`}
        onInput={(e) => setDraft((e.target as HTMLInputElement).value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter') {
            e.preventDefault();
            add();
          }
        }}
        onBlur={add}
      />
      {p.options && (
        <datalist id={listId}>
          {p.options.filter((o) => !p.value.includes(o)).map((o) => (
            <option value={o} />
          ))}
        </datalist>
      )}
    </div>
  );
}

/** Parses a free-form value: JSON literals/objects when valid, otherwise the string. */
export function parseLoose(s: string): unknown {
  const t = s.trim();
  if (t === '') return '';
  if (/^(true|false|null|-?\d+(\.\d+)?|\{.*\}|\[.*\])$/s.test(t)) {
    try {
      return JSON.parse(t);
    } catch {
      return s;
    }
  }
  return s;
}

export function formatLoose(v: unknown): string {
  if (typeof v === 'string') return v;
  if (v === undefined) return '';
  return JSON.stringify(v);
}

/** Key/value editor for maps (values are templates or JSON literals). */
export function KeyValue(p: {
  value: Record<string, unknown>;
  onChange: (v: Record<string, unknown>) => void;
  label: string;
  scope?: Scope;
  keyPattern?: RegExp;
  loose?: boolean;
  keyPlaceholder?: string;
}) {
  const entries = Object.entries(p.value ?? {});
  const set = (i: number, k: string, v: unknown) => {
    const out: Record<string, unknown> = {};
    entries.forEach(([ek, ev], j) => {
      if (j === i) out[k] = v;
      else out[ek] = ev;
    });
    p.onChange(out);
  };
  const [nk, setNk] = useState('');
  const keyErr = nk && p.keyPattern && !p.keyPattern.test(nk) ? 'invalid name' : nk && nk in (p.value ?? {}) ? 'duplicate' : null;
  return (
    <div class="wfe-kv" role="group" aria-label={p.label}>
      {entries.map(([k, v], i) => (
        <div class="wfe-kv-row">
          <input class="wfe-input mono wfe-kv-key" value={k} aria-label={`${p.label} key ${i + 1}`} onChange={(e) => set(i, (e.target as HTMLInputElement).value, v)} />
          {p.scope ? (
            <TemplateInput value={formatLoose(v)} scope={p.scope} label={`${p.label} value ${k}`} onInput={(s) => set(i, k, p.loose ? parseLoose(s) : s)} />
          ) : (
            <input class="wfe-input mono" value={formatLoose(v)} aria-label={`${p.label} value ${k}`} onInput={(e) => set(i, k, p.loose ? parseLoose((e.target as HTMLInputElement).value) : (e.target as HTMLInputElement).value)} />
          )}
          <button
            type="button"
            class="btn btn-xs"
            aria-label={`Remove ${k}`}
            onClick={() => {
              const out = { ...p.value };
              delete out[k];
              p.onChange(out);
            }}
          >
            ×
          </button>
        </div>
      ))}
      <div class="wfe-kv-row">
        <input
          class="wfe-input mono wfe-kv-key"
          value={nk}
          placeholder={p.keyPlaceholder ?? 'name'}
          aria-label={`New ${p.label} key`}
          aria-invalid={!!keyErr}
          onInput={(e) => setNk((e.target as HTMLInputElement).value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && nk && !keyErr) {
              e.preventDefault();
              p.onChange({ ...p.value, [nk]: '' });
              setNk('');
            }
          }}
        />
        <button
          type="button"
          class="btn btn-xs"
          disabled={!nk || !!keyErr}
          onClick={() => {
            p.onChange({ ...p.value, [nk]: '' });
            setNk('');
          }}
        >
          Add
        </button>
        {keyErr && <span class="wfe-err">{keyErr}</span>}
      </div>
    </div>
  );
}

export function Section(p: { title: string; children: ComponentChildren; actions?: ComponentChildren; collapsed?: boolean }) {
  const [open, setOpen] = useState(!p.collapsed);
  return (
    <section class="wfe-section">
      <header class="wfe-section-head">
        <button type="button" class="wfe-section-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
          <span class={`wfe-caret${open ? ' open' : ''}`} aria-hidden="true">
            ▸
          </span>
          {p.title}
        </button>
        {p.actions}
      </header>
      {open && <div class="wfe-section-body">{p.children}</div>}
    </section>
  );
}

export function Badge(p: { kind?: 'ok' | 'warn' | 'err' | 'info' | 'muted'; children: ComponentChildren; title?: string }) {
  return (
    <span class={`wfe-badge b-${p.kind ?? 'muted'}`} title={p.title}>
      {p.children}
    </span>
  );
}
