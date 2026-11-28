// Small shared building blocks for the Policy & Automation and Settings pages.

import type { ComponentChildren } from 'preact';
import { useState } from 'preact/hooks';
import { Icon } from '../../../ui/Icon';
import { testLines, type LineMatch } from './regex';
import '../policy.css';

export interface TabDef {
  id: string;
  label: string;
  badge?: number | string;
}

export function Tabs({ tabs, active, onChange, label }: { tabs: TabDef[]; active: string; onChange: (id: string) => void; label: string }) {
  return (
    <nav class="pa-tabs" role="tablist" aria-label={label}>
      {tabs.map((t) => (
        <button
          role="tab"
          type="button"
          aria-selected={t.id === active}
          class={`pa-tab ${t.id === active ? 'on' : ''}`}
          onClick={() => onChange(t.id)}
        >
          {t.label}
          {t.badge !== undefined && t.badge !== 0 && <span class="pa-tab-badge">{t.badge}</span>}
        </button>
      ))}
    </nav>
  );
}

export function Toggle({ checked, onChange, label, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <label class="pa-switch" title={label}>
      <input type="checkbox" checked={checked} disabled={disabled} aria-label={label} onChange={(e) => onChange(e.currentTarget.checked)} />
      <span />
    </label>
  );
}

export function ErrorCallout({ error, what }: { error: string | null; what: string }) {
  if (!error) return null;
  return (
    <div class="callout callout-err" role="alert">
      Could not load {what}: {error}
    </div>
  );
}

export function SectionHead({ title, children, sub }: { title: string; sub?: ComponentChildren; children?: ComponentChildren }) {
  return (
    <header class="pa-section-head">
      <h2>{title}</h2>
      {sub && <span class="muted small">{sub}</span>}
      <span class="spacer" />
      {children}
    </header>
  );
}

export function EmptyRow({ cols, text }: { cols: number; text: string }) {
  return (
    <tr>
      <td colSpan={cols} class="muted">
        {text}
      </td>
    </tr>
  );
}

/** Edit a list of short strings as chips with an add box. */
export function StringList({ values, onChange, placeholder, label }: { values: string[]; onChange: (v: string[]) => void; placeholder?: string; label: string }) {
  const [draft, setDraft] = useState('');
  const add = () => {
    const v = draft.trim();
    if (!v || values.includes(v)) return;
    onChange([...values, v]);
    setDraft('');
  };
  return (
    <div class="pa-strlist">
      {values.map((v) => (
        <span class="pa-chip">
          <span class="mono">{v}</span>
          <button type="button" class="icon-btn" aria-label={`Remove ${v}`} onClick={() => onChange(values.filter((x) => x !== v))}>
            <Icon name="x" size={10} />
          </button>
        </span>
      ))}
      <input
        value={draft}
        placeholder={placeholder}
        aria-label={label}
        onInput={(e) => setDraft(e.currentTarget.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ',') {
            e.preventDefault();
            add();
          }
        }}
        onBlur={add}
      />
    </div>
  );
}

/** Multi-select of fixed options as toggle chips. Empty selection = "all". */
export function ChipSelect<T extends string>({ options, values, onChange, allLabel, label }: { options: readonly T[]; values: T[]; onChange: (v: T[]) => void; allLabel?: string; label: string }) {
  return (
    <div class="chips" role="group" aria-label={label}>
      {allLabel && (
        <button type="button" class={`chip ${values.length === 0 ? 'on' : ''}`} onClick={() => onChange([])}>
          {allLabel}
        </button>
      )}
      {options.map((o) => (
        <button
          type="button"
          aria-pressed={values.includes(o)}
          class={`chip ${values.includes(o) ? 'on' : ''}`}
          onClick={() => onChange(values.includes(o) ? values.filter((x) => x !== o) : [...values, o])}
        >
          {o}
        </button>
      ))}
    </div>
  );
}

export function Highlight({ m }: { m: LineMatch }) {
  if (!m.matched) return <>{m.line || ' '}</>;
  const out: ComponentChildren[] = [];
  let pos = 0;
  for (const [s, e] of m.spans) {
    if (s > pos) out.push(m.line.slice(pos, s));
    out.push(<mark>{m.line.slice(s, e)}</mark>);
    pos = e;
  }
  out.push(m.line.slice(pos));
  return <>{out}</>;
}

export interface ServerTestResult {
  matched: number;
  detail?: string;
}

/**
 * Regex/literal tester with sample lines: instant client-side highlighting
 * (JS approximation of RE2) plus an optional authoritative server test.
 */
export function PatternTester({
  pattern,
  literal,
  caseInsensitive,
  initialSample,
  onServerTest,
  label = 'Sample lines',
}: {
  pattern: string;
  literal?: boolean;
  caseInsensitive?: boolean;
  initialSample?: string;
  onServerTest?: (sample: string) => Promise<ServerTestResult | undefined>;
  label?: string;
}) {
  const [sample, setSample] = useState(initialSample ?? '');
  const [server, setServer] = useState<ServerTestResult | null>(null);
  const [busy, setBusy] = useState(false);
  const r = testLines(pattern, sample, { literal, caseInsensitive });
  const hits = r.results.filter((x) => x.matched).length;
  return (
    <div class="pa-tester">
      <label class="field">
        <span>{label}</span>
        <textarea rows={4} class="mono" value={sample} aria-label={label} placeholder="Paste console lines to test…" onInput={(e) => setSample(e.currentTarget.value)} />
      </label>
      <div class="pa-tester-head small">
        {r.error ? (
          <span class="err" role="status">
            {r.error}
          </span>
        ) : (
          <span role="status">
            {hits} of {r.results.length} line{r.results.length === 1 ? '' : 's'} match (browser preview)
          </span>
        )}
        <span class="spacer" />
        {onServerTest && (
          <button
            type="button"
            class="btn btn-xs"
            disabled={busy || !pattern}
            onClick={async () => {
              setBusy(true);
              try {
                setServer((await onServerTest(sample)) ?? null);
              } finally {
                setBusy(false);
              }
            }}
          >
            Test on server
          </button>
        )}
        {server && (
          <span class="badge" role="status">
            server: {server.matched} match{server.matched === 1 ? '' : 'es'}
            {server.detail ? ` — ${server.detail}` : ''}
          </span>
        )}
      </div>
      {sample && (
        <pre class="pa-tester-out mono small" aria-label="Test results">
          {r.results.map((m) => (
            <div class={m.matched ? 'hit' : ''}>
              <Highlight m={m} />
              {m.groups.length > 0 && m.groups.some(Boolean) && <span class="muted"> ⟵ {m.groups.map((g, i) => `$${i + 1}=${g}`).join(' ')}</span>}
            </div>
          ))}
        </pre>
      )}
    </div>
  );
}

/** Small "x of y" label used in section heads. */
export function count(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? '' : 's'}`;
}
