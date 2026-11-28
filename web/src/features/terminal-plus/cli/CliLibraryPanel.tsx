// Offline CLI library side panel (§24): task search ("packet capture",
// "BGP neighbors") for the detected vendor/platform, template fill-in,
// Insert (type without Enter) and Send (type + Enter; confirm when risk ≥ high).

import { useEffect, useRef, useState } from 'preact/hooks';
import { confirmDialog } from '../../../ui/dialogs';
import { isHighRisk, type CliSearchHit, type TerminalPlusApi } from '../api';
import { fillTemplate, templateParams, validParamValue } from './template';

export interface CliLibraryPanelProps {
  api: Pick<TerminalPlusApi, 'cliSearch'>;
  vendor?: string;
  platform?: string;
  /** Type the command into the terminal without Enter. */
  onInsert(text: string): void;
  /** Type the command and press Enter. */
  onSend(text: string): void;
  /** Read-only/locked sessions: Insert/Send disabled. */
  disabled?: boolean;
  initialQuery?: string;
  limit?: number;
  debounceMs?: number;
  confirm?: (o: { title: string; body: string; danger: boolean; confirmLabel: string }) => Promise<boolean>;
  onClose?: () => void;
}

export function RiskBadge({ risk }: { risk?: string }) {
  if (!risk) return null;
  const r = risk.toLowerCase();
  const cls = isHighRisk(r) ? 'badge-err' : r === 'medium' ? 'badge-warn' : '';
  return <span class={`badge tp-risk tp-risk-${r} ${cls}`}>{r}</span>;
}

export function CliLibraryPanel(p: CliLibraryPanelProps) {
  const [q, setQ] = useState(p.initialQuery ?? '');
  const [hits, setHits] = useState<CliSearchHit[]>([]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);
  const seq = useRef(0);

  useEffect(() => {
    const query = q.trim();
    if (!query) {
      setHits([]);
      setErr(null);
      return;
    }
    const my = ++seq.current;
    const ctl = typeof AbortController === 'function' ? new AbortController() : undefined;
    const t = setTimeout(() => {
      setBusy(true);
      p.api
        .cliSearch({ q: query, vendor: p.vendor, platform: p.platform, limit: p.limit ?? 25 }, ctl?.signal)
        .then((h) => {
          if (my !== seq.current) return;
          const sorted = [...h].sort((a, b) => b.score - a.score);
          setHits(sorted);
          setErr(null);
          setOpenId((cur) => (cur && sorted.some((x) => x.command.id === cur) ? cur : (sorted[0]?.command.id ?? null)));
        })
        .catch((e: unknown) => {
          if (my !== seq.current || (e as { name?: string })?.name === 'AbortError') return;
          setHits([]);
          setErr((e as Error)?.message ?? String(e));
        })
        .finally(() => my === seq.current && setBusy(false));
    }, p.debounceMs ?? 200);
    return () => {
      clearTimeout(t);
      ctl?.abort();
    };
  }, [q, p.vendor, p.platform]);

  return (
    <aside class="tp-lib" aria-label="CLI library">
      <header class="tp-lib-head">
        <strong>CLI library</strong>
        <span class="muted small">{p.vendor ? `${p.vendor}${p.platform ? ' · ' + p.platform : ''}` : 'all vendors'}</span>
        {p.onClose && (
          <button type="button" class="icon-btn tp-close" title="Close" aria-label="Close" onClick={p.onClose}>
            ×
          </button>
        )}
      </header>
      <input
        class="tp-lib-search"
        type="search"
        aria-label="Search commands by task"
        placeholder="Search by task — e.g. packet capture, BGP neighbors"
        value={q}
        onInput={(e) => setQ(e.currentTarget.value)}
        autoFocus
      />
      {busy && <div class="muted small">Searching…</div>}
      {err && <div class="field-error">{err}</div>}
      {!busy && !err && q.trim() && hits.length === 0 && <div class="muted small">No commands found.</div>}
      <ul class="tp-lib-results">
        {hits.map((h) => (
          <li key={h.command.id} class={openId === h.command.id ? 'open' : ''}>
            <button type="button" class="tp-lib-row" aria-expanded={openId === h.command.id} onClick={() => setOpenId(openId === h.command.id ? null : h.command.id)}>
              <code class="tp-lib-tpl">{h.command.template}</code>
              <RiskBadge risk={h.command.risk} />
              {h.command.mode && <span class="badge">{h.command.mode}</span>}
            </button>
            {h.command.description && <div class="tp-lib-desc">{h.command.description}</div>}
            {openId === h.command.id && <CommandForm hit={h} {...p} />}
          </li>
        ))}
      </ul>
    </aside>
  );
}

function CommandForm(p: CliLibraryPanelProps & { hit: CliSearchHit }) {
  const cmd = p.hit.command;
  const params = templateParams(cmd.template);
  const [vals, setVals] = useState<Record<string, string>>(() => Object.fromEntries(params.map((x) => [x.name, x.def ?? ''])));
  const { text, missing } = fillTemplate(cmd.template, vals);
  const bad = Object.values(vals).some((v) => !validParamValue(v));
  const blocked = !!p.disabled || missing.length > 0 || bad;

  const send = async () => {
    if (blocked) return;
    if (isHighRisk(cmd.risk)) {
      const ask = p.confirm ?? confirmDialog;
      const ok = await ask({
        title: `Send ${cmd.risk} risk command?`,
        body: `${text}\n\n${cmd.description ?? ''}`.trim(),
        danger: true,
        confirmLabel: 'Send',
      });
      if (!ok) return;
    }
    p.onSend(text);
  };

  return (
    <form
      class="tp-lib-form"
      onSubmit={(e) => {
        e.preventDefault();
        void send();
      }}
    >
      {params.map((x) => (
        <label class="field" key={x.name}>
          <span>{x.name}</span>
          <input
            aria-label={x.name}
            value={vals[x.name] ?? ''}
            placeholder={x.def}
            onInput={(e) => {
              const v = e.currentTarget.value;
              setVals((o) => ({ ...o, [x.name]: v }));
            }}
          />
        </label>
      ))}
      <pre class="tp-lib-preview" aria-label="Command preview">
        {text}
      </pre>
      {bad && <div class="field-error">Values must not contain line breaks or control characters</div>}
      {cmd.tags?.length ? <div class="tp-lib-tags">{cmd.tags.map((t) => <span class="badge" key={t}>{t}</span>)}</div> : null}
      <div class="dlg-actions">
        <button type="button" class="btn btn-sm" disabled={blocked} onClick={() => !blocked && p.onInsert(text)}>
          Insert
        </button>
        <button type="submit" class={`btn btn-sm ${isHighRisk(cmd.risk) ? 'btn-danger' : 'btn-primary'}`} disabled={blocked}>
          Send
        </button>
      </div>
    </form>
  );
}
