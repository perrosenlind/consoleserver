// Side-by-side / unified diff backed by POST /api/v1/diff (§59, §65).

import { useEffect, useState } from 'preact/hooks';
import { errorText } from '../../api/client';
import { filesApi } from './api';
import { DIFF_VENDORS, type DiffRequest, type DiffResponse, type DiffRow, type DiffSide, type Span } from './types';

export interface DiffOptions {
  ignoreWhitespace: boolean;
  ignoreComments: boolean;
  vendor: string;
  unified: boolean;
}

export const defaultDiffOptions = (vendor = 'generic'): DiffOptions => ({ ignoreWhitespace: false, ignoreComments: false, vendor, unified: false });

export function buildDiffRequest(left: DiffSide, right: DiffSide, o: DiffOptions): DiffRequest {
  return {
    left,
    right,
    ignore_whitespace: o.ignoreWhitespace || undefined,
    ignore_comments: o.ignoreComments || undefined,
    vendor: o.ignoreComments ? o.vendor : undefined,
    format: o.unified ? 'unified' : 'side_by_side',
  };
}

/** Map an inventory vendor (FortiGate, Cisco IOS, …) to a diff comment preset. */
export function vendorPreset(v: string | undefined): string {
  const s = (v ?? '').toLowerCase();
  if (/forti/.test(s)) return 'fortinet';
  if (/cisco|ios|nx-?os|asa/.test(s)) return 'cisco';
  if (/arista|eos/.test(s)) return 'arista';
  if (/juniper|junos/.test(s)) return 'juniper';
  if (/mikrotik|routeros/.test(s)) return 'mikrotik';
  if (/linux|debian|ubuntu/.test(s)) return 'linux';
  return 'generic';
}

function Spans({ spans, text }: { spans?: Span[]; text?: string }) {
  if (!spans?.length) return <>{text ?? ''}</>;
  return (
    <>
      {spans.map((s, i) => (
        <span key={i} class={s.op === 'equal' ? undefined : `fx-span-${s.op}`}>
          {s.text}
        </span>
      ))}
    </>
  );
}

export function SideBySide({ rows }: { rows: DiffRow[] }) {
  return (
    <table class="fx-diff mono" aria-label="Side-by-side diff">
      <tbody>
        {rows.map((r, i) => {
          const cls = `fx-row fx-${r.op}${r.ignored ? ' fx-ignored' : ''}`;
          return (
            <tr key={i} class={cls} data-op={r.op}>
              <td class="fx-no">{r.left_no ?? ''}</td>
              <td class={`fx-cell fx-l${r.left_no === undefined ? ' fx-empty' : ''}`}>
                <Spans spans={r.left_spans} text={r.left} />
              </td>
              <td class="fx-no">{r.right_no ?? ''}</td>
              <td class={`fx-cell fx-r${r.right_no === undefined ? ' fx-empty' : ''}`}>
                <Spans spans={r.right_spans} text={r.right} />
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

export function unifiedLineClass(l: string): string {
  if (l.startsWith('+++') || l.startsWith('---')) return 'fx-u-head';
  if (l.startsWith('@@')) return 'fx-u-hunk';
  if (l.startsWith('+')) return 'fx-u-add';
  if (l.startsWith('-')) return 'fx-u-remove';
  return '';
}

export function UnifiedText({ text }: { text: string }) {
  const lines = text.replace(/\n$/, '').split('\n');
  return (
    <pre class="fx-unified mono" aria-label="Unified diff">
      {lines.map((l, i) => (
        <div key={i} class={unifiedLineClass(l)}>
          {l || ' '}
        </div>
      ))}
    </pre>
  );
}

export function DiffStatsBar({ d }: { d: DiffResponse }) {
  if (d.identical) return <span class="badge">identical</span>;
  return (
    <span class="fx-stats small">
      <span class="fx-stat-add">+{d.stats.added}</span> <span class="fx-stat-remove">−{d.stats.removed}</span> <span class="fx-stat-modify">~{d.stats.modified}</span>
      {d.stats.ignored > 0 && <span class="muted"> · {d.stats.ignored} ignored</span>}
      {d.approximate && <span class="warn-text"> · approximate</span>}
    </span>
  );
}

export function DiffControls({ o, set }: { o: DiffOptions; set: (o: DiffOptions) => void }) {
  return (
    <div class="row fx-diff-controls small">
      <label class="check">
        <input type="checkbox" checked={o.ignoreWhitespace} onChange={(e) => set({ ...o, ignoreWhitespace: e.currentTarget.checked })} aria-label="Ignore whitespace" />
        ignore whitespace
      </label>
      <label class="check">
        <input type="checkbox" checked={o.ignoreComments} onChange={(e) => set({ ...o, ignoreComments: e.currentTarget.checked })} aria-label="Ignore comments" />
        ignore comments
      </label>
      <select class="mini-select" value={o.vendor} disabled={!o.ignoreComments} onChange={(e) => set({ ...o, vendor: e.currentTarget.value })} aria-label="Comment preset">
        {DIFF_VENDORS.map((v) => (
          <option value={v}>{v}</option>
        ))}
      </select>
      <span class="spacer" />
      <div class="seg fx-seg">
        <button type="button" class={!o.unified ? 'on' : ''} onClick={() => set({ ...o, unified: false })}>
          Side by side
        </button>
        <button type="button" class={o.unified ? 'on' : ''} onClick={() => set({ ...o, unified: true })}>
          Unified
        </button>
      </div>
    </div>
  );
}

export interface DiffPanelProps {
  left: DiffSide;
  right: DiffSide;
  options?: DiffOptions;
  /** Hide the option controls (callers that manage options themselves). */
  bare?: boolean;
}

/** Fetches and renders a diff; refetches when the sides or options change. */
export function DiffPanel(p: DiffPanelProps) {
  const [o, setO] = useState<DiffOptions>(p.options ?? defaultDiffOptions());
  const [d, setD] = useState<DiffResponse | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const key = JSON.stringify([p.left, p.right, o]);
  useEffect(() => {
    let dead = false;
    setBusy(true);
    setErr(null);
    filesApi.diff(buildDiffRequest(p.left, p.right, o)).then(
      (r) => !dead && (setD(r), setBusy(false)),
      (e: unknown) => !dead && (setErr(errorText(e)), setD(null), setBusy(false)),
    );
    return () => {
      dead = true;
    };
  }, [key]);
  return (
    <div class="fx-diff-panel">
      {!p.bare && <DiffControls o={o} set={setO} />}
      <div class="row small fx-diff-head">
        <span class="mono fx-label">{d?.left_label ?? p.left.label ?? p.left.path ?? 'left'}</span>
        <span class="muted">→</span>
        <span class="mono fx-label">{d?.right_label ?? p.right.label ?? p.right.path ?? 'right'}</span>
        <span class="spacer" />
        {busy && <span class="muted">diffing…</span>}
        {d && <DiffStatsBar d={d} />}
      </div>
      {err && <div class="callout callout-err">{err}</div>}
      {d && !err && (o.unified ? d.unified ? <UnifiedText text={d.unified} /> : <p class="muted">No differences.</p> : <SideBySide rows={d.rows ?? []} />)}
    </div>
  );
}
