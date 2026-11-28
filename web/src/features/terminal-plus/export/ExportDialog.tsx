// Session log export (§17, §18): whole session, a time range, or the section
// between two bookmarks; text / raw / CSL / asciicast.

import { useEffect, useState } from 'preact/hooks';
import type { Bookmark } from '../../../api/types';
import { effectiveTimeZone } from '../../../state/settings';
import { api as defaultApi } from '../../../state/services';
import { openDialog } from '../../../ui/dialogs';
import { formatDateTime, type TimeZoneSetting } from '../../../util/format';
import { TerminalPlusApi, type ExportFormat, type ExportQuery } from '../api';

export type ExportScope = 'all' | 'range' | 'bookmarks';

export interface ExportChoice {
  scope: ExportScope;
  format: ExportFormat;
  /** datetime-local or RFC3339 strings (scope=range). */
  from?: string;
  to?: string;
  /** Bookmark ids (scope=bookmarks); empty = session start / end. */
  bookmarkFrom?: string;
  bookmarkTo?: string;
}

export const EXPORT_FORMATS: { id: ExportFormat; label: string; ext: string }[] = [
  { id: 'text', label: 'Text with timestamps', ext: 'log' },
  { id: 'raw', label: 'Raw bytes', ext: 'bin' },
  { id: 'csl', label: 'CSL (replayable)', ext: 'csl' },
  { id: 'asciicast', label: 'asciicast v2 (asciinema)', ext: 'cast' },
];

/** Map the dialog state to the /log query (pure). */
export function buildExportQuery(c: ExportChoice, bookmarks: Pick<Bookmark, 'id' | 'ts'>[] = []): { query: ExportQuery } | { error: string } {
  const q: ExportQuery = { format: c.format };
  if (c.scope === 'range') {
    const f = c.from ? new Date(c.from) : null;
    const t = c.to ? new Date(c.to) : null;
    if (!f && !t) return { error: 'Choose a start and/or end time' };
    if ((f && Number.isNaN(f.getTime())) || (t && Number.isNaN(t.getTime()))) return { error: 'Invalid time' };
    if (f && t && f > t) return { error: '"From" is after "To"' };
    if (f) q.from = f.toISOString();
    if (t) q.to = t.toISOString();
  } else if (c.scope === 'bookmarks') {
    if (!c.bookmarkFrom && !c.bookmarkTo) return { error: 'Choose at least one bookmark' };
    let a = c.bookmarkFrom ? bookmarks.find((b) => b.id === c.bookmarkFrom) : undefined;
    let b = c.bookmarkTo ? bookmarks.find((x) => x.id === c.bookmarkTo) : undefined;
    if ((c.bookmarkFrom && !a) || (c.bookmarkTo && !b)) return { error: 'Unknown bookmark' };
    if (c.bookmarkFrom && c.bookmarkFrom === c.bookmarkTo) return { error: 'Choose two different bookmarks' };
    if (a && b && Date.parse(a.ts) > Date.parse(b.ts)) [a, b] = [b, a];
    if (a) q.bookmark_from = a.id;
    if (b) q.bookmark_to = b.id;
  }
  return { query: q };
}

export interface ExportDialogProps {
  sessionId: string;
  title?: string;
  api?: TerminalPlusApi;
  tz?: TimeZoneSetting;
  loadBookmarks?: () => Promise<Bookmark[]>;
  initial?: Partial<ExportChoice>;
  /** Resolves with the download URL, or null when cancelled. */
  close: (url: string | null) => void;
}

export function ExportDialog(p: ExportDialogProps) {
  const tpApi = p.api ?? new TerminalPlusApi(defaultApi());
  const tz = p.tz ?? effectiveTimeZone();
  const [c, setC] = useState<ExportChoice>({ scope: 'all', format: 'text', ...p.initial });
  const [bms, setBms] = useState<Bookmark[]>([]);
  useEffect(() => {
    (p.loadBookmarks ?? (() => tpApi.listBookmarks(p.sessionId)))()
      .then((b) => setBms([...b].sort((x, y) => Date.parse(x.ts) - Date.parse(y.ts))))
      .catch(() => setBms([]));
  }, [p.sessionId]);
  const set = <K extends keyof ExportChoice>(k: K, v: ExportChoice[K]) => setC((o) => ({ ...o, [k]: v }));
  const r = buildExportQuery(c, bms);
  const bmOpt = (b: Bookmark) => (
    <option key={b.id} value={b.id}>
      {formatDateTime(b.ts, tz)} {b.comment ?? ''}
    </option>
  );

  return (
    <form
      class="tp-export"
      onSubmit={(e) => {
        e.preventDefault();
        if ('query' in r) p.close(tpApi.exportUrl(p.sessionId, r.query));
      }}
    >
      <h2 class="dlg-title">{p.title ?? 'Export session log'}</h2>
      <div class="seg" role="group" aria-label="Scope">
        {(
          [
            ['all', 'Whole session'],
            ['range', 'Time range'],
            ['bookmarks', 'Between bookmarks'],
          ] as const
        ).map(([id, label]) => (
          <button type="button" key={id} class={c.scope === id ? 'on' : ''} aria-pressed={c.scope === id} disabled={id === 'bookmarks' && bms.length === 0} onClick={() => set('scope', id)}>
            {label}
            {id === 'bookmarks' && bms.length === 0 ? ' (none)' : ''}
          </button>
        ))}
      </div>
      <div class="form-grid">
        {c.scope === 'range' && (
          <>
            <label class="field">
              <span>From</span>
              <input aria-label="From" type="datetime-local" step="1" value={c.from ?? ''} onInput={(e) => set('from', e.currentTarget.value)} />
            </label>
            <label class="field">
              <span>To</span>
              <input aria-label="To" type="datetime-local" step="1" value={c.to ?? ''} onInput={(e) => set('to', e.currentTarget.value)} />
            </label>
          </>
        )}
        {c.scope === 'bookmarks' && (
          <>
            <label class="field">
              <span>From bookmark</span>
              <select aria-label="From bookmark" value={c.bookmarkFrom ?? ''} onChange={(e) => set('bookmarkFrom', e.currentTarget.value)}>
                <option value="">(session start)</option>
                {bms.map(bmOpt)}
              </select>
            </label>
            <label class="field">
              <span>To bookmark</span>
              <select aria-label="To bookmark" value={c.bookmarkTo ?? ''} onChange={(e) => set('bookmarkTo', e.currentTarget.value)}>
                <option value="">(session end)</option>
                {bms.map(bmOpt)}
              </select>
            </label>
          </>
        )}
        <label class="field">
          <span>Format</span>
          <select aria-label="Format" value={c.format} onChange={(e) => set('format', e.currentTarget.value as ExportFormat)}>
            {EXPORT_FORMATS.map((f) => (
              <option key={f.id} value={f.id}>
                {f.label}
              </option>
            ))}
          </select>
        </label>
        {c.format === 'asciicast' && <p class="muted small">Plays back in asciinema with original timing (RX only).</p>}
        {'error' in r && c.scope !== 'all' && <div class="field-error">{r.error}</div>}
      </div>
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => p.close(null)}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={'error' in r}>
          Download
        </button>
      </div>
    </form>
  );
}

/** Start a browser download for `url` (same-origin; cookies/headers as for <a>). */
export function triggerDownload(url: string, doc: Document = document): void {
  const a = doc.createElement('a');
  a.href = url;
  a.download = '';
  a.rel = 'noopener';
  doc.body.appendChild(a);
  a.click();
  a.remove();
}

/** Show the dialog and download the chosen export. Resolves to the URL or null. */
export async function openExportDialog(props: Omit<ExportDialogProps, 'close'>, download: (url: string) => void = triggerDownload): Promise<string | null> {
  const url = await openDialog<string | null>((close) => <ExportDialog {...props} close={close} />, null);
  if (url) download(url);
  return url;
}
