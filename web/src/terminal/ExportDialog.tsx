import { useEffect, useState } from 'preact/hooks';
import type { Bookmark } from '../api/types';
import { formatDateTime } from '../util/format';

export type ExportChoice =
  | { kind: 'buffer'; format: 'text' | 'ansi' }
  | { kind: 'log'; format: 'text' | 'raw' | 'csl'; from?: string; to?: string };

export type RangeKind = 'all' | '15m' | '1h' | '24h' | 'bookmarks' | 'custom';

/** Compute the [from,to] RFC3339 range for a choice (pure). */
export function computeRange(
  kind: RangeKind,
  now: Date,
  opts: { fromBookmark?: Bookmark; toBookmark?: Bookmark; customFrom?: string; customTo?: string } = {},
): { from?: string; to?: string } | null {
  const ago = (ms: number) => new Date(now.getTime() - ms).toISOString();
  switch (kind) {
    case 'all':
      return {};
    case '15m':
      return { from: ago(15 * 60e3) };
    case '1h':
      return { from: ago(3600e3) };
    case '24h':
      return { from: ago(86400e3) };
    case 'bookmarks': {
      const a = opts.fromBookmark?.ts;
      const b = opts.toBookmark?.ts;
      if (!a && !b) return null;
      if (a && b && Date.parse(a) > Date.parse(b)) return { from: b, to: a };
      return { ...(a ? { from: a } : {}), ...(b ? { to: b } : {}) };
    }
    case 'custom': {
      const f = opts.customFrom ? new Date(opts.customFrom) : null;
      const t = opts.customTo ? new Date(opts.customTo) : null;
      if ((f && Number.isNaN(f.getTime())) || (t && Number.isNaN(t.getTime()))) return null;
      if (f && t && f > t) return null;
      return { ...(f ? { from: f.toISOString() } : {}), ...(t ? { to: t.toISOString() } : {}) };
    }
  }
}

export function ExportForm(p: { title: string; loadBookmarks: () => Promise<Bookmark[]>; tz?: string; close: (c: ExportChoice | null) => void; now?: () => Date }) {
  const [what, setWhat] = useState<'buffer' | 'log'>('log');
  const [bufFmt, setBufFmt] = useState<'text' | 'ansi'>('text');
  const [logFmt, setLogFmt] = useState<'text' | 'raw' | 'csl'>('text');
  const [range, setRange] = useState<RangeKind>('all');
  const [bms, setBms] = useState<Bookmark[]>([]);
  const [bFrom, setBFrom] = useState('');
  const [bTo, setBTo] = useState('');
  const [cFrom, setCFrom] = useState('');
  const [cTo, setCTo] = useState('');

  useEffect(() => {
    p.loadBookmarks()
      .then((b) => setBms(b))
      .catch(() => setBms([]));
  }, []);

  const r =
    what === 'log'
      ? computeRange(range, (p.now ?? (() => new Date()))(), {
          fromBookmark: bms.find((b) => b.id === bFrom),
          toBookmark: bms.find((b) => b.id === bTo),
          customFrom: cFrom,
          customTo: cTo,
        })
      : {};
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (what === 'buffer') p.close({ kind: 'buffer', format: bufFmt });
        else if (r) p.close({ kind: 'log', format: logFmt, ...r });
      }}
    >
      <h2 class="dlg-title">{p.title}</h2>
      <div class="seg" role="tablist">
        <button type="button" class={what === 'log' ? 'on' : ''} onClick={() => setWhat('log')}>
          Session log (server)
        </button>
        <button type="button" class={what === 'buffer' ? 'on' : ''} onClick={() => setWhat('buffer')}>
          Terminal buffer (this browser)
        </button>
      </div>
      {what === 'buffer' ? (
        <div class="form-grid">
          <label class="field">
            <span>Format</span>
            <select aria-label="Buffer format" value={bufFmt} onChange={(e) => setBufFmt(e.currentTarget.value as 'text' | 'ansi')}>
              <option value="text">Plain text</option>
              <option value="ansi">With colors (ANSI)</option>
            </select>
          </label>
          <p class="muted small">Exports scrollback currently held by this terminal. The server log keeps full history with timestamps.</p>
        </div>
      ) : (
        <div class="form-grid">
          <label class="field">
            <span>Range</span>
            <select aria-label="Range" value={range} onChange={(e) => setRange(e.currentTarget.value as RangeKind)}>
              <option value="all">Whole session</option>
              <option value="15m">Last 15 minutes</option>
              <option value="1h">Last hour</option>
              <option value="24h">Last 24 hours</option>
              <option value="bookmarks" disabled={bms.length === 0}>
                Between bookmarks{bms.length === 0 ? ' (none)' : ''}
              </option>
              <option value="custom">Custom…</option>
            </select>
          </label>
          <label class="field">
            <span>Format</span>
            <select aria-label="Log format" value={logFmt} onChange={(e) => setLogFmt(e.currentTarget.value as 'text' | 'raw' | 'csl')}>
              <option value="text">Text with timestamps</option>
              <option value="raw">Raw bytes</option>
              <option value="csl">CSL (replayable)</option>
            </select>
          </label>
          {range === 'bookmarks' && (
            <>
              <label class="field">
                <span>From bookmark</span>
                <select aria-label="From bookmark" value={bFrom} onChange={(e) => setBFrom(e.currentTarget.value)}>
                  <option value="">(session start)</option>
                  {bms.map((b) => (
                    <option value={b.id}>
                      {formatDateTime(b.ts, p.tz)} {b.comment}
                    </option>
                  ))}
                </select>
              </label>
              <label class="field">
                <span>To bookmark</span>
                <select aria-label="To bookmark" value={bTo} onChange={(e) => setBTo(e.currentTarget.value)}>
                  <option value="">(now)</option>
                  {bms.map((b) => (
                    <option value={b.id}>
                      {formatDateTime(b.ts, p.tz)} {b.comment}
                    </option>
                  ))}
                </select>
              </label>
            </>
          )}
          {range === 'custom' && (
            <>
              <label class="field">
                <span>From</span>
                <input aria-label="From" type="datetime-local" step="1" value={cFrom} onInput={(e) => setCFrom(e.currentTarget.value)} />
              </label>
              <label class="field">
                <span>To</span>
                <input aria-label="To" type="datetime-local" step="1" value={cTo} onInput={(e) => setCTo(e.currentTarget.value)} />
              </label>
            </>
          )}
          {!r && <div class="field-error">Invalid range</div>}
        </div>
      )}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => p.close(null)}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={what === 'log' && !r}>
          Download
        </button>
      </div>
    </form>
  );
}
