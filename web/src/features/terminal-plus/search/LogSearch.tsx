// Stored-log search (§20): plain/regex, presets (IP, MAC, interface,
// error/crash, serial), time range, session/adapter scoping, results with
// context and "open in replay at this time".

import type { ComponentChildren } from 'preact';
import { useRef, useState } from 'preact/hooks';
import { adapters as adaptersSig, sessions as sessionsSig } from '../../../state/data';
import { effectiveTimeZone } from '../../../state/settings';
import { api as defaultApi } from '../../../state/services';
import { formatDateTime, type TimeZoneSetting } from '../../../util/format';
import { TerminalPlusApi, type LogSearchRequest, type LogSearchResult, type SearchPreset } from '../api';
import { openReplayDialog } from '../replay/ReplayPlayer';

export interface PresetDef {
  id: SearchPreset;
  label: string;
  /** Client-side pattern used to mark matches (the server applies its own). */
  pattern: string;
  flags: string;
}

export const PRESETS: PresetDef[] = [
  { id: 'ip', label: 'IP address', pattern: '\\b(?:\\d{1,3}\\.){3}\\d{1,3}(?:/\\d{1,2})?\\b|\\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\\b', flags: 'gi' },
  { id: 'mac', label: 'MAC address', pattern: '\\b(?:[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}|[0-9a-f]{4}\\.[0-9a-f]{4}\\.[0-9a-f]{4})\\b', flags: 'gi' },
  { id: 'interface', label: 'Interface', pattern: '\\b(?:GigabitEthernet|TenGigabitEthernet|Ethernet|Gi|Te|Fa|Eth|Po|port|ge-|xe-|et-)\\d+(?:[/.:]\\d+)*\\b', flags: 'gi' },
  { id: 'error', label: 'Error / crash', pattern: '\\b(?:error|fail(?:ed|ure)?|fatal|panic|crash(?:ed)?|exception|traceback|core dump(?:ed)?|watchdog|kernel bug)\\b', flags: 'gi' },
  { id: 'serial', label: 'Serial number', pattern: '\\b(?:S/?N|Serial(?:[- ]?(?:Number|No\\.?))?)\\s*[:=]?\\s*[A-Z0-9-]{6,}\\b', flags: 'gi' },
];

export type RangeChoice = 'all' | '15m' | '1h' | '24h' | '7d' | 'custom';

export interface SearchForm {
  query: string;
  regex: boolean;
  caseInsensitive: boolean;
  preset: SearchPreset | '';
  range: RangeChoice;
  customFrom?: string;
  customTo?: string;
  sessionIds: string[];
  adapterIds: string[];
}

export const EMPTY_FORM: SearchForm = { query: '', regex: false, caseInsensitive: true, preset: '', range: '24h', sessionIds: [], adapterIds: [] };

const RANGE_MS: Record<Exclude<RangeChoice, 'all' | 'custom'>, number> = { '15m': 15 * 60e3, '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3 };

/** Map the form to the POST /logs/search body (pure). */
export function buildSearchRequest(f: SearchForm, now: Date): { req: LogSearchRequest } | { error: string } {
  const query = f.query.trim();
  if (!query && !f.preset) return { error: 'Enter a search term or choose a preset' };
  if (f.regex && query) {
    try {
      new RegExp(query, f.caseInsensitive ? 'i' : '');
    } catch (e) {
      return { error: `Invalid regular expression: ${(e as Error).message}` };
    }
  }
  const req: LogSearchRequest = { query, regex: f.regex, case_insensitive: f.caseInsensitive };
  if (f.preset) req.preset = f.preset;
  if (f.range === 'custom') {
    const from = f.customFrom ? new Date(f.customFrom) : null;
    const to = f.customTo ? new Date(f.customTo) : null;
    if ((from && Number.isNaN(from.getTime())) || (to && Number.isNaN(to.getTime()))) return { error: 'Invalid time range' };
    if (from && to && from > to) return { error: '"From" is after "To"' };
    if (from) req.from = from.toISOString();
    if (to) req.to = to.toISOString();
  } else if (f.range !== 'all') {
    req.from = new Date(now.getTime() - RANGE_MS[f.range]).toISOString();
    req.to = now.toISOString();
  }
  if (f.sessionIds.length) req.session_ids = [...f.sessionIds];
  if (f.adapterIds.length) req.adapter_ids = [...f.adapterIds];
  return { req };
}

/** Regex used to mark matches in a result line, or null. */
export function markRegex(f: Pick<SearchForm, 'query' | 'regex' | 'caseInsensitive' | 'preset'>): RegExp | null {
  const q = f.query.trim();
  try {
    if (q) return new RegExp(f.regex ? q : q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), f.caseInsensitive ? 'gi' : 'g');
    const p = PRESETS.find((x) => x.id === f.preset);
    return p ? new RegExp(p.pattern, p.flags) : null;
  } catch {
    return null;
  }
}

/** Split `line` into text and <mark> pieces. */
export function markLine(line: string, re: RegExp | null): ComponentChildren[] {
  if (!re) return [line];
  const out: ComponentChildren[] = [];
  let last = 0;
  re.lastIndex = 0;
  let m: RegExpExecArray | null;
  let n = 0;
  while ((m = re.exec(line)) !== null && n++ < 200) {
    if (m[0].length === 0) {
      re.lastIndex++;
      continue;
    }
    if (m.index > last) out.push(line.slice(last, m.index));
    out.push(<mark>{m[0]}</mark>);
    last = m.index + m[0].length;
  }
  if (last < line.length) out.push(line.slice(last));
  return out;
}

export interface ScopeOption {
  id: string;
  label: string;
}

export interface LogSearchProps {
  api?: TerminalPlusApi;
  tz?: TimeZoneSetting;
  sessions?: ScopeOption[];
  adapters?: ScopeOption[];
  initial?: Partial<SearchForm>;
  /** Default: open the replay modal at the hit's timestamp. */
  onOpenReplay?: (sessionId: string, ts: string) => void;
  now?: () => Date;
  limit?: number;
}

export function LogSearch(p: LogSearchProps) {
  const [f, setF] = useState<SearchForm>({ ...EMPTY_FORM, ...p.initial });
  const [results, setResults] = useState<LogSearchResult[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [searched, setSearched] = useState<SearchForm | null>(null);
  const lastReq = useRef<LogSearchRequest | null>(null);
  const tpApi = p.api ?? new TerminalPlusApi(defaultApi());
  const tz = p.tz ?? effectiveTimeZone();
  const sessionOpts = p.sessions ?? sessionsSig.value.map((s) => ({ id: s.id, label: s.title || s.id }));
  const adapterOpts = p.adapters ?? adaptersSig.value.map((a) => ({ id: a.id, label: a.name || a.id }));
  const labelOf = (opts: ScopeOption[], id?: string) => (id ? (opts.find((o) => o.id === id)?.label ?? id) : '');
  const set = <K extends keyof SearchForm>(k: K, v: SearchForm[K]) => setF((o) => ({ ...o, [k]: v }));
  const built = buildSearchRequest(f, (p.now ?? (() => new Date()))());
  const formErr = 'error' in built && (f.query.trim() || f.preset) ? built.error : null;

  const run = async (more: boolean) => {
    let req: LogSearchRequest;
    if (more) {
      if (!lastReq.current || !cursor) return;
      req = { ...lastReq.current, cursor };
    } else {
      if ('error' in built) {
        setErr(built.error);
        return;
      }
      req = { ...built.req, ...(p.limit ? { limit: p.limit } : {}) };
      lastReq.current = req;
    }
    setBusy(true);
    setErr(null);
    try {
      const r = await tpApi.searchLogs(req);
      setResults((old) => (more ? [...old, ...r.results] : r.results));
      setCursor(r.cursor ?? null);
      if (!more) setSearched(f);
    } catch (e) {
      setErr((e as Error)?.message ?? String(e));
    } finally {
      setBusy(false);
    }
  };

  const re = searched ? markRegex(searched) : null;
  const openReplay = p.onOpenReplay ?? ((sessionId: string, ts: string) => void openReplayDialog({ sessionId, at: ts }));
  const multi = (e: Event) => [...(e.currentTarget as HTMLSelectElement).selectedOptions].map((o) => o.value);

  return (
    <section class="tp-search" aria-label="Log search">
      <form
        class="tp-search-form"
        onSubmit={(e) => {
          e.preventDefault();
          void run(false);
        }}
      >
        <div class="tp-search-row">
          <input
            type="search"
            aria-label="Search query"
            placeholder={f.regex ? 'Regular expression' : 'Text to find'}
            value={f.query}
            onInput={(e) => set('query', e.currentTarget.value)}
          />
          <label class="field inline small">
            <input type="checkbox" aria-label="Regex" checked={f.regex} onChange={(e) => set('regex', e.currentTarget.checked)} />
            <span>Regex</span>
          </label>
          <label class="field inline small">
            <input type="checkbox" aria-label="Ignore case" checked={f.caseInsensitive} onChange={(e) => set('caseInsensitive', e.currentTarget.checked)} />
            <span>Ignore case</span>
          </label>
          <button type="submit" class="btn btn-primary btn-sm" disabled={busy || 'error' in built}>
            Search
          </button>
        </div>
        <div class="tp-search-row">
          <div class="seg small" role="group" aria-label="Preset">
            {PRESETS.map((x) => (
              <button type="button" key={x.id} class={f.preset === x.id ? 'on' : ''} aria-pressed={f.preset === x.id} onClick={() => set('preset', f.preset === x.id ? '' : x.id)}>
                {x.label}
              </button>
            ))}
          </div>
          <select aria-label="Time range" value={f.range} onChange={(e) => set('range', e.currentTarget.value as RangeChoice)}>
            <option value="15m">Last 15 minutes</option>
            <option value="1h">Last hour</option>
            <option value="24h">Last 24 hours</option>
            <option value="7d">Last 7 days</option>
            <option value="all">All time</option>
            <option value="custom">Custom…</option>
          </select>
          {f.range === 'custom' && (
            <>
              <input aria-label="From" type="datetime-local" step="1" value={f.customFrom ?? ''} onInput={(e) => set('customFrom', e.currentTarget.value)} />
              <input aria-label="To" type="datetime-local" step="1" value={f.customTo ?? ''} onInput={(e) => set('customTo', e.currentTarget.value)} />
            </>
          )}
        </div>
        {(sessionOpts.length > 0 || adapterOpts.length > 0) && (
          <div class="tp-search-row">
            {sessionOpts.length > 0 && (
              <label class="field">
                <span>Sessions (none = all)</span>
                <select multiple aria-label="Sessions" size={Math.min(4, sessionOpts.length)} onChange={(e) => set('sessionIds', multi(e))}>
                  {sessionOpts.map((o) => (
                    <option key={o.id} value={o.id} selected={f.sessionIds.includes(o.id)}>
                      {o.label}
                    </option>
                  ))}
                </select>
              </label>
            )}
            {adapterOpts.length > 0 && (
              <label class="field">
                <span>Adapters (none = all)</span>
                <select multiple aria-label="Adapters" size={Math.min(4, adapterOpts.length)} onChange={(e) => set('adapterIds', multi(e))}>
                  {adapterOpts.map((o) => (
                    <option key={o.id} value={o.id} selected={f.adapterIds.includes(o.id)}>
                      {o.label}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>
        )}
        {(formErr || err) && <div class="field-error">{err ?? formErr}</div>}
      </form>
      {searched && !busy && results.length === 0 && !err && <div class="muted small">No matches.</div>}
      <ol class="tp-search-results">
        {results.map((r, i) => (
          <li key={`${r.session_id}:${r.ts}:${i}`} class="tp-hit">
            <div class="tp-hit-head">
              <span class="tp-hit-ts">{formatDateTime(r.ts, tz, true)}</span>
              <span class="badge">{labelOf(sessionOpts, r.session_id)}</span>
              {r.adapter_id && <span class="badge badge-adapter">{labelOf(adapterOpts, r.adapter_id)}</span>}
              <button type="button" class="btn btn-xs" onClick={() => openReplay(r.session_id, r.ts)}>
                Open in replay
              </button>
            </div>
            <pre class="tp-hit-ctx">
              {(r.before ?? []).map((l) => (
                <div class="ctx">{l}</div>
              ))}
              <div class="hit">{markLine(r.line, re)}</div>
              {(r.after ?? []).map((l) => (
                <div class="ctx">{l}</div>
              ))}
            </pre>
          </li>
        ))}
      </ol>
      {cursor && (
        <button type="button" class="btn btn-sm" disabled={busy} onClick={() => void run(true)}>
          Load more
        </button>
      )}
      {busy && <div class="muted small">Searching…</div>}
    </section>
  );
}
