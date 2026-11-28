import { useEffect, useRef, useState } from 'preact/hooks';
import { EVENT_CATEGORIES, type CsdEvent } from '../api/types';
import { adaptersById } from '../state/data';
import { api } from '../state/services';
import { effectiveTimeZone } from '../state/settings';
import { Icon } from '../ui/Icon';
import { formatDateTime } from '../util/format';

export const MAX_EVENTS = 1000;
export const POLL_MS = 3000;
const SEV_ORDER = ['debug', 'info', 'notice', 'warning', 'error', 'critical'];

export function sevRank(s: string): number {
  const i = SEV_ORDER.indexOf(s);
  return i < 0 ? 1 : i;
}

/** Merge new events into a newest-first list, dedupe by id, bounded. */
export function mergeEvents(cur: CsdEvent[], incoming: CsdEvent[], max = MAX_EVENTS): CsdEvent[] {
  if (incoming.length === 0) return cur;
  const seen = new Set(cur.map((e) => e.id));
  const fresh = incoming.filter((e) => !seen.has(e.id));
  const all = [...fresh, ...cur].sort((a, b) => (a.ts < b.ts ? 1 : a.ts > b.ts ? -1 : a.id < b.id ? 1 : -1));
  return all.slice(0, max);
}

export function filterEvents(list: CsdEvent[], cats: Set<string>, minSev: string, text: string): CsdEvent[] {
  const t = text.trim().toLowerCase();
  const r = sevRank(minSev);
  return list.filter(
    (e) =>
      (cats.size === 0 || cats.has(e.category)) &&
      sevRank(e.severity) >= r &&
      (!t || e.message.toLowerCase().includes(t) || e.type.toLowerCase().includes(t)),
  );
}

export function newestId(list: CsdEvent[]): string | undefined {
  let best: CsdEvent | undefined;
  for (const e of list) if (!best || e.id > best.id) best = e;
  return best?.id;
}

export function EventsView() {
  const [events, setEvents] = useState<CsdEvent[]>([]);
  const [cats, setCats] = useState<Set<string>>(new Set());
  const [minSev, setMinSev] = useState('debug');
  const [text, setText] = useState('');
  const [live, setLive] = useState(true);
  const [err, setErr] = useState<string | null>(null);
  const latest = useRef<string | undefined>(undefined);

  const poll = async (initial = false) => {
    try {
      const page = await api().listEvents({ since: initial ? undefined : latest.current, limit: initial ? 500 : 200 });
      const items = page?.items ?? [];
      setEvents((cur) => {
        const next = mergeEvents(cur, items);
        latest.current = newestId(next) ?? latest.current;
        return next;
      });
      setErr(null);
    } catch (e) {
      setErr(String((e as Error).message ?? e));
    }
  };

  useEffect(() => {
    void poll(true);
  }, []);
  useEffect(() => {
    if (!live) return;
    const t = setInterval(() => void poll(), POLL_MS);
    return () => clearInterval(t);
  }, [live]);

  const shown = filterEvents(events, cats, minSev, text);
  const tz = effectiveTimeZone();
  const toggleCat = (c: string) => {
    const n = new Set(cats);
    if (n.has(c)) n.delete(c);
    else n.add(c);
    setCats(n);
  };
  return (
    <div class="view">
      <header class="view-head">
        <h1>Events</h1>
        <span class="muted small">
          {shown.length} of {events.length}
        </span>
        <span class="spacer" />
        <label class="check small">
          <input type="checkbox" checked={live} onChange={(e) => setLive(e.currentTarget.checked)} aria-label="Live refresh" />
          Live
          {live && <span class="dot st-ok pulse" />}
        </label>
        <button class="btn btn-sm" onClick={() => poll()}>
          <Icon name="refresh" /> Refresh
        </button>
      </header>
      <div class="filters">
        <div class="chips">
          {EVENT_CATEGORIES.map((c) => (
            <button class={`chip ${cats.has(c) ? 'on' : ''}`} onClick={() => toggleCat(c)}>
              {c}
            </button>
          ))}
          {cats.size > 0 && (
            <button class="chip clear" onClick={() => setCats(new Set())}>
              clear
            </button>
          )}
        </div>
        <label class="field inline">
          <span>Min severity</span>
          <select value={minSev} aria-label="Minimum severity" onChange={(e) => setMinSev(e.currentTarget.value)}>
            {SEV_ORDER.map((s) => (
              <option value={s}>{s}</option>
            ))}
          </select>
        </label>
        <input class="search" placeholder="Filter text…" value={text} onInput={(e) => setText(e.currentTarget.value)} aria-label="Filter events" />
      </div>
      {err && <div class="callout callout-err">Could not load events: {err}</div>}
      <section class="card flush">
        <table class="table events">
          <thead>
            <tr>
              <th>Time ({tz === 'browser' ? 'local' : tz})</th>
              <th>Severity</th>
              <th>Category</th>
              <th>Type</th>
              <th>Message</th>
              <th>Context</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((e) => (
              <tr key={e.id} class={`sev-${e.severity}`}>
                <td class="mono small nowrap">{formatDateTime(e.ts, tz, true)}</td>
                <td>
                  <span class={`sev sev-${e.severity}`}>{e.severity}</span>
                </td>
                <td class="small">{e.category}</td>
                <td class="mono small">{e.type}</td>
                <td>{e.message}</td>
                <td class="small muted">
                  {e.adapter_id && <span class="mono">{adaptersById.value.get(e.adapter_id)?.name ?? e.adapter_id} </span>}
                  {e.source && <span class="badge">{e.source}</span>}
                </td>
              </tr>
            ))}
            {shown.length === 0 && (
              <tr>
                <td colSpan={6} class="muted">
                  No events.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </section>
    </div>
  );
}
