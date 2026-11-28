import { useEffect, useState } from 'preact/hooks';
import { errorText } from '../../api/client';
import { adaptersById, devices, devicesById } from '../../state/data';
import { effectiveTimeZone } from '../../state/settings';
import { Icon } from '../../ui/Icon';
import { formatDateTime } from '../../util/format';
import { DEFAULT_TIMELINE_KINDS, TIMELINE_KINDS, timeline, type TimelineItem, type TimelineKind, type TimelineQuery } from './api';
import { ChipSelect, ErrorCallout, SectionHead } from './lib/ui';

export const RANGES: { id: string; label: string; ms: number }[] = [
  { id: '15m', label: 'Last 15 min', ms: 15 * 60e3 },
  { id: '1h', label: 'Last hour', ms: 3600e3 },
  { id: '6h', label: 'Last 6 h', ms: 6 * 3600e3 },
  { id: '24h', label: 'Last 24 h', ms: 24 * 3600e3 },
  { id: '7d', label: 'Last 7 days', ms: 7 * 24 * 3600e3 },
];

export interface TimelineFilters {
  range: string;
  kinds: TimelineKind[];
  device_id: string;
  host: string;
  q: string;
  order: 'asc' | 'desc';
}

export const DEFAULT_FILTERS: TimelineFilters = { range: '1h', kinds: DEFAULT_TIMELINE_KINDS, device_id: '', host: '', q: '', order: 'desc' };

export function buildTimelineQuery(f: TimelineFilters, now = Date.now(), cursor?: string): TimelineQuery {
  const r = RANGES.find((x) => x.id === f.range) ?? RANGES[1]!;
  return {
    from: new Date(now - r.ms).toISOString(),
    to: new Date(now).toISOString(),
    kinds: f.kinds.length ? f.kinds : DEFAULT_TIMELINE_KINDS,
    device_id: f.device_id || undefined,
    host: f.host.trim() || undefined,
    q: f.q.trim() || undefined,
    order: f.order,
    limit: 200,
    cursor,
  };
}

export function itemContext(it: TimelineItem): string {
  const parts: string[] = [];
  if (it.device_id) parts.push(devicesById.value.get(it.device_id)?.name ?? it.device_id);
  if (it.adapter_id) parts.push(adaptersById.value.get(it.adapter_id)?.name ?? it.adapter_id);
  if (it.host) parts.push(it.host);
  if (it.session_id) parts.push(`session ${it.session_id}`);
  return parts.join(' · ');
}

export function TimelineTab() {
  const [f, setF] = useState<TimelineFilters>(DEFAULT_FILTERS);
  const [items, setItems] = useState<TimelineItem[]>([]);
  const [cursor, setCursor] = useState<string | undefined>();
  const [anchor, setAnchor] = useState(Date.now());
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const tz = effectiveTimeZone();
  const up = (p: Partial<TimelineFilters>) => setF((c) => ({ ...c, ...p }));

  const load = async (more: boolean) => {
    setLoading(true);
    const now = more ? anchor : Date.now();
    if (!more) setAnchor(now);
    try {
      const page = await timeline(buildTimelineQuery(f, now, more ? cursor : undefined));
      setItems((cur) => (more ? [...cur, ...(page?.items ?? [])] : (page?.items ?? [])));
      setCursor(page?.next_cursor);
      setErr(null);
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setLoading(false);
    }
  };
  useEffect(() => {
    void load(false);
  }, [f.range, f.kinds.join(','), f.device_id, f.order]);

  return (
    <div>
      <SectionHead title="Timeline" sub="Events, bookmarks and syslog in one chronological view. Separate from the terminal — never merged into console output.">
        <button class="btn btn-sm" onClick={() => load(false)}>
          <Icon name="refresh" /> Refresh
        </button>
      </SectionHead>
      <div class="filters">
        <select value={f.range} aria-label="Time range" onChange={(e) => up({ range: e.currentTarget.value })}>
          {RANGES.map((r) => (
            <option value={r.id}>{r.label}</option>
          ))}
        </select>
        <ChipSelect<TimelineKind> label="Timeline kinds" options={TIMELINE_KINDS} values={f.kinds} onChange={(kinds) => up({ kinds })} />
        <select value={f.device_id} aria-label="Timeline device" onChange={(e) => up({ device_id: e.currentTarget.value })}>
          <option value="">all devices</option>
          {devices.value.map((d) => (
            <option value={d.id}>{d.name}</option>
          ))}
        </select>
        <input class="search" placeholder="Syslog host…" value={f.host} aria-label="Syslog host" onInput={(e) => up({ host: e.currentTarget.value })} onKeyDown={(e) => e.key === 'Enter' && load(false)} />
        <input class="search" placeholder="Search text…" value={f.q} aria-label="Timeline search" onInput={(e) => up({ q: e.currentTarget.value })} onKeyDown={(e) => e.key === 'Enter' && load(false)} />
        <select value={f.order} aria-label="Order" onChange={(e) => up({ order: e.currentTarget.value as 'asc' | 'desc' })}>
          <option value="desc">newest first</option>
          <option value="asc">oldest first</option>
        </select>
      </div>
      {f.kinds.includes('console') && <p class="pa-help">Console summaries are on: ANSI-stripped lines from session logs (truncated to 512 B). This can be busy.</p>}
      <ErrorCallout error={err} what="timeline" />
      <section class="card flush">
        <table class="table events" aria-label="Timeline">
          <thead>
            <tr>
              <th>Time ({tz === 'browser' ? 'local' : tz})</th>
              <th>Kind</th>
              <th>Severity</th>
              <th>What</th>
              <th>Context</th>
            </tr>
          </thead>
          <tbody>
            {items.map((it) => (
              <tr key={`${it.kind}:${it.id}`} class={it.severity ? `sev-${it.severity}` : ''}>
                <td class="mono small nowrap">{formatDateTime(it.ts, tz, true)}</td>
                <td>
                  <span class={`pa-tl-kind k-${it.kind}`}>{it.kind}</span>
                </td>
                <td>{it.severity && <span class={`sev sev-${it.severity}`}>{it.severity}</span>}</td>
                <td>
                  {it.title && <b>{it.title} </b>}
                  <span class={it.kind === 'console' || it.kind === 'syslog' ? 'mono small' : ''}>{it.text}</span>
                </td>
                <td class="small muted">{itemContext(it)}</td>
              </tr>
            ))}
            {items.length === 0 && (
              <tr>
                <td colSpan={5} class="muted">
                  {loading ? 'Loading…' : 'Nothing in this range.'}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </section>
      {cursor && (
        <button class="btn btn-sm" disabled={loading} onClick={() => load(true)}>
          Load more
        </button>
      )}
    </div>
  );
}
