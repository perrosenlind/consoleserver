// Diagnostics bundle (§72): user-selected time range and content only,
// redacted before export, bounded size. No broad automatic system dump.

import { useState } from 'preact/hooks';
import { adapters, sessions } from '../../state/data';
import { attempt, toast } from '../../state/toasts';
import { Icon } from '../../ui/Icon';
import { formatBytes } from '../../util/format';
import { ops, type DiagBundle, type DiagRequest } from './api';
import { Empty, Status, When, useLoad } from './ui';

export const DEFAULT_UNITS = ['csd-agent', 'csd-broker', 'csd-app'];
export const DEFAULT_MAX_MIB = 512;

/** Date → value for <input type="datetime-local"> in the viewer's zone. */
export function toLocalInput(d: Date): string {
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

export interface DiagForm {
  from: string;
  to: string;
  sessions: string[];
  adapters: string[];
  events: boolean;
  eventCategories: string;
  bookmarks: boolean;
  pcaps: string[];
  pcapAck: boolean;
  logs: string[];
  maxMiB: number;
}

export function validateDiag(f: DiagForm): string | null {
  const a = Date.parse(f.from);
  const b = Date.parse(f.to);
  if (!Number.isFinite(a) || !Number.isFinite(b)) return 'Choose a valid time range';
  if (a >= b) return '"From" must be before "to"';
  if (!f.sessions.length && !f.adapters.length && !f.events && !f.bookmarks && !f.pcaps.length && !f.logs.length) return 'Select at least one kind of content';
  if (f.pcaps.length && !f.pcapAck) return 'Confirm that the selected PCAP files are included unredacted';
  if (!(f.maxMiB >= 1 && f.maxMiB <= 4096)) return 'Size limit must be 1–4096 MiB';
  return null;
}

export function toRequest(f: DiagForm): DiagRequest {
  const cats = f.eventCategories
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return {
    from: new Date(f.from).toISOString(),
    to: new Date(f.to).toISOString(),
    console_logs: [...f.sessions.map((session_id) => ({ session_id })), ...f.adapters.map((adapter_id) => ({ adapter_id }))],
    events: f.events || undefined,
    event_categories: f.events && cats.length ? cats : undefined,
    bookmarks: f.bookmarks || undefined,
    pcaps: f.pcaps.length ? f.pcaps : undefined,
    logs: f.logs.length ? f.logs : undefined,
    max_bytes: Math.round(f.maxMiB * 1024 * 1024),
  };
}

function toggle(list: string[], v: string): string[] {
  return list.includes(v) ? list.filter((x) => x !== v) : [...list, v];
}

export function DiagnosticsTab() {
  const src = useLoad(() => ops.diagSources());
  const now = new Date();
  const [f, setF] = useState<DiagForm>({
    from: toLocalInput(new Date(now.getTime() - 3600_000)),
    to: toLocalInput(now),
    sessions: [],
    adapters: [],
    events: true,
    eventCategories: '',
    bookmarks: true,
    pcaps: [],
    pcapAck: false,
    logs: [],
    maxMiB: DEFAULT_MAX_MIB,
  });
  const [bundle, setBundle] = useState<DiagBundle | null>(null);
  const [busy, setBusy] = useState(false);
  const set = (p: Partial<DiagForm>) => setF({ ...f, ...p });
  const preset = (hours: number) => {
    const n = new Date();
    set({ from: toLocalInput(new Date(n.getTime() - hours * 3600_000)), to: toLocalInput(n) });
  };
  const err = validateDiag(f);
  const units = src.data?.logs?.length ? src.data.logs : DEFAULT_UNITS;
  const pcaps = src.data?.pcaps ?? [];
  const build = async () => {
    if (err) return;
    setBusy(true);
    setBundle(null);
    const b = await attempt(() => ops.buildDiag(toRequest(f)), 'Build bundle');
    setBusy(false);
    if (b) {
      setBundle(b);
      toast('Diagnostics bundle ready', 'success');
    }
  };
  return (
    <div>
      <section class="card" aria-labelledby="ops-dg-h">
        <h2 id="ops-dg-h">Diagnostics bundle</h2>
        <p class="muted small">Only the content you select is included. All text is redacted with the global and vendor rules before it is written; nothing else about the system is collected.</p>
        <div class="ops-row">
          <label class="field">
            <span>From</span>
            <input type="datetime-local" aria-label="From" value={f.from} onInput={(e) => set({ from: (e.currentTarget as HTMLInputElement).value })} />
          </label>
          <label class="field">
            <span>To</span>
            <input type="datetime-local" aria-label="To" value={f.to} onInput={(e) => set({ to: (e.currentTarget as HTMLInputElement).value })} />
          </label>
          <div class="seg small" role="group" aria-label="Range presets">
            {[1, 6, 24, 168].map((h) => (
              <button type="button" key={h} onClick={() => preset(h)}>
                {h < 24 ? `${h}h` : `${h / 24}d`}
              </button>
            ))}
          </div>
          <label class="field">
            <span>Size limit (MiB)</span>
            <input type="number" min={1} max={4096} aria-label="Size limit MiB" value={f.maxMiB} onInput={(e) => set({ maxMiB: Number((e.currentTarget as HTMLInputElement).value) })} />
          </label>
        </div>

        <div class="ops-grid2">
          <fieldset class="ops-fieldset">
            <legend>Console logs</legend>
            {sessions.value.length === 0 && adapters.value.length === 0 && <Empty>No sessions or adapters.</Empty>}
            {sessions.value.map((s) => (
              <label class="check" key={s.id}>
                <input type="checkbox" checked={f.sessions.includes(s.id)} onChange={() => set({ sessions: toggle(f.sessions, s.id) })} /> Session {s.title || s.id} <span class="muted small mono">{s.kind}</span>
              </label>
            ))}
            {adapters.value
              .filter((a) => a.configured)
              .map((a) => (
                <label class="check" key={a.id}>
                  <input type="checkbox" checked={f.adapters.includes(a.id)} onChange={() => set({ adapters: toggle(f.adapters, a.id) })} /> Adapter {a.name}
                </label>
              ))}
          </fieldset>
          <fieldset class="ops-fieldset">
            <legend>Events, bookmarks and csd logs</legend>
            <label class="check">
              <input type="checkbox" checked={f.events} onChange={(e) => set({ events: (e.currentTarget as HTMLInputElement).checked })} /> Events
            </label>
            {f.events && (
              <label class="field">
                <span class="small muted">Event categories (comma separated, empty = all{src.data?.event_categories?.length ? `; e.g. ${src.data.event_categories.slice(0, 4).join(', ')}` : ''})</span>
                <input aria-label="Event categories" value={f.eventCategories} onInput={(e) => set({ eventCategories: (e.currentTarget as HTMLInputElement).value })} />
              </label>
            )}
            <label class="check">
              <input type="checkbox" checked={f.bookmarks} onChange={(e) => set({ bookmarks: (e.currentTarget as HTMLInputElement).checked })} /> Bookmarks
            </label>
            {units.map((u) => (
              <label class="check" key={u}>
                <input type="checkbox" checked={f.logs.includes(u)} onChange={() => set({ logs: toggle(f.logs, u) })} /> <span class="mono">{u}</span> log
              </label>
            ))}
          </fieldset>
        </div>

        <fieldset class="ops-fieldset">
          <legend>PCAP files</legend>
          {pcaps.length === 0 ? (
            <Empty>{src.err ? 'PCAP list unavailable.' : 'No captures available.'}</Empty>
          ) : (
            pcaps.map((p) => (
              <label class="check" key={p.id}>
                <input type="checkbox" checked={f.pcaps.includes(p.id)} onChange={() => set({ pcaps: toggle(f.pcaps, p.id), pcapAck: false })} /> <span class="mono">{p.name}</span>
                {p.size !== undefined && <span class="muted small"> {formatBytes(p.size)}</span>}
              </label>
            ))
          )}
          {f.pcaps.length > 0 && (
            <div class="callout callout-warn small">
              <label class="check">
                <input type="checkbox" checked={f.pcapAck} onChange={(e) => set({ pcapAck: (e.currentTarget as HTMLInputElement).checked })} aria-label="Include PCAPs unredacted" />
                <span>
                  <Icon name="warn" /> Packet captures are binary and <b>cannot be redacted</b>. Include the {f.pcaps.length} selected file{f.pcaps.length === 1 ? '' : 's'} as-is.
                </span>
              </label>
            </div>
          )}
        </fieldset>

        {err && <div class="field-error">{err}</div>}
        <div class="dlg-actions">
          <button class="btn btn-primary" disabled={!!err || busy} onClick={() => void build()}>
            {busy ? 'Building…' : 'Build bundle'}
          </button>
        </div>
      </section>
      {bundle && <BundleView b={bundle} />}
    </div>
  );
}

export function BundleView({ b }: { b: DiagBundle }) {
  const m = b.manifest;
  return (
    <section class="card" aria-label="Bundle manifest">
      <div class="ops-toolbar">
        <h2>Bundle {b.filename ?? b.id}</h2>
        <span class="muted small">
          {formatBytes(b.size)} · <When v={m.from} /> → <When v={m.to} />
        </span>
        <span class="spacer" />
        <a class="btn btn-sm btn-primary" href={ops.diagDownloadUrl(b.id)} download={b.filename ?? `diag-${b.id}.zip`}>
          <Icon name="download" /> Download
        </a>
      </div>
      <div class="kv small">
        <div>
          <span class="muted">Redactions</span> <b>{m.total_redactions}</b>
        </div>
        <div>
          <span class="muted">Size limit</span> {formatBytes(m.max_bytes)}
        </div>
        {m.truncated && <Status tone="warn">truncated by size limit</Status>}
      </div>
      {(m.notes ?? []).map((n) => (
        <div class="callout callout-info small" key={n}>
          {n}
        </div>
      ))}
      <table class="table compact">
        <thead>
          <tr>
            <th>Member</th>
            <th>Kind</th>
            <th>Source</th>
            <th class="num">Size</th>
            <th class="num">Lines</th>
            <th class="num">Redactions</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {m.entries.map((e) => (
            <tr key={e.path} class={e.skipped ? 'absent' : ''}>
              <td class="mono small">{e.path}</td>
              <td>{e.kind}</td>
              <td class="small">{e.source ?? '—'}</td>
              <td class="num">{formatBytes(e.bytes)}</td>
              <td class="num">{e.lines ?? '—'}</td>
              <td class="num">{e.redacted ? e.redactions : '—'}</td>
              <td>
                {e.error ? (
                  <Status tone="err">{e.error}</Status>
                ) : e.skipped ? (
                  <Status tone="off">skipped</Status>
                ) : !e.redacted ? (
                  <Status tone="warn">not redacted (binary)</Status>
                ) : e.truncated ? (
                  <Status tone="warn">truncated</Status>
                ) : (
                  <Status tone="ok">redacted</Status>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
