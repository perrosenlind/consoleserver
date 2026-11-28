// Health dashboard (§76): CPU/RAM/temperature tiles with 24 h sparklines,
// storage bars, interfaces, USB devices, csd services, Pi power flags with
// "has occurred" history, active conditions and the thresholds editor.

import { useState } from 'preact/hooks';
import { toast } from '../../state/toasts';
import { Icon } from '../../ui/Icon';
import { formatBytes, relativeTime, usbId } from '../../util/format';
import { SystemInfoCard } from '../../views/HealthView';
import { validateServerThresholds, type DashboardExtra, type ServerThresholds, type UsbSummary } from './healthWire';
import { DEFAULT_THRESHOLDS, ops, type HealthDashboard, type Level, type MemInfo, type Point, type PowerFlags, type StorageUse, type Thresholds } from './api';
import { Empty, LoadError, attemptOk, Meter, Sparkline, Status, TONE_LABEL, When, levelTone, pointTime, sampleRows, toneFor, useLoad, type Tone } from './ui';

export const HEALTH_POLL_MS = 5000;

export function cpuPercent(c: HealthDashboard['snapshot']['cpu'] | undefined): number | null {
  if (c === undefined || c === null) return null;
  return typeof c === 'number' ? c : Number.isFinite(c.percent) ? c.percent : null;
}

export function memPercent(m: number | MemInfo | undefined | null): number | null {
  if (m === undefined || m === null) return null;
  if (typeof m === 'number') return m;
  if (typeof m.percent === 'number') return m.percent;
  if (m.total_bytes && m.used_bytes !== undefined) return (m.used_bytes / m.total_bytes) * 100;
  return null;
}

export function storagePercent(s: StorageUse): number | null {
  if (typeof s.used_percent === 'number') return s.used_percent;
  if (s.total_bytes && s.used_bytes !== undefined) return (s.used_bytes / s.total_bytes) * 100;
  return null;
}

export const POWER_FLAGS: { key: 'undervoltage' | 'throttled' | 'freq_capped' | 'soft_temp_limit'; label: string; help: string }[] = [
  { key: 'undervoltage', label: 'Under-voltage', help: 'Supply below 4.63 V. Use a better PSU or cable.' },
  { key: 'throttled', label: 'Throttled', help: 'The SoC reduced its clock to protect itself.' },
  { key: 'freq_capped', label: 'ARM frequency capped', help: 'Maximum frequency limited (voltage or temperature).' },
  { key: 'soft_temp_limit', label: 'Soft temperature limit', help: 'Soft thermal limit active (around 60 °C on Pi 3B+).' },
];

/** Power flag state: now (critical/warning), past only (warning), never (ok). */
export function powerState(p: PowerFlags, k: (typeof POWER_FLAGS)[number]['key']): { tone: Tone; text: string } {
  const now = !!p[k];
  const past = !!p[`${k}_occurred` as keyof PowerFlags];
  if (now) return { tone: k === 'undervoltage' ? 'err' : 'warn', text: 'active now' };
  if (past) return { tone: 'warn', text: 'occurred since boot' };
  return { tone: 'ok', text: 'never since boot' };
}

const SEV_ORDER: Record<string, number> = { critical: 0, error: 1, warning: 2, notice: 3, info: 4 };

export function HealthTab() {
  const d = useLoad<HealthDashboard & DashboardExtra>(() => ops.dashboard(), HEALTH_POLL_MS);
  const [editing, setEditing] = useState(false);
  const dash = d.data;
  const th = dash?.thresholds ?? DEFAULT_THRESHOLDS;
  return (
    <div>
      <div class="ops-toolbar">
        <span class="muted small">{dash?.snapshot?.ts ? <>Sampled <When v={dash.snapshot.ts} /></> : d.loading && !dash ? 'Loading…' : ''}</span>
        <span class="spacer" />
        <button class="btn btn-sm" onClick={() => setEditing(!editing)} aria-expanded={editing}>
          <Icon name="sliders" /> Thresholds
        </button>
        <button class="btn btn-sm" onClick={() => void d.reload()}>
          <Icon name="refresh" /> Refresh
        </button>
      </div>
      <LoadError err={d.err} what="the health dashboard" />
      {editing && dash?.server_thresholds && (
        <ServerThresholdsEditor
          value={dash.server_thresholds}
          onSaved={() => {
            setEditing(false);
            void d.reload();
          }}
          onCancel={() => setEditing(false)}
        />
      )}
      {editing && !dash?.server_thresholds && (
        <ThresholdsEditor
          value={th}
          onSaved={(t) => {
            if (dash) d.set({ ...dash, thresholds: t });
            setEditing(false);
          }}
          onCancel={() => setEditing(false)}
        />
      )}
      {dash && <Dashboard dash={dash} th={th} />}
    </div>
  );
}

function Dashboard({ dash, th }: { dash: HealthDashboard & DashboardExtra; th: Thresholds }) {
  const s = dash.snapshot;
  const cpu = cpuPercent(s.cpu);
  const mem = memPercent(s.mem);
  const memInfo = typeof s.mem === 'object' && s.mem ? s.mem : null;
  const conds = [...(dash.conditions ?? [])].sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
  return (
    <>
      <SystemInfoCard />
      {dash.agent_error && <div class="callout callout-warn">Host agent: {dash.agent_error}</div>}
      <section class="card" aria-labelledby="ops-cond-h">
        <h2 id="ops-cond-h">Active conditions</h2>
        {conds.length === 0 ? (
          <Status tone="ok">No active conditions</Status>
        ) : (
          <ul class="ops-conds">
            {conds.map((c) => (
              <li key={c.id}>
                <Status tone={toneFor(c.severity)}>{c.severity}</Status>
                <span class="grow">{c.message}</span>
                <span class="muted small" title={c.since}>
                  since {relativeTime(c.since)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <div class="ops-tiles">
        <StatTile
          title="CPU"
          value={cpu}
          unit="%"
          level={th.cpu_percent}
          series={dash.series?.cpu ?? []}
          domain={[0, 100]}
          sub={typeof s.cpu === 'object' && s.cpu.load ? `load ${s.cpu.load.map((x) => x.toFixed(2)).join(' ')}` : undefined}
        />
        <StatTile
          title="Memory"
          value={mem}
          unit="%"
          level={th.mem_percent}
          series={dash.series?.mem ?? []}
          domain={[0, 100]}
          sub={memInfo?.total_bytes ? `${formatBytes(memInfo.used_bytes ?? 0)} of ${formatBytes(memInfo.total_bytes)}` : undefined}
        />
        <StatTile title="Temperature" value={s.temp_c} unit="°C" level={th.temp_c} series={dash.series?.temp ?? []} max={100} />
      </div>

      <div class="ops-grid2">
        <section class="card" aria-labelledby="ops-st-h">
          <h2 id="ops-st-h">Storage</h2>
          {(s.storage ?? []).length === 0 && <Empty>No storage reported.</Empty>}
          {(s.storage ?? []).map((st) => {
            const p = storagePercent(st);
            const name = st.name ?? st.target_id ?? st.id ?? st.mount_point ?? '?';
            const tone = st.status ? toneFor(st.status) : levelTone(p, th.storage_percent);
            return (
              <div class="ops-bar-row" key={name}>
                <div class="ops-bar-label">
                  <b>{name}</b> <span class="mono muted small">{st.mount_point}</span>
                  <span class="spacer" />
                  <span class="mono small">
                    {p === null ? '—' : `${p.toFixed(1)} %`}
                    {st.total_bytes ? ` · ${formatBytes(st.used_bytes ?? 0)} / ${formatBytes(st.total_bytes)}` : ''}
                  </span>
                  <Status tone={tone}>{st.status ?? TONE_LABEL[tone]}</Status>
                </div>
                <Meter value={p} label={`${name} used`} level={th.storage_percent} tone={tone} />
              </div>
            );
          })}
        </section>

        <section class="card" aria-labelledby="ops-pw-h">
          <h2 id="ops-pw-h">Power (Raspberry Pi)</h2>
          {!s.power || s.power.available === false ? (
            <Empty>Power flags are not available on this platform.</Empty>
          ) : (
            <table class="table compact">
              <tbody>
                {POWER_FLAGS.filter((f) => !s.power!.partial || f.key === 'undervoltage').map((f) => {
                  const st = powerState(s.power!, f.key);
                  return (
                    <tr key={f.key}>
                      <td title={f.help}>{f.label}</td>
                      <td>
                        <Status tone={st.tone}>{st.text}</Status>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
          {s.power && s.power.available !== false && s.power.partial && (
            <p class="muted small" data-testid="power-partial">
              Only under-voltage is available{s.power.source ? ` (source: ${s.power.source})` : ''}; throttling and frequency flags need firmware access.
            </p>
          )}
        </section>
      </div>

      <section class="card flush" aria-labelledby="ops-svc-h">
        <h2 id="ops-svc-h" class="ops-pad">
          csd services
        </h2>
        <table class="table">
          <thead>
            <tr>
              <th>Service</th>
              <th>State</th>
              <th>Health</th>
              <th>Since</th>
              <th class="num">Restarts</th>
            </tr>
          </thead>
          <tbody>
            {(s.services ?? []).map((sv) => (
              <tr key={sv.name}>
                <td class="mono">{sv.unit ?? sv.name}</td>
                <td>
                  <Status tone={toneFor(sv.active_state ?? sv.state)}>{[sv.active_state ?? sv.state, sv.sub_state].filter(Boolean).join(' / ') || 'unknown'}</Status>
                </td>
                <td>{sv.health ? <Status tone={toneFor(sv.health)}>{sv.health}</Status> : <span class="muted">—</span>}</td>
                <td class="small">{sv.since ? relativeTime(sv.since) : '—'}</td>
                <td class="num">{sv.restarts ?? 0}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <div class="ops-grid2">
        <section class="card flush" aria-labelledby="ops-if-h">
          <h2 id="ops-if-h" class="ops-pad">
            Network interfaces
          </h2>
          <table class="table compact">
            <thead>
              <tr>
                <th>Name</th>
                <th>State</th>
                <th>Addresses</th>
                <th class="num">RX</th>
                <th class="num">TX</th>
              </tr>
            </thead>
            <tbody>
              {(s.interfaces ?? []).map((i) => {
                const st = i.state ?? (i.up === undefined ? 'unknown' : i.up ? 'up' : 'down');
                return (
                  <tr key={i.name}>
                    <td class="mono">{i.name}</td>
                    <td>
                      <Status tone={toneFor(st)}>{st}</Status>
                      {i.speed_mbps ? <span class="muted small"> {i.speed_mbps} Mb/s</span> : null}
                    </td>
                    <td class="mono small">{(i.addresses ?? []).join(', ') || '—'}</td>
                    <td class="num small">{i.rx_bytes !== undefined ? formatBytes(i.rx_bytes) : '—'}</td>
                    <td class="num small">{i.tx_bytes !== undefined ? formatBytes(i.tx_bytes) : '—'}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </section>
        <section class="card flush" aria-labelledby="ops-usb-h">
          <h2 id="ops-usb-h" class="ops-pad">
            USB devices
          </h2>
          {dash.usb_summary ? (
            <UsbSummaryView u={dash.usb_summary} />
          ) : (s.usb ?? []).length === 0 ? (
            <Empty>No USB devices.</Empty>
          ) : (
            <table class="table compact">
              <thead>
                <tr>
                  <th>Path</th>
                  <th>ID</th>
                  <th>Product</th>
                  <th>Serial</th>
                  <th>Speed</th>
                </tr>
              </thead>
              <tbody>
                {(s.usb ?? []).map((u, i) => (
                  <tr key={u.path ?? i}>
                    <td class="mono">{u.path ?? '—'}</td>
                    <td class="mono">{usbId(u.vendor_id, u.product_id) || '—'}</td>
                    <td>{[u.manufacturer, u.product].filter(Boolean).join(' ') || '—'}</td>
                    <td class="mono small">{u.serial ?? '—'}</td>
                    <td class="small">{u.speed ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      </div>
    </>
  );
}

export function StatTile({ title, value, unit, level, series, domain, max = 100, sub }: { title: string; value: number | null | undefined; unit: string; level: Level; series: Point[]; domain?: [number, number]; max?: number; sub?: string }) {
  const v = value === undefined || value === null || !Number.isFinite(value) ? null : value;
  const tone = levelTone(v, level);
  return (
    <section class="card ops-tile" aria-label={`${title} ${v === null ? 'unknown' : v.toFixed(1) + unit}`}>
      <div class="ops-tile-head">
        <h2>{title}</h2>
        <span class="spacer" />
        <Status tone={tone}>{TONE_LABEL[tone]}</Status>
      </div>
      <div class="ops-hero">
        {v === null ? '—' : v.toFixed(unit === '%' ? 0 : 1)}
        <span class="ops-hero-unit">{unit}</span>
      </div>
      {sub && <div class="muted small">{sub}</div>}
      <Meter value={v} max={max} label={`${title} ${unit}`} level={level} tone={tone} />
      <Sparkline points={series} label={`${title} last 24 h`} unit={unit} domain={domain} threshold={level.warning} />
      <details class="ops-table-view">
        <summary class="small muted">Table view</summary>
        <table class="table compact">
          <thead>
            <tr>
              <th>Time</th>
              <th class="num">{title}</th>
            </tr>
          </thead>
          <tbody>
            {sampleRows(series).map(([t, val], i) => (
              <tr key={i}>
                <td>
                  <When v={new Date(pointTime(t)).toISOString()} />
                </td>
                <td class="num mono">
                  {val.toFixed(1)}
                  {unit}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </details>
    </section>
  );
}

const TH_ROWS: { key: keyof Thresholds; label: string; unit: string; max: number }[] = [
  { key: 'cpu_percent', label: 'CPU', unit: '%', max: 100 },
  { key: 'mem_percent', label: 'Memory', unit: '%', max: 100 },
  { key: 'temp_c', label: 'Temperature', unit: '°C', max: 110 },
  { key: 'storage_percent', label: 'Storage used', unit: '%', max: 100 },
];

export function validateThresholds(t: Thresholds): string | null {
  for (const r of TH_ROWS) {
    const l = t[r.key];
    if (!Number.isFinite(l.warning) || !Number.isFinite(l.critical)) return `${r.label}: enter numbers`;
    if (l.warning < 0 || l.critical > r.max) return `${r.label}: values must be between 0 and ${r.max}`;
    if (l.warning >= l.critical) return `${r.label}: warning must be below critical`;
  }
  return null;
}

export function ThresholdsEditor({ value, onSaved, onCancel }: { value: Thresholds; onSaved: (t: Thresholds) => void; onCancel: () => void }) {
  const [t, setT] = useState<Thresholds>(JSON.parse(JSON.stringify(value)) as Thresholds);
  const [busy, setBusy] = useState(false);
  const err = validateThresholds(t);
  const setv = (k: keyof Thresholds, f: keyof Level, v: string) => setT({ ...t, [k]: { ...t[k], [f]: v === '' ? NaN : Number(v) } });
  return (
    <form
      class="card card-attn"
      aria-label="Health thresholds"
      onSubmit={async (e) => {
        e.preventDefault();
        if (err) return;
        setBusy(true);
        let r: Thresholds | undefined;
        const ok = await attemptOk(async () => {
          r = await ops.putThresholds(t);
        }, 'Save thresholds');
        setBusy(false);
        if (ok) {
          toast('Thresholds saved', 'success');
          onSaved(r && typeof r === 'object' && 'cpu_percent' in r ? r : t);
        }
      }}
    >
      <h2>Health thresholds</h2>
      <p class="muted small">Crossing a threshold raises a health condition, an event and any configured webhook/ntfy notifications.</p>
      <table class="table compact ops-th-table">
        <thead>
          <tr>
            <th>Metric</th>
            <th>Warning</th>
            <th>Critical</th>
          </tr>
        </thead>
        <tbody>
          {TH_ROWS.map((r) => (
            <tr key={r.key}>
              <td>{r.label}</td>
              {(['warning', 'critical'] as const).map((f) => (
                <td key={f}>
                  <input
                    type="number"
                    min={0}
                    max={r.max}
                    step="1"
                    aria-label={`${r.label} ${f}`}
                    value={Number.isFinite(t[r.key][f]) ? t[r.key][f] : ''}
                    onInput={(e) => setv(r.key, f, (e.currentTarget as HTMLInputElement).value)}
                  />{' '}
                  {r.unit}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={onCancel}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err || busy}>
          Save thresholds
        </button>
      </div>
    </form>
  );
}

export function UsbSummaryView({ u }: { u: UsbSummary }) {
  return (
    <div class="ops-pad">
      <p>
        <b>{u.devices}</b> device{u.devices === 1 ? '' : 's'} · <b>{u.hubs}</b> hub{u.hubs === 1 ? '' : 's'} · <b>{u.adapters}</b> serial adapter{u.adapters === 1 ? '' : 's'}
      </p>
      {u.error && <Status tone="err">{u.error}</Status>}
      {u.unstable.length > 0 && (
        <p>
          <Status tone="warn">unstable</Status> <span class="mono small">{u.unstable.join(', ')}</span>
        </p>
      )}
      {u.flapping.length > 0 && (
        <p>
          <Status tone="warn">flapping</Status> <span class="mono small">{u.flapping.join(', ')}</span>
        </p>
      )}
      {u.unstable.length === 0 && u.flapping.length === 0 && !u.error && <Status tone="ok">USB stable</Status>}
      <p class="muted small">Details: Inventory → USB Topology.</p>
    </div>
  );
}

const SERVER_ROWS: { key: keyof ServerThresholds; label: string; unit: string }[] = [
  { key: 'cpu_warn_pct', label: 'CPU warning (0 = off)', unit: '%' },
  { key: 'mem_avail_warn_mib', label: 'Memory available — warning below', unit: 'MiB' },
  { key: 'mem_avail_crit_mib', label: 'Memory available — critical below', unit: 'MiB' },
  { key: 'temp_warn_c', label: 'Temperature warning', unit: '°C' },
  { key: 'temp_crit_c', label: 'Temperature critical', unit: '°C' },
  { key: 'disk_warn_pct', label: 'Storage used warning', unit: '%' },
  { key: 'disk_crit_pct', label: 'Storage used critical', unit: '%' },
];

/** Editor for internal/app/health.Thresholds; unknown fields are sent back unchanged. */
export function ServerThresholdsEditor({ value, onSaved, onCancel }: { value: ServerThresholds; onSaved: (t: ServerThresholds) => void; onCancel: () => void }) {
  const [t, setT] = useState<ServerThresholds>(JSON.parse(JSON.stringify(value)) as ServerThresholds);
  const [busy, setBusy] = useState(false);
  const err = validateServerThresholds(t);
  return (
    <form
      class="card card-attn"
      aria-label="Health thresholds"
      onSubmit={async (e) => {
        e.preventDefault();
        if (err) return;
        setBusy(true);
        let r: ServerThresholds | undefined;
        const ok = await attemptOk(async () => {
          r = await ops.putServerThresholds(t);
        }, 'Save thresholds');
        setBusy(false);
        if (ok) {
          toast('Thresholds saved', 'success');
          onSaved(r ?? t);
        }
      }}
    >
      <h2>Health thresholds</h2>
      <p class="muted small">Crossing a threshold raises a health condition, an event and any configured webhook/ntfy notifications.</p>
      <table class="table compact ops-th-table">
        <tbody>
          {SERVER_ROWS.map((r) => (
            <tr key={r.key}>
              <td>{r.label}</td>
              <td>
                <input
                  type="number"
                  min={0}
                  step="1"
                  aria-label={r.label}
                  value={Number.isFinite(t[r.key] as number) ? (t[r.key] as number) : ''}
                  onInput={(e) => {
                    const v = (e.currentTarget as HTMLInputElement).value;
                    setT({ ...t, [r.key]: v === '' ? NaN : Number(v) });
                  }}
                />{' '}
                {r.unit}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={onCancel}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err || busy}>
          Save thresholds
        </button>
      </div>
    </form>
  );
}
