// Packet capture (tcpdump on the agent), pre-trigger ring buffers, capture files and
// the console-output → PCAP converter (§55, §56, §41).

import { useEffect, useRef, useState } from 'preact/hooks';
import { refreshSessions, sessions } from '../../state/data';
import { attempt, toast } from '../../state/toasts';
import { useSubTab } from '../../state/route';
import { currentView } from '../../state/workspace';
import { confirmDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatBytes, formatDateTime, formatDuration, relativeTime } from '../../util/format';
import { net } from './api';
import { Card, ErrorCallout, Errors, IfaceSelect, Meter, MgmtBadge, PersistBadge, PersistToggle, StateDot, useLoad, useNow } from './common';
import { interfaces } from './state';
import type { Capture, CaptureSpec, ConvertFormat, ConvertResult, PcapLimitsResponse, Ring, RingSpec } from './types';
import { durationError, durationMs, idError, isMgmt, localToRfc3339, pct } from './util';

export const FILTER_DEBOUNCE_MS = 400;

export type FilterCheck = { state: 'empty' } | { state: 'checking' } | { state: 'valid'; program?: string } | { state: 'invalid'; message: string };

/** Debounced server-side BPF validation (tcpdump -d on the agent). */
export function useFilterCheck(filter: string, iface: string): FilterCheck {
  const [st, setSt] = useState<FilterCheck>({ state: 'empty' });
  useEffect(() => {
    const f = filter.trim();
    if (!f) {
      setSt({ state: 'empty' });
      return;
    }
    setSt({ state: 'checking' });
    const c = new AbortController();
    const t = setTimeout(async () => {
      try {
        const r = await net().validateFilter(f, iface || undefined, c.signal);
        if (!c.signal.aborted) setSt(r?.valid === false ? { state: 'invalid', message: 'invalid filter' } : { state: 'valid', program: r?.program });
      } catch (e) {
        if (!c.signal.aborted) setSt({ state: 'invalid', message: e instanceof Error ? e.message : String(e) });
      }
    }, FILTER_DEBOUNCE_MS);
    return () => {
      clearTimeout(t);
      c.abort();
    };
  }, [filter, iface]);
  return st;
}

function FilterField({ value, onInput, check }: { value: string; onInput: (v: string) => void; check: FilterCheck }) {
  return (
    <label class="field net-filter">
      <span>
        BPF filter (optional){' '}
        {check.state === 'checking' && <span class="muted">checking…</span>}
        {check.state === 'valid' && (
          <span class="state-active" title={check.program}>
            ✓ valid
          </span>
        )}
        {check.state === 'invalid' && <span class="err">✗ {check.message}</span>}
      </span>
      <input class="mono" value={value} onInput={(e) => onInput(e.currentTarget.value)} placeholder="host 192.0.2.10 and port 443" aria-label="BPF filter" aria-invalid={check.state === 'invalid'} />
    </label>
  );
}

function Limits({ l }: { l: PcapLimitsResponse | undefined }) {
  if (!l) return null;
  return (
    <div class="net-limits" aria-label="Capture limits">
      <Meter label="tcpdump processes" value={l.usage.running} max={l.limits.max_concurrent} text={`${l.usage.running} / ${l.limits.max_concurrent}`} warnAt={99} />
      <Meter label="Ring disk quota" value={l.usage.ring_bytes} max={l.limits.ring_quota_bytes} text={`${formatBytes(l.usage.ring_bytes)} / ${formatBytes(l.limits.ring_quota_bytes)}`} />
      <div class="small muted net-limit-text">
        per capture ≤ {formatBytes(l.limits.max_capture_bytes)} · duration ≤ {l.limits.max_duration} · ring file ≤ {l.limits.max_ring_file_mb} MB × {l.limits.max_ring_files} · window ≤ {l.limits.max_window}
      </div>
    </div>
  );
}

export interface CaptureForm {
  iface: string;
  filter: string;
  duration: string;
  sizeMb: string;
  count: string;
  snaplen: string;
  background: boolean;
  persistent: boolean;
}

export function captureErrors(f: CaptureForm, l?: PcapLimitsResponse): string[] {
  const e: string[] = [];
  if (!f.iface) e.push('Interface is required');
  const maxDur = l ? durationMs(l.limits.max_duration) : Infinity;
  const de = durationError(f.duration, 1000, Number.isNaN(maxDur) ? Infinity : maxDur, 'Time limit');
  if (de) e.push(de);
  if (f.sizeMb) {
    const mb = Number(f.sizeMb);
    if (!(mb > 0)) e.push('Size limit must be a positive number of MB');
    else if (l && mb * 1e6 > l.limits.max_capture_bytes) e.push(`Size limit exceeds the per-capture maximum ${formatBytes(l.limits.max_capture_bytes)}`);
  }
  if (f.count && !(Number.isInteger(Number(f.count)) && Number(f.count) > 0)) e.push('Packet count must be a positive integer');
  if (f.snaplen && !(Number.isInteger(Number(f.snaplen)) && Number(f.snaplen) >= 0 && Number(f.snaplen) <= 262144)) e.push('Snaplen must be 0–262144');
  return e;
}

export function captureSpec(f: CaptureForm): CaptureSpec {
  const s: CaptureSpec = { interface: f.iface };
  if (f.filter.trim()) s.filter = f.filter.trim();
  if (f.duration.trim()) s.duration = f.duration.trim();
  if (f.sizeMb) s.max_bytes = Math.round(Number(f.sizeMb) * 1e6);
  if (f.count) s.count = Number(f.count);
  if (f.snaplen) s.snaplen = Number(f.snaplen);
  if (f.background) s.background = true;
  if (f.background && f.persistent) s.persistent = true;
  return s;
}

function StartCapture({ limits, onStarted }: { limits?: PcapLimitsResponse; onStarted: () => void }) {
  const [f, setF] = useState<CaptureForm>({ iface: '', filter: '', duration: '5m', sizeMb: '', count: '', snaplen: '', background: false, persistent: false });
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const check = useFilterCheck(f.filter, f.iface);
  const errs = captureErrors(f, limits);
  const ok = errs.length === 0 && check.state !== 'invalid' && check.state !== 'checking' && !busy;
  const start = async () => {
    setBusy(true);
    try {
      const c = await net().startCapture(captureSpec(f));
      setErr(null);
      toast(`Capture ${c.spec.id} started on ${c.spec.interface}`, 'success');
      onStarted();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (ok) void start();
      }}
    >
      <div class="net-toolform">
        <IfaceSelect value={f.iface} onChange={(iface) => setF({ ...f, iface })} />
        <FilterField value={f.filter} onInput={(filter) => setF({ ...f, filter })} check={check} />
      </div>
      <div class="net-toolform">
        <label class="field">
          <span>Time limit</span>
          <input value={f.duration} onInput={(e) => setF({ ...f, duration: e.currentTarget.value })} aria-label="Time limit" placeholder="5m" style={{ width: '80px' }} />
        </label>
        <label class="field">
          <span>Size limit (MB)</span>
          <input value={f.sizeMb} onInput={(e) => setF({ ...f, sizeMb: e.currentTarget.value.trim() })} aria-label="Size limit MB" placeholder={limits ? String(limits.limits.max_capture_bytes / 1e6) : '100'} style={{ width: '90px' }} />
        </label>
        <label class="field">
          <span>Packet count</span>
          <input value={f.count} onInput={(e) => setF({ ...f, count: e.currentTarget.value.trim() })} aria-label="Packet count" placeholder="∞" style={{ width: '90px' }} />
        </label>
        <label class="field">
          <span>Snaplen</span>
          <input value={f.snaplen} onInput={(e) => setF({ ...f, snaplen: e.currentTarget.value.trim() })} aria-label="Snaplen" placeholder="default" style={{ width: '80px' }} />
        </label>
        <label class="check" title="Keeps running when you leave this page">
          <input type="checkbox" checked={f.background} onChange={(e) => setF({ ...f, background: e.currentTarget.checked })} aria-label="Background capture" /> Background
        </label>
        <PersistToggle checked={f.persistent && f.background} disabled={!f.background} onChange={(persistent) => setF({ ...f, persistent })} label="Persistent" />
        <button type="submit" class="btn btn-primary" disabled={!ok}>
          <Icon name="rec" /> Start capture
        </button>
      </div>
      {isMgmt(interfaces.value, f.iface) && (
        <div class="muted small">
          <MgmtBadge /> Capturing on the management interface includes this UI's own traffic; consider a filter such as <span class="mono">not port 443</span>.
        </div>
      )}
      <Errors list={f.iface || f.duration !== '5m' || f.sizeMb ? errs : []} />
      <ErrorCallout error={err} onDismiss={() => setErr(null)} />
    </form>
  );
}

export function captureProgress(c: Capture, limits: PcapLimitsResponse | undefined, now: number): { size: number; time: number } {
  const maxB = c.spec.max_bytes || limits?.limits.max_capture_bytes || 0;
  const dur = c.spec.duration ? durationMs(c.spec.duration) : NaN;
  const elapsed = (c.ended_at ? Date.parse(c.ended_at) : now) - Date.parse(c.started_at);
  return { size: pct(c.bytes, maxB), time: Number.isNaN(dur) ? 0 : pct(elapsed, dur) };
}

function CaptureList({ list, limits, reload }: { list: Capture[]; limits?: PcapLimitsResponse; reload: () => Promise<void> }) {
  const now = useNow(1000);
  const stop = async (c: Capture) => {
    if (await attempt(() => net().stopCapture(c.spec.id), 'Stop capture')) await reload();
  };
  const del = async (c: Capture) => {
    const ok = await confirmDialog({ title: `Remove capture ${c.spec.id}?`, body: 'The entry is removed; the .pcap file stays in Files › pcap.', confirmLabel: 'Remove' });
    if (!ok) return;
    if (await attempt(() => net().deleteCapture(c.spec.id, true).then(() => true), 'Remove capture')) await reload();
  };
  return (
    <table class="table" aria-label="Captures">
      <thead>
        <tr>
          <th />
          <th>ID</th>
          <th>Interface / filter</th>
          <th>Progress</th>
          <th>Started</th>
          <th>Result</th>
          <th />
        </tr>
      </thead>
      <tbody>
        {list.map((c) => {
          const p = captureProgress(c, limits, now);
          const running = c.state === 'running';
          const elapsed = (c.ended_at ? Date.parse(c.ended_at) : now) - Date.parse(c.started_at);
          return (
            <tr>
              <td>
                <StateDot state={c.state} />
              </td>
              <td class="mono strong">
                {c.spec.id}
                {c.spec.background && <span class="badge">bg</span>}
                {c.spec.background && <PersistBadge persistent={!!c.spec.persistent} />}
              </td>
              <td class="mono small">
                {c.spec.interface}
                <div class="muted net-wrap">{c.spec.filter || '(no filter)'}</div>
              </td>
              <td class="net-progress-cell">
                <div class="net-bar" title={`size ${p.size.toFixed(0)}%`} role="progressbar" aria-label={`${c.spec.id} size`} aria-valuenow={Math.round(p.size)}>
                  <span style={{ width: `${p.size}%` }} />
                </div>
                {c.spec.duration && (
                  <div class="net-bar time" title={`time ${p.time.toFixed(0)}%`} role="progressbar" aria-label={`${c.spec.id} time`} aria-valuenow={Math.round(p.time)}>
                    <span style={{ width: `${p.time}%` }} />
                  </div>
                )}
                <div class="small mono muted">
                  {formatBytes(c.bytes)} · {formatDuration(Math.max(0, elapsed))}
                  {c.spec.duration ? ` / ${c.spec.duration}` : ''}
                  {c.spec.count ? ` · ≤${c.spec.count} pkts` : ''}
                </div>
              </td>
              <td class="small" title={c.started_at}>
                {relativeTime(c.started_at)}
              </td>
              <td class="small">
                {c.state}
                {c.stop_reason && <span class="muted"> · {c.stop_reason}</span>}
                {c.error && <div class="err mono">{c.error}</div>}
              </td>
              <td class="actions">
                {running && (
                  <button class="btn btn-xs btn-danger" onClick={() => void stop(c)} aria-label={`Stop capture ${c.spec.id}`}>
                    Stop
                  </button>
                )}
                {c.bytes > 0 && (
                  <a class="btn btn-xs" href={net().captureFileUrl(c.spec.id)} download={c.file} aria-label={`Download ${c.file}`}>
                    <Icon name="download" /> .pcap
                  </a>
                )}
                {!running && (
                  <button class="icon-btn" title="Remove entry (keeps file)" aria-label={`Remove capture ${c.spec.id}`} onClick={() => void del(c)}>
                    <Icon name="trash" />
                  </button>
                )}
              </td>
            </tr>
          );
        })}
        {list.length === 0 && (
          <tr>
            <td colSpan={7} class="muted">
              No captures.
            </td>
          </tr>
        )}
      </tbody>
    </table>
  );
}

export interface RingForm {
  id: string;
  iface: string;
  filter: string;
  pre: string;
  post: string;
  fileMb: string;
  fileCount: string;
  rearm: boolean;
  persistent: boolean;
}

export function ringQuota(f: RingForm): number {
  return (Number(f.fileMb) || 8) * 1e6 * (Number(f.fileCount) || 8);
}

export function ringErrors(f: RingForm, l?: PcapLimitsResponse, existing: Ring[] = []): string[] {
  const e: string[] = [];
  const ie = idError(f.id);
  if (ie) e.push(ie);
  else if (existing.some((r) => r.spec.id === f.id)) e.push(`A ring with ID ${f.id} already exists`);
  if (!f.iface) e.push('Interface is required');
  const maxW = l ? durationMs(l.limits.max_window) : Infinity;
  if (!f.pre.trim()) e.push('Pre-trigger window is required');
  const pe = durationError(f.pre, 1000, Number.isNaN(maxW) ? Infinity : maxW, 'Pre window');
  if (pe) e.push(pe);
  const po = durationError(f.post, 0, Number.isNaN(maxW) ? Infinity : maxW, 'Post window');
  if (po) e.push(po);
  const mb = Number(f.fileMb || '8');
  const n = Number(f.fileCount || '8');
  if (!Number.isInteger(mb) || mb < 1 || (l && mb > l.limits.max_ring_file_mb)) e.push(`File size must be 1–${l?.limits.max_ring_file_mb ?? 64} MB`);
  if (!Number.isInteger(n) || n < 2 || (l && n > l.limits.max_ring_files)) e.push(`File count must be 2–${l?.limits.max_ring_files ?? 32}`);
  return e;
}

export function ringSpec(f: RingForm): RingSpec {
  const s: RingSpec = { id: f.id, interface: f.iface, pre_window: f.pre.trim() };
  if (f.filter.trim()) s.filter = f.filter.trim();
  if (f.post.trim()) s.post_window = f.post.trim();
  if (f.fileMb) s.file_mb = Number(f.fileMb);
  if (f.fileCount) s.file_count = Number(f.fileCount);
  if (f.rearm) s.rearm = true;
  if (f.persistent) s.persistent = true;
  return s;
}

function NewRing({ limits, rings, onCreated }: { limits?: PcapLimitsResponse; rings: Ring[]; onCreated: () => void }) {
  const [f, setF] = useState<RingForm>({ id: 'ring1', iface: '', filter: '', pre: '60s', post: '30s', fileMb: '8', fileCount: '8', rearm: false, persistent: false });
  const [err, setErr] = useState<unknown>(null);
  const check = useFilterCheck(f.filter, f.iface);
  const errs = ringErrors(f, limits, rings);
  const q = ringQuota(f);
  const free = limits ? limits.limits.ring_quota_bytes - limits.usage.ring_bytes : Infinity;
  const over = q > free;
  const ok = errs.length === 0 && check.state !== 'invalid' && check.state !== 'checking';
  const create = async () => {
    try {
      await net().createRing(ringSpec(f));
      setErr(null);
      toast(`Ring ${f.id} armed on ${f.iface}`, 'success');
      onCreated();
    } catch (e) {
      setErr(e);
    }
  };
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (ok) void create();
      }}
    >
      <div class="net-toolform">
        <label class="field">
          <span>ID</span>
          <input value={f.id} onInput={(e) => setF({ ...f, id: e.currentTarget.value.trim() })} aria-label="Ring ID" style={{ width: '110px' }} />
        </label>
        <IfaceSelect value={f.iface} onChange={(iface) => setF({ ...f, iface })} />
        <FilterField value={f.filter} onInput={(filter) => setF({ ...f, filter })} check={check} />
      </div>
      <div class="net-toolform">
        <label class="field">
          <span>Pre-trigger window</span>
          <input value={f.pre} onInput={(e) => setF({ ...f, pre: e.currentTarget.value })} aria-label="Pre-trigger window" style={{ width: '90px' }} />
        </label>
        <label class="field">
          <span>Post-trigger window</span>
          <input value={f.post} onInput={(e) => setF({ ...f, post: e.currentTarget.value })} aria-label="Post-trigger window" style={{ width: '90px' }} />
        </label>
        <label class="field">
          <span>File MB</span>
          <input value={f.fileMb} onInput={(e) => setF({ ...f, fileMb: e.currentTarget.value.trim() })} aria-label="Ring file MB" style={{ width: '70px' }} />
        </label>
        <label class="field">
          <span>Files</span>
          <input value={f.fileCount} onInput={(e) => setF({ ...f, fileCount: e.currentTarget.value.trim() })} aria-label="Ring file count" style={{ width: '60px' }} />
        </label>
        <label class="check">
          <input type="checkbox" checked={f.rearm} onChange={(e) => setF({ ...f, rearm: e.currentTarget.checked })} aria-label="Re-arm after trigger" /> Re-arm after trigger
        </label>
        <PersistToggle checked={f.persistent} onChange={(persistent) => setF({ ...f, persistent })} label="Persistent" />
        <button type="submit" class="btn btn-primary" disabled={!ok}>
          Arm ring
        </button>
      </div>
      <div class={`small ${over ? 'warn-text' : 'muted'}`}>
        Disk reservation: <span class="mono">{formatBytes(q)}</span>
        {limits && (
          <>
            {' '}
            of <span class="mono">{formatBytes(Math.max(0, free))}</span> free ring quota
          </>
        )}
        {over && ' — exceeds the remaining quota; the agent will refuse this ring (resource_limit).'}
      </div>
      <Errors list={f.iface ? errs : []} />
      <ErrorCallout error={err} onDismiss={() => setErr(null)} />
    </form>
  );
}

function RingList({ list, reload }: { list: Ring[]; reload: () => Promise<void> }) {
  const trigger = async (r: Ring) => {
    if (await attempt(() => net().triggerRing(r.spec.id), 'Trigger')) {
      toast(`Triggered ${r.spec.id}: capturing ${r.spec.post_window || '0s'} more, then merging`, 'info');
      await reload();
    }
  };
  const stop = async (r: Ring) => {
    const ok = await confirmDialog({ title: `Stop ring ${r.spec.id}?`, body: 'The ring stops without merging; buffered packets are discarded.', confirmLabel: 'Stop', danger: true });
    if (!ok) return;
    if (await attempt(() => net().stopRing(r.spec.id), 'Stop ring')) await reload();
  };
  const del = async (r: Ring) => {
    if (await attempt(() => net().deleteRing(r.spec.id).then(() => true), 'Delete ring')) await reload();
  };
  return (
    <table class="table" aria-label="Pre-trigger rings">
      <thead>
        <tr>
          <th />
          <th>ID</th>
          <th>Interface / filter</th>
          <th>Window</th>
          <th class="num">Quota</th>
          <th>Outputs</th>
          <th />
        </tr>
      </thead>
      <tbody>
        {list.map((r) => (
          <tr>
            <td>
              <StateDot state={r.state} />
            </td>
            <td class="mono strong">
              {r.spec.id} <PersistBadge persistent={!!r.spec.persistent} />
              <div class="small muted">
                {r.state}
                {r.triggered_at ? ` · triggered ${relativeTime(r.triggered_at)}` : ''}
              </div>
              {r.error && <div class="err small mono">{r.error}</div>}
            </td>
            <td class="mono small">
              {r.spec.interface}
              <div class="muted net-wrap">{r.spec.filter || '(no filter)'}</div>
            </td>
            <td class="mono small">
              −{r.spec.pre_window} / +{r.spec.post_window || '0s'}
              {r.spec.rearm && <div class="muted">re-arms</div>}
            </td>
            <td class="num mono small">
              {formatBytes(r.quota_bytes)}
              <div class="muted">
                {r.spec.file_mb ?? 8} MB × {r.spec.file_count ?? 8}
              </div>
            </td>
            <td class="small">
              {(r.outputs ?? []).map((o) => (
                <div class="net-output-row">
                  <a href={net().pcapFileUrl(o.file)} download={o.file} class="mono">
                    <Icon name="download" /> {o.file}
                  </a>
                  <span class="muted">
                    {' '}
                    {o.stats.packets} pkts · {o.stats.dropped} outside window{o.stats.truncated ? ` · ${o.stats.truncated} truncated` : ''}
                  </span>
                  {o.error && <span class="err"> {o.error}</span>}
                </div>
              ))}
              {(r.outputs ?? []).length === 0 && <span class="muted">—</span>}
            </td>
            <td class="actions">
              <button class="btn btn-xs btn-primary" disabled={r.state !== 'armed'} onClick={() => void trigger(r)} aria-label={`Trigger ${r.spec.id} now`}>
                <Icon name="bolt" /> Trigger now
              </button>
              {(r.state === 'armed' || r.state === 'triggered') && (
                <button class="btn btn-xs" onClick={() => void stop(r)} aria-label={`Stop ring ${r.spec.id}`}>
                  Stop
                </button>
              )}
              {r.state !== 'armed' && r.state !== 'triggered' && r.state !== 'merging' && (
                <button class="icon-btn" aria-label={`Delete ring ${r.spec.id}`} title="Delete" onClick={() => void del(r)}>
                  <Icon name="trash" />
                </button>
              )}
            </td>
          </tr>
        ))}
        {list.length === 0 && (
          <tr>
            <td colSpan={7} class="muted">
              No pre-trigger rings.
            </td>
          </tr>
        )}
      </tbody>
    </table>
  );
}

function PcapFiles() {
  const { data, error, reload } = useLoad(() => net().pcapFiles(), 10_000);
  const del = async (name: string) => {
    const ok = await confirmDialog({ title: `Delete ${name}?`, confirmLabel: 'Delete', danger: true });
    if (!ok) return;
    if (await attempt(() => net().deletePcapFile(name).then(() => true), 'Delete file')) await reload();
  };
  return (
    <Card title="Capture files" actions={<button class="btn btn-sm" onClick={() => void reload()}><Icon name="refresh" /> Refresh</button>}>
      <ErrorCallout error={error} />
      <table class="table compact" aria-label="Capture files">
        <thead>
          <tr>
            <th>Name</th>
            <th class="num">Size</th>
            <th>Modified</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {(data ?? []).map((f) => (
            <tr>
              <td class="mono">{f.name}</td>
              <td class="num mono">{formatBytes(f.size)}</td>
              <td class="small">{formatDateTime(f.mod_time)}</td>
              <td class="actions">
                <a class="btn btn-xs" href={net().pcapFileUrl(f.name)} download={f.name} aria-label={`Download ${f.name}`}>
                  <Icon name="download" /> Download
                </a>
                <button class="icon-btn" aria-label={`Delete ${f.name}`} title="Delete" onClick={() => void del(f.name)}>
                  <Icon name="trash" />
                </button>
              </td>
            </tr>
          ))}
          {data && data.length === 0 && (
            <tr>
              <td colSpan={4} class="muted">
                No files.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </Card>
  );
}

export const SKIP_REASONS: Record<string, string> = {
  truncated: 'fewer bytes than the IP/ARP header says (output cut off)',
  offset_gap: 'hex offsets jumped, went backwards or a row was short (lost lines)',
  missing_start: 'hex rows without a row at offset 0 (capture started mid-packet)',
  too_large: 'larger than the maximum packet size',
  no_data: 'header line without hex bytes — use verbosity 3/6 on the device',
  unconvertible: 'cannot be represented in the chosen link type (try pcapng)',
  too_many_ifaces: 'pcapng interface table full',
  empty: 'zero bytes decoded',
};

export function Converter() {
  const [mode, setMode] = useState<'text' | 'session'>('text');
  const [text, setText] = useState('');
  const [sid, setSid] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [format, setFormat] = useState<ConvertFormat>('pcapng');
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<ConvertResult | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const loaded = useRef(false);
  useEffect(() => {
    if (mode === 'session' && !loaded.current) {
      loaded.current = true;
      void attempt(refreshSessions, 'Sessions');
    }
  }, [mode]);
  const errs: string[] = [];
  if (mode === 'text' && !text.trim()) errs.push('Paste console output');
  if (mode === 'session' && !sid) errs.push('Pick a session');
  if (from && to && Date.parse(from) >= Date.parse(to)) errs.push('“From” must be before “to”');
  if (name && !/^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$/.test(name)) errs.push('File name: letters, digits, . _ -');
  const run = async () => {
    setBusy(true);
    setErr(null);
    setRes(null);
    try {
      const r =
        mode === 'text'
          ? await net().convertText(text, format, name || undefined)
          : await net().convertSession({ session_id: sid, ...(from ? { from: localToRfc3339(from) } : {}), ...(to ? { to: localToRfc3339(to) } : {}), format, ...(name ? { name } : {}) });
      setRes(r);
      toast(`Converted ${r.stats.packets} packets → ${r.name}`, r.stats.packets ? 'success' : 'warning');
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Console output → PCAP">
      <p class="muted small">
        Turns text packet dumps from a device console into a real capture file. Detects the vendor format (FortiGate <span class="mono">diagnose sniffer packet … 6</span>, tcpdump -XX, Cisco IOS-XE EPC). Output lands in Files › pcap.
      </p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!errs.length && !busy) void run();
        }}
      >
        <div class="seg" role="tablist" aria-label="Converter source">
          <button type="button" role="tab" aria-selected={mode === 'text'} class={mode === 'text' ? 'on' : ''} onClick={() => setMode('text')}>
            Paste text
          </button>
          <button type="button" role="tab" aria-selected={mode === 'session'} class={mode === 'session' ? 'on' : ''} onClick={() => setMode('session')}>
            From session log
          </button>
        </div>
        {mode === 'text' ? (
          <label class="field">
            <span>Console output</span>
            <textarea rows={10} value={text} onInput={(e) => setText(e.currentTarget.value)} aria-label="Console output" placeholder="2026-11-28 10:15:01.123456 port1 in 192.0.2.10.51234 -> 198.51.100.20.443: syn 123456&#10;0x0000	 0000 0000 0001 0050 5600 0001 0800 4500	..........PV...E." />
          </label>
        ) : (
          <div class="net-toolform">
            <label class="field">
              <span>Session</span>
              <select value={sid} onChange={(e) => setSid(e.currentTarget.value)} aria-label="Session">
                <option value="">Select…</option>
                {sessions.value.map((s) => (
                  <option value={s.id}>
                    {s.title} ({s.kind}:{s.target}) {s.state !== 'active' ? `· ${s.state}` : ''}
                  </option>
                ))}
              </select>
            </label>
            <label class="field">
              <span>From (optional)</span>
              <input type="datetime-local" step="1" value={from} onInput={(e) => setFrom(e.currentTarget.value)} aria-label="From" />
            </label>
            <label class="field">
              <span>To (optional)</span>
              <input type="datetime-local" step="1" value={to} onInput={(e) => setTo(e.currentTarget.value)} aria-label="To" />
            </label>
          </div>
        )}
        <div class="net-toolform">
          <label class="field">
            <span>Format</span>
            <select value={format} onChange={(e) => setFormat(e.currentTarget.value as ConvertFormat)} aria-label="Format">
              <option value="pcapng">pcapng (keeps interface names)</option>
              <option value="pcap">pcap (classic)</option>
            </select>
          </label>
          <label class="field">
            <span>File name (optional)</span>
            <input value={name} onInput={(e) => setName(e.currentTarget.value.trim())} aria-label="Output file name" placeholder="auto" />
          </label>
          <button type="submit" class="btn btn-primary" disabled={errs.length > 0 || busy}>
            {busy ? 'Converting…' : 'Convert'}
          </button>
        </div>
        <Errors list={mode === 'session' || text ? errs.filter((x) => !x.startsWith('Paste')) : []} />
      </form>
      <ErrorCallout error={err} onDismiss={() => setErr(null)} />
      {res && (
        <div class="net-sub net-convert-result" role="status">
          <div class="row gap">
            <Icon name="capture" />
            <strong class="mono">{res.name}</strong>
            {res.size !== undefined && <span class="muted mono small">{formatBytes(res.size)}</span>}
            {res.parser && <span class="badge">{res.parser}</span>}
            <span class="spacer" />
            <a class="btn btn-sm" href={net().filesContentUrl(res.path)} download={res.name}>
              <Icon name="download" /> Download
            </a>
            <button class="btn btn-sm" onClick={() => (currentView.value = 'files')}>
              <Icon name="folder" /> Open in Files
            </button>
          </div>
          <div class="kv small net-kv">
            <span>
              packets <b class="mono">{res.stats.packets}</b>
            </span>
            <span>
              bytes <span class="mono">{formatBytes(res.stats.bytes)}</span>
            </span>
            <span>
              lines <span class="mono">{res.stats.lines}</span>
            </span>
            {res.stats.synthesized > 0 && (
              <span title="Link-layer header synthesized or converted">
                synthesized <span class="mono">{res.stats.synthesized}</span>
              </span>
            )}
            {res.stats.truncated > 0 && (
              <span>
                truncated kept <span class="mono">{res.stats.truncated}</span>
              </span>
            )}
            {res.stats.long_lines > 0 && <span class="warn-text">long lines dropped {res.stats.long_lines}</span>}
            {res.stats.interfaces.length > 0 && <span>interfaces: {res.stats.interfaces.join(', ')}</span>}
          </div>
          {res.stats.skipped > 0 && (
            <div class="callout callout-warn small">
              <b>{res.stats.skipped} packets skipped:</b>
              <ul>
                {Object.entries(res.stats.skip_reasons).map(([k, v]) => (
                  <li>
                    <span class="mono">{k}</span> × {v} — {SKIP_REASONS[k] ?? 'unknown reason'}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {res.stats.packets === 0 && <div class="callout callout-warn small">No packets found. Check that the text is a supported dump with hex bytes (FortiGate verbosity 3 or 6).</div>}
        </div>
      )}
    </Card>
  );
}

const SUBS = [
  { id: 'live', label: 'Captures' },
  { id: 'rings', label: 'Pre-trigger rings' },
  { id: 'files', label: 'Files' },
  { id: 'convert', label: 'Console → PCAP' },
] as const;

const SUB_IDS: readonly string[] = SUBS.map((x) => x.id);

/** Sub-tab is URL segment 1: `#/network/captures/<live|rings|files|convert>`. */
export function CapturesTab({ initial = 'live' }: { initial?: string }) {
  const [sub, setSub] = useSubTab(SUB_IDS, SUB_IDS.includes(initial) ? initial : 'live', 1);
  const limits = useLoad(() => net().pcapLimits(), 5000);
  const caps = useLoad(() => net().captures(), sub === 'live' ? 2000 : 0);
  const rings = useLoad(() => net().rings(), sub === 'rings' ? 2000 : 0);
  const reloadAll = async () => {
    await Promise.all([limits.reload(), caps.reload(), rings.reload()]);
  };
  return (
    <div>
      <div class="row gap">
        <div class="seg" role="tablist" aria-label="Capture section">
          {SUBS.map((x) => (
            <button role="tab" aria-selected={x.id === sub} class={x.id === sub ? 'on' : ''} onClick={() => setSub(x.id)}>
              {x.label}
            </button>
          ))}
        </div>
        <span class="spacer" />
      </div>
      {sub !== 'convert' && sub !== 'files' && <Limits l={limits.data} />}
      <ErrorCallout error={limits.error} />
      {sub === 'live' && (
        <Card title="Packet capture">
          <StartCapture limits={limits.data} onStarted={() => void reloadAll()} />
          <ErrorCallout error={caps.error} />
          <CaptureList list={caps.data ?? []} limits={limits.data} reload={reloadAll} />
        </Card>
      )}
      {sub === 'rings' && (
        <Card title="Pre-trigger ring buffers">
          <p class="muted small">A disk-backed ring keeps the last N MB on the interface. “Trigger now” keeps the pre-window, records the post-window and merges both into one .pcap.</p>
          <NewRing limits={limits.data} rings={rings.data ?? []} onCreated={() => void reloadAll()} />
          <ErrorCallout error={rings.error} />
          <RingList list={rings.data ?? []} reload={reloadAll} />
        </Card>
      )}
      {sub === 'files' && <PcapFiles />}
      {sub === 'convert' && <Converter />}
    </div>
  );
}
