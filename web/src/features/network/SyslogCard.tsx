// Syslog receivers: per-interface UDP/TCP listeners, stats and a live message tail
// (long-poll on /services/syslog/messages).

import { useEffect, useRef, useState } from 'preact/hooks';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog, openDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatDateTime } from '../../util/format';
import { net } from './api';
import { Card, ErrorCallout, Errors, FormFrame, IfaceChecks, MgmtBadge, PersistBadge, PersistToggle, StateDot, useLoad } from './common';
import { interfaces } from './state';
import type { SyslogMessage, SyslogReceiverConfig, SyslogReceiverStatus } from './types';
import { idError, isMgmt, sevClass, SYSLOG_SEVERITIES } from './util';

export const TAIL_MAX = 1000;
export const TAIL_WAIT = '25s';
/** Minimum gap between polls that returned nothing, so a fast server can't spin us. */
export const TAIL_IDLE_MS = 1000;

export function validateReceiver(c: SyslogReceiverConfig, existing: SyslogReceiverStatus[], editing: boolean): string[] {
  const e: string[] = [];
  const ie = idError(c.id);
  if (ie) e.push(ie);
  else if (!editing && existing.some((x) => x.config.id === c.id)) e.push(`A receiver with ID ${c.id} already exists`);
  if (c.interfaces.length === 0) e.push('Select at least one interface');
  if (c.port !== undefined && (!Number.isInteger(c.port) || c.port < 1 || c.port > 65535)) e.push('Port must be 1–65535');
  if (!c.udp && !c.tcp) e.push('Enable UDP, TCP or both');
  if (c.max_message !== undefined && (!Number.isInteger(c.max_message) || c.max_message < 480 || c.max_message > 65535)) e.push('Max message must be 480–65535 bytes');
  return e;
}

export function ReceiverForm({ initial, existing, editing, close }: { initial: SyslogReceiverConfig; existing: SyslogReceiverStatus[]; editing: boolean; close: (v: SyslogReceiverConfig | null) => void }) {
  const [c, setC] = useState(initial);
  const [port, setPort] = useState(String(initial.port ?? 5514));
  const [maxMsg, setMaxMsg] = useState(initial.max_message ? String(initial.max_message) : '');
  const cfg: SyslogReceiverConfig = { ...c, port: port ? Number(port) : undefined, max_message: maxMsg ? Number(maxMsg) : undefined };
  if (cfg.port === undefined) delete cfg.port;
  if (cfg.max_message === undefined) delete cfg.max_message;
  const errs = validateReceiver(cfg, existing, editing);
  const mgmt = c.interfaces.filter((n) => isMgmt(interfaces.value, n));
  return (
    <FormFrame title={editing ? `Edit receiver ${c.id}` : 'New syslog receiver'} submitLabel={editing ? 'Apply & restart' : 'Start receiver'} onCancel={() => close(null)} disabled={errs.length > 0} onSubmit={() => close(cfg)}>
      <div class="form-grid">
        <label class="field">
          <span>ID</span>
          <input value={c.id} disabled={editing} onInput={(e) => setC({ ...c, id: e.currentTarget.value.trim() })} aria-label="Receiver ID" />
        </label>
        <label class="field">
          <span>Port (514 is privileged; 5514 recommended)</span>
          <input value={port} onInput={(e) => setPort(e.currentTarget.value.trim())} aria-label="Port" />
        </label>
        <label class="check">
          <input type="checkbox" checked={c.udp} onChange={(e) => setC({ ...c, udp: e.currentTarget.checked })} aria-label="UDP" /> UDP
        </label>
        <label class="check">
          <input type="checkbox" checked={c.tcp} onChange={(e) => setC({ ...c, tcp: e.currentTarget.checked })} aria-label="TCP" /> TCP (octet-counting or LF framing)
        </label>
        <label class="field">
          <span>Max message bytes (optional)</span>
          <input value={maxMsg} onInput={(e) => setMaxMsg(e.currentTarget.value.trim())} aria-label="Max message bytes" />
        </label>
      </div>
      <IfaceChecks label="Listen on" value={c.interfaces} onChange={(v) => setC({ ...c, interfaces: v })} />
      {mgmt.length > 0 && <div class="callout callout-warn small">Receiving on the management interface {mgmt.join(', ')} accepts syslog from anything on that network.</div>}
      <PersistToggle checked={c.persistent} onChange={(persistent) => setC({ ...c, persistent })} />
      <Errors list={errs} />
    </FormFrame>
  );
}

export interface TailFilter {
  receiver: string;
  maxSev: number;
  host: string;
  text: string;
}

export function filterMessages(list: SyslogMessage[], f: TailFilter): SyslogMessage[] {
  const host = f.host.trim().toLowerCase();
  const text = f.text.trim().toLowerCase();
  return list.filter(
    (m) =>
      (!f.receiver || m.receiver === f.receiver) &&
      m.severity <= f.maxSev &&
      (!host || `${m.hostname ?? ''} ${m.remote}`.toLowerCase().includes(host)) &&
      (!text || `${m.app ?? ''} ${m.message}`.toLowerCase().includes(text)),
  );
}

const sleep = (ms: number, signal: AbortSignal) =>
  new Promise<void>((r) => {
    const t = setTimeout(r, ms);
    signal.addEventListener('abort', () => (clearTimeout(t), r()), { once: true });
  });

/** Long-polls messages while `live`; keeps the newest TAIL_MAX. */
export function useTail(live: boolean) {
  const [msgs, setMsgs] = useState<SyslogMessage[]>([]);
  const [missed, setMissed] = useState(0);
  const [err, setErr] = useState<unknown>(null);
  const since = useRef<number | undefined>(undefined);
  useEffect(() => {
    if (!live) return;
    const c = new AbortController();
    void (async () => {
      while (!c.signal.aborted) {
        try {
          const p = await net().syslogMessages({ since: since.current, limit: 200, wait: since.current === undefined ? undefined : TAIL_WAIT }, c.signal);
          if (c.signal.aborted) break;
          const items = p?.items ?? [];
          if (typeof p?.next_seq === 'number') since.current = p.next_seq;
          if (p?.missed) setMissed((m) => m + p.missed!);
          if (items.length) setMsgs((m) => [...m, ...items].slice(-TAIL_MAX));
          setErr(null);
          if (!items.length) await sleep(TAIL_IDLE_MS, c.signal);
        } catch (e) {
          if (c.signal.aborted) break;
          setErr(e);
          await sleep(5000, c.signal);
        }
      }
    })();
    return () => c.abort();
  }, [live]);
  return { msgs, missed, err, clear: () => (setMsgs([]), setMissed(0)) };
}

function Tail({ receivers }: { receivers: SyslogReceiverStatus[] }) {
  const [live, setLive] = useState(true);
  const [f, setF] = useState<TailFilter>({ receiver: '', maxSev: 7, host: '', text: '' });
  const { msgs, missed, err, clear } = useTail(live);
  const shown = filterMessages(msgs, f).slice().reverse();
  return (
    <div class="net-sub">
      <div class="filters">
        <strong class="small">Live messages</strong>
        <button class={`btn btn-xs${live ? ' on' : ''}`} onClick={() => setLive(!live)} aria-pressed={live}>
          {live ? 'Pause' : 'Resume'}
        </button>
        <button class="btn btn-xs" onClick={clear}>
          Clear
        </button>
        <select value={f.receiver} onChange={(e) => setF({ ...f, receiver: e.currentTarget.value })} aria-label="Receiver filter">
          <option value="">All receivers</option>
          {receivers.map((r) => (
            <option value={r.config.id}>{r.config.id}</option>
          ))}
        </select>
        <select value={String(f.maxSev)} onChange={(e) => setF({ ...f, maxSev: Number(e.currentTarget.value) })} aria-label="Minimum severity">
          {SYSLOG_SEVERITIES.map((s, i) => (
            <option value={String(i)}>≥ {s}</option>
          ))}
        </select>
        <input value={f.host} onInput={(e) => setF({ ...f, host: e.currentTarget.value })} placeholder="host / sender" aria-label="Host filter" />
        <input class="search" value={f.text} onInput={(e) => setF({ ...f, text: e.currentTarget.value })} placeholder="text" aria-label="Text filter" />
        <span class="muted small">
          {shown.length}/{msgs.length}
          {missed > 0 && <span class="warn-text"> · {missed} missed (ring overrun)</span>}
        </span>
      </div>
      <ErrorCallout error={err} />
      <div class="net-tail" role="log" aria-label="Syslog messages">
        <table class="table compact mono small">
          <tbody>
            {shown.map((m) => (
              <tr key={m.seq}>
                <td class="nowrap muted" title={m.timestamp ? `sender time ${m.timestamp}` : undefined}>
                  {formatDateTime(m.received)}
                </td>
                <td>
                  <span class={sevClass(m.severity)}>{SYSLOG_SEVERITIES[m.severity] ?? m.severity}</span>
                </td>
                <td class="nowrap">{m.hostname || m.remote}</td>
                <td class="nowrap muted">{m.app}</td>
                <td class="net-wrap">{m.message}</td>
                <td class="nowrap muted">
                  {m.receiver}/{m.transport}
                </td>
              </tr>
            ))}
            {shown.length === 0 && (
              <tr>
                <td class="muted">{live ? 'Waiting for messages…' : 'Paused.'}</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function SyslogCard() {
  const { data, error, reload } = useLoad(() => net().syslogReceivers(), 5000);
  const stats = useLoad(() => net().syslogStats(), 5000);
  const list = data ?? [];
  const edit = async (initial: SyslogReceiverConfig, editing: boolean) => {
    const c = await openDialog<SyslogReceiverConfig | null>((close) => <ReceiverForm initial={initial} existing={list} editing={editing} close={close} />, null, { wide: true });
    if (!c) return;
    if (await attempt(() => net().putSyslogReceiver(c), 'Syslog receiver')) {
      toast(`Receiver ${c.id} ${editing ? 'updated' : 'started'}`, 'success');
      await reload();
    }
  };
  const act = async (r: SyslogReceiverStatus, what: 'start' | 'stop') => {
    if (await attempt(() => (what === 'start' ? net().startSyslogReceiver(r.config.id) : net().stopSyslogReceiver(r.config.id)), `${what} receiver`)) await reload();
  };
  const del = async (r: SyslogReceiverStatus) => {
    const ok = await confirmDialog({ title: `Delete receiver ${r.config.id}?`, confirmLabel: 'Delete', danger: true });
    if (!ok) return;
    if (await attempt(() => net().deleteSyslogReceiver(r.config.id).then(() => true), 'Delete receiver')) await reload();
  };
  const setPersist = async (r: SyslogReceiverStatus, persistent: boolean) => {
    if (await attempt(() => net().putSyslogReceiver({ ...r.config, persistent }), 'Persistence')) await reload();
  };
  const s = stats.data;
  return (
    <Card
      title="Syslog receivers"
      actions={
        <button class="btn btn-sm btn-primary" onClick={() => void edit({ id: 'syslog1', interfaces: [], port: 5514, udp: true, tcp: false, persistent: false }, false)}>
          <Icon name="plus" /> New receiver
        </button>
      }
    >
      <ErrorCallout error={error} />
      {s && (
        <div class="kv small net-kv" aria-label="Syslog stats">
          <span>
            received <b class="mono">{s.received}</b>
          </span>
          <span class={s.dropped_out ? 'warn-text' : ''}>
            dropped <b class="mono">{s.dropped_out}</b>
          </span>
          <span>
            queue <span class="mono">
              {s.out_len}/{s.out_cap}
            </span>
          </span>
          <span>
            ring <span class="mono">{s.ring_size}</span> · last seq <span class="mono">{s.last_seq}</span>
          </span>
        </div>
      )}
      <table class="table" aria-label="Syslog receivers">
        <thead>
          <tr>
            <th />
            <th>ID</th>
            <th>Interfaces</th>
            <th>Listen</th>
            <th class="num">Received</th>
            <th class="num">Dropped</th>
            <th class="num">TCP</th>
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
                {r.config.id} <PersistBadge persistent={r.config.persistent} />
              </td>
              <td class="mono small">
                {r.config.interfaces.map((n) => (
                  <span>
                    {n} {isMgmt(interfaces.value, n) && <MgmtBadge />}{' '}
                  </span>
                ))}
              </td>
              <td class="mono small">
                {(r.listen ?? []).join(', ') || `${r.config.udp ? 'udp ' : ''}${r.config.tcp ? 'tcp ' : ''}:${r.config.port ?? 514}`}
                {r.error && <div class="err">{r.error}</div>}
              </td>
              <td class="num mono">{r.stats.received}</td>
              <td class="num mono">{r.stats.dropped + r.stats.oversize + r.stats.errors}</td>
              <td class="num mono" title={`${r.stats.tcp_rejected} rejected`}>
                {r.stats.tcp_conns}
              </td>
              <td class="actions">
                <PersistToggle checked={r.config.persistent} onChange={(v) => void setPersist(r, v)} label="Persistent" />
                {r.state === 'running' ? (
                  <button class="btn btn-xs" onClick={() => void act(r, 'stop')} aria-label={`Stop ${r.config.id}`}>
                    Stop
                  </button>
                ) : (
                  <button class="btn btn-xs btn-primary" onClick={() => void act(r, 'start')} aria-label={`Start ${r.config.id}`}>
                    Start
                  </button>
                )}
                <button class="icon-btn" aria-label={`Edit ${r.config.id}`} title="Edit" onClick={() => void edit(r.config, true)}>
                  <Icon name="edit" />
                </button>
                <button class="icon-btn" aria-label={`Delete ${r.config.id}`} title="Delete" onClick={() => void del(r)}>
                  <Icon name="trash" />
                </button>
              </td>
            </tr>
          ))}
          {data && list.length === 0 && (
            <tr>
              <td colSpan={8} class="muted">
                No receivers.
              </td>
            </tr>
          )}
        </tbody>
      </table>
      <Tail receivers={list} />
    </Card>
  );
}
