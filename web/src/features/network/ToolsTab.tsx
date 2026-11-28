// Network tools: ping, traceroute, DNS lookup, TCP port test (streamed NDJSON) and
// the neighbour (ARP/NDP) table.

import { useEffect, useRef, useState } from 'preact/hooks';
import { Icon } from '../../ui/Icon';
import { net } from './api';
import { ErrorCallout, Errors, IfaceSelect, StateDot } from './common';
import type { DnsRecord, DnsSummary, HopEvent, Neighbor, PingEvent, PingSummary, TcpSummary, ToolEvent, ToolName, TraceSummary } from './types';
import { durationError, fmtRtt, isIP } from './util';

export const MAX_EVENTS = 2000;

/** Interface value meaning "let the routing table choose"; the backend requires an explicit value. */
export const ANY_IFACE = 'auto';

export interface RunState {
  running: boolean;
  events: ToolEvent[];
  summary?: ToolEvent;
  error?: unknown;
  stopped?: boolean;
  tool?: ToolName;
}

/** Drives one streamed tool run; stop() aborts the request. */
export function useToolRun() {
  const [st, setSt] = useState<RunState>({ running: false, events: [] });
  const ctrl = useRef<AbortController | null>(null);
  useEffect(() => () => ctrl.current?.abort(), []);
  const start = async (tool: ToolName, req: object) => {
    ctrl.current?.abort();
    const c = new AbortController();
    ctrl.current = c;
    setSt({ running: true, events: [], tool });
    try {
      await net().runTool(
        tool,
        req,
        (e) => {
          if (c.signal.aborted) return;
          setSt((s) => (e.type === 'summary' ? { ...s, summary: e } : { ...s, events: s.events.length >= MAX_EVENTS ? [...s.events.slice(1), e] : [...s.events, e] }));
        },
        c.signal,
      );
      if (!c.signal.aborted) setSt((s) => ({ ...s, running: false }));
    } catch (e) {
      if ((e as { name?: string })?.name === 'AbortError' || c.signal.aborted) setSt((s) => ({ ...s, running: false, stopped: true }));
      else setSt((s) => ({ ...s, running: false, error: e }));
    } finally {
      if (ctrl.current === c) ctrl.current = null;
    }
  };
  const stop = () => {
    const c = ctrl.current;
    if (!c) return;
    c.abort();
    setSt((s) => ({ ...s, running: false, stopped: true }));
  };
  return { st, start, stop };
}

export function hostError(h: string): string | null {
  const t = h.trim();
  if (!t) return 'Host is required';
  if (isIP(t)) return null;
  if (!/^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,62})(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,62}))*\.?$/.test(t)) return 'Not a valid host name or IP address';
  return null;
}

function RunBar({ running, onStop, disabled, label }: { running: boolean; onStop: () => void; disabled: boolean; label: string }) {
  return (
    <div class="row gap net-runbar">
      {running ? (
        <button type="button" class="btn btn-danger" onClick={onStop}>
          <Icon name="x" /> Stop
        </button>
      ) : (
        <button type="submit" class="btn btn-primary" disabled={disabled}>
          <Icon name="bolt" /> {label}
        </button>
      )}
      {running && (
        <span class="small muted" aria-live="polite">
          <span class="dot st-warn pulse" /> running…
        </span>
      )}
    </div>
  );
}

function Num({ label, value, onInput, placeholder, w }: { label: string; value: string; onInput: (v: string) => void; placeholder?: string; w?: string }) {
  return (
    <label class="field" style={w ? { width: w } : undefined}>
      <span>{label}</span>
      <input value={value} onInput={(e) => onInput(e.currentTarget.value)} placeholder={placeholder} aria-label={label} />
    </label>
  );
}

export function PingTool() {
  const { st, start, stop } = useToolRun();
  const [host, setHost] = useState('');
  const [iface, setIface] = useState(ANY_IFACE);
  const [count, setCount] = useState('4');
  const [interval, setInterval_] = useState('1s');
  const [size, setSize] = useState('56');
  const [v6, setV6] = useState(false);
  const c = Number(count);
  const sz = Number(size);
  const errs = [
    host ? hostError(host) : null,
    !Number.isInteger(c) || c < 1 || c > 100 ? 'Count must be 1–100' : null,
    durationError(interval, 200, 10_000, 'Interval'),
    !Number.isInteger(sz) || sz < 8 || sz > 1400 ? 'Size must be 8–1400 bytes' : null,
  ];
  const ok = !!host.trim() && errs.every((x) => !x);
  const sum = st.summary as PingSummary | undefined;
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (ok) void start('ping', { host: host.trim(), iface: iface || ANY_IFACE, count: c, interval: interval.trim() || undefined, size: sz, ...(v6 ? { ipv6: true } : {}) });
      }}
    >
      <div class="net-toolform">
        <Num label="Host" value={host} onInput={setHost} placeholder="192.0.2.1 or host.example" w="220px" />
        <IfaceSelect value={iface} onChange={setIface} anyLabel="Any (routing table)" anyValue={ANY_IFACE} filter={(i) => i.kind !== 'loopback'} />
        <Num label="Count" value={count} onInput={setCount} w="70px" />
        <Num label="Interval" value={interval} onInput={setInterval_} w="80px" />
        <Num label="Size" value={size} onInput={setSize} w="70px" />
        <label class="check">
          <input type="checkbox" checked={v6} onChange={(e) => setV6(e.currentTarget.checked)} aria-label="IPv6" /> IPv6
        </label>
        <RunBar running={st.running} onStop={stop} disabled={!ok} label="Ping" />
      </div>
      <Errors list={errs} />
      <ErrorCallout error={st.error} />
      <div class="net-output" aria-live="polite">
        <table class="table compact mono" aria-label="Ping replies">
          <tbody>
            {(st.events as unknown as PingEvent[]).map((e) => (
              <tr class={e.type === 'timeout' ? 'net-timeout' : ''}>
                <td class="num">seq {e.seq}</td>
                <td>{e.type === 'timeout' ? 'timeout' : `${e.bytes ?? ''} bytes from ${e.from ?? ''}`}</td>
                <td class="num">{e.type === 'reply' ? fmtRtt(e.rtt_ms) : ''}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {sum && (
          <div class="net-summary mono small">
            {sum.host} ({sum.addr}): {sum.sent} sent, {sum.received} received, {sum.loss_pct}% loss · rtt min/avg/max {fmtRtt(sum.min_ms)} / {fmtRtt(sum.avg_ms)} / {fmtRtt(sum.max_ms)}
          </div>
        )}
        {st.stopped && <div class="muted small">Stopped.</div>}
      </div>
    </form>
  );
}

export function TracerouteTool() {
  const { st, start, stop } = useToolRun();
  const [host, setHost] = useState('');
  const [iface, setIface] = useState(ANY_IFACE);
  const [hops, setHops] = useState('30');
  const [wait, setWait] = useState('2s');
  const [v6, setV6] = useState(false);
  const h = Number(hops);
  const errs = [host ? hostError(host) : null, !Number.isInteger(h) || h < 1 || h > 64 ? 'Max hops must be 1–64' : null, durationError(wait, 1000, 10_000, 'Wait')];
  const ok = !!host.trim() && errs.every((x) => !x);
  const sum = st.summary as TraceSummary | undefined;
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (ok) void start('traceroute', { host: host.trim(), iface: iface || ANY_IFACE, max_hops: h, wait: wait.trim() || undefined, ...(v6 ? { ipv6: true } : {}) });
      }}
    >
      <div class="net-toolform">
        <Num label="Host" value={host} onInput={setHost} placeholder="198.51.100.20" w="220px" />
        <IfaceSelect value={iface} onChange={setIface} anyLabel="Any (routing table)" anyValue={ANY_IFACE} filter={(i) => i.kind !== 'loopback'} />
        <Num label="Max hops" value={hops} onInput={setHops} w="80px" />
        <Num label="Wait" value={wait} onInput={setWait} w="70px" />
        <label class="check">
          <input type="checkbox" checked={v6} onChange={(e) => setV6(e.currentTarget.checked)} aria-label="IPv6" /> IPv6
        </label>
        <RunBar running={st.running} onStop={stop} disabled={!ok} label="Trace" />
      </div>
      <Errors list={errs} />
      <ErrorCallout error={st.error} />
      <div class="net-output">
        {sum?.header && <div class="muted small mono">{sum.header}</div>}
        <table class="table compact mono" aria-label="Traceroute hops">
          <tbody>
            {(st.events as unknown as HopEvent[]).map((e) => (
              <tr>
                <td class="num">{e.ttl}</td>
                <td>{e.timeout ? '*' : (e.addr ?? '?')}</td>
                <td class="num">{e.timeout ? '' : fmtRtt(e.rtt_ms)}</td>
                <td class="muted">{e.note}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {sum && (
          <div class="net-summary mono small">
            {sum.host}: {sum.hops} hops, {sum.reached ? 'destination reached' : 'destination not reached'}
          </div>
        )}
        {st.stopped && <div class="muted small">Stopped.</div>}
      </div>
    </form>
  );
}

export const DNS_TYPES = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME', 'PTR', 'SOA', 'SRV', 'ANY'];

export function DnsTool() {
  const { st, start, stop } = useToolRun();
  const [name, setName] = useState('');
  const [type, setType] = useState('A');
  const [server, setServer] = useState('');
  const [transport, setTransport] = useState<'udp' | 'tcp'>('udp');
  const [iface, setIface] = useState(ANY_IFACE);
  const errs = [server.trim() && !/^[^\s]+$/.test(server) ? 'Server: an address, optionally with :port' : null];
  const ok = !!name.trim() && errs.every((x) => !x);
  const sum = st.summary as DnsSummary | undefined;
  const records = st.events.filter((e) => e.type === 'record') as unknown as DnsRecord[];
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (ok) void start('dns', { name: name.trim(), type, ...(server.trim() ? { server: server.trim() } : {}), transport, iface: iface || ANY_IFACE });
      }}
    >
      <div class="net-toolform">
        <Num label="Name" value={name} onInput={setName} placeholder="fortimanager.lab" w="220px" />
        <label class="field">
          <span>Type</span>
          <select value={type} onChange={(e) => setType(e.currentTarget.value)} aria-label="Record type">
            {DNS_TYPES.map((t) => (
              <option value={t}>{t}</option>
            ))}
          </select>
        </label>
        <Num label="Server (default: system resolver)" value={server} onInput={setServer} placeholder="192.0.2.53" w="200px" />
        <label class="field">
          <span>Transport</span>
          <select value={transport} onChange={(e) => setTransport(e.currentTarget.value as 'udp' | 'tcp')} aria-label="Transport">
            <option value="udp">UDP</option>
            <option value="tcp">TCP</option>
          </select>
        </label>
        <IfaceSelect value={iface} onChange={setIface} anyLabel="Any" anyValue={ANY_IFACE} filter={(i) => i.kind !== 'loopback'} />
        <RunBar running={st.running} onStop={stop} disabled={!ok} label="Lookup" />
      </div>
      <Errors list={errs} />
      <ErrorCallout error={st.error} />
      <div class="net-output">
        {sum && (
          <div class="net-summary mono small">
            {sum.name} {sum.qtype} @ {sum.server}: <b class={sum.rcode === 'NOERROR' ? 'state-active' : 'err'}>{sum.rcode}</b> in {fmtRtt(sum.rtt_ms)}
            {sum.truncated && ' (truncated)'}
          </div>
        )}
        {records.length > 0 && (
          <table class="table compact" aria-label="DNS records">
            <thead>
              <tr>
                <th>Section</th>
                <th>Name</th>
                <th>Type</th>
                <th class="num">TTL</th>
                <th>Data</th>
              </tr>
            </thead>
            <tbody>
              {records.map((r) => (
                <tr>
                  <td class="small muted">{r.section}</td>
                  <td class="mono">{r.name}</td>
                  <td class="mono">{r.rr_type}</td>
                  <td class="num mono">{r.ttl}</td>
                  <td class="mono net-wrap">{r.data}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {sum && records.length === 0 && <div class="muted small">No records.</div>}
        {st.stopped && <div class="muted small">Stopped.</div>}
      </div>
    </form>
  );
}

export function TcpTool() {
  const { st, start, stop } = useToolRun();
  const [host, setHost] = useState('');
  const [port, setPort] = useState('443');
  const [iface, setIface] = useState(ANY_IFACE);
  const [timeout, setTimeout_] = useState('5s');
  const [v6, setV6] = useState(false);
  const p = Number(port);
  const errs = [host ? hostError(host) : null, !Number.isInteger(p) || p < 1 || p > 65535 ? 'Port must be 1–65535' : null, durationError(timeout, 1, 30_000, 'Timeout')];
  const ok = !!host.trim() && errs.every((x) => !x);
  const sum = st.summary as TcpSummary | undefined;
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (ok) void start('tcp-test', { host: host.trim(), port: p, iface: iface || ANY_IFACE, timeout: timeout.trim() || undefined, ...(v6 ? { ipv6: true } : {}) });
      }}
    >
      <div class="net-toolform">
        <Num label="Host" value={host} onInput={setHost} placeholder="192.0.2.10" w="220px" />
        <Num label="Port" value={port} onInput={setPort} w="80px" />
        <IfaceSelect value={iface} onChange={setIface} anyLabel="Any (routing table)" anyValue={ANY_IFACE} filter={(i) => i.kind !== 'loopback'} />
        <Num label="Timeout" value={timeout} onInput={setTimeout_} w="70px" />
        <label class="check">
          <input type="checkbox" checked={v6} onChange={(e) => setV6(e.currentTarget.checked)} aria-label="IPv6" /> IPv6
        </label>
        <RunBar running={st.running} onStop={stop} disabled={!ok} label="Test" />
      </div>
      <Errors list={errs} />
      <ErrorCallout error={st.error} />
      {sum && (
        <div class={`net-summary net-tcp ${sum.open ? 'ok' : 'bad'}`} role="status">
          <StateDot state={sum.result} /> <b class="mono">{sum.result.toUpperCase()}</b>{' '}
          <span class="mono small">
            {sum.host}
            {sum.addr && sum.addr !== sum.host ? ` (${sum.addr})` : ''}:{sum.port}
            {sum.rtt_ms !== undefined && ` · ${fmtRtt(sum.rtt_ms)}`}
            {sum.local && ` · from ${sum.local}`}
            {sum.error && ` · ${sum.error}`}
          </span>
        </div>
      )}
      {st.stopped && <div class="muted small">Stopped.</div>}
    </form>
  );
}

export function NeighborsTool() {
  const [iface, setIface] = useState('');
  const [items, setItems] = useState<Neighbor[] | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [q, setQ] = useState('');
  const load = async (ifc = iface) => {
    try {
      setItems(await net().neighbors(ifc || undefined));
      setErr(null);
    } catch (e) {
      setErr(e);
    }
  };
  useEffect(() => {
    void load(iface);
  }, [iface]);
  const ql = q.trim().toLowerCase();
  const shown = (items ?? []).filter((n) => !ql || `${n.ip} ${n.mac ?? ''} ${n.link} ${n.state}`.toLowerCase().includes(ql));
  return (
    <div>
      <div class="net-toolform">
        <IfaceSelect value={iface} onChange={setIface} anyLabel="All interfaces" />
        <label class="field">
          <span>Filter</span>
          <input value={q} onInput={(e) => setQ(e.currentTarget.value)} placeholder="ip, mac, state" aria-label="Filter neighbours" />
        </label>
        <button class="btn" onClick={() => void load()}>
          <Icon name="refresh" /> Refresh
        </button>
      </div>
      <ErrorCallout error={err} />
      <table class="table compact" aria-label="Neighbour table">
        <thead>
          <tr>
            <th />
            <th>IP</th>
            <th>MAC</th>
            <th>Interface</th>
            <th>State</th>
          </tr>
        </thead>
        <tbody>
          {shown.map((n) => (
            <tr>
              <td>
                <StateDot state={n.state} />
              </td>
              <td class="mono">{n.ip}</td>
              <td class="mono">{n.mac ?? <span class="muted">—</span>}</td>
              <td class="mono">{n.link}</td>
              <td class="small">{n.state}</td>
            </tr>
          ))}
          {items && shown.length === 0 && (
            <tr>
              <td colSpan={5} class="muted">
                No entries.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

const TOOLS = [
  { id: 'ping', label: 'Ping', C: PingTool },
  { id: 'traceroute', label: 'Traceroute', C: TracerouteTool },
  { id: 'dns', label: 'DNS lookup', C: DnsTool },
  { id: 'tcp', label: 'TCP port test', C: TcpTool },
  { id: 'neighbors', label: 'ARP / neighbours', C: NeighborsTool },
] as const;

export function ToolsTab() {
  const [tool, setTool] = useState<string>('ping');
  const t = TOOLS.find((x) => x.id === tool) ?? TOOLS[0];
  return (
    <div>
      <div class="seg" role="tablist" aria-label="Network tool">
        {TOOLS.map((x) => (
          <button role="tab" aria-selected={x.id === tool} class={x.id === tool ? 'on' : ''} onClick={() => setTool(x.id)}>
            {x.label}
          </button>
        ))}
      </div>
      <section class="card">
        <t.C key={t.id} />
      </section>
    </div>
  );
}
