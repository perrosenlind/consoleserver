// Client for the network, services and capture endpoints. JSON calls go through the
// shared ApiClient (headers, error envelope, Idempotency-Key). Streaming NDJSON,
// multipart upload and plain-text responses need the raw Response, so those use an
// injectable fetch with the same headers and the same error mapping.

import { ApiClient, ApiError, type FetchLike } from '../../api/client';
import type { ErrorBody } from '../../api/types';
import { api } from '../../state/services';
import type {
  Capture,
  CaptureSpec,
  ChangeOpts,
  ChangeResult,
  ConvertFormat,
  ConvertResult,
  ConvertStats,
  DhcpLease,
  DnsmasqSpec,
  DnsmasqStatus,
  FilterValidation,
  GoDuration,
  NatRule,
  NatStatus,
  Neighbor,
  NetInterface,
  NtpConfig,
  NtpStatus,
  Page,
  PcapFile,
  PcapLimitsResponse,
  Ring,
  RingSpec,
  ServiceApRequest,
  ServiceApStatus,
  StaticRequest,
  SyslogMessagePage,
  SyslogReceiverConfig,
  SyslogReceiverStatus,
  SyslogStats,
  ToolEvent,
  ToolName,
  Transaction,
  VlanRequest,
  WifiApRequest,
  WifiApStatus,
} from './types';

const enc = encodeURIComponent;

export const NET = '/network';
export const SVC = '/services';
/** Packet captures, rings and capture files live under /api/v1/pcap/*. */
export const PCAP = '/pcap';
/** Console-output → PCAP conversion is the one capture route under /api/v1/captures. */
export const CAPTURES_CONVERT = '/captures/convert';

const STATUS_CODE: Record<number, ErrorBody['code']> = {
  400: 'invalid_argument',
  403: 'forbidden' as ErrorBody['code'],
  404: 'not_found',
  409: 'conflict',
  429: 'resource_limit',
  503: 'unavailable',
};

function isEnvelope(v: unknown): v is { error: ErrorBody } {
  if (typeof v !== 'object' || v === null || !('error' in v)) return false;
  const e = (v as { error: unknown }).error;
  return typeof e === 'object' && e !== null && typeof (e as ErrorBody).code === 'string';
}

/** Turns a non-2xx (or error-envelope) response body into an ApiError. */
export function responseError(status: number, text: string): ApiError {
  let parsed: unknown;
  try {
    parsed = text ? JSON.parse(text) : undefined;
  } catch {
    parsed = undefined;
  }
  if (isEnvelope(parsed)) return new ApiError(status, parsed.error);
  return new ApiError(status, {
    code: STATUS_CODE[status] ?? (status >= 500 ? 'internal' : 'invalid_argument'),
    message: text && parsed === undefined ? text.slice(0, 300) : `HTTP ${status}`,
  });
}

/**
 * Splits an NDJSON byte stream into parsed lines. Partial lines are buffered across
 * chunks; blank lines are skipped; a line that is not JSON is reported as
 * {type:"text", text}.
 */
export async function readNdjson(body: ReadableStream<Uint8Array>, onLine: (v: unknown) => void): Promise<void> {
  const reader = body.getReader();
  const dec = new TextDecoder();
  let buf = '';
  const flush = (line: string) => {
    const t = line.trim();
    if (!t) return;
    let v: unknown;
    try {
      v = JSON.parse(t);
    } catch {
      v = { type: 'text', text: t };
    }
    onLine(v);
  };
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let i: number;
    while ((i = buf.indexOf('\n')) >= 0) {
      flush(buf.slice(0, i));
      buf = buf.slice(i + 1);
    }
  }
  buf += dec.decode();
  flush(buf);
}

export interface ToolRun {
  events: ToolEvent[];
  summary?: ToolEvent;
}

function num(v: unknown): number {
  return typeof v === 'number' && Number.isFinite(v) ? v : 0;
}

/**
 * Normalizes the convert response. The endpoint is being built concurrently; accept
 * {file:{path,name,size}, stats:{...}} and flat {path, name, ...} variants, and both
 * snake_case and Go-default PascalCase stats keys.
 */
export function normalizeConvert(raw: unknown): ConvertResult {
  const r = (raw ?? {}) as Record<string, unknown>;
  const file = (typeof r.file === 'object' && r.file !== null ? r.file : r) as Record<string, unknown>;
  const s = ((r.stats ?? r.Stats ?? {}) as Record<string, unknown>) || {};
  const pick = (snake: string, pascal: string) => s[snake] ?? s[pascal];
  const reasons = (pick('skip_reasons', 'SkipReasons') ?? {}) as Record<string, unknown>;
  const stats: ConvertStats = {
    lines: num(pick('lines', 'Lines')),
    long_lines: num(pick('long_lines', 'LongLines')),
    packets: num(pick('packets', 'Packets') ?? r.packets),
    bytes: num(pick('bytes', 'Bytes')),
    truncated: num(pick('truncated', 'Truncated')),
    synthesized: num(pick('synthesized', 'Synthesized')),
    skipped: num(pick('skipped', 'Skipped') ?? r.skipped_lines),
    skip_reasons: Object.fromEntries(Object.entries(reasons).map(([k, v]) => [k, num(v)])),
    interfaces: Array.isArray(pick('interfaces', 'Interfaces')) ? (pick('interfaces', 'Interfaces') as string[]) : [],
  };
  let path = String(file.path ?? r.file_path ?? file.name ?? '');
  path = path.replace(/^\/+/, '').replace(/^files\//, '');
  const name = String(file.name ?? path.split('/').pop() ?? '');
  return {
    path,
    name,
    size: typeof file.size === 'number' ? file.size : undefined,
    parser: typeof r.parser === 'string' ? r.parser : typeof r.converter === 'string' ? r.converter : undefined,
    format: typeof r.format === 'string' ? r.format : undefined,
    stats,
  };
}

export class NetApi {
  constructor(
    readonly api: ApiClient,
    private readonly fetchImpl: FetchLike = (i, init) => globalThis.fetch(i, init),
  ) {}

  private async raw(method: string, path: string, init: { body?: BodyInit; json?: unknown; accept?: string; query?: Record<string, string | number | boolean | undefined>; signal?: AbortSignal } = {}): Promise<Response> {
    const h = this.api.headers(init.accept ? { Accept: init.accept } : undefined);
    let body = init.body;
    if (init.json !== undefined) {
      h['Content-Type'] = 'application/json';
      body = JSON.stringify(init.json);
    }
    if (method === 'POST') h['Idempotency-Key'] = globalThis.crypto?.randomUUID?.() ?? String(Date.now()) + Math.random();
    let res: Response;
    try {
      res = await this.fetchImpl(this.api.url(path, init.query), { method, headers: h, body, signal: init.signal, credentials: 'same-origin' });
    } catch (err) {
      if ((err as { name?: string })?.name === 'AbortError') throw err;
      throw new ApiError(0, { code: 'unavailable', message: 'network error: ' + String((err as Error)?.message ?? err) });
    }
    if (!res.ok) throw responseError(res.status, await res.text());
    return res;
  }

  // ---- interfaces ----
  async interfaces(): Promise<NetInterface[]> {
    return (await this.api.get<Page<NetInterface>>(`${NET}/interfaces`))?.items ?? [];
  }
  setStatic(name: string, req: StaticRequest) {
    return this.api.put<ChangeResult>(`${NET}/interfaces/${enc(name)}/static`, req);
  }
  startDhcp(name: string, opts: ChangeOpts) {
    return this.api.post<ChangeResult>(`${NET}/interfaces/${enc(name)}/dhcp`, opts);
  }
  stopDhcp(name: string, revertAfter?: GoDuration) {
    return this.api.del<ChangeResult>(`${NET}/interfaces/${enc(name)}/dhcp`, undefined, { query: { revert_after: revertAfter } });
  }
  setLink(name: string, up: boolean, revertAfter?: GoDuration) {
    return this.api.put<ChangeResult>(`${NET}/interfaces/${enc(name)}/link`, revertAfter ? { up, revert_after: revertAfter } : { up });
  }
  createVlan(req: VlanRequest) {
    return this.api.post<NetInterface>(`${NET}/vlans`, req);
  }
  deleteVlan(name: string, revertAfter?: GoDuration) {
    return this.api.del<ChangeResult>(`${NET}/vlans/${enc(name)}`, undefined, { query: { revert_after: revertAfter } });
  }
  async transactions(): Promise<Transaction[]> {
    return (await this.api.get<Page<Transaction>>(`${NET}/transactions`))?.items ?? [];
  }
  transaction(id: string) {
    return this.api.get<Transaction>(`${NET}/transactions/${enc(id)}`);
  }
  confirmTx(id: string) {
    return this.api.post<Transaction>(`${NET}/transactions/${enc(id)}/confirm`, {});
  }
  revertTx(id: string) {
    return this.api.post<Transaction>(`${NET}/transactions/${enc(id)}/revert`, {});
  }

  // ---- tools ----
  /** Runs a tool with NDJSON streaming; onEvent sees every event and the summary. */
  async runTool(tool: ToolName, req: object, onEvent: (e: ToolEvent) => void, signal?: AbortSignal): Promise<ToolRun> {
    const res = await this.raw('POST', `${NET}/tools/${tool}`, { json: req, accept: 'application/x-ndjson', query: { stream: 1 }, signal });
    const out: ToolRun = { events: [] };
    let failure: ApiError | undefined;
    const handle = (v: unknown) => {
      if (isEnvelope(v)) {
        failure = new ApiError(res.status, v.error);
        return;
      }
      let e = v as ToolEvent;
      // Tolerate a {"summary":{...}} wrapper (the aggregated form's shape).
      if (e && e.type === undefined && typeof e.summary === 'object' && e.summary !== null) e = { type: 'summary', ...(e.summary as object) };
      if (e && e.type === 'summary') out.summary = e;
      else out.events.push(e);
      onEvent(e);
    };
    if (res.body) await readNdjson(res.body, handle);
    else {
      // Non-streaming fallback: aggregated {events, summary}.
      const agg = JSON.parse((await res.text()) || '{}') as { events?: ToolEvent[]; summary?: ToolEvent };
      for (const e of agg.events ?? []) handle(e);
      if (agg.summary) handle(agg.summary);
    }
    if (failure) throw failure;
    return out;
  }
  async neighbors(iface?: string): Promise<Neighbor[]> {
    return (await this.api.get<Page<Neighbor>>(`${NET}/tools/neighbors`, { query: { iface } }))?.items ?? [];
  }

  // ---- dnsmasq ----
  async dnsmasq(): Promise<DnsmasqStatus[]> {
    return (await this.api.get<Page<DnsmasqStatus>>(`${SVC}/dnsmasq`))?.items ?? [];
  }
  putDnsmasq(spec: DnsmasqSpec) {
    return this.api.post<DnsmasqStatus>(`${SVC}/dnsmasq`, spec);
  }
  deleteDnsmasq(id: string) {
    return this.api.del(`${SVC}/dnsmasq/${enc(id)}`);
  }
  async leases(id: string): Promise<DhcpLease[]> {
    return (await this.api.get<Page<DhcpLease>>(`${SVC}/dnsmasq/${enc(id)}/leases`))?.items ?? [];
  }

  // ---- NAT ----
  nat() {
    return this.api.get<NatStatus>(`${SVC}/nat`);
  }
  putNat(rule: NatRule) {
    return this.api.post<NatRule>(`${SVC}/nat`, rule);
  }
  deleteNat(id: string) {
    return this.api.del(`${SVC}/nat/${enc(id)}`);
  }
  async natRuleset(): Promise<string> {
    return (await this.raw('GET', `${SVC}/nat/ruleset`, { accept: 'text/plain' })).text();
  }

  // ---- Wi-Fi AP ----
  async wifiAps(): Promise<WifiApStatus[]> {
    return (await this.api.get<Page<WifiApStatus>>(`${SVC}/wifiap`))?.items ?? [];
  }
  createWifiAp(req: WifiApRequest) {
    return this.api.post<WifiApStatus>(`${SVC}/wifiap`, req);
  }
  deleteWifiAp(id: string) {
    return this.api.del(`${SVC}/wifiap/${enc(id)}`);
  }
  wifiApSecret(id: string, passphrase: string) {
    return this.api.post<WifiApStatus>(`${SVC}/wifiap/${enc(id)}/secret`, { passphrase });
  }
  async serviceAps(): Promise<ServiceApStatus[]> {
    return (await this.api.get<Page<ServiceApStatus>>(`${SVC}/service-ap`))?.items ?? [];
  }
  createServiceAp(req: ServiceApRequest) {
    return this.api.post<ServiceApStatus>(`${SVC}/service-ap`, req);
  }
  deleteServiceAp(id: string) {
    return this.api.del(`${SVC}/service-ap/${enc(id)}`);
  }
  serviceApSecret(id: string, passphrase: string) {
    return this.api.post<ServiceApStatus>(`${SVC}/service-ap/${enc(id)}/secret`, { passphrase });
  }

  // ---- NTP ----
  ntp() {
    return this.api.get<NtpStatus>(`${SVC}/ntp`);
  }
  putNtp(cfg: NtpConfig) {
    return this.api.put<NtpStatus>(`${SVC}/ntp/config`, cfg);
  }
  putTimezone(timezone: string) {
    return this.api.put<{ timezone: string }>(`${SVC}/ntp/timezone`, { timezone });
  }

  // ---- syslog ----
  async syslogReceivers(): Promise<SyslogReceiverStatus[]> {
    return (await this.api.get<Page<SyslogReceiverStatus>>(`${SVC}/syslog/receivers`))?.items ?? [];
  }
  putSyslogReceiver(cfg: SyslogReceiverConfig) {
    return this.api.put<SyslogReceiverStatus>(`${SVC}/syslog/receivers/${enc(cfg.id)}`, cfg);
  }
  deleteSyslogReceiver(id: string) {
    return this.api.del(`${SVC}/syslog/receivers/${enc(id)}`);
  }
  startSyslogReceiver(id: string) {
    return this.api.post<SyslogReceiverStatus>(`${SVC}/syslog/receivers/${enc(id)}/start`, {});
  }
  stopSyslogReceiver(id: string) {
    return this.api.post<SyslogReceiverStatus>(`${SVC}/syslog/receivers/${enc(id)}/stop`, {});
  }
  syslogStats() {
    return this.api.get<SyslogStats>(`${SVC}/syslog/stats`);
  }
  syslogMessages(q: { since?: number; limit?: number; wait?: GoDuration }, signal?: AbortSignal) {
    return this.api.get<SyslogMessagePage>(`${SVC}/syslog/messages`, { query: q, signal });
  }

  // ---- packet capture ----
  pcapLimits() {
    return this.api.get<PcapLimitsResponse>(`${PCAP}/limits`);
  }
  validateFilter(filter: string, iface?: string, signal?: AbortSignal) {
    return this.api.request<FilterValidation>('POST', `${PCAP}/validate-filter`, iface ? { interface: iface, filter } : { filter }, { signal });
  }
  async captures(): Promise<Capture[]> {
    return (await this.api.get<Page<Capture>>(`${PCAP}/captures`))?.items ?? [];
  }
  startCapture(spec: CaptureSpec) {
    return this.api.post<Capture>(`${PCAP}/captures`, spec);
  }
  stopCapture(id: string) {
    return this.api.post<Capture>(`${PCAP}/captures/${enc(id)}/stop`, {});
  }
  deleteCapture(id: string, keepFile = true) {
    return this.api.del(`${PCAP}/captures/${enc(id)}`, undefined, { query: { keep_file: keepFile ? 1 : undefined } });
  }
  captureFileUrl(id: string) {
    return this.api.url(`${PCAP}/captures/${enc(id)}/file`);
  }
  async rings(): Promise<Ring[]> {
    return (await this.api.get<Page<Ring>>(`${PCAP}/rings`))?.items ?? [];
  }
  createRing(spec: RingSpec) {
    return this.api.post<Ring>(`${PCAP}/rings`, spec);
  }
  triggerRing(id: string) {
    return this.api.post<Ring>(`${PCAP}/rings/${enc(id)}/trigger`, {});
  }
  stopRing(id: string) {
    return this.api.post<Ring>(`${PCAP}/rings/${enc(id)}/stop`, {});
  }
  deleteRing(id: string) {
    return this.api.del(`${PCAP}/rings/${enc(id)}`);
  }
  async pcapFiles(): Promise<PcapFile[]> {
    return (await this.api.get<Page<PcapFile>>(`${PCAP}/files`))?.items ?? [];
  }
  pcapFileUrl(name: string) {
    return this.api.url(`${PCAP}/files/${enc(name)}`);
  }
  deletePcapFile(name: string) {
    return this.api.del(`${PCAP}/files/${enc(name)}`);
  }

  // ---- console → PCAP ----
  async convertText(text: string, format: ConvertFormat, name?: string): Promise<ConvertResult> {
    const fd = new FormData();
    fd.append('file', new Blob([text], { type: 'text/plain' }), 'console.txt');
    fd.append('format', format);
    if (name) fd.append('name', name);
    const res = await this.raw('POST', CAPTURES_CONVERT, { body: fd });
    return normalizeConvert(JSON.parse((await res.text()) || '{}'));
  }
  async convertSession(req: { session_id: string; from?: string; to?: string; format: ConvertFormat; name?: string }): Promise<ConvertResult> {
    return normalizeConvert(await this.api.post<unknown>(CAPTURES_CONVERT, req));
  }
  /** Download URL for a file under the file-manager root (docs/06-rest-api.md §5.8). */
  filesContentUrl(path: string) {
    return this.api.url('/files/content', { path });
  }
}

let override: NetApi | null = null;
let cached: { api: ApiClient; net: NetApi } | null = null;

/** The NetApi bound to the current services().api (tests may inject one). */
export function net(): NetApi {
  if (override) return override;
  const a = api();
  if (!cached || cached.api !== a) cached = { api: a, net: new NetApi(a) };
  return cached.net;
}

export function setNetApi(n: NetApi | null): void {
  override = n;
}
