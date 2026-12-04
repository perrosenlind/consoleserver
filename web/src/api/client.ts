// Typed client for the public REST API (docs/02-interfaces.md §5, M1 scope).

import { bytesToB64, textToB64 } from '../util/base64';
import type {
  Adapter,
  AdapterPatch,
  AdapterPatchResult,
  BaudDetectRequest,
  BaudDetectResult,
  Bookmark,
  WorkspaceRecord,
  CsdEvent,
  Device,
  DeviceInput,
  ErrorBody,
  ErrorCode,
  GoDuration,
  Group,
  GroupInput,
  HealthResponse,
  Lease,
  ModemLines,
  OpenSessionRequest,
  OutputResponse,
  Page,
  SerialSettings,
  Session,
  SystemInfo,
  TXMode,
  USBNode,
} from './types';

export const API_BASE = '/api/v1';

/** GET /api/v1/events filters (internal/app/events/http.go). */
export interface EventQuery {
  since?: string;
  /** Comma-separated list. */
  category?: string;
  min_severity?: string;
  q?: string;
  limit?: number;
  order?: 'desc';
}

/** Every non-2xx response, network failure, and 2xx carrying an error envelope. */
export class ApiError extends Error {
  readonly code: ErrorCode;
  readonly status: number;
  readonly details: Record<string, unknown> | undefined;

  constructor(status: number, body: ErrorBody) {
    super(body.message || body.code);
    this.name = 'ApiError';
    this.code = body.code;
    this.status = status;
    this.details = body.details;
  }

  /** 202 approval_required: the action was queued, not executed (§44). */
  get isApprovalRequired(): boolean {
    return this.code === 'approval_required';
  }

  /** details.reason (e.g. password_change_required, passkeys_not_configured). */
  get reason(): string | undefined {
    const v = this.details?.['reason'];
    return typeof v === 'string' ? v : undefined;
  }

  get requiredRole(): string | undefined {
    const v = this.details?.['required_role'];
    return typeof v === 'string' ? v : undefined;
  }

  get approvalId(): string | undefined {
    const v = this.details?.['approval_id'];
    return typeof v === 'string' ? v : undefined;
  }
}

const STATUS_CODE: Record<number, ErrorCode> = {
  401: 'unauthenticated',
  400: 'invalid_argument',
  403: 'risk_blocked',
  404: 'not_found',
  409: 'conflict',
  429: 'resource_limit',
  503: 'unavailable',
};

/**
 * Process-wide auth listener (state/auth.ts registers it). Module-level so every
 * ApiClient instance (including test fakes) reports auth loss without a circular import.
 */
export const authEvents: { onUnauthenticated: (() => void) | null; onRestricted: ((reason: string) => void) | null; probe: (() => void) | null } = {
  onUnauthenticated: null,
  onRestricted: null,
  probe: null,
};

/** Endpoints where a 401 means "wrong credentials", not "session lost". */
export function isCredentialCheck(path: string): boolean {
  return path.startsWith('/auth/login') || path === '/auth/me/reverify' || path === '/auth/me/password' || path.startsWith('/auth/providers');
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface ApiClientOptions {
  base?: string;
  fetch?: FetchLike;
  clientId: string;
  /** Generates Idempotency-Key values for POST requests. */
  idempotencyKey?: () => string;
}

export interface RequestOptions {
  query?: Record<string, string | number | boolean | undefined | null>;
  signal?: AbortSignal;
  /** Override the generated Idempotency-Key (POST only). */
  idempotencyKey?: string;
}

function defaultIdemKey(): string {
  const c = globalThis.crypto;
  if (c && typeof c.randomUUID === 'function') return c.randomUUID();
  return Date.now().toString(36) + Math.random().toString(36).slice(2);
}

/**
 * A 2xx body is only an error envelope when it is exactly {"error": …} or a
 * 202 approval_required. A resource that merely has an `error` field (e.g. a
 * finished-but-failed job/run {"id","state":"failed","error":{…}}) is data.
 */
export function isEnvelopeOn2xx(status: number, v: { error: ErrorBody }): boolean {
  if (status === 202 && v.error.code === 'approval_required') return true;
  const keys = Object.keys(v);
  return keys.length === 1 && keys[0] === 'error';
}

export function isErrorEnvelope(v: unknown): v is { error: ErrorBody } {
  if (typeof v !== 'object' || v === null || !('error' in v)) return false;
  const e = (v as { error: unknown }).error;
  return typeof e === 'object' && e !== null && typeof (e as ErrorBody).code === 'string';
}

export function buildQuery(q: RequestOptions['query']): string {
  if (!q) return '';
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v === undefined || v === null || v === '') continue;
    p.set(k, String(v));
  }
  const s = p.toString();
  return s ? '?' + s : '';
}

const enc = encodeURIComponent;

export class ApiClient {
  readonly base: string;
  readonly clientId: string;
  private readonly fetchImpl: FetchLike;
  private readonly idemKey: () => string;

  constructor(opts: ApiClientOptions) {
    this.base = opts.base ?? API_BASE;
    this.clientId = opts.clientId;
    this.fetchImpl = opts.fetch ?? ((i, init) => globalThis.fetch(i, init));
    this.idemKey = opts.idempotencyKey ?? defaultIdemKey;
  }

  headers(extra?: Record<string, string>): Record<string, string> {
    return {
      Accept: 'application/json',
      'X-CSD-Client': 'web',
      'X-CSD-Client-Id': this.clientId,
      ...extra,
    };
  }

  url(path: string, query?: RequestOptions['query']): string {
    return this.base + path + buildQuery(query);
  }

  async request<T>(method: string, path: string, body?: unknown, opts: RequestOptions = {}): Promise<T> {
    const h = this.headers();
    if (body !== undefined) h['Content-Type'] = 'application/json';
    if (method === 'POST') h['Idempotency-Key'] = opts.idempotencyKey ?? this.idemKey();
    let res: Response;
    try {
      res = await this.fetchImpl(this.url(path, opts.query), {
        method,
        headers: h,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: opts.signal,
        credentials: 'same-origin',
      });
    } catch (err) {
      if ((err as { name?: string })?.name === 'AbortError') throw err;
      throw new ApiError(0, { code: 'unavailable', message: 'network error: ' + String((err as Error)?.message ?? err) });
    }
    const text = await res.text();
    let parsed: unknown = undefined;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = undefined;
      }
    }
    if (isErrorEnvelope(parsed) && (!res.ok || isEnvelopeOn2xx(res.status, parsed))) throw this.notify(path, new ApiError(res.status, parsed.error));
    if (!res.ok) {
      throw this.notify(path, new ApiError(res.status, {
        code: STATUS_CODE[res.status] ?? (res.status >= 500 ? 'internal' : 'invalid_argument'),
        message: text && parsed === undefined ? text.slice(0, 300) : `HTTP ${res.status}`,
      }));
    }
    return parsed as T;
  }

  /** Reports session loss / restricted sessions to the auth module; returns the error for `throw`. */
  private notify(path: string, e: ApiError): ApiError {
    if (e.status === 401 && e.code === 'unauthenticated' && !isCredentialCheck(path)) authEvents.onUnauthenticated?.();
    else if (e.code === 'forbidden' && (e.reason === 'password_change_required' || e.reason === 'passkey_enrollment_required')) authEvents.onRestricted?.(e.reason);
    return e;
  }

  get<T>(path: string, opts?: RequestOptions) {
    return this.request<T>('GET', path, undefined, opts);
  }
  post<T>(path: string, body?: unknown, opts?: RequestOptions) {
    return this.request<T>('POST', path, body ?? {}, opts);
  }
  put<T>(path: string, body?: unknown, opts?: RequestOptions) {
    return this.request<T>('PUT', path, body ?? {}, opts);
  }
  patch<T>(path: string, body: unknown, opts?: RequestOptions) {
    return this.request<T>('PATCH', path, body, opts);
  }
  del<T = void>(path: string, body?: unknown, opts?: RequestOptions) {
    return this.request<T>('DELETE', path, body, opts);
  }

  /** Follows next_cursor (query param `cursor`) up to maxPages pages. */
  async listAll<T>(path: string, query: RequestOptions['query'] = {}, maxPages = 50): Promise<T[]> {
    const out: T[] = [];
    let cursor: string | undefined;
    for (let i = 0; i < maxPages; i++) {
      const page = await this.get<Page<T>>(path, { query: { ...query, cursor } });
      out.push(...(page?.items ?? []));
      if (!page?.next_cursor) break;
      cursor = page.next_cursor;
    }
    return out;
  }

  // ---- system ----
  health() {
    return this.get<HealthResponse>('/health');
  }
  systemInfo() {
    return this.get<SystemInfo>('/system/info');
  }

  // ---- adapters / usb ----
  listAdapters(filter: { configured?: boolean } = {}) {
    return this.listAll<Adapter>('/adapters', { configured: filter.configured });
  }
  getAdapter(id: string) {
    return this.get<Adapter>(`/adapters/${enc(id)}`);
  }
  patchAdapter(id: string, patch: AdapterPatch) {
    return this.patch<AdapterPatchResult>(`/adapters/${enc(id)}`, patch);
  }
  /** Passive by default; allow_probe sends one CR per candidate rate. Can take tens of seconds. */
  detectBaud(id: string, req: BaudDetectRequest = {}) {
    return this.post<BaudDetectResult>(`/adapters/${enc(id)}/baud-detect`, req);
  }
  identifyAdapter(id: string, duration: GoDuration = '10s') {
    return this.post<void>(`/adapters/${enc(id)}/identify`, { duration });
  }
  usbTopology() {
    return this.get<USBNode>('/usb/topology');
  }

  // ---- devices / groups ----
  listDevices() {
    return this.listAll<Device>('/devices');
  }
  getDevice(id: string) {
    return this.get<Device>(`/devices/${enc(id)}`);
  }
  createDevice(d: DeviceInput) {
    return this.post<Device>('/devices', d);
  }
  patchDevice(id: string, d: Partial<DeviceInput>) {
    return this.patch<Device>(`/devices/${enc(id)}`, d);
  }
  deleteDevice(id: string) {
    return this.del(`/devices/${enc(id)}`);
  }
  listGroups() {
    return this.listAll<Group>('/groups');
  }
  createGroup(g: GroupInput) {
    return this.post<Group>('/groups', g);
  }
  patchGroup(id: string, g: Partial<GroupInput>) {
    return this.patch<Group>(`/groups/${enc(id)}`, g);
  }
  deleteGroup(id: string) {
    return this.del(`/groups/${enc(id)}`);
  }

  // ---- sessions ----
  listSessions() {
    return this.listAll<Session>('/sessions');
  }
  getSession(id: string) {
    return this.get<Session>(`/sessions/${enc(id)}`);
  }
  openSession(req: OpenSessionRequest) {
    return this.post<Session>('/sessions', req);
  }
  closeSession(id: string) {
    return this.del(`/sessions/${enc(id)}`);
  }
  sendText(id: string, text: string) {
    return this.post<void>(`/sessions/${enc(id)}/input`, { text });
  }
  sendBytes(id: string, data: Uint8Array | string) {
    const d = typeof data === 'string' ? textToB64(data) : bytesToB64(data);
    return this.post<void>(`/sessions/${enc(id)}/input`, { data_b64: d });
  }
  output(id: string, q: { from_seq?: number; wait?: GoDuration; max_bytes?: number } = {}) {
    return this.get<OutputResponse>(`/sessions/${enc(id)}/output`, { query: q });
  }
  setTxMode(id: string, mode: TXMode, owner?: string) {
    return this.put<void>(`/sessions/${enc(id)}/tx-mode`, { mode, owner: owner ?? '' });
  }
  acquireLock(id: string, ttl?: GoDuration) {
    return this.post<Lease>(`/sessions/${enc(id)}/config-lock`, ttl ? { ttl } : {});
  }
  heartbeatLock(id: string) {
    return this.put<Lease>(`/sessions/${enc(id)}/config-lock`, {});
  }
  releaseLock(id: string) {
    return this.del(`/sessions/${enc(id)}/config-lock`, {});
  }
  forceReleaseLock(id: string) {
    return this.post<void>(`/sessions/${enc(id)}/config-lock/force-release`, {});
  }
  forceTakeoverLock(id: string, ttl?: GoDuration) {
    return this.post<Lease>(`/sessions/${enc(id)}/config-lock/force-takeover`, ttl ? { ttl } : {});
  }
  /** Returns the updated session (with `settings`) when the server sends it. */
  applySettings(id: string, s: SerialSettings) {
    return this.put<Session | undefined>(`/sessions/${enc(id)}/settings`, s);
  }
  setLines(id: string, lines: Pick<ModemLines, 'dtr' | 'rts'>) {
    return this.put<void>(`/sessions/${enc(id)}/lines`, { dtr: lines.dtr, rts: lines.rts });
  }
  sendBreak(id: string, duration: GoDuration = '250ms') {
    return this.post<void>(`/sessions/${enc(id)}/break`, { duration });
  }
  /** Returns the session as the server sees it afterwards (logging may be forced on). */
  setLogging(id: string, enabled: boolean) {
    return this.put<Session | undefined>(`/sessions/${enc(id)}/logging`, { enabled });
  }
  listBookmarks(id: string) {
    return this.listAll<Bookmark>(`/sessions/${enc(id)}/bookmarks`);
  }
  addBookmark(id: string, comment: string) {
    return this.post<Bookmark>(`/sessions/${enc(id)}/bookmarks`, { comment });
  }
  /**
   * URL for the log download (used as an <a download> href). Downloads cannot
   * set headers, so the client attribution travels as query parameters.
   */
  logUrl(id: string, q: { from?: string; to?: string; format?: 'text' | 'raw' | 'csl' } = {}) {
    return this.url(`/sessions/${enc(id)}/log`, { format: 'text', ...q, client: 'web', client_id: this.clientId });
  }

  // ---- events ----
  listEvents(q: EventQuery = {}) {
    return this.get<Page<CsdEvent>>('/events', { query: { ...q } });
  }

  // ---- workspaces ----
  listWorkspaces() {
    return this.listAll<WorkspaceRecord>('/workspaces');
  }
  getWorkspace(id: string) {
    return this.get<WorkspaceRecord>(`/workspaces/${enc(id)}`);
  }
  putWorkspace(id: string, w: { name: string; layout: unknown }) {
    return this.put<WorkspaceRecord>(`/workspaces/${enc(id)}`, w);
  }
  deleteWorkspace(id: string) {
    return this.del(`/workspaces/${enc(id)}`);
  }

  /** WebSocket URL for a session stream (relative to the current page origin). */
  streamUrl(id: string, q: { from_seq?: number }, loc: { protocol: string; host: string } = location): string {
    const proto = loc.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${proto}//${loc.host}${this.url(`/sessions/${enc(id)}/stream`, {
      client_id: this.clientId,
      from_seq: q.from_seq,
    })}`;
  }
}

/** Human-readable error text for toasts. */
export function errorText(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.isApprovalRequired) return `Queued for approval${err.approvalId ? ` (${err.approvalId})` : ''}: ${err.message}`;
    if (err.code === 'forbidden' && err.requiredRole) return `requires ${err.requiredRole} role`;
    return `${err.code}: ${err.message}`;
  }
  if (err instanceof Error) return err.message;
  return String(err);
}
