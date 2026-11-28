// Endpoints for /files, /diff and /transfer(s). JSON calls go through the shared
// ApiClient (error envelope, Idempotency-Key, client headers); uploads use XHR
// for progress events, and raw text uses fetch with the same headers.

import { ApiError } from '../../api/client';
import type { ErrorCode, Page } from '../../api/types';
import { api } from '../../state/services';
import type {
  Category,
  Checksums,
  DiffRequest,
  DiffResponse,
  Entry,
  NetInterface,
  SecretMeta,
  ServerConfig,
  ServiceStatus,
  TextFile,
  TransferJob,
  TransferRequest,
  TrashItem,
  UploadResult,
} from './types';

const enc = encodeURIComponent;

/** Text editing cap enforced by the backend (files API: 5 MiB). */
export const TEXT_MAX_BYTES = 5 * 1024 * 1024;

export const filesApi = {
  categories: () => api().listAll<Category>('/files/categories'),
  list: (path: string) => api().listAll<Entry>('/files/list', { path, limit: 500 }),
  stat: (path: string) => api().get<Entry>('/files/stat', { query: { path } }),
  mkdir: (path: string) => api().post<Entry>('/files/mkdir', { path, parents: false }),
  move: (from: string, to: string, overwrite = false) => api().post<Entry>('/files/move', { from, to, overwrite }),
  remove: (path: string, opts: { recursive?: boolean; permanent?: boolean } = {}) =>
    api().del('/files', undefined, { query: { path, recursive: opts.recursive ? 1 : undefined, permanent: opts.permanent ? 1 : undefined } }),
  checksum: (path: string, algos: ('sha256' | 'md5' | 'sha1')[] = ['sha256']) => api().get<Checksums>('/files/checksum', { query: { path, algo: algos.join(',') } }),
  loadText: (path: string) => api().get<TextFile>('/files/text', { query: { path } }),
  /** etag absent = create only; "*" = unconditional; else must match (409 + details.current_etag). */
  saveText: (path: string, content: string, etag?: string) => api().put<TextFile>('/files/text', etag === undefined ? { content } : { content, etag }, { query: { path } }),
  trash: () => api().listAll<TrashItem>('/files/trash'),
  restore: (id: string) => api().post<Entry>(`/files/trash/${enc(id)}/restore`, {}),
  emptyTrash: (olderThan?: string) => api().del<{ removed: number }>('/files/trash', undefined, { query: { older_than: olderThan } }),
  downloadUrl: (path: string) => api().url('/files/download', { path }),
  diff: (req: DiffRequest) => api().post<DiffResponse>('/diff', req),
};

export const transferApi = {
  jobs: () => api().get<Page<TransferJob>>('/transfers').then((p) => p?.items ?? []),
  job: (id: string) => getJson<TransferJob>(`/transfers/${enc(id)}`),
  submit: (r: TransferRequest) => api().post<TransferJob>('/transfers', r),
  cancel: (id: string) => api().del(`/transfers/${enc(id)}`),
  services: () => api().get<Page<ServiceStatus>>('/transfer/services').then((p) => p?.items ?? []),
  createService: (c: ServerConfig, start = true) => api().post<ServiceStatus>('/transfer/services', c, { query: { start: start ? undefined : 0 } }),
  startService: (name: string) => api().post<ServiceStatus>(`/transfer/services/${enc(name)}/start`, {}),
  stopService: (name: string) => api().post<ServiceStatus>(`/transfer/services/${enc(name)}/stop`, {}),
  deleteService: (name: string) => api().del(`/transfer/services/${enc(name)}`),
};

/** Secrets metadata for credential pickers; empty when the vault API is unavailable. */
export async function listSecrets(): Promise<SecretMeta[]> {
  try {
    const items = await api().listAll<Record<string, unknown>>('/secrets');
    return items
      .filter((s) => typeof s.id === 'string')
      .map((s) => ({ id: String(s.id), name: String(s.name ?? s.id), kind: typeof s.kind === 'string' ? s.kind : undefined, description: typeof s.description === 'string' ? s.description : undefined }));
  } catch {
    return [];
  }
}

/** Network interfaces for bind pickers (lenient: the shape is owned by the network feature). */
export async function listInterfaces(): Promise<NetInterface[]> {
  try {
    const items = await api().listAll<Record<string, unknown>>('/network/interfaces');
    return items.map(normalizeInterface).filter((x): x is NetInterface => !!x);
  } catch {
    return [];
  }
}

export function normalizeInterface(i: Record<string, unknown>): NetInterface | null {
  const name = [i.name, i.id, i.ifname].find((v) => typeof v === 'string' && v) as string | undefined;
  if (!name) return null;
  const raw = (i.observed as Record<string, unknown> | undefined)?.addresses ?? i.addresses ?? [];
  const addresses = (Array.isArray(raw) ? raw : [])
    .map((a) => (typeof a === 'string' ? a : typeof a === 'object' && a ? String((a as { cidr?: string; address?: string }).cidr ?? (a as { address?: string }).address ?? '') : ''))
    .map((a) => a.split('/')[0]!)
    .filter(Boolean);
  return { name, addresses };
}

export type FetchFn = (input: string, init?: RequestInit) => Promise<Response>;

/** GET a text/plain resource with the client headers. */
export async function fetchText(path: string, query?: Record<string, string>, f: FetchFn = (i, init) => globalThis.fetch(i, init)): Promise<{ text: string; headers: Headers }> {
  const res = await f(api().url(path, query), { headers: api().headers({ Accept: 'text/plain' }), credentials: 'same-origin' });
  const text = await res.text();
  if (!res.ok) throw apiErrorFrom(res.status, text);
  return { text, headers: res.headers };
}

/**
 * GET a JSON resource that may legitimately carry an `error` object on 200
 * (finished jobs: `{"id":…,"state":"failed","error":{code,message}}`). The
 * shared ApiClient treats any `{error:{code}}` body as an error envelope, so
 * job polling goes through here: only non-2xx responses throw.
 */
export async function getJson<T>(path: string, f: FetchFn = (i, init) => globalThis.fetch(i, init)): Promise<T> {
  let res: Response;
  try {
    res = await f(api().url(path), { headers: api().headers(), credentials: 'same-origin' });
  } catch (e) {
    throw new ApiError(0, { code: 'unavailable', message: 'network error: ' + String((e as Error)?.message ?? e) });
  }
  const text = await res.text();
  if (!res.ok || res.status === 202) throw apiErrorFrom(res.status, text);
  return JSON.parse(text) as T;
}

export function apiErrorFrom(status: number, text: string): ApiError {
  try {
    const j = JSON.parse(text) as { error?: { code: ErrorCode; message: string; details?: Record<string, unknown> } };
    if (j?.error?.code) return new ApiError(status, j.error);
  } catch {
    /* not JSON */
  }
  const code: ErrorCode = status === 404 ? 'not_found' : status === 409 ? 'conflict' : status === 429 ? 'resource_limit' : status >= 500 ? 'internal' : 'invalid_argument';
  return new ApiError(status, { code, message: text.slice(0, 300) || `HTTP ${status}` });
}

// ---- uploads ----

export interface UploadOpts {
  dir: string;
  file: File;
  overwrite?: boolean;
  expectedSha256?: string;
  onProgress?: (loaded: number, total: number) => void;
}

export interface UploadHandle {
  promise: Promise<UploadResult>;
  abort(): void;
}

/** Minimal XHR surface so tests can inject a fake. */
export interface XhrLike {
  open(method: string, url: string): void;
  setRequestHeader(k: string, v: string): void;
  send(body: Blob): void;
  abort(): void;
  status: number;
  responseText: string;
  upload: { onprogress: ((e: { loaded: number; total: number; lengthComputable: boolean }) => void) | null };
  onload: (() => void) | null;
  onerror: (() => void) | null;
  onabort: (() => void) | null;
}

let xhrFactory: () => XhrLike = () => new XMLHttpRequest() as unknown as XhrLike;
export function setXhrFactory(f: () => XhrLike): void {
  xhrFactory = f;
}

export function joinPath(dir: string, name: string): string {
  return dir ? `${dir.replace(/\/+$/, '')}/${name}` : name;
}

/** PUT /files/upload?path=: raw body streamed to disk, optional X-Expected-SHA256. */
export function uploadFile(o: UploadOpts): UploadHandle {
  const xhr = xhrFactory();
  const promise = new Promise<UploadResult>((resolve, reject) => {
    xhr.open('PUT', api().url('/files/upload', { path: joinPath(o.dir, o.file.name), overwrite: o.overwrite ? 1 : undefined }));
    const h = api().headers({ 'Content-Type': 'application/octet-stream' });
    if (o.expectedSha256) h['X-Expected-SHA256'] = o.expectedSha256.trim().toLowerCase();
    for (const [k, v] of Object.entries(h)) xhr.setRequestHeader(k, v);
    xhr.upload.onprogress = (e) => o.onProgress?.(e.loaded, e.lengthComputable ? e.total : o.file.size);
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          resolve(JSON.parse(xhr.responseText) as UploadResult);
        } catch {
          reject(new ApiError(xhr.status, { code: 'internal', message: 'bad upload response' }));
        }
      } else reject(apiErrorFrom(xhr.status, xhr.responseText));
    };
    xhr.onerror = () => reject(new ApiError(0, { code: 'unavailable', message: 'network error during upload' }));
    xhr.onabort = () => reject(new ApiError(0, { code: 'canceled' as ErrorCode, message: 'upload canceled' }));
    xhr.send(o.file);
  });
  return { promise, abort: () => xhr.abort() };
}

export const SHA256_RE = /^[0-9a-fA-F]{64}$/;
