// Thin helpers over the shared ApiClient (which this feature must not modify).
// Every list endpoint may answer Page<T> or a bare array; both are accepted.

import type { Page } from '../../../api/types';
import { api } from '../../../state/services';

export const enc = encodeURIComponent;

export type Query = Record<string, string | number | boolean | undefined | null>;

export function items<T>(v: Page<T> | T[] | null | undefined): T[] {
  if (!v) return [];
  if (Array.isArray(v)) return v;
  return Array.isArray(v.items) ? v.items : [];
}

export async function list<T>(path: string, query?: Query): Promise<T[]> {
  return items(await api().get<Page<T> | T[]>(path, { query }));
}

export function get<T>(path: string, query?: Query): Promise<T> {
  return api().get<T>(path, { query });
}
export function post<T>(path: string, body?: unknown): Promise<T> {
  return api().post<T>(path, body);
}
export function put<T>(path: string, body?: unknown): Promise<T> {
  return api().put<T>(path, body);
}
export function patch<T>(path: string, body: unknown): Promise<T> {
  return api().patch<T>(path, body);
}
export function del(path: string): Promise<void> {
  return api().del(path);
}

/**
 * Run an API call, toasting failures (via attempt). Resolves to { v } on
 * success (v is undefined for 204 responses) or undefined on failure.
 */
export async function act<T>(attempt: <R>(fn: () => Promise<R>, what?: string) => Promise<R | undefined>, fn: () => Promise<T>, what: string): Promise<{ v: T | undefined } | undefined> {
  return attempt(() => fn().then((v) => ({ v: v ?? undefined })), what);
}

/** Absolute URL for an API path (SSE / downloads). */
export function apiUrl(path: string, query?: Query): string {
  return api().url(path, query);
}

export type FetchFn = (input: string, init?: RequestInit) => Promise<Response>;

let uploadFetch: FetchFn = (i, init) => globalThis.fetch(i, init);

/** Tests replace the multipart fetch (the shared client only speaks JSON). */
export function setUploadFetch(f: FetchFn | null): void {
  uploadFetch = f ?? ((i, init) => globalThis.fetch(i, init));
}

/** POST multipart/form-data with the client identity headers; throws on non-2xx. */
export async function postMultipart<T>(path: string, form: FormData): Promise<T> {
  const h = api().headers({ 'Idempotency-Key': Math.random().toString(36).slice(2) + Date.now().toString(36) });
  const res = await uploadFetch(apiUrl(path), { method: 'POST', headers: h, body: form, credentials: 'same-origin' });
  const text = await res.text();
  let parsed: unknown;
  try {
    parsed = text ? JSON.parse(text) : undefined;
  } catch {
    parsed = undefined;
  }
  const env = parsed as { error?: { code?: string; message?: string } } | undefined;
  if (!res.ok || env?.error) {
    const e = new Error(env?.error?.message ?? `HTTP ${res.status}`) as Error & { code?: string; status?: number };
    e.code = env?.error?.code ?? 'invalid_argument';
    e.status = res.status;
    throw e;
  }
  return parsed as T;
}
