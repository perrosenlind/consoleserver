// Wire types + thin typed wrappers for the terminal-plus endpoints (vendor
// service, CLI library/autocomplete, log search, replay, export). They take the
// shared ApiClient so this module stays independent of src/api/client.ts edits.
//
// All shapes below are PROVISIONAL until the backend contracts land; they
// follow the shapes agreed for the vendor/log/replay services.

import type { ApiClient } from '../../api/client';
import type { Bookmark, RFC3339 } from '../../api/types';

const enc = encodeURIComponent;

// ---- vendor service --------------------------------------------------------

export type HighlightClass = 'prompt' | 'error' | 'warning' | 'interface' | 'ip' | 'mac' | 'keyword' | (string & {});

export interface HighlightRule {
  class: HighlightClass;
  /** JS-compatible regular expression source. */
  pattern: string;
  /** JS regex flags (i, m, s, u). g/y are managed by the highlighter. */
  flags?: string;
  /** Colour only this capture group of the match (the rest is context). */
  group?: number;
}

export interface HighlightRuleSet {
  vendor: string;
  rules: HighlightRule[];
}

export interface VendorInfo {
  id: string;
  name?: string;
  platforms?: string[];
}

export type RiskLevel = 'none' | 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface CliCommand {
  id: string;
  template: string;
  description?: string;
  tags?: string[];
  mode?: string;
  risk?: RiskLevel | string;
  platforms?: string[];
}

export interface CliSearchHit {
  command: CliCommand;
  score: number;
}

export interface CliCompletion {
  /** Replacement text for line[start..cursor]. */
  text: string;
  start: number;
  /** True when this entry is a parameter placeholder (e.g. <ip>), not insertable text. */
  param?: boolean;
  /** True when the token is complete (a trailing space is appended on insert). */
  complete?: boolean;
  template?: string;
  description?: string;
}

export interface SessionVendor {
  vendor: string;
  platform?: string;
  /** Fingerprinted device hostname, when known. */
  hostname?: string;
  confidence?: number;
  source?: 'fingerprint' | 'manual' | (string & {});
  /** When the equipment was last observed (ISO time). */
  last_seen?: string;
}

// ---- log search ------------------------------------------------------------

export type SearchPreset = 'ip' | 'mac' | 'interface' | 'error' | 'serial';

export interface LogSearchRequest {
  query: string;
  regex: boolean;
  case_insensitive: boolean;
  from?: RFC3339;
  to?: RFC3339;
  session_ids?: string[];
  adapter_ids?: string[];
  preset?: SearchPreset;
  cursor?: string;
  limit?: number;
}

export interface LogSearchResult {
  ts: RFC3339;
  session_id: string;
  adapter_id?: string;
  line: string;
  before?: string[];
  after?: string[];
}

export interface LogSearchResponse {
  results: LogSearchResult[];
  cursor?: string | null;
}

// ---- replay ----------------------------------------------------------------

/** Bookmark as returned by replay/meta: either a full Bookmark or an offset form. */
export type ReplayBookmark = Partial<Bookmark> & { t_ms?: number; ts?: RFC3339; comment?: string };

export interface ReplayMeta {
  start: RFC3339;
  end: RFC3339;
  duration_ms: number;
  bookmarks?: ReplayBookmark[];
  size?: number;
}

export interface ReplayFrameWire {
  t_ms: number;
  dir: 'rx' | 'tx';
  data_b64: string;
}

export interface ReplayFramesResponse {
  frames: ReplayFrameWire[];
  next_ms?: number;
  done: boolean;
}

// ---- export ----------------------------------------------------------------

export type ExportFormat = 'text' | 'raw' | 'csl' | 'asciicast';

export interface ExportQuery {
  format: ExportFormat;
  from?: RFC3339;
  to?: RFC3339;
  bookmark_from?: string;
  bookmark_to?: string;
}

// ---- client ----------------------------------------------------------------

/** Typed calls for the terminal-plus endpoints on top of the shared ApiClient. */
export class TerminalPlusApi {
  constructor(readonly api: ApiClient) {}

  vendors(signal?: AbortSignal): Promise<VendorInfo[]> {
    return this.api.get<VendorInfo[] | { items: VendorInfo[] }>('/vendors', { signal }).then((v) => (Array.isArray(v) ? v : (v?.items ?? [])));
  }

  highlight(vendor: string, signal?: AbortSignal): Promise<HighlightRuleSet> {
    return this.api.get<HighlightRuleSet>(`/vendors/${enc(vendor)}/highlight`, { signal }).then((r) => ({ vendor: r?.vendor ?? vendor, rules: r?.rules ?? [] }));
  }

  /** GET /cli/search → Page<SearchResult> (a bare array is accepted too). */
  cliSearch(q: { q: string; vendor?: string; platform?: string; limit?: number }, signal?: AbortSignal): Promise<CliSearchHit[]> {
    return this.api.get<CliSearchHit[] | { items?: CliSearchHit[] } | null>('/cli/search', { query: q, signal }).then(pageItems);
  }

  /** POST /cli/complete {line, vendor?, platform?, session_id?, cursor?} → Page<Suggestion>. */
  cliComplete(q: { vendor?: string; platform?: string; line: string; session_id?: string; cursor?: number }, signal?: AbortSignal): Promise<CliCompletion[]> {
    const body: Record<string, unknown> = { line: q.line };
    for (const k of ['vendor', 'platform', 'session_id'] as const) if (q[k]) body[k] = q[k];
    if (typeof q.cursor === 'number') body.cursor = q.cursor;
    return this.api.post<CliCompletion[] | { items?: CliCompletion[] } | null>('/cli/complete', body, { signal }).then(pageItems);
  }

  sessionVendor(sessionId: string, signal?: AbortSignal): Promise<SessionVendor> {
    return this.api.get<SessionVendor>(`/sessions/${enc(sessionId)}/vendor`, { signal });
  }

  searchLogs(req: LogSearchRequest, signal?: AbortSignal): Promise<LogSearchResponse> {
    return this.api.post<LogSearchResponse>('/logs/search', req, { signal }).then((r) => ({ results: r?.results ?? [], cursor: r?.cursor ?? null }));
  }

  replayMeta(sessionId: string, q: { from?: RFC3339; to?: RFC3339 } = {}, signal?: AbortSignal): Promise<ReplayMeta> {
    return this.api.get<ReplayMeta>(`/sessions/${enc(sessionId)}/replay/meta`, { query: q, signal });
  }

  replayFrames(sessionId: string, q: { from_ms: number; max_bytes?: number }, signal?: AbortSignal): Promise<ReplayFramesResponse> {
    return this.api
      .get<ReplayFramesResponse>(`/sessions/${enc(sessionId)}/replay/frames`, { query: q, signal })
      .then((r) => ({ frames: r?.frames ?? [], next_ms: r?.next_ms, done: !!r?.done }));
  }

  /** Download URL; downloads cannot set headers, so the client attribution travels as query parameters. */
  exportUrl(sessionId: string, q: ExportQuery): string {
    return this.api.url(`/sessions/${enc(sessionId)}/log`, { ...q, client: 'web', client_id: this.api.clientId });
  }

  listBookmarks(sessionId: string): Promise<Bookmark[]> {
    return this.api.listAll<Bookmark>(`/sessions/${enc(sessionId)}/bookmarks`);
  }
}

function pageItems<T>(r: T[] | { items?: T[] } | null | undefined): T[] {
  if (!r) return [];
  if (Array.isArray(r)) return r;
  return Array.isArray(r.items) ? r.items : [];
}

const RISK_ORDER: Record<string, number> = { none: 0, info: 1, low: 2, medium: 3, high: 4, critical: 5, destructive: 5 };

/** Numeric rank of a risk level; unknown levels rank as medium (unknown is not safe). */
export function riskRank(r: string | undefined | null): number {
  if (!r) return 0;
  return RISK_ORDER[r.toLowerCase()] ?? 3;
}

export function isHighRisk(r: string | undefined | null): boolean {
  return riskRank(r) >= RISK_ORDER.high!;
}
