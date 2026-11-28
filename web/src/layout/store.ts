// Workspace persistence. LocalWorkspaceStore keeps everything in localStorage;
// ApiWorkspaceStore stores named workspaces through /api/v1/workspaces and
// falls back to (and caches in) localStorage when the API is unavailable.

import { ApiError } from '../api/client';
import type { KV } from '../api/clientId';
import type { WorkspaceRecord } from '../api/types';
import { parseWorkspace, serializeWorkspace, type Workspace } from './model';

export interface WorkspaceSummary {
  id: string;
  name: string;
  updatedAt: string;
}

export interface WorkspaceStore {
  /** The live (auto-saved) layout of this browser. */
  loadCurrent(): Promise<Workspace | null>;
  saveCurrent(ws: Workspace): Promise<void>;
  /** Named saved workspaces. */
  list(): Promise<WorkspaceSummary[]>;
  load(id: string): Promise<Workspace | null>;
  save(ws: Workspace): Promise<WorkspaceSummary>;
  remove(id: string): Promise<void>;
}

const CURRENT = 'csd.layout.current';
const INDEX = 'csd.workspaces.index';
const ITEM = (id: string) => `csd.workspaces.item.${id}`;
/** Bounded: localStorage is small and shared. */
export const MAX_SAVED_WORKSPACES = 50;

function readJson(kv: KV, key: string): unknown {
  try {
    const s = kv.getItem(key);
    return s ? (JSON.parse(s) as unknown) : null;
  } catch {
    return null;
  }
}

export class LocalWorkspaceStore implements WorkspaceStore {
  constructor(
    private readonly kv: KV,
    private readonly now: () => Date = () => new Date(),
  ) {}

  async loadCurrent(): Promise<Workspace | null> {
    return parseWorkspace(readJson(this.kv, CURRENT));
  }

  async saveCurrent(ws: Workspace): Promise<void> {
    this.kv.setItem(CURRENT, serializeWorkspace(ws));
  }

  private index(): WorkspaceSummary[] {
    const v = readJson(this.kv, INDEX);
    if (!Array.isArray(v)) return [];
    return v.filter(
      (x): x is WorkspaceSummary =>
        typeof x === 'object' && x !== null && typeof x.id === 'string' && typeof x.name === 'string' && typeof x.updatedAt === 'string',
    );
  }

  async list(): Promise<WorkspaceSummary[]> {
    return this.index().sort((a, b) => a.name.localeCompare(b.name));
  }

  async load(id: string): Promise<Workspace | null> {
    return parseWorkspace(readJson(this.kv, ITEM(id)));
  }

  async save(ws: Workspace, updatedAt?: string): Promise<WorkspaceSummary> {
    const idx = this.index().filter((x) => x.id !== ws.id);
    if (idx.length >= MAX_SAVED_WORKSPACES) throw new Error(`at most ${MAX_SAVED_WORKSPACES} saved workspaces`);
    const sum: WorkspaceSummary = { id: ws.id, name: ws.name, updatedAt: updatedAt ?? this.now().toISOString() };
    this.kv.setItem(ITEM(ws.id), serializeWorkspace(ws));
    this.kv.setItem(INDEX, JSON.stringify([...idx, sum]));
    return sum;
  }

  async remove(id: string): Promise<void> {
    this.kv.removeItem(ITEM(id));
    this.kv.setItem(INDEX, JSON.stringify(this.index().filter((x) => x.id !== id)));
  }
}

/** Fallback when storage is unavailable. */
export class MemoryKV implements KV {
  private m = new Map<string, string>();
  getItem(k: string) {
    return this.m.get(k) ?? null;
  }
  setItem(k: string, v: string) {
    this.m.set(k, v);
  }
  removeItem(k: string) {
    this.m.delete(k);
  }
}

/** The subset of ApiClient the API-backed store needs. */
export interface WorkspaceApi {
  listWorkspaces(): Promise<WorkspaceRecord[]>;
  getWorkspace(id: string): Promise<WorkspaceRecord>;
  putWorkspace(id: string, w: { name: string; layout: unknown }): Promise<WorkspaceRecord>;
  deleteWorkspace(id: string): Promise<void>;
}

/** Server-side workspace ids are client-chosen. */
export const WORKSPACE_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

/** Errors that mean "the workspaces API is not usable right now" (fall back to the cache). */
export function isFallbackError(e: unknown): boolean {
  if (!(e instanceof ApiError)) return true; // network/parse failure
  return e.status === 0 || e.status === 404 || e.status === 405 || e.status === 501 || e.status >= 502 || e.code === 'unavailable';
}

const PENDING = 'csd.workspaces.pending';
const MIGRATED = 'csd.workspaces.migrated';

/**
 * Named workspaces on the server (`layout` holds the whole serialised
 * Workspace), with localStorage as cache and fallback. The live auto-saved
 * layout stays per-browser (localStorage) so typing in a terminal never
 * causes server writes. Workspaces saved while the API was unavailable are
 * remembered as pending and uploaded on the next successful list().
 */
export class ApiWorkspaceStore implements WorkspaceStore {
  /** Where the last list() came from (shown in the Workspaces view). */
  source: 'server' | 'local' = 'local';

  constructor(
    private readonly api: WorkspaceApi,
    private readonly cache: LocalWorkspaceStore,
    private readonly kv: KV,
  ) {}

  loadCurrent(): Promise<Workspace | null> {
    return this.cache.loadCurrent();
  }

  saveCurrent(ws: Workspace): Promise<void> {
    return this.cache.saveCurrent(ws);
  }

  private pending(): string[] {
    const v = readJson(this.kv, PENDING);
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string').slice(0, MAX_SAVED_WORKSPACES) : [];
  }

  private setPending(ids: string[]): void {
    if (ids.length === 0) this.kv.removeItem(PENDING);
    else this.kv.setItem(PENDING, JSON.stringify([...new Set(ids)].slice(0, MAX_SAVED_WORKSPACES)));
  }

  private async cacheRecord(r: WorkspaceRecord): Promise<Workspace | null> {
    const ws = parseWorkspace(r.layout);
    if (!ws) return null;
    const w: Workspace = { ...ws, id: r.id, name: r.name || ws.name };
    try {
      await this.cache.save(w, r.updated_at);
    } catch {
      // cache full: the server copy is still authoritative
    }
    return w;
  }

  async list(): Promise<WorkspaceSummary[]> {
    let recs: WorkspaceRecord[];
    try {
      recs = await this.api.listWorkspaces();
    } catch (e) {
      if (!isFallbackError(e)) throw e;
      this.source = 'local';
      return this.cache.list();
    }
    this.source = 'server';
    // One-time migration: workspaces saved by the localStorage-only store
    // (before the server API existed) are uploaded instead of pruned.
    const migrate = this.kv.getItem(MIGRATED) === null;
    const pend = migrate ? [...new Set([...this.pending(), ...(await this.cache.list()).map((x) => x.id)])] : this.pending();
    // Upload workspaces saved while offline. They are newer than the last
    // server contact, so they overwrite (ids are client-chosen, PUT upserts).
    const still: string[] = [];
    for (const id of pend) {
      const ws = await this.cache.load(id);
      if (!ws) continue;
      if (!WORKSPACE_ID_RE.test(id)) {
        still.push(id);
        continue;
      }
      try {
        const r = await this.api.putWorkspace(id, { name: ws.name, layout: toLayout(ws) });
        recs = [...recs.filter((x) => x.id !== id), { ...r, layout: r.layout ?? toLayout(ws) }];
      } catch {
        still.push(id);
      }
    }
    this.setPending(still);
    if (migrate) this.kv.setItem(MIGRATED, '1');
    const keep = new Set([...recs.map((r) => r.id), ...still]);
    for (const old of await this.cache.list()) if (!keep.has(old.id)) await this.cache.remove(old.id);
    const out: WorkspaceSummary[] = [];
    for (const r of recs) {
      if (await this.cacheRecord(r)) out.push({ id: r.id, name: r.name, updatedAt: r.updated_at });
    }
    for (const id of still) {
      const s = (await this.cache.list()).find((x) => x.id === id);
      if (s) out.push(s);
    }
    return out.sort((a, b) => a.name.localeCompare(b.name));
  }

  async load(id: string): Promise<Workspace | null> {
    if (this.pending().includes(id)) return this.cache.load(id);
    try {
      return (await this.cacheRecord(await this.api.getWorkspace(id))) ?? (await this.cache.load(id));
    } catch (e) {
      if (!isFallbackError(e)) throw e;
      return this.cache.load(id);
    }
  }

  async save(ws: Workspace): Promise<WorkspaceSummary> {
    if (WORKSPACE_ID_RE.test(ws.id)) {
      try {
        const r = await this.api.putWorkspace(ws.id, { name: ws.name, layout: toLayout(ws) });
        await this.cacheRecord({ ...r, layout: r.layout ?? toLayout(ws) });
        this.setPending(this.pending().filter((x) => x !== ws.id));
        return { id: r.id || ws.id, name: r.name || ws.name, updatedAt: r.updated_at };
      } catch (e) {
        if (!isFallbackError(e)) throw e;
      }
    }
    const sum = await this.cache.save(ws);
    this.setPending([...this.pending(), ws.id]);
    return sum;
  }

  async remove(id: string): Promise<void> {
    try {
      await this.api.deleteWorkspace(id);
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 404) && !isFallbackError(e)) throw e;
    }
    this.setPending(this.pending().filter((x) => x !== id));
    await this.cache.remove(id);
  }
}

function toLayout(ws: Workspace): unknown {
  return JSON.parse(serializeWorkspace(ws)) as unknown;
}
