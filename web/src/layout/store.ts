// Workspace persistence. M1 stores in localStorage; the `workspaces` REST API
// (M2, §13) will get an ApiWorkspaceStore implementing the same interface.

import type { KV } from '../api/clientId';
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

  async save(ws: Workspace): Promise<WorkspaceSummary> {
    const idx = this.index().filter((x) => x.id !== ws.id);
    if (idx.length >= MAX_SAVED_WORKSPACES) throw new Error(`at most ${MAX_SAVED_WORKSPACES} saved workspaces`);
    const sum: WorkspaceSummary = { id: ws.id, name: ws.name, updatedAt: this.now().toISOString() };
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
