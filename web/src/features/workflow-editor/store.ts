// Editor state for one workflow definition: document, selection, view,
// bounded undo/redo, clipboard and validation problems.

import { batch, computed, signal } from '@preact/signals';
import {
  addStep,
  clone,
  connect,
  copySteps,
  disconnect,
  edgesOf,
  fitView,
  GraphError,
  moveNodes,
  pasteSteps,
  removeSteps,
  setPositions,
  type Clipboard,
  type PortId,
  type View,
} from './graph';
import { History } from './history';
import { autoLayout } from './layout';
import { defaultParams } from './schemaForm';
import type { Definition, NodeSpec, Run } from './types';
import { problemsByStep, validateLocal } from './validate';

export const HISTORY_LIMIT = 100;

/** Process-wide clipboard so copy/paste works across workflows. */
let clipboard: Clipboard | null = null;
export function getClipboard(): Clipboard | null {
  return clipboard;
}
export function setClipboard(c: Clipboard | null): void {
  clipboard = c;
}

export function emptyDefinition(id = '', name = ''): Definition {
  return { id, name, steps: [], ui: { positions: {} } };
}

export class EditorStore {
  readonly def = signal<Definition>(emptyDefinition());
  readonly selection = signal<string[]>([]);
  readonly selectedEdge = signal<string | null>(null);
  readonly view = signal<View>({ x: 0, y: 0, k: 1 });
  readonly catalog = signal<NodeSpec[]>([]);
  readonly serverProblems = signal<string[] | null>(null);
  readonly lastError = signal<string | null>(null);
  /** Live run shown on the canvas (step status colors). */
  readonly run = signal<Run | null>(null);
  readonly saved = signal<string>('');
  /** True until the definition was saved once (POST vs PUT). */
  readonly isNew = signal(true);
  private readonly hist: History<Definition>;
  private readonly version = signal(0);

  readonly canUndo = computed(() => (this.version.value, this.hist.canUndo));
  readonly canRedo = computed(() => (this.version.value, this.hist.canRedo));
  readonly dirty = computed(() => JSON.stringify(this.def.value) !== this.saved.value);
  readonly localProblems = computed(() => validateLocal(this.def.value, this.catalog.value));
  readonly problems = computed(() => {
    const all = [...this.localProblems.value];
    for (const p of this.serverProblems.value ?? []) if (!all.includes(p)) all.push(p);
    return all;
  });
  readonly problemsByStep = computed(() => problemsByStep(this.def.value, this.problems.value));
  readonly edges = computed(() => edgesOf(this.def.value));

  constructor(def?: Definition, opts: { isNew?: boolean; catalog?: NodeSpec[]; historyLimit?: number; now?: () => number } = {}) {
    this.hist = new History<Definition>(opts.historyLimit ?? HISTORY_LIMIT, opts.now);
    if (opts.catalog) this.catalog.value = opts.catalog;
    if (def) this.load(def, opts.isNew ?? false);
  }

  /** Replaces the document without history (after load/save). */
  load(def: Definition, isNew = false): void {
    batch(() => {
      this.def.value = clone(def);
      this.saved.value = isNew ? '' : JSON.stringify(this.def.value);
      this.isNew.value = isNew;
      this.selection.value = [];
      this.selectedEdge.value = null;
      this.serverProblems.value = null;
      this.hist.clear();
      this.version.value++;
    });
  }

  markSaved(def?: Definition): void {
    batch(() => {
      if (def) this.def.value = clone(def);
      this.saved.value = JSON.stringify(this.def.value);
      this.isNew.value = false;
    });
  }

  /**
   * Applies an op. GraphErrors are caught into lastError and return false.
   * `key` coalesces consecutive edits of the same field into one undo step.
   */
  apply(op: (d: Definition) => Definition, key?: string): boolean {
    let next: Definition;
    try {
      next = op(this.def.value);
    } catch (e) {
      if (e instanceof GraphError) {
        this.lastError.value = e.message;
        return false;
      }
      throw e;
    }
    if (next === this.def.value) return false;
    batch(() => {
      this.hist.push(this.def.value, key);
      this.def.value = next;
      this.lastError.value = null;
      this.serverProblems.value = null;
      this.version.value++;
      // drop selection entries that no longer exist
      const ids = new Set(next.steps.map((s) => s.id));
      if (this.selection.value.some((id) => !ids.has(id))) this.selection.value = this.selection.value.filter((id) => ids.has(id));
      if (this.selectedEdge.value && !edgesOf(next).some((e) => e.id === this.selectedEdge.value)) this.selectedEdge.value = null;
    });
    return true;
  }

  /** Seals the current coalescing group (e.g. on field blur). */
  seal(): void {
    this.hist.seal();
  }

  undo(): boolean {
    const prev = this.hist.undo(this.def.value);
    if (!prev) return false;
    this.restore(prev);
    return true;
  }

  redo(): boolean {
    const next = this.hist.redo(this.def.value);
    if (!next) return false;
    this.restore(next);
    return true;
  }

  private restore(d: Definition) {
    batch(() => {
      this.def.value = d;
      const ids = new Set(d.steps.map((s) => s.id));
      this.selection.value = this.selection.value.filter((id) => ids.has(id));
      this.selectedEdge.value = null;
      this.serverProblems.value = null;
      this.version.value++;
    });
  }

  // ---- selection ----

  select(ids: string[], mode: 'replace' | 'add' | 'toggle' = 'replace'): void {
    batch(() => {
      this.selectedEdge.value = null;
      if (mode === 'replace') this.selection.value = [...new Set(ids)];
      else if (mode === 'add') this.selection.value = [...new Set([...this.selection.value, ...ids])];
      else {
        const cur = new Set(this.selection.value);
        for (const id of ids) {
          if (cur.has(id)) cur.delete(id);
          else cur.add(id);
        }
        this.selection.value = [...cur];
      }
    });
  }

  selectAll(): void {
    this.select(this.def.value.steps.map((s) => s.id));
  }

  selectEdge(id: string | null): void {
    batch(() => {
      this.selection.value = [];
      this.selectedEdge.value = id;
    });
  }

  clearSelection(): void {
    batch(() => {
      this.selection.value = [];
      this.selectedEdge.value = null;
    });
  }

  /** The single selected step, if exactly one is selected. */
  readonly selectedStep = computed(() => {
    const sel = this.selection.value;
    return sel.length === 1 ? (this.def.value.steps.find((s) => s.id === sel[0]) ?? null) : null;
  });

  // ---- editing ----

  specOf(type: string): NodeSpec | undefined {
    return this.catalog.value.find((c) => c.type === type);
  }

  addNode(type: string, at?: { x: number; y: number }): string | null {
    const after = this.selection.value.length === 1 ? this.selection.value[0] : undefined;
    let id: string | null = null;
    const ok = this.apply((d) => {
      const r = addStep(d, type, at, { after: at ? undefined : after, params: defaultParams(this.specOf(type)) });
      id = r.id;
      return r.def;
    });
    if (ok && id) this.select([id]);
    return ok ? id : null;
  }

  deleteSelection(): boolean {
    const edge = this.selectedEdge.value;
    if (edge) {
      const e = this.edges.value.find((x) => x.id === edge);
      return e ? this.apply((d) => disconnect(d, e)) : false;
    }
    const ids = this.selection.value;
    if (!ids.length) return false;
    return this.apply((d) => removeSteps(d, ids));
  }

  copy(): number {
    const ids = this.selection.value;
    if (!ids.length) return 0;
    setClipboard(copySteps(this.def.value, ids));
    return ids.length;
  }

  cut(): number {
    const n = this.copy();
    if (n) this.deleteSelection();
    return n;
  }

  paste(offset?: { x: number; y: number }): string[] {
    const c = getClipboard();
    if (!c || !c.steps.length) return [];
    let ids: string[] = [];
    this.apply((d) => {
      const r = pasteSteps(d, c, offset);
      ids = r.ids;
      return r.def;
    });
    this.select(ids);
    return ids;
  }

  duplicate(): string[] {
    const ids = this.selection.value;
    if (!ids.length) return [];
    const c = copySteps(this.def.value, ids);
    let out: string[] = [];
    this.apply((d) => {
      const r = pasteSteps(d, c);
      out = r.ids;
      return r.def;
    });
    this.select(out);
    return out;
  }

  move(ids: string[], dx: number, dy: number, grid = 0): boolean {
    if (!ids.length || (dx === 0 && dy === 0)) return false;
    return this.apply((d) => moveNodes(d, ids, dx, dy, grid));
  }

  connect(from: string, port: PortId, to: string): boolean {
    return this.apply((d) => connect(d, from, port, to));
  }

  layout(): boolean {
    return this.apply((d) => setPositions(d, autoLayout(d)));
  }

  fit(w: number, h: number): void {
    this.view.value = fitView(this.def.value, w, h);
  }
}
