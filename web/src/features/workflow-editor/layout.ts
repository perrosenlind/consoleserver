// Layered DAG auto-layout (left to right): longest-path layering, barycenter
// crossing reduction, then grid coordinates. Failure handlers (goto targets,
// which have no depends_on) are placed one layer after their latest source.

import { NODE_H, NODE_W, snap, topoOrder } from './graph';
import type { Definition, Point } from './types';

export interface LayoutOptions {
  gapX?: number;
  gapY?: number;
  origin?: Point;
  sweeps?: number;
}

/** Layer index per step id. */
export function assignLayers(def: Definition): Map<string, number> {
  const ids = new Set(def.steps.map((s) => s.id));
  const byId = new Map(def.steps.map((s) => [s.id, s]));
  const layer = new Map<string, number>();
  const gotoSources = new Map<string, string[]>();
  for (const s of def.steps) if (s.on_failure === 'goto' && s.goto && ids.has(s.goto)) gotoSources.set(s.goto, [...(gotoSources.get(s.goto) ?? []), s.id]);
  const order = topoOrder(def);
  // two passes so handlers placed after sources settle their own dependants
  for (let pass = 0; pass < 2; pass++) {
    for (const id of order) {
      const s = byId.get(id)!;
      let l = 0;
      for (const d of s.depends_on ?? []) if (ids.has(d) && d !== id && layer.has(d)) l = Math.max(l, layer.get(d)! + 1);
      if (!(s.depends_on ?? []).length) for (const src of gotoSources.get(id) ?? []) if (layer.has(src)) l = Math.max(l, layer.get(src)! + 1);
      layer.set(id, l);
    }
  }
  return layer;
}

function median(xs: number[]): number {
  if (!xs.length) return NaN;
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2;
}

/** Orders nodes within layers to reduce crossings. */
export function orderLayers(def: Definition, layer: Map<string, number>, sweeps = 4): string[][] {
  const n = Math.max(-1, ...layer.values()) + 1;
  const layers: string[][] = Array.from({ length: n }, () => []);
  for (const s of def.steps) layers[layer.get(s.id) ?? 0]!.push(s.id);
  const preds = new Map<string, string[]>();
  const succs = new Map<string, string[]>();
  const link = (a: string, b: string) => {
    succs.set(a, [...(succs.get(a) ?? []), b]);
    preds.set(b, [...(preds.get(b) ?? []), a]);
  };
  const ids = new Set(def.steps.map((s) => s.id));
  for (const s of def.steps) {
    for (const d of s.depends_on ?? []) if (ids.has(d)) link(d, s.id);
    if (s.on_failure === 'goto' && s.goto && ids.has(s.goto) && !(stepDeps(def, s.goto).length)) link(s.id, s.goto);
  }
  const idx = new Map<string, number>();
  const reindex = () => layers.forEach((l) => l.forEach((id, i) => idx.set(id, i)));
  reindex();
  for (let it = 0; it < sweeps; it++) {
    const down = it % 2 === 0;
    const range = down ? [...Array(n).keys()].slice(1) : [...Array(n).keys()].reverse().slice(1);
    for (const li of range) {
      const nb = down ? preds : succs;
      const l = layers[li]!;
      const key = new Map(l.map((id) => [id, median((nb.get(id) ?? []).map((x) => idx.get(x)!).filter((x) => x !== undefined))]));
      l.sort((a, b) => {
        const ka = key.get(a)!, kb = key.get(b)!;
        if (Number.isNaN(ka) || Number.isNaN(kb)) return idx.get(a)! - idx.get(b)!;
        return ka - kb || idx.get(a)! - idx.get(b)!;
      });
      reindex();
    }
  }
  return layers;
}

function stepDeps(def: Definition, id: string): string[] {
  return def.steps.find((s) => s.id === id)?.depends_on ?? [];
}

/** Computes positions for every step. */
export function autoLayout(def: Definition, opts: LayoutOptions = {}): Record<string, Point> {
  const gapX = opts.gapX ?? 72;
  const gapY = opts.gapY ?? 32;
  const o = opts.origin ?? { x: 48, y: 48 };
  const layers = orderLayers(def, assignLayers(def), opts.sweeps ?? 4);
  const tallest = Math.max(0, ...layers.map((l) => l.length));
  const out: Record<string, Point> = {};
  layers.forEach((l, li) => {
    const offset = ((tallest - l.length) * (NODE_H + gapY)) / 2;
    l.forEach((id, i) => {
      out[id] = { x: snap(o.x + li * (NODE_W + gapX)), y: snap(o.y + offset + i * (NODE_H + gapY)) };
    });
  });
  return out;
}

/** Counts crossings between consecutive layers (for tests/metrics). */
export function crossings(def: Definition, layers: string[][]): number {
  const pos = new Map<string, [number, number]>();
  layers.forEach((l, li) => l.forEach((id, i) => pos.set(id, [li, i])));
  const edges: [number, number, number][] = [];
  for (const s of def.steps)
    for (const d of s.depends_on ?? []) {
      const a = pos.get(d), b = pos.get(s.id);
      if (a && b && b[0] === a[0] + 1) edges.push([a[0], a[1], b[1]]);
    }
  let c = 0;
  for (let i = 0; i < edges.length; i++)
    for (let j = i + 1; j < edges.length; j++) {
      const [la, a1, a2] = edges[i]!, [lb, b1, b2] = edges[j]!;
      if (la === lb && (a1 - b1) * (a2 - b2) < 0) c++;
    }
  return c;
}
