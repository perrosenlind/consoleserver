// Pure, immutable graph operations on a workflow Definition. Every op returns a
// new Definition and keeps the invariants of the Go Validate():
//  - depends_on edges form a DAG (empty depends_on = root step);
//  - steps gated by a condition (then/else) or branch (branches[].steps,
//    default) depend on the gating step and are in at most one list;
//  - on_failure=goto and goto are set/cleared together, and a goto target
//    (failure handler) has no depends_on;
//  - deleting/renaming a step scrubs/updates every reference (deps, goto,
//    gate lists, positions and ${steps.<id>...} templates).

import type { Definition, Point, Step } from './types';

export const NODE_W = 196;
export const NODE_H = 64;
export const GRID = 16;

export const STEP_ID_RE = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
export const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

export type EdgeKind = 'dep' | 'goto';

/** Output port names: out, then, else, default, branch:<name>, fail. */
export type PortId = string;

export interface GraphEdge {
  id: string;
  from: string;
  to: string;
  kind: EdgeKind;
  port: PortId;
  label?: string;
}

export interface Port {
  id: PortId;
  label: string;
  kind: 'out' | 'gate' | 'fail';
}

export class GraphError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'GraphError';
  }
}

export function clone<T>(v: T): T {
  return v === undefined ? v : (JSON.parse(JSON.stringify(v)) as T);
}

export function stepById(def: Definition, id: string): Step | undefined {
  return def.steps.find((s) => s.id === id);
}

function mustStep(def: Definition, id: string): Step {
  const s = stepById(def, id);
  if (!s) throw new GraphError(`unknown step "${id}"`);
  return s;
}

function strList(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}

interface BranchParam {
  name?: unknown;
  when?: unknown;
  steps?: unknown;
}

function branchesOf(s: Step): BranchParam[] {
  const b = s.params?.['branches'];
  return Array.isArray(b) ? (b.filter((x) => x && typeof x === 'object') as BranchParam[]) : [];
}

/** Gate lists of a condition/branch step, keyed by port id. */
export function gateLists(s: Step): Record<PortId, string[]> {
  const out: Record<PortId, string[]> = {};
  if (s.type === 'condition') {
    out['then'] = strList(s.params?.['then']);
    out['else'] = strList(s.params?.['else']);
  } else if (s.type === 'branch') {
    for (const b of branchesOf(s)) out['branch:' + String(b.name ?? '')] = strList(b.steps);
    out['default'] = strList(s.params?.['default']);
  }
  return out;
}

function portLabel(s: Step, port: PortId): string {
  if (s.type === 'condition') return port === 'then' ? 'true' : port === 'else' ? 'false' : port;
  if (port.startsWith('branch:')) return port.slice(7) || '(unnamed)';
  return port;
}

/** Output ports of a step (gate ports for condition/branch, plus the failure port). */
export function portsOf(s: Step): Port[] {
  const ports: Port[] = [];
  if (s.type === 'condition' || s.type === 'branch') {
    for (const p of Object.keys(gateLists(s))) ports.push({ id: p, label: portLabel(s, p), kind: 'gate' });
  } else ports.push({ id: 'out', label: '', kind: 'out' });
  ports.push({ id: 'fail', label: 'on failure', kind: 'fail' });
  return ports;
}

/** Port (and label) a dependency edge from->to leaves through. */
export function edgePort(from: Step, toId: string): { port: PortId; label?: string } {
  for (const [p, ids] of Object.entries(gateLists(from))) if (ids.includes(toId)) return { port: p, label: portLabel(from, p) };
  return { port: from.type === 'condition' || from.type === 'branch' ? 'ungated' : 'out' };
}

export function edgeId(kind: EdgeKind, from: string, to: string): string {
  return `${kind}:${from}->${to}`;
}

/** All edges: explicit depends_on edges plus on_failure goto edges. */
export function edgesOf(def: Definition): GraphEdge[] {
  const out: GraphEdge[] = [];
  const byId = new Map(def.steps.map((s) => [s.id, s]));
  for (const s of def.steps) {
    for (const d of s.depends_on ?? []) {
      const from = byId.get(d);
      if (!from) continue;
      const { port, label } = edgePort(from, s.id);
      out.push({ id: edgeId('dep', d, s.id), from: d, to: s.id, kind: 'dep', port, label });
    }
    if (s.on_failure === 'goto' && s.goto && byId.has(s.goto)) {
      out.push({ id: edgeId('goto', s.id, s.goto), from: s.id, to: s.goto, kind: 'goto', port: 'fail', label: 'on failure' });
    }
  }
  return out;
}

/** Ids of steps that are goto targets (failure handlers). */
export function handlerIds(def: Definition): Set<string> {
  const h = new Set<string>();
  for (const s of def.steps) if (s.on_failure === 'goto' && s.goto) h.add(s.goto);
  return h;
}

/** Transitive ancestors of id via depends_on. */
export function ancestors(def: Definition, id: string): Set<string> {
  const byId = new Map(def.steps.map((s) => [s.id, s]));
  const seen = new Set<string>();
  const stack = [...(byId.get(id)?.depends_on ?? [])];
  while (stack.length) {
    const x = stack.pop()!;
    if (seen.has(x)) continue;
    seen.add(x);
    stack.push(...(byId.get(x)?.depends_on ?? []));
  }
  return seen;
}

/** Ids involved in dependency cycles (empty when the graph is a DAG). */
export function cycleMembers(def: Definition): string[] {
  const indeg = new Map<string, number>();
  const children = new Map<string, string[]>();
  const ids = new Set(def.steps.map((s) => s.id));
  for (const s of def.steps) {
    indeg.set(s.id, indeg.get(s.id) ?? 0);
    for (const d of s.depends_on ?? []) {
      if (!ids.has(d)) continue;
      indeg.set(s.id, (indeg.get(s.id) ?? 0) + 1);
      children.set(d, [...(children.get(d) ?? []), s.id]);
    }
  }
  const ready = [...indeg].filter(([, n]) => n === 0).map(([id]) => id);
  while (ready.length) {
    const id = ready.pop()!;
    for (const c of children.get(id) ?? []) {
      const n = indeg.get(c)! - 1;
      indeg.set(c, n);
      if (n === 0) ready.push(c);
    }
  }
  return [...indeg].filter(([, n]) => n > 0).map(([id]) => id);
}

/** Topological order (ties by definition order); cycle members appended. */
export function topoOrder(def: Definition): string[] {
  const pos = new Map(def.steps.map((s, i) => [s.id, i]));
  const indeg = new Map<string, number>();
  const children = new Map<string, string[]>();
  for (const s of def.steps) {
    indeg.set(s.id, 0);
  }
  for (const s of def.steps) {
    for (const d of s.depends_on ?? []) {
      if (!pos.has(d)) continue;
      indeg.set(s.id, indeg.get(s.id)! + 1);
      children.set(d, [...(children.get(d) ?? []), s.id]);
    }
  }
  let ready = def.steps.filter((s) => indeg.get(s.id) === 0).map((s) => s.id);
  const out: string[] = [];
  while (ready.length) {
    ready.sort((a, b) => pos.get(a)! - pos.get(b)!);
    const id = ready.shift()!;
    out.push(id);
    for (const c of children.get(id) ?? []) {
      indeg.set(c, indeg.get(c)! - 1);
      if (indeg.get(c) === 0) ready = [...ready, c];
    }
  }
  for (const s of def.steps) if (!out.includes(s.id)) out.push(s.id);
  return out;
}

// ---------------------------------------------------------------- positions

export function positions(def: Definition): Record<string, Point> {
  return def.ui?.positions ?? {};
}

export function positionOf(def: Definition, id: string): Point {
  const p = def.ui?.positions?.[id];
  if (p && Number.isFinite(p.x) && Number.isFinite(p.y)) return p;
  const i = Math.max(0, def.steps.findIndex((s) => s.id === id));
  return { x: 40 + i * (NODE_W + 48), y: 40 };
}

export function snap(v: number, grid = GRID): number {
  return Math.round(v / grid) * grid;
}

function setPos(def: Definition, id: string, p: Point) {
  def.ui = { ...(def.ui ?? {}), positions: { ...(def.ui?.positions ?? {}), [id]: { x: p.x, y: p.y } } };
}

export function moveNodes(def: Definition, ids: Iterable<string>, dx: number, dy: number, grid = 0): Definition {
  const d = clone(def);
  for (const id of ids) {
    if (!stepById(d, id)) continue;
    const p = positionOf(def, id);
    const x = p.x + dx;
    const y = p.y + dy;
    setPos(d, id, grid ? { x: snap(x, grid), y: snap(y, grid) } : { x, y });
  }
  return d;
}

export function setPositions(def: Definition, pos: Record<string, Point>): Definition {
  const d = clone(def);
  const keep: Record<string, Point> = {};
  for (const s of d.steps) {
    const p = pos[s.id] ?? def.ui?.positions?.[s.id];
    if (p) keep[s.id] = { x: p.x, y: p.y };
  }
  d.ui = { ...(d.ui ?? {}), positions: keep };
  return d;
}

// ---------------------------------------------------------------- ids

export function uniqueStepId(def: Definition, base: string): string {
  let b = base.replace(/[^A-Za-z0-9_-]/g, '_').replace(/^[^A-Za-z]+/, '');
  if (!b) b = 'step';
  b = b.slice(0, 56);
  const taken = new Set(def.steps.map((s) => s.id));
  for (let i = 1; ; i++) {
    const id = `${b}_${i}`;
    if (!taken.has(id)) return id;
  }
}

const REF_BOUNDARY = '(?<![A-Za-z0-9_-])';
function escapeRe(s: string) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Rewrites steps.<old> references inside template/expression strings. */
export function renameRefs(text: string, oldId: string, newId: string): string {
  const re = new RegExp(`${REF_BOUNDARY}steps\\.${escapeRe(oldId)}(?![A-Za-z0-9_-])`, 'g');
  const re2 = new RegExp(`${REF_BOUNDARY}steps\\[(["'])${escapeRe(oldId)}\\1\\]`, 'g');
  return text.replace(re, `steps.${newId}`).replace(re2, (_m, q: string) => `steps[${q}${newId}${q}]`);
}

function mapStrings(v: unknown, f: (s: string) => string): unknown {
  if (typeof v === 'string') return f(v);
  if (Array.isArray(v)) return v.map((x) => mapStrings(x, f));
  if (v && typeof v === 'object') {
    const o: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) o[k] = mapStrings(x, f);
    return o;
  }
  return v;
}

/** Replaces occurrences of id in gate lists of a step (in place). */
function mapGateIds(s: Step, f: (id: string) => string | null) {
  const fix = (v: unknown) => strList(v).map(f).filter((x): x is string => !!x);
  if (s.type === 'condition' && s.params) {
    if ('then' in s.params) s.params['then'] = fix(s.params['then']);
    if ('else' in s.params) s.params['else'] = fix(s.params['else']);
  } else if (s.type === 'branch' && s.params) {
    for (const b of branchesOf(s)) if ('steps' in b) b.steps = fix(b.steps);
    if ('default' in s.params) s.params['default'] = fix(s.params['default']);
  }
}

export function renameStep(def: Definition, oldId: string, newId: string): Definition {
  if (oldId === newId) return def;
  if (!STEP_ID_RE.test(newId)) throw new GraphError(`bad step id "${newId}" (letter first, then letters, digits, _ or -)`);
  if (stepById(def, newId)) throw new GraphError(`step id "${newId}" already exists`);
  mustStep(def, oldId);
  const d = clone(def);
  const r = (id: string) => (id === oldId ? newId : id);
  for (const s of d.steps) {
    if (s.id === oldId) s.id = newId;
    if (s.depends_on) s.depends_on = s.depends_on.map(r);
    if (s.goto) s.goto = r(s.goto);
    mapGateIds(s, r);
    if (s.params) s.params = mapStrings(s.params, (t) => renameRefs(t, oldId, newId)) as Record<string, unknown>;
    if (s.condition) s.condition = renameRefs(s.condition, oldId, newId);
    if (s.outputs) s.outputs = mapStrings(s.outputs, (t) => renameRefs(t, oldId, newId)) as Record<string, string>;
  }
  const pos = d.ui?.positions;
  if (pos && pos[oldId]) {
    pos[newId] = pos[oldId]!;
    delete pos[oldId];
  }
  return d;
}

// ---------------------------------------------------------------- add / remove

export function addStep(def: Definition, type: string, at?: Point, opts: { after?: string; params?: Record<string, unknown>; id?: string } = {}): { def: Definition; id: string } {
  const d = clone(def);
  const id = opts.id && !stepById(d, opts.id) ? opts.id : uniqueStepId(d, type);
  const step: Step = { id, type };
  if (opts.params && Object.keys(opts.params).length) step.params = clone(opts.params);
  const after = opts.after ? stepById(d, opts.after) : undefined;
  if (after && !handlerIds(d).has(id)) step.depends_on = [after.id];
  d.steps.push(step);
  const p = at ?? (after ? { x: positionOf(def, after.id).x + NODE_W + 64, y: positionOf(def, after.id).y } : positionOf(d, id));
  setPos(d, id, { x: snap(p.x), y: snap(p.y) });
  return { def: d, id };
}

export function removeSteps(def: Definition, ids: Iterable<string>): Definition {
  const gone = new Set(ids);
  if (!gone.size) return def;
  const d = clone(def);
  d.steps = d.steps.filter((s) => !gone.has(s.id));
  for (const s of d.steps) {
    if (s.depends_on) {
      s.depends_on = s.depends_on.filter((x) => !gone.has(x));
      if (!s.depends_on.length) delete s.depends_on;
    }
    if (s.goto && gone.has(s.goto)) {
      delete s.goto;
      delete s.on_failure;
    }
    mapGateIds(s, (x) => (gone.has(x) ? null : x));
  }
  if (d.ui?.positions) for (const id of gone) delete d.ui.positions[id];
  return d;
}

// ---------------------------------------------------------------- edges

/** Can an edge be drawn from (from, port) to `to`? Returns an error text or null. */
export function canConnect(def: Definition, from: string, port: PortId, to: string): string | null {
  const a = stepById(def, from);
  const b = stepById(def, to);
  if (!a || !b) return 'unknown step';
  if (from === to) return 'a step cannot connect to itself';
  if (port === 'fail') {
    if (b.depends_on?.length) return `"${to}" has dependencies; a failure handler (goto target) must not have depends_on`;
    return null;
  }
  if (handlerIds(def).has(to)) return `"${to}" is a failure handler (goto target) and cannot have dependencies`;
  if (ancestors(def, from).has(to)) return 'this connection would create a cycle';
  if (port !== 'out' && port !== 'ungated') {
    const lists = gateLists(a);
    if (!(port in lists)) return `unknown port "${port}"`;
  }
  return null;
}

function setGateList(s: Step, port: PortId, ids: string[]) {
  s.params = s.params ?? {};
  if (port === 'then' || port === 'else' || port === 'default') s.params[port] = ids;
  else if (port.startsWith('branch:')) {
    const name = port.slice(7);
    for (const b of branchesOf(s)) if (String(b.name ?? '') === name) b.steps = ids;
  }
}

/** Connects from.port -> to. Gate ports also add `to` to that gate list. */
export function connect(def: Definition, from: string, port: PortId, to: string): Definition {
  const err = canConnect(def, from, port, to);
  if (err) throw new GraphError(err);
  const d = clone(def);
  const a = mustStep(d, from);
  const b = mustStep(d, to);
  if (port === 'fail') {
    a.on_failure = 'goto';
    a.goto = to;
    return d;
  }
  if (!(b.depends_on ?? []).includes(from)) b.depends_on = [...(b.depends_on ?? []), from];
  if (a.type === 'condition' || a.type === 'branch') {
    // a step is in at most one gate list of the gating step
    mapGateIds(a, (x) => (x === to ? null : x));
    if (port !== 'out' && port !== 'ungated') {
      const cur = gateLists(a)[port] ?? [];
      setGateList(a, port, [...cur, to]);
    }
  }
  return d;
}

export function disconnect(def: Definition, edge: Pick<GraphEdge, 'kind' | 'from' | 'to'>): Definition {
  const d = clone(def);
  const a = stepById(d, edge.from);
  const b = stepById(d, edge.to);
  if (!a || !b) return def;
  if (edge.kind === 'goto') {
    if (a.goto === edge.to) {
      delete a.goto;
      delete a.on_failure;
    }
    return d;
  }
  if (b.depends_on) {
    b.depends_on = b.depends_on.filter((x) => x !== edge.from);
    if (!b.depends_on.length) delete b.depends_on;
  }
  mapGateIds(a, (x) => (x === edge.to ? null : x));
  return d;
}

/** Sets on_failure (and goto for 'goto'); refuses invalid goto targets. */
export function setFailure(def: Definition, id: string, mode: '' | 'fail' | 'continue' | 'goto', target?: string): Definition {
  if (mode === 'goto') {
    if (!target) {
      const d = clone(def);
      const s = mustStep(d, id);
      s.on_failure = 'goto';
      delete s.goto;
      return d;
    }
    return connect(def, id, 'fail', target);
  }
  const d = clone(def);
  const s = mustStep(d, id);
  delete s.goto;
  if (mode) s.on_failure = mode;
  else delete s.on_failure;
  return d;
}

/** Replaces one step (by id) with an updated copy; renames when the id changed. */
export function updateStep(def: Definition, id: string, next: Step): Definition {
  let d = def;
  if (next.id !== id) d = renameStep(d, id, next.id);
  d = clone(d);
  const i = d.steps.findIndex((s) => s.id === next.id);
  if (i < 0) throw new GraphError(`unknown step "${id}"`);
  d.steps[i] = clone(next);
  return d;
}

// ---------------------------------------------------------------- clipboard

export interface Clipboard {
  steps: Step[];
  positions: Record<string, Point>;
}

export function copySteps(def: Definition, ids: Iterable<string>): Clipboard {
  const set = new Set(ids);
  const steps = clone(def.steps.filter((s) => set.has(s.id)));
  const pos: Record<string, Point> = {};
  for (const s of steps) pos[s.id] = positionOf(def, s.id);
  return { steps, positions: pos };
}

/** Pastes clipboard steps with fresh ids; edges among pasted steps are kept, others dropped. */
export function pasteSteps(def: Definition, clip: Clipboard, offset: Point = { x: GRID * 2, y: GRID * 2 }): { def: Definition; ids: string[] } {
  const d = clone(def);
  const map = new Map<string, string>();
  const reserve: Definition = { ...d, steps: [...d.steps] };
  for (const s of clip.steps) {
    const nid = uniqueStepId(reserve, s.id.replace(/_\d+$/, ''));
    map.set(s.id, nid);
    reserve.steps.push({ id: nid, type: s.type });
  }
  const inside = (x: string) => map.get(x) ?? null;
  for (const src of clip.steps) {
    const s = clone(src);
    const nid = map.get(src.id)!;
    s.id = nid;
    if (s.depends_on) {
      s.depends_on = s.depends_on.map(inside).filter((x): x is string => !!x);
      if (!s.depends_on.length) delete s.depends_on;
    }
    if (s.goto) {
      const g = inside(s.goto);
      if (g) s.goto = g;
      else {
        delete s.goto;
        delete s.on_failure;
      }
    }
    mapGateIds(s, inside);
    let txt = (t: string) => t;
    for (const [o, n] of map) {
      const prev = txt;
      txt = (t: string) => renameRefs(prev(t), o, n);
    }
    if (s.params) s.params = mapStrings(s.params, txt) as Record<string, unknown>;
    if (s.condition) s.condition = txt(s.condition);
    if (s.outputs) s.outputs = mapStrings(s.outputs, txt) as Record<string, string>;
    d.steps.push(s);
    const p = clip.positions[src.id] ?? { x: 0, y: 0 };
    setPos(d, nid, { x: snap(p.x + offset.x), y: snap(p.y + offset.y) });
  }
  // a pasted goto target must not keep depends_on
  const handlers = handlerIds(d);
  const pasted = new Set(map.values());
  for (const s of d.steps) if (pasted.has(s.id) && handlers.has(s.id)) delete s.depends_on;
  return { def: d, ids: [...pasted] };
}

// ---------------------------------------------------------------- geometry

export interface View {
  x: number;
  y: number;
  k: number;
}

export function screenToWorld(v: View, p: Point): Point {
  return { x: (p.x - v.x) / v.k, y: (p.y - v.y) / v.k };
}

export function worldToScreen(v: View, p: Point): Point {
  return { x: p.x * v.k + v.x, y: p.y * v.k + v.y };
}

export const MIN_ZOOM = 0.25;
export const MAX_ZOOM = 2.5;

/** Zooms by factor around a screen point (keeps that point fixed). */
export function zoomAt(v: View, factor: number, at: Point): View {
  const k = Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, v.k * factor));
  const w = screenToWorld(v, at);
  return { k, x: at.x - w.x * k, y: at.y - w.y * k };
}

export interface Rect {
  x: number;
  y: number;
  w: number;
  h: number;
}

export function normRect(a: Point, b: Point): Rect {
  return { x: Math.min(a.x, b.x), y: Math.min(a.y, b.y), w: Math.abs(a.x - b.x), h: Math.abs(a.y - b.y) };
}

export function intersects(a: Rect, b: Rect): boolean {
  return a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
}

/** Steps whose node box intersects a world-space rectangle (marquee select). */
export function nodesInRect(def: Definition, r: Rect): string[] {
  return def.steps.filter((s) => {
    const p = positionOf(def, s.id);
    return intersects(r, { x: p.x, y: p.y, w: NODE_W, h: NODE_H });
  }).map((s) => s.id);
}

/** Bounding box of all nodes (world space). */
export function bounds(def: Definition): Rect {
  if (!def.steps.length) return { x: 0, y: 0, w: 0, h: 0 };
  let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
  for (const s of def.steps) {
    const p = positionOf(def, s.id);
    x0 = Math.min(x0, p.x);
    y0 = Math.min(y0, p.y);
    x1 = Math.max(x1, p.x + NODE_W);
    y1 = Math.max(y1, p.y + NODE_H);
  }
  return { x: x0, y: y0, w: x1 - x0, h: y1 - y0 };
}

/** View that fits all nodes into a viewport of the given size. */
export function fitView(def: Definition, w: number, h: number, pad = 40): View {
  const b = bounds(def);
  if (!b.w || !w || !h) return { x: pad, y: pad, k: 1 };
  const k = Math.min(1.25, Math.max(MIN_ZOOM, Math.min((w - 2 * pad) / b.w, (h - 2 * pad) / b.h)));
  return { k, x: (w - b.w * k) / 2 - b.x * k, y: (h - b.h * k) / 2 - b.y * k };
}

/** Initial view: fit, but never below a readable zoom (then left-aligned, centred vertically). */
export function openView(def: Definition, w: number, h: number, minK = 0.75, pad = 40): View {
  const v = fitView(def, w, h, pad);
  if (v.k >= minK) return v;
  const b = bounds(def);
  return { k: minK, x: pad - b.x * minK, y: h / 2 - (b.y + b.h / 2) * minK };
}

/** Port anchor positions in world space. */
export function inPortPos(def: Definition, id: string): Point {
  const p = positionOf(def, id);
  return { x: p.x, y: p.y + NODE_H / 2 };
}

export function outPortPos(def: Definition, s: Step, port: PortId): Point {
  const p = positionOf(def, s.id);
  if (port === 'fail') return { x: p.x + NODE_W / 2, y: p.y + NODE_H };
  const outs = portsOf(s).filter((x) => x.kind !== 'fail');
  const i = Math.max(0, outs.findIndex((x) => x.id === port));
  const n = Math.max(1, outs.length);
  return { x: p.x + NODE_W, y: p.y + (NODE_H * (i + 1)) / (n + 1) };
}

/** Cubic bezier path between two points (left-to-right flow). */
export function edgePath(a: Point, b: Point, kind: EdgeKind = 'dep'): string {
  if (kind === 'goto') {
    const dy = Math.max(40, Math.abs(b.y - a.y) / 2);
    return `M${a.x},${a.y} C${a.x},${a.y + dy} ${b.x - 60},${b.y} ${b.x},${b.y}`;
  }
  const dx = Math.max(40, Math.abs(b.x - a.x) / 2);
  return `M${a.x},${a.y} C${a.x + dx},${a.y} ${b.x - dx},${b.y} ${b.x},${b.y}`;
}
