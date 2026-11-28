// Hand-rolled graph canvas: HTML nodes over an SVG edge layer on a dotted
// grid, with pan/zoom, snap-to-grid, marquee/multi-select, drag-to-connect
// from output ports, keyboard shortcuts and palette drop.

import { useRef, useState } from 'preact/hooks';
import {
  edgePath,
  GRID,
  handlerIds,
  inPortPos,
  NODE_H,
  NODE_W,
  nodesInRect,
  normRect,
  outPortPos,
  portsOf,
  positionOf,
  screenToWorld,
  zoomAt,
  type GraphEdge,
  type PortId,
} from '../graph';
import { statusClass } from '../runs';
import type { EditorStore } from '../store';
import type { Point, Step } from '../types';

export const NODE_MIME = 'application/x-csd-workflow-node';

type Drag =
  | { kind: 'move'; start: Point; ids: string[]; moved: boolean }
  | { kind: 'pan'; start: Point; view: { x: number; y: number; k: number } }
  | { kind: 'marquee'; start: Point; cur: Point; additive: boolean }
  | { kind: 'connect'; from: string; port: PortId; cur: Point };

const CAT_GLYPH: Record<string, string> = { terminal: '>_', service: '⚙', flow: '⇢', data: '{}', human: '✋' };

export function isEditableTarget(t: EventTarget | null): boolean {
  const el = t as HTMLElement | null;
  if (!el || !el.tagName) return false;
  return el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT' || el.isContentEditable;
}

/** Handles canvas keyboard shortcuts; returns true when handled. */
export function canvasKey(store: EditorStore, e: Pick<KeyboardEvent, 'key' | 'shiftKey' | 'ctrlKey' | 'metaKey' | 'altKey'>, size: () => { w: number; h: number }): boolean {
  const mod = e.ctrlKey || e.metaKey;
  const k = e.key.toLowerCase();
  if (mod && k === 'z') return e.shiftKey ? store.redo() || true : store.undo() || true;
  if (mod && k === 'y') return store.redo() || true;
  if (mod && k === 'a') return store.selectAll(), true;
  if (mod && k === 'c') return store.copy(), true;
  if (mod && k === 'x') return store.cut(), true;
  if (mod && k === 'v') return store.paste(), true;
  if (mod && k === 'd') return store.duplicate(), true;
  if (mod) return false;
  switch (e.key) {
    case 'Delete':
    case 'Backspace':
      return store.deleteSelection(), true;
    case 'Escape':
      return store.clearSelection(), true;
    case 'ArrowLeft':
    case 'ArrowRight':
    case 'ArrowUp':
    case 'ArrowDown': {
      const step = e.shiftKey ? GRID * 4 : GRID;
      const dx = e.key === 'ArrowLeft' ? -step : e.key === 'ArrowRight' ? step : 0;
      const dy = e.key === 'ArrowUp' ? -step : e.key === 'ArrowDown' ? step : 0;
      if (!store.selection.value.length) return false;
      store.move(store.selection.value, dx, dy, GRID);
      return true;
    }
    case 'l':
    case 'L':
      store.layout();
      store.fit(size().w, size().h);
      return true;
    case 'f':
    case 'F':
      return store.fit(size().w, size().h), true;
    case '+':
    case '=':
      store.view.value = zoomAt(store.view.value, 1.2, { x: size().w / 2, y: size().h / 2 });
      return true;
    case '-':
      store.view.value = zoomAt(store.view.value, 1 / 1.2, { x: size().w / 2, y: size().h / 2 });
      return true;
    case '0':
      store.view.value = { ...store.view.value, k: 1 };
      return true;
    case ']':
    case '[': {
      // cycle selection through steps (Tab is left to normal focus navigation)
      const steps = store.def.value.steps;
      if (!steps.length) return false;
      const cur = store.selection.value[0];
      const i = steps.findIndex((s) => s.id === cur);
      const n = (i + (e.key === '[' ? -1 : 1) + steps.length) % steps.length;
      store.select([steps[n]!.id]);
      return true;
    }
  }
  return false;
}

export function Canvas({ store, onError, onOpen }: { store: EditorStore; onError?: (msg: string) => void; onOpen?: (id: string) => void }) {
  const ref = useRef<HTMLDivElement>(null);
  const drag = useRef<Drag | null>(null);
  const [, force] = useState(0);
  const [offset, setOffset] = useState<Point>({ x: 0, y: 0 });
  const rerender = () => force((n) => n + 1);
  const def = store.def.value;
  const view = store.view.value;
  const sel = new Set(store.selection.value);
  const run = store.run.value;
  const byStep = store.problemsByStep.value;
  const handlers = handlerIds(def);

  const size = () => {
    const r = ref.current?.getBoundingClientRect();
    return { w: r?.width || 800, h: r?.height || 600 };
  };
  const local = (e: { clientX: number; clientY: number }): Point => {
    const r = ref.current?.getBoundingClientRect();
    return { x: e.clientX - (r?.left ?? 0), y: e.clientY - (r?.top ?? 0) };
  };
  const world = (e: { clientX: number; clientY: number }) => screenToWorld(store.view.value, local(e));
  const nodeAt = (p: Point) => nodesInRect(store.def.value, { x: p.x, y: p.y, w: 1, h: 1 }).pop();

  const onPointerDown = (e: PointerEvent) => {
    if (e.button !== 0 && e.button !== 1) return;
    const t = e.target as HTMLElement;
    ref.current?.focus({ preventScroll: true });
    const portEl = t.closest?.('[data-port]') as HTMLElement | null;
    const nodeEl = t.closest?.('[data-node-id]') as HTMLElement | null;
    const edgeEl = t.closest?.('[data-edge-id]') as SVGElement | null;
    if (portEl && nodeEl && e.button === 0) {
      drag.current = { kind: 'connect', from: nodeEl.dataset.nodeId!, port: portEl.dataset.port!, cur: world(e) };
    } else if (nodeEl && e.button === 0) {
      const id = nodeEl.dataset.nodeId!;
      if (e.shiftKey || e.metaKey || e.ctrlKey) store.select([id], 'toggle');
      else if (!sel.has(id)) store.select([id]);
      drag.current = { kind: 'move', start: world(e), ids: store.selection.value.includes(id) ? store.selection.value : [id], moved: false };
    } else if (edgeEl && e.button === 0) {
      store.selectEdge(edgeEl.dataset.edgeId!);
      return;
    } else if (e.shiftKey && e.button === 0) {
      const p = world(e);
      drag.current = { kind: 'marquee', start: p, cur: p, additive: true };
    } else {
      if (!e.shiftKey) store.clearSelection();
      drag.current = { kind: 'pan', start: local(e), view: store.view.value };
    }
    try {
      ref.current?.setPointerCapture?.(e.pointerId);
    } catch {
      /* jsdom */
    }
    e.preventDefault();
    rerender();
  };

  const onPointerMove = (e: PointerEvent) => {
    const d = drag.current;
    if (!d) return;
    if (d.kind === 'pan') {
      const p = local(e);
      store.view.value = { ...d.view, x: d.view.x + p.x - d.start.x, y: d.view.y + p.y - d.start.y };
    } else if (d.kind === 'move') {
      const p = world(e);
      d.moved = true;
      setOffset({ x: p.x - d.start.x, y: p.y - d.start.y });
    } else if (d.kind === 'marquee' || d.kind === 'connect') {
      d.cur = world(e);
      rerender();
    }
  };

  const onPointerUp = (e: PointerEvent) => {
    const d = drag.current;
    drag.current = null;
    if (!d) return;
    if (d.kind === 'move' && d.moved) {
      const p = world(e);
      store.move(d.ids, p.x - d.start.x, p.y - d.start.y, e.altKey ? 0 : GRID);
      setOffset({ x: 0, y: 0 });
    } else if (d.kind === 'marquee') {
      const ids = nodesInRect(store.def.value, normRect(d.start, d.cur));
      store.select(ids, d.additive ? 'add' : 'replace');
    } else if (d.kind === 'connect') {
      const target = nodeAt(world(e));
      if (target && target !== d.from && !store.connect(d.from, d.port, target)) onError?.(store.lastError.value ?? 'cannot connect');
    }
    rerender();
  };

  const onWheel = (e: WheelEvent) => {
    e.preventDefault();
    if (e.ctrlKey || e.metaKey) store.view.value = zoomAt(store.view.value, Math.exp(-e.deltaY / 300), local(e));
    else store.view.value = { ...store.view.value, x: store.view.value.x - e.deltaX, y: store.view.value.y - e.deltaY };
  };

  const onKeyDown = (e: KeyboardEvent) => {
    if (isEditableTarget(e.target)) return;
    if (canvasKey(store, e, size)) {
      e.preventDefault();
      if (store.lastError.value) onError?.(store.lastError.value);
    }
  };

  const onDrop = (e: DragEvent) => {
    const type = e.dataTransfer?.getData(NODE_MIME);
    if (!type) return;
    e.preventDefault();
    const p = world(e);
    store.addNode(type, { x: p.x - NODE_W / 2, y: p.y - NODE_H / 2 });
  };

  const d = drag.current;
  const moving = d?.kind === 'move' && d.moved ? new Set(d.ids) : null;
  const pos = (id: string) => {
    const p = positionOf(def, id);
    return moving?.has(id) ? { x: p.x + offset.x, y: p.y + offset.y } : p;
  };
  const stepMap = new Map(def.steps.map((s) => [s.id, s]));
  const anchorOut = (s: Step, port: PortId) => {
    const base = outPortPos(def, s, port === 'ungated' ? 'out' : port);
    const p0 = positionOf(def, s.id);
    const p1 = pos(s.id);
    return { x: base.x + p1.x - p0.x, y: base.y + p1.y - p0.y };
  };
  const anchorIn = (id: string) => {
    const base = inPortPos(def, id);
    const p0 = positionOf(def, id);
    const p1 = pos(id);
    return { x: base.x + p1.x - p0.x, y: base.y + p1.y - p0.y };
  };
  const gridSize = GRID * view.k;

  return (
    <div
      ref={ref}
      class={`wfe-canvas${d?.kind === 'pan' ? ' panning' : ''}`}
      tabIndex={0}
      role="application"
      aria-label="Workflow canvas. ] and [ select next/previous step, arrow keys move, Delete removes, Ctrl+Z undo, L auto-layout, F fit."
      style={{ backgroundSize: `${gridSize}px ${gridSize}px`, backgroundPosition: `${view.x}px ${view.y}px` }}
      onPointerDown={onPointerDown}
      onMouseDown={(e) => {
        // stop native text selection from starting during canvas drags
        if (!isEditableTarget(e.target)) e.preventDefault();
      }}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      onPointerCancel={() => {
        drag.current = null;
        setOffset({ x: 0, y: 0 });
      }}
      onWheel={onWheel}
      onScroll={(e) => {
        // overflow:hidden still scrolls on focus/scrollIntoView; the view transform owns panning
        const el = e.currentTarget as HTMLElement;
        el.scrollLeft = 0;
        el.scrollTop = 0;
      }}
      onKeyDown={onKeyDown}
      onDragOver={(e) => {
        if (e.dataTransfer?.types?.includes(NODE_MIME)) {
          e.preventDefault();
          e.dataTransfer.dropEffect = 'copy';
        }
      }}
      onDrop={onDrop}
    >
      <svg class="wfe-edges" width="100%" height="100%">
        <defs>
          <marker id="wfe-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M0,0 L10,5 L0,10 z" class="wfe-arrow" />
          </marker>
          <marker id="wfe-arrow-fail" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M0,0 L10,5 L0,10 z" class="wfe-arrow-fail" />
          </marker>
        </defs>
        <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
          {store.edges.value.map((e: GraphEdge) => {
            const from = stepMap.get(e.from)!;
            const a = e.kind === 'goto' ? anchorOut(from, 'fail') : anchorOut(from, e.port);
            const b = anchorIn(e.to);
            const path = edgePath(a, b, e.kind);
            const on = store.selectedEdge.value === e.id;
            const runSt = run?.steps?.[e.from]?.status;
            const mid = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
            return (
              <g data-edge-id={e.id} class={`wfe-edge k-${e.kind}${on ? ' on' : ''}${runSt === 'succeeded' ? ' done' : ''}`}>
                <path d={path} class="wfe-edge-hit" />
                <path d={path} class="wfe-edge-line" marker-end={e.kind === 'goto' ? 'url(#wfe-arrow-fail)' : 'url(#wfe-arrow)'} />
                {e.label && (
                  <g transform={`translate(${mid.x},${mid.y})`} class="wfe-edge-label">
                    <rect x={-(e.label.length * 3.4 + 6)} y={-8} width={e.label.length * 6.8 + 12} height={16} rx={8} />
                    <text text-anchor="middle" dy="4">
                      {e.label}
                    </text>
                  </g>
                )}
                <title>{`${e.from} → ${e.to}${e.label ? ` (${e.label})` : ''}`}</title>
              </g>
            );
          })}
          {d?.kind === 'connect' && stepMap.get(d.from) && <path class={`wfe-edge-temp${d.port === 'fail' ? ' fail' : ''}`} d={edgePath(anchorOut(stepMap.get(d.from)!, d.port), d.cur, d.port === 'fail' ? 'goto' : 'dep')} />}
          {d?.kind === 'marquee' && (() => {
            const r = normRect(d.start, d.cur);
            return <rect class="wfe-marquee" x={r.x} y={r.y} width={r.w} height={r.h} />;
          })()}
        </g>
      </svg>
      <div class="wfe-world" style={{ transform: `translate(${view.x}px, ${view.y}px) scale(${view.k})` }}>
        {def.steps.map((s) => {
          const spec = store.specOf(s.type);
          const p = pos(s.id);
          const probs = byStep.get(s.id);
          const st = run?.steps?.[s.id];
          const ports = portsOf(s);
          const outs = ports.filter((x) => x.kind !== 'fail');
          return (
            <div
              key={s.id}
              data-node-id={s.id}
              class={`wfe-node c-${spec?.category ?? 'unknown'}${sel.has(s.id) ? ' sel' : ''}${probs ? ' has-err' : ''}${st ? ' st-' + statusClass(st.status) : ''}${handlers.has(s.id) ? ' handler' : ''}`}
              style={{ left: `${p.x}px`, top: `${p.y}px`, width: `${NODE_W}px`, height: `${NODE_H}px` }}
              role="button"
              tabIndex={-1}
              aria-pressed={sel.has(s.id)}
              aria-label={`${s.name || spec?.title || s.type} (${s.id})${probs ? `, ${probs.length} problem(s)` : ''}${st ? `, ${st.status}` : ''}`}
              title={probs?.join('\n')}
              onDblClick={() => onOpen?.(s.id)}
            >
              <div class="wfe-port wfe-in" aria-hidden="true" />
              <div class="wfe-node-head">
                <span class="wfe-node-glyph" aria-hidden="true">
                  {CAT_GLYPH[spec?.category ?? ''] ?? '?'}
                </span>
                <span class="wfe-node-title">{s.name || spec?.title || s.type}</span>
                {s.condition && (
                  <span class="wfe-node-flag" title={`if ${s.condition}`}>
                    if
                  </span>
                )}
                {s.retry && s.retry.max > 0 && (
                  <span class="wfe-node-flag" title={`retry ×${s.retry.max}`}>
                    ↻{s.retry.max}
                  </span>
                )}
                {probs && (
                  <span class="wfe-node-err" aria-hidden="true">
                    !
                  </span>
                )}
              </div>
              <div class="wfe-node-sub">
                <span class="mono">{s.id}</span>
                {st && <span class={`wfe-st wfe-st-${statusClass(st.status)}`}>{st.status}{st.attempt && st.attempt > 1 ? ` #${st.attempt}` : ''}</span>}
              </div>
              {outs.map((port, i) => (
                <div
                  data-port={port.id}
                  class={`wfe-port wfe-out k-${port.kind}`}
                  style={{ top: `${(NODE_H * (i + 1)) / (outs.length + 1)}px` }}
                  title={port.label ? `${port.label}: drag to connect` : 'Drag to connect'}
                  aria-hidden="true"
                >
                  {port.label && <span class="wfe-port-label">{port.label}</span>}
                </div>
              ))}
              <div data-port="fail" class="wfe-port wfe-fail" title="On failure: drag to a handler step (goto)" aria-hidden="true" />
            </div>
          );
        })}
      </div>
      {!def.steps.length && <div class="wfe-canvas-empty">Drag a step type from the palette, or press Enter on one, to start.</div>}
      <div class="wfe-zoom" role="toolbar" aria-label="Zoom">
        <button type="button" class="btn btn-xs" aria-label="Zoom out" onClick={() => (store.view.value = zoomAt(store.view.value, 1 / 1.2, { x: size().w / 2, y: size().h / 2 }))}>
          −
        </button>
        <span class="small mono" aria-live="polite">
          {Math.round(view.k * 100)}%
        </span>
        <button type="button" class="btn btn-xs" aria-label="Zoom in" onClick={() => (store.view.value = zoomAt(store.view.value, 1.2, { x: size().w / 2, y: size().h / 2 }))}>
          +
        </button>
        <button type="button" class="btn btn-xs" aria-label="Fit to view" onClick={() => store.fit(size().w, size().h)}>
          Fit
        </button>
      </div>
    </div>
  );
}
