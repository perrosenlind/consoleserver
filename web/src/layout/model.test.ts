import { describe, expect, it } from 'vitest';
import {
  activateTab,
  activeTab,
  addTab,
  allPanes,
  applyGrid,
  autoGrid,
  closeTab,
  cyclePane,
  emptyWorkspace,
  findPane,
  gridNode,
  moveDivider,
  moveTab,
  normalize,
  pane,
  panes,
  parseWorkspace,
  placeSession,
  pruneSessions,
  removePane,
  renameTab,
  resizeSplit,
  serializeWorkspace,
  sessionIds,
  setActive,
  setPaneSession,
  splitPane,
  stalePanes,
  swapPanes,
  type LayoutNode,
  type SplitNode,
  type Workspace,
} from './model';

function first(ws: Workspace) {
  return allPanes(ws)[0]!.id;
}

describe('layout model', () => {
  it('creates an empty workspace with one empty pane', () => {
    const ws = emptyWorkspace('Lab');
    expect(ws.name).toBe('Lab');
    expect(ws.tabs).toHaveLength(1);
    expect(allPanes(ws)).toHaveLength(1);
    expect(ws.activePane).toBe(first(ws));
    expect(activeTab(ws).id).toBe(ws.activeTab);
  });

  it('activeTab falls back to the first tab', () => {
    const ws = { ...emptyWorkspace(), activeTab: 'nope' };
    expect(activeTab(ws)).toBe(ws.tabs[0]);
  });

  it('splits a pane and focuses the new pane', () => {
    const ws = emptyWorkspace();
    const p = first(ws);
    const { ws: w2, newPaneId } = splitPane(ws, p, 'row', 's2');
    const root = w2.tabs[0]!.root as SplitNode;
    expect(root.type).toBe('split');
    expect(root.dir).toBe('row');
    expect(root.sizes).toEqual([0.5, 0.5]);
    expect(w2.activePane).toBe(newPaneId);
    expect(panes(root).map((x) => x.sessionId)).toEqual([null, 's2']);
  });

  it('merges same-direction splits so three side-by-side panes are thirds', () => {
    let ws = emptyWorkspace();
    ws = splitPane(ws, first(ws), 'row').ws;
    ws = splitPane(ws, ws.activePane!, 'row').ws;
    const root = ws.tabs[0]!.root as SplitNode;
    expect(root.children).toHaveLength(3);
    expect(root.sizes.reduce((a, b) => a + b)).toBeCloseTo(1);
    expect(root.sizes).toEqual([0.5, 0.25, 0.25]);
  });

  it('split of unknown pane is a no-op', () => {
    const ws = emptyWorkspace();
    expect(splitPane(ws, 'missing', 'row')).toEqual({ ws, newPaneId: null });
  });

  it('builds grids, clamped to 1..6', () => {
    const g = gridNode(2, 2, ['a', 'b', 'c']) as SplitNode;
    expect(g.dir).toBe('column');
    expect(g.children.every((c) => c.type === 'split' && c.dir === 'row')).toBe(true);
    expect(panes(g).map((p) => p.sessionId)).toEqual(['a', 'b', 'c', null]);
    expect(panes(gridNode(1, 1)).length).toBe(1);
    expect(gridNode(1, 1).type).toBe('pane');
    expect(panes(gridNode(1, 3)).length).toBe(3);
    expect((gridNode(3, 1) as SplitNode).children.every((c) => c.type === 'pane')).toBe(true);
    expect(panes(gridNode(99, 0)).length).toBe(6);
  });

  it('autoGrid picks near-square grids', () => {
    expect(autoGrid(0)).toEqual({ rows: 1, cols: 1 });
    expect(autoGrid(1)).toEqual({ rows: 1, cols: 1 });
    expect(autoGrid(2)).toEqual({ rows: 1, cols: 2 });
    expect(autoGrid(3)).toEqual({ rows: 2, cols: 2 });
    expect(autoGrid(4)).toEqual({ rows: 2, cols: 2 });
    expect(autoGrid(5)).toEqual({ rows: 2, cols: 3 });
    expect(autoGrid(9)).toEqual({ rows: 3, cols: 3 });
  });

  it('applyGrid keeps pane ids and sessions in order', () => {
    let ws = emptyWorkspace();
    const p1 = first(ws);
    ws = setPaneSession(ws, p1, 's1');
    const { ws: w2, newPaneId } = splitPane(ws, p1, 'column', 's2');
    const g = applyGrid(w2, w2.activeTab, 2, 2);
    const ps = allPanes(g);
    expect(ps).toHaveLength(4);
    expect(ps[0]!.id).toBe(p1);
    expect(ps[1]!.id).toBe(newPaneId);
    expect(ps.map((p) => p.sessionId)).toEqual(['s1', 's2', null, null]);
    expect(g.activePane).toBe(newPaneId);
    expect(applyGrid(ws, 'missing', 2, 2)).toBe(ws);
  });

  it('applyGrid to a smaller grid drops extra panes and refocuses', () => {
    let ws = { ...emptyWorkspace() };
    ws = applyGrid(ws, ws.activeTab, 2, 2);
    const last = allPanes(ws)[3]!.id;
    ws = setActive(ws, last);
    const g = applyGrid(ws, ws.activeTab, 1, 1);
    expect(allPanes(g)).toHaveLength(1);
    expect(g.activePane).toBe(allPanes(g)[0]!.id);
  });

  it('removes panes and collapses splits', () => {
    let ws = emptyWorkspace();
    const p1 = first(ws);
    const r = splitPane(ws, p1, 'row', 's2');
    ws = removePane(r.ws, r.newPaneId!);
    expect(ws.tabs[0]!.root.type).toBe('pane');
    expect(ws.activePane).toBe(p1);
    // removing the last pane leaves a fresh empty pane
    const w3 = removePane(ws, p1);
    expect(allPanes(w3)).toHaveLength(1);
    expect(allPanes(w3)[0]!.id).not.toBe(p1);
    expect(removePane(ws, 'missing')).toBe(ws);
  });

  it('removing a non-active pane keeps focus', () => {
    let ws = applyGrid(emptyWorkspace(), emptyWorkspace().activeTab, 1, 1);
    ws = emptyWorkspace();
    ws = applyGrid(ws, ws.activeTab, 2, 2);
    const ps = allPanes(ws);
    ws = setActive(ws, ps[0]!.id);
    ws = removePane(ws, ps[3]!.id);
    expect(ws.activePane).toBe(ps[0]!.id);
    expect(allPanes(ws)).toHaveLength(3);
  });

  it('swaps panes (drag to rearrange), including across tabs', () => {
    let ws = emptyWorkspace();
    ws = applyGrid(ws, ws.activeTab, 1, 2);
    const [a, b] = allPanes(ws);
    ws = setPaneSession(ws, a!.id, 'sa');
    ws = setPaneSession(ws, b!.id, 'sb');
    const sw = swapPanes(ws, a!.id, b!.id);
    expect(allPanes(sw).map((p) => p.sessionId)).toEqual(['sb', 'sa']);
    expect(swapPanes(ws, a!.id, a!.id)).toBe(ws);
    expect(swapPanes(ws, a!.id, 'zz')).toBe(ws);
    const w2 = addTab(ws, 'Two');
    const c = allPanes(w2)[2]!;
    const sw2 = swapPanes(w2, a!.id, c.id);
    expect(panes(sw2.tabs[1]!.root)[0]!.sessionId).toBe('sa');
  });

  it('resizes splits with clamping', () => {
    let ws = emptyWorkspace();
    ws = splitPane(ws, first(ws), 'row').ws;
    const id = ws.tabs[0]!.root.id;
    const r = resizeSplit(ws, id, [0.99, 0.01]);
    const sizes = (r.tabs[0]!.root as SplitNode).sizes;
    expect(sizes[1]).toBeGreaterThan(0.07);
    expect(sizes[0]! + sizes[1]!).toBeCloseTo(1);
    // wrong arity or NaN
    expect((resizeSplit(ws, id, [1]).tabs[0]!.root as SplitNode).sizes).toEqual([0.5, 0.5]);
    const nan = (resizeSplit(ws, id, [NaN, 0.5]).tabs[0]!.root as SplitNode).sizes;
    expect(nan[0]! + nan[1]!).toBeCloseTo(1);
  });

  it('moveDivider clamps to the minimum fraction', () => {
    expect(moveDivider([0.5, 0.5], 0, 0.1)).toEqual([0.6, 0.4]);
    const m = moveDivider([0.5, 0.5], 0, 0.9);
    expect(m[1]).toBeCloseTo(0.08);
    expect(moveDivider([0.5, 0.5], 1, 0.1)).toEqual([0.5, 0.5]);
    expect(moveDivider([0.5, 0.5], -1, 0.1)).toEqual([0.5, 0.5]);
  });

  it('manages tabs', () => {
    let ws = emptyWorkspace();
    const t1 = ws.activeTab;
    ws = addTab(ws, 'B');
    const t2 = ws.activeTab;
    expect(ws.tabs).toHaveLength(2);
    ws = renameTab(ws, t2, '  FGT HA  ');
    expect(ws.tabs[1]!.title).toBe('FGT HA');
    ws = renameTab(ws, t2, '   ');
    expect(ws.tabs[1]!.title).toBe('FGT HA');
    ws = moveTab(ws, 1, 0);
    expect(ws.tabs[0]!.id).toBe(t2);
    expect(moveTab(ws, 0, 5)).toBe(ws);
    expect(moveTab(ws, 0, 0)).toBe(ws);
    ws = activateTab(ws, t1);
    expect(ws.activeTab).toBe(t1);
    expect(activateTab(ws, 'x')).toBe(ws);
    const closedInactive = closeTab(ws, t2);
    expect(closedInactive.activeTab).toBe(t1);
    ws = closeTab(ws, t1);
    expect(ws.activeTab).toBe(t2);
    expect(closeTab(ws, 'missing')).toBe(ws);
    ws = closeTab(ws, t2);
    expect(ws.tabs).toHaveLength(1);
    expect(ws.tabs[0]!.id).not.toBe(t2);
  });

  it('activateTab keeps the active pane if it is in that tab', () => {
    let ws = emptyWorkspace();
    const p = first(ws);
    ws = addTab(ws);
    ws = { ...ws, activePane: p };
    expect(activateTab(ws, ws.tabs[0]!.id).activePane).toBe(p);
  });

  it('cycles panes across tabs with wraparound', () => {
    let ws = emptyWorkspace();
    ws = splitPane(ws, first(ws), 'row').ws;
    ws = addTab(ws);
    const ids = allPanes(ws).map((p) => p.id);
    ws = setActive(ws, ids[0]!);
    ws = cyclePane(ws, 1);
    expect(ws.activePane).toBe(ids[1]);
    ws = cyclePane(ws, 1);
    expect(ws.activePane).toBe(ids[2]);
    expect(ws.activeTab).toBe(ws.tabs[1]!.id);
    ws = cyclePane(ws, 1);
    expect(ws.activePane).toBe(ids[0]);
    ws = cyclePane(ws, -1);
    expect(ws.activePane).toBe(ids[2]);
    expect(cyclePane({ ...ws, activePane: null }, 1).activePane).toBe(ids[0]);
    expect(cyclePane({ ...ws, tabs: [] }, 1).tabs).toEqual([]);
  });

  it('setActive ignores unknown panes and no-ops when unchanged', () => {
    const ws = emptyWorkspace();
    expect(setActive(ws, 'x')).toBe(ws);
    expect(setActive(ws, first(ws))).toBe(ws);
  });

  it('places sessions: active empty pane, then any empty pane, then split', () => {
    let ws = emptyWorkspace();
    const tgt = { kind: 'serial' as const, target: 'a-07', title: 'FGT' };
    ws = placeSession(ws, 's1', tgt);
    expect(allPanes(ws)[0]!.sessionId).toBe('s1');
    expect(allPanes(ws)[0]!.target).toEqual(tgt);
    ws = placeSession(ws, 's2', tgt);
    expect(allPanes(ws).map((p) => p.sessionId)).toEqual(['s1', 's2']);
    expect(allPanes(ws)[1]!.target).toEqual(tgt);
    // already open -> just focuses
    const again = placeSession(ws, 's1');
    expect(again.activePane).toBe(allPanes(ws)[0]!.id);
    ws = applyGrid(ws, ws.activeTab, 2, 2);
    ws = setActive(ws, allPanes(ws)[0]!.id);
    ws = placeSession(ws, 's3');
    expect(allPanes(ws).map((p) => p.sessionId)).toEqual(['s1', 's2', 's3', null]);
    ws = placeSession(ws, 's4');
    ws = placeSession(ws, 's5');
    expect(allPanes(ws)).toHaveLength(5);
  });

  it('setPaneSession with null target clears it', () => {
    let ws = placeSession(emptyWorkspace(), 's1', { kind: 'serial', target: 'a' });
    ws = setPaneSession(ws, first(ws), null, null);
    expect(allPanes(ws)[0]!.target).toBeUndefined();
    expect(setPaneSession(ws, 'zz', 's')).toBe(ws);
  });

  it('normalize collapses single-child and same-direction nesting', () => {
    const a = pane('a');
    const b = pane('b');
    const c = pane('c');
    const n: LayoutNode = {
      type: 'split',
      id: 'x',
      dir: 'row',
      sizes: [0.5, 0.5],
      children: [{ type: 'split', id: 'y', dir: 'row', sizes: [0.5, 0.5], children: [a, b] }, { type: 'split', id: 'z', dir: 'column', sizes: [1], children: [c] }],
    };
    const r = normalize(n) as SplitNode;
    expect(r.children.map((x) => x.id)).toEqual([a.id, b.id, c.id]);
    expect(r.sizes).toEqual([0.25, 0.25, 0.5]);
    expect(normalize({ type: 'split', id: 'q', dir: 'row', sizes: [], children: [a] })).toBe(a);
  });

  it('round-trips through serialize/parse', () => {
    let ws = emptyWorkspace('HA lab');
    ws = applyGrid(ws, ws.activeTab, 2, 2);
    ws = placeSession(ws, 's1', { kind: 'serial', target: 'a-07' });
    ws = addTab(ws, 'Second');
    const back = parseWorkspace(JSON.parse(serializeWorkspace(ws)));
    expect(back).toEqual(ws);
  });

  it('rejects or repairs bad persisted data', () => {
    expect(parseWorkspace(null)).toBeNull();
    expect(parseWorkspace({ version: 2, tabs: [] })).toBeNull();
    expect(parseWorkspace({ version: 1, tabs: [] })).toBeNull();
    expect(parseWorkspace({ version: 1, tabs: [{ id: 't', root: { type: 'bogus', id: 'x' } }] })).toBeNull();
    const ws = parseWorkspace({
      version: 1,
      tabs: [
        'junk',
        { id: 't1', root: { type: 'pane', id: 'p1', sessionId: 5, target: { kind: 'bad', target: 'x' } } },
        { id: 't1', root: { type: 'pane', id: 'p9' } }, // duplicate tab id
        {
          id: 't2',
          title: 'grid',
          root: {
            type: 'split',
            id: 's1',
            dir: 'row',
            sizes: [-1, 'x'],
            children: [
              { type: 'pane', id: 'p2', sessionId: 's', target: { kind: 'ssh', target: 'h', title: 'T' } },
              { type: 'pane', id: 'p1' }, // duplicate pane id -> dropped
              { type: 'pane', id: 'p3' },
            ],
          },
        },
        { id: 't3', root: { type: 'split', id: 's9', dir: 'row', children: [] } },
      ],
      activeTab: 'nope',
      activePane: 'nope',
    })!;
    expect(ws.name).toBe('Default');
    expect(ws.tabs.map((t) => t.id)).toEqual(['t1', 't2']);
    expect(ws.tabs[0]!.title).toBe('Terminal');
    expect(allPanes(ws)[0]!.sessionId).toBeNull();
    expect(allPanes(ws)[0]!.target).toBeUndefined();
    expect(allPanes(ws)[1]!.target).toEqual({ kind: 'ssh', target: 'h', title: 'T' });
    expect((ws.tabs[1]!.root as SplitNode).sizes).toEqual([0.5, 0.5]);
    expect(ws.activeTab).toBe('t1');
    expect(ws.activePane).toBe('p1');
    const deep: Record<string, unknown> = { type: 'pane', id: 'leaf' };
    let n: Record<string, unknown> = deep;
    for (let i = 0; i < 20; i++) n = { type: 'split', id: `d${i}`, dir: 'row', children: [n] };
    expect(parseWorkspace({ version: 1, tabs: [{ id: 't', root: n }] })).toBeNull();
  });

  it('keeps a valid persisted activePane', () => {
    let ws = emptyWorkspace();
    ws = splitPane(ws, first(ws), 'row').ws;
    expect(parseWorkspace(JSON.parse(serializeWorkspace(ws)))!.activePane).toBe(ws.activePane);
  });

  it('tracks and prunes sessions but keeps targets', () => {
    let ws = placeSession(emptyWorkspace(), 's1', { kind: 'serial', target: 'a1' });
    ws = placeSession(ws, 's2');
    ws = placeSession(ws, 's1');
    expect(sessionIds(ws)).toEqual(['s1', 's2']);
    expect(stalePanes(ws, new Set(['s2'])).map((p) => p.sessionId)).toEqual(['s1']);
    const pr = pruneSessions(ws, new Set(['s2']));
    expect(sessionIds(pr)).toEqual(['s2']);
    expect(allPanes(pr)[0]!.target).toEqual({ kind: 'serial', target: 'a1' });
    expect(findPane(pr, 'nope')).toBeNull();
  });
});
