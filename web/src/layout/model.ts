// Pure, immutable terminal layout model: a workspace has tabs; each tab holds
// a tree of splits whose leaves are panes. An N×M grid is a vertical split of
// N rows, each a horizontal split of M panes, so every divider is resizable.

export type SplitDir = 'row' | 'column'; // row = side by side, column = stacked

export interface PaneNode {
  type: 'pane';
  id: string;
  /** Broker session shown in this pane; null = empty pane (picker). */
  sessionId: string | null;
  /** What the session was opened against, so a workspace can reopen it after the session is gone. */
  target?: PaneTarget;
}

export interface PaneTarget {
  kind: 'serial' | 'ssh' | 'telnet' | 'shell';
  target: string;
  title?: string;
}

export interface SplitNode {
  type: 'split';
  id: string;
  dir: SplitDir;
  children: LayoutNode[];
  /** Fractions summing to 1, same length as children. */
  sizes: number[];
}

export type LayoutNode = PaneNode | SplitNode;

export interface Tab {
  id: string;
  title: string;
  root: LayoutNode;
}

export interface Workspace {
  version: 1;
  id: string;
  name: string;
  tabs: Tab[];
  activeTab: string;
  activePane: string | null;
}

/** How several terminals should be arranged together. */
export type LayoutHintLike = { kind: 'grid'; rows?: number; cols?: number } | { kind: 'split'; dir: SplitDir } | { kind: 'tabs' };

export const MIN_FRACTION = 0.08;
export const MAX_GRID = 6;

let counter = 0;
export function uid(prefix: string): string {
  counter = (counter + 1) % 1e9;
  return `${prefix}${Date.now().toString(36)}${counter.toString(36)}${Math.floor(Math.random() * 1296).toString(36)}`;
}

export function pane(sessionId: string | null = null): PaneNode {
  return { type: 'pane', id: uid('p'), sessionId };
}

export function emptyTab(title = 'Terminal'): Tab {
  return { id: uid('t'), title, root: pane() };
}

export function emptyWorkspace(name = 'Default'): Workspace {
  const t = emptyTab();
  return { version: 1, id: uid('w'), name, tabs: [t], activeTab: t.id, activePane: (t.root as PaneNode).id };
}

export function panes(n: LayoutNode): PaneNode[] {
  return n.type === 'pane' ? [n] : n.children.flatMap(panes);
}

export function allPanes(ws: Workspace): PaneNode[] {
  return ws.tabs.flatMap((t) => panes(t.root));
}

export function findPane(ws: Workspace, paneId: string): { tab: Tab; pane: PaneNode } | null {
  for (const tab of ws.tabs) {
    const p = panes(tab.root).find((x) => x.id === paneId);
    if (p) return { tab, pane: p };
  }
  return null;
}

export function activeTab(ws: Workspace): Tab {
  return ws.tabs.find((t) => t.id === ws.activeTab) ?? ws.tabs[0]!;
}

function evenSizes(n: number): number[] {
  return Array.from({ length: n }, () => 1 / n);
}

function mapNode(n: LayoutNode, fn: (n: LayoutNode) => LayoutNode): LayoutNode {
  const r = fn(n);
  if (r !== n) return r;
  if (n.type === 'split') {
    let changed = false;
    const children = n.children.map((c) => {
      const m = mapNode(c, fn);
      if (m !== c) changed = true;
      return m;
    });
    return changed ? { ...n, children } : n;
  }
  return n;
}

function updateTab(ws: Workspace, tabId: string, fn: (t: Tab) => Tab): Workspace {
  return { ...ws, tabs: ws.tabs.map((t) => (t.id === tabId ? fn(t) : t)) };
}

function updateTabOfPane(ws: Workspace, paneId: string, fn: (root: LayoutNode) => LayoutNode): Workspace {
  const f = findPane(ws, paneId);
  if (!f) return ws;
  return updateTab(ws, f.tab.id, (t) => ({ ...t, root: fn(t.root) }));
}

/** Collapse single-child splits and merge nested splits of the same direction. */
export function normalize(n: LayoutNode): LayoutNode {
  if (n.type === 'pane') return n;
  const kids: LayoutNode[] = [];
  const sizes: number[] = [];
  n.children.forEach((c, i) => {
    const nc = normalize(c);
    const sz = n.sizes[i] ?? 1 / n.children.length;
    if (nc.type === 'split' && nc.dir === n.dir) {
      nc.children.forEach((cc, j) => {
        kids.push(cc);
        sizes.push(sz * (nc.sizes[j] ?? 1 / nc.children.length));
      });
    } else {
      kids.push(nc);
      sizes.push(sz);
    }
  });
  if (kids.length === 1) return kids[0]!;
  const total = sizes.reduce((a, b) => a + b, 0) || 1;
  return { ...n, children: kids, sizes: sizes.map((s) => s / total) };
}

/** Split a pane, inserting a new pane after it. Returns the workspace and the new pane id. */
export function splitPane(ws: Workspace, paneId: string, dir: SplitDir, sessionId: string | null = null): { ws: Workspace; newPaneId: string | null } {
  const np = pane(sessionId);
  let done = false;
  const next = updateTabOfPane(ws, paneId, (root) =>
    normalize(
      mapNode(root, (n) => {
        if (n.type === 'pane' && n.id === paneId) {
          done = true;
          return { type: 'split', id: uid('s'), dir, children: [n, np], sizes: [0.5, 0.5] };
        }
        return n;
      }),
    ),
  );
  return done ? { ws: { ...next, activePane: np.id }, newPaneId: np.id } : { ws, newPaneId: null };
}

/** Build a rows×cols grid tree, filling panes with the given sessions in order. */
export function gridNode(rows: number, cols: number, sessions: (string | null)[] = []): LayoutNode {
  rows = Math.max(1, Math.min(MAX_GRID, Math.floor(rows)));
  cols = Math.max(1, Math.min(MAX_GRID, Math.floor(cols)));
  let k = 0;
  const rowNodes: LayoutNode[] = [];
  for (let r = 0; r < rows; r++) {
    const cells: LayoutNode[] = [];
    for (let c = 0; c < cols; c++) cells.push(pane(sessions[k++] ?? null));
    rowNodes.push(cols === 1 ? cells[0]! : { type: 'split', id: uid('s'), dir: 'row', children: cells, sizes: evenSizes(cols) });
  }
  return rows === 1 ? rowNodes[0]! : { type: 'split', id: uid('s'), dir: 'column', children: rowNodes, sizes: evenSizes(rows) };
}

/** Smallest near-square grid that holds n panes (cols >= rows). */
export function autoGrid(n: number): { rows: number; cols: number } {
  const cols = Math.max(1, Math.ceil(Math.sqrt(Math.max(1, n))));
  const rows = Math.max(1, Math.ceil(Math.max(1, n) / cols));
  return { rows, cols };
}

/** Rearrange the given tab into a grid, keeping existing sessions in order. */
export function applyGrid(ws: Workspace, tabId: string, rows: number, cols: number): Workspace {
  const tab = ws.tabs.find((t) => t.id === tabId);
  if (!tab) return ws;
  const existing = panes(tab.root);
  const root = gridNode(rows, cols, existing.map((p) => p.sessionId));
  // Reuse pane ids so terminals survive the rearrangement.
  const fresh = panes(root);
  fresh.forEach((p, i) => {
    const old = existing[i];
    if (old) p.id = old.id;
  });
  const keptIds = new Set(fresh.map((p) => p.id));
  const next = updateTab(ws, tabId, (t) => ({ ...t, root }));
  const activePane = ws.activePane && keptIds.has(ws.activePane) ? ws.activePane : fresh[0]!.id;
  return { ...next, activePane };
}

/** Remove a pane; removing the last pane of a tab leaves an empty pane. */
export function removePane(ws: Workspace, paneId: string): Workspace {
  const f = findPane(ws, paneId);
  if (!f) return ws;
  const prune = (n: LayoutNode): LayoutNode | null => {
    if (n.type === 'pane') return n.id === paneId ? null : n;
    const kids: LayoutNode[] = [];
    const sizes: number[] = [];
    n.children.forEach((c, i) => {
      const r = prune(c);
      if (r) {
        kids.push(r);
        sizes.push(n.sizes[i] ?? 0);
      }
    });
    if (kids.length === 0) return null;
    return { ...n, children: kids, sizes };
  };
  const pruned = prune(f.tab.root);
  const root = pruned ? normalize(pruned) : pane();
  const next = updateTab(ws, f.tab.id, (t) => ({ ...t, root }));
  const activePane = ws.activePane === paneId ? (panes(root)[0]?.id ?? null) : ws.activePane;
  return { ...next, activePane };
}

/** Swap two panes (drag to rearrange). Works across tabs. Pane ids move with their content. */
export function swapPanes(ws: Workspace, a: string, b: string): Workspace {
  if (a === b) return ws;
  const pa = findPane(ws, a)?.pane;
  const pb = findPane(ws, b)?.pane;
  if (!pa || !pb) return ws;
  const tabs = ws.tabs.map((t) => ({
    ...t,
    root: mapNode(t.root, (n) => {
      if (n.type !== 'pane') return n;
      if (n.id === a) return pb;
      if (n.id === b) return pa;
      return n;
    }),
  }));
  return { ...ws, tabs };
}

export function setPaneSession(ws: Workspace, paneId: string, sessionId: string | null, target?: PaneTarget | null): Workspace {
  return updateTabOfPane(ws, paneId, (root) =>
    mapNode(root, (n) => {
      if (n.type !== 'pane' || n.id !== paneId) return n;
      const next: PaneNode = { ...n, sessionId };
      if (target === null) delete next.target;
      else if (target) next.target = target;
      return next;
    }),
  );
}

/** Set the fractional sizes of a split (resize). Clamps and renormalizes. */
export function resizeSplit(ws: Workspace, splitId: string, sizes: number[]): Workspace {
  return {
    ...ws,
    tabs: ws.tabs.map((t) => ({
      ...t,
      root: mapNode(t.root, (n) => {
        if (n.type !== 'split' || n.id !== splitId || sizes.length !== n.children.length) return n;
        const clamped = sizes.map((s) => (Number.isFinite(s) ? Math.max(MIN_FRACTION, s) : MIN_FRACTION));
        const total = clamped.reduce((x, y) => x + y, 0);
        return { ...n, sizes: clamped.map((s) => s / total) };
      }),
    })),
  };
}

/** Move the divider after child `index` by `delta` (fraction of the split). */
export function moveDivider(sizes: number[], index: number, delta: number): number[] {
  if (index < 0 || index >= sizes.length - 1) return sizes;
  const out = sizes.slice();
  const a = out[index]!;
  const b = out[index + 1]!;
  const d = Math.max(MIN_FRACTION - a, Math.min(b - MIN_FRACTION, delta));
  out[index] = a + d;
  out[index + 1] = b - d;
  return out;
}

export function addTab(ws: Workspace, title = 'Terminal', root?: LayoutNode): Workspace {
  const t: Tab = { id: uid('t'), title, root: root ?? pane() };
  return { ...ws, tabs: [...ws.tabs, t], activeTab: t.id, activePane: panes(t.root)[0]!.id };
}

export function closeTab(ws: Workspace, tabId: string): Workspace {
  const idx = ws.tabs.findIndex((t) => t.id === tabId);
  if (idx < 0) return ws;
  const tabs = ws.tabs.filter((t) => t.id !== tabId);
  if (tabs.length === 0) {
    const t = emptyTab();
    return { ...ws, tabs: [t], activeTab: t.id, activePane: (t.root as PaneNode).id };
  }
  if (ws.activeTab !== tabId) return { ...ws, tabs };
  const nt = tabs[Math.min(idx, tabs.length - 1)]!;
  return { ...ws, tabs, activeTab: nt.id, activePane: panes(nt.root)[0]!.id };
}

export function renameTab(ws: Workspace, tabId: string, title: string): Workspace {
  return updateTab(ws, tabId, (t) => ({ ...t, title: title.trim() || t.title }));
}

export function moveTab(ws: Workspace, from: number, to: number): Workspace {
  if (from === to || from < 0 || to < 0 || from >= ws.tabs.length || to >= ws.tabs.length) return ws;
  const tabs = ws.tabs.slice();
  const [t] = tabs.splice(from, 1);
  tabs.splice(to, 0, t!);
  return { ...ws, tabs };
}

export function setActive(ws: Workspace, paneId: string): Workspace {
  const f = findPane(ws, paneId);
  if (!f) return ws;
  if (ws.activePane === paneId && ws.activeTab === f.tab.id) return ws;
  return { ...ws, activeTab: f.tab.id, activePane: paneId };
}

export function activateTab(ws: Workspace, tabId: string): Workspace {
  const t = ws.tabs.find((x) => x.id === tabId);
  if (!t) return ws;
  const ps = panes(t.root);
  const keep = ws.activePane && ps.some((p) => p.id === ws.activePane);
  return { ...ws, activeTab: tabId, activePane: keep ? ws.activePane : (ps[0]?.id ?? null) };
}

/** Next/previous pane across all tabs (wraps). */
export function cyclePane(ws: Workspace, delta: 1 | -1): Workspace {
  const all = allPanes(ws);
  if (all.length === 0) return ws;
  const i = all.findIndex((p) => p.id === ws.activePane);
  const n = all[(((i < 0 ? 0 : i + delta) % all.length) + all.length) % all.length]!;
  return setActive(ws, n.id);
}

/** Place a session: into the active pane if empty, else first empty pane in tab, else split the active pane. */
export function placeSession(ws: Workspace, sessionId: string, tgt?: PaneTarget): Workspace {
  const existing = allPanes(ws).find((p) => p.sessionId === sessionId);
  if (existing) return setActive(ws, existing.id);
  const tab = activeTab(ws);
  const ps = panes(tab.root);
  const active = ps.find((p) => p.id === ws.activePane);
  const target = active && !active.sessionId ? active : ps.find((p) => !p.sessionId);
  if (target) return setActive(setPaneSession(ws, target.id, sessionId, tgt), target.id);
  const anchor = active ?? ps[ps.length - 1]!;
  const r = splitPane(ws, anchor.id, 'row', sessionId);
  return r.newPaneId && tgt ? setPaneSession(r.ws, r.newPaneId, sessionId, tgt) : r.ws;
}

// ---- validation / (de)serialization ---------------------------------------

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null;
}

function validNode(v: unknown, seen: Set<string>, depth = 0): LayoutNode | null {
  if (!isObj(v) || depth > 16 || typeof v.id !== 'string' || seen.has(v.id)) return null;
  seen.add(v.id);
  if (v.type === 'pane') {
    const out: PaneNode = { type: 'pane', id: v.id, sessionId: typeof v.sessionId === 'string' ? v.sessionId : null };
    const t = v.target;
    if (isObj(t) && typeof t.target === 'string' && (t.kind === 'serial' || t.kind === 'ssh' || t.kind === 'telnet' || t.kind === 'shell')) {
      out.target = { kind: t.kind, target: t.target, ...(typeof t.title === 'string' ? { title: t.title } : {}) };
    }
    return out;
  }
  if (v.type === 'split' && (v.dir === 'row' || v.dir === 'column') && Array.isArray(v.children)) {
    const children = v.children.map((c) => validNode(c, seen, depth + 1)).filter((c): c is LayoutNode => c !== null);
    if (children.length === 0) return null;
    const raw = Array.isArray(v.sizes) ? v.sizes : [];
    let sizes = children.map((_, i) => {
      const s = raw[i];
      return typeof s === 'number' && Number.isFinite(s) && s > 0 ? s : 1 / children.length;
    });
    const total = sizes.reduce((a, b) => a + b, 0);
    sizes = sizes.map((s) => s / total);
    return normalize({ type: 'split', id: v.id, dir: v.dir, children, sizes });
  }
  return null;
}

/** Parse untrusted (localStorage / API) data into a valid Workspace, or null. */
export function parseWorkspace(v: unknown): Workspace | null {
  if (!isObj(v) || v.version !== 1 || !Array.isArray(v.tabs)) return null;
  const seen = new Set<string>();
  const tabs: Tab[] = [];
  for (const t of v.tabs) {
    if (!isObj(t) || typeof t.id !== 'string' || seen.has(t.id)) continue;
    seen.add(t.id);
    const root = validNode(t.root, seen);
    if (!root) continue;
    tabs.push({ id: t.id, title: typeof t.title === 'string' ? t.title : 'Terminal', root });
  }
  if (tabs.length === 0) return null;
  const activeTabId = typeof v.activeTab === 'string' && tabs.some((t) => t.id === v.activeTab) ? v.activeTab : tabs[0]!.id;
  const ws: Workspace = {
    version: 1,
    id: typeof v.id === 'string' ? v.id : uid('w'),
    name: typeof v.name === 'string' && v.name ? v.name : 'Default',
    tabs,
    activeTab: activeTabId,
    activePane: null,
  };
  const ap = typeof v.activePane === 'string' ? v.activePane : null;
  ws.activePane = ap && findPane(ws, ap) ? ap : (panes(activeTab(ws).root)[0]?.id ?? null);
  return ws;
}

export function serializeWorkspace(ws: Workspace): string {
  return JSON.stringify(ws);
}

/** Session ids referenced anywhere in the workspace. */
export function sessionIds(ws: Workspace): string[] {
  return [...new Set(allPanes(ws).map((p) => p.sessionId).filter((s): s is string => !!s))];
}

/** Panes whose session no longer exists (e.g. broker restarted). */
export function stalePanes(ws: Workspace, alive: Set<string>): PaneNode[] {
  return allPanes(ws).filter((p) => p.sessionId && !alive.has(p.sessionId));
}

/** Drop sessions that no longer exist, keeping pane structure and targets (for reopen). */
export function pruneSessions(ws: Workspace, alive: Set<string>): Workspace {
  let next = ws;
  for (const p of stalePanes(ws, alive)) next = setPaneSession(next, p.id, null);
  return next;
}
