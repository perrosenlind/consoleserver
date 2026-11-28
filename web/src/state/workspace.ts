// The live terminal workspace (tabs/splits/grid) and operations on it.

import { computed, signal } from '@preact/signals';
import type { Session } from '../api/types';
import {
  addTab,
  allPanes,
  applyGrid,
  autoGrid,
  emptyWorkspace,
  gridNode,
  panes,
  placeSession,
  pruneSessions,
  setPaneSession,
  splitPane,
  type LayoutHintLike,
  type PaneTarget,
  type Workspace,
} from '../layout/model';
import { adapterForDevice, adaptersById, devicesById, refreshSessions, sessions, upsertSession } from './data';
import { pruneSelection } from './broadcast';
import { api, services } from './services';

export const workspace = signal<Workspace>(emptyWorkspace());
export const currentView = signal<string>('terminals');

export const activePaneId = computed(() => workspace.value.activePane);
export const activeSessionId = computed(() => {
  const id = workspace.value.activePane;
  return allPanes(workspace.value).find((p) => p.id === id)?.sessionId ?? null;
});

let saveTimer: ReturnType<typeof setTimeout> | null = null;
export const SAVE_DEBOUNCE_MS = 300;

export function setWorkspace(ws: Workspace, persist = true): void {
  if (ws === workspace.value) return;
  workspace.value = ws;
  pruneSelection(new Set(allPanes(ws).map((p) => p.id)));
  if (!persist) return;
  if (saveTimer) clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    saveTimer = null;
    void services().store.saveCurrent(workspace.value);
  }, SAVE_DEBOUNCE_MS);
}

export function updateWorkspace(fn: (ws: Workspace) => Workspace): void {
  setWorkspace(fn(workspace.value));
}

export async function flushWorkspace(): Promise<void> {
  if (saveTimer) {
    clearTimeout(saveTimer);
    saveTimer = null;
  }
  await services().store.saveCurrent(workspace.value);
}

/** Restore the persisted layout and reconcile it with live sessions. */
export async function initWorkspace(): Promise<void> {
  const saved = await services().store.loadCurrent();
  await initWorkspaceFrom(saved, false);
}

/**
 * Show a workspace (restored or saved) and reconcile it with live sessions:
 * panes whose session is gone are reopened from their remembered target.
 */
export async function initWorkspaceFrom(saved: Workspace | null, persist = true): Promise<void> {
  if (saved) setWorkspace(saved, persist);
  try {
    await refreshSessions();
  } catch {
    return; // backend offline: keep layout as-is, panes will show "disconnected"
  }
  const alive = new Set(sessions.value.filter((s) => s.state !== 'closed').map((s) => s.id));
  const ws = workspace.value;
  const stale = allPanes(ws).filter((p) => p.sessionId && !alive.has(p.sessionId));
  if (stale.length === 0) return;
  let next = pruneSessions(ws, alive);
  for (const p of stale) {
    if (!p.target) continue;
    try {
      const s = await ensureSession(p.target);
      next = setPaneSession(next, p.id, s.id, p.target);
    } catch {
      /* leave pane empty */
    }
  }
  setWorkspace(next);
}

export function targetForAdapter(adapterId: string): PaneTarget {
  const a = adaptersById.value.get(adapterId);
  const d = a?.device_id ? devicesById.value.get(a.device_id) : undefined;
  return { kind: 'serial', target: adapterId, title: d?.name ?? a?.name ?? adapterId };
}

/** Open (or reuse — one session per physical port) a session and return it. */
export async function ensureSession(t: PaneTarget): Promise<Session> {
  const existing = sessions.value.find((s) => s.kind === t.kind && s.target === t.target && s.state !== 'closed');
  if (existing) return existing;
  const s = await api().openSession({ kind: t.kind, target: t.target, title: t.title });
  upsertSession(s);
  return s;
}

/** Open a terminal for a target and show it in the workspace. */
export async function openTarget(t: PaneTarget, where: 'auto' | 'newTab' | { paneId: string } = 'auto'): Promise<Session> {
  const s = await ensureSession(t);
  if (where === 'newTab') {
    updateWorkspace((ws) => {
      const w2 = addTab(ws, t.title ?? 'Terminal');
      return setPaneSession(w2, w2.activePane!, s.id, t);
    });
  } else if (where === 'auto') {
    updateWorkspace((ws) => placeSession(ws, s.id, t));
  } else {
    updateWorkspace((ws) => setPaneSession(ws, where.paneId, s.id, t));
  }
  currentView.value = 'terminals';
  return s;
}

export function openAdapter(adapterId: string, where: 'auto' | 'newTab' | { paneId: string } = 'auto') {
  return openTarget(targetForAdapter(adapterId), where);
}

export function deviceTarget(deviceId: string): PaneTarget | null {
  const a = adapterForDevice(deviceId);
  return a ? targetForAdapter(a.id) : null;
}

export type { LayoutHintLike };

/**
 * Open several targets together in a fresh tab using a layout:
 * grid (auto or rows×cols), split row/column, or one tab each.
 */
export async function openMany(targets: PaneTarget[], layout: LayoutHintLike = { kind: 'grid' }, title?: string): Promise<Session[]> {
  const opened: Session[] = [];
  for (const t of targets) opened.push(await ensureSession(t));
  if (opened.length === 0) return opened;
  if (layout.kind === 'tabs' || opened.length === 1) {
    updateWorkspace((ws) => {
      let w = ws;
      opened.forEach((s, i) => {
        w = addTab(w, targets[i]!.title ?? 'Terminal');
        w = setPaneSession(w, w.activePane!, s.id, targets[i]);
      });
      return w;
    });
  } else {
    updateWorkspace((ws) => {
      let root;
      if (layout.kind === 'split') {
        root = layout.dir === 'row' ? gridNode(1, opened.length) : gridNode(opened.length, 1);
      } else {
        const dims = layout.rows && layout.cols ? { rows: layout.rows, cols: layout.cols } : autoGrid(opened.length);
        root = gridNode(dims.rows, dims.cols);
      }
      let w = addTab(ws, title ?? targets.map((t) => t.title).join(' + '), root);
      panes(root).forEach((p, i) => {
        if (opened[i]) w = setPaneSession(w, p.id, opened[i]!.id, targets[i]);
      });
      return w;
    });
  }
  currentView.value = 'terminals';
  return opened;
}

/** Apply a layout to the current tab. */
export function applyLayout(layout: LayoutHintLike): void {
  updateWorkspace((ws) => {
    const tab = ws.tabs.find((t) => t.id === ws.activeTab)!;
    const n = panes(tab.root).length;
    if (layout.kind === 'grid') {
      const d = layout.rows && layout.cols ? { rows: layout.rows, cols: layout.cols } : autoGrid(Math.max(n, 4));
      return applyGrid(ws, tab.id, d.rows, d.cols);
    }
    if (layout.kind === 'split') {
      return ws.activePane ? splitPane(ws, ws.activePane, layout.dir).ws : ws;
    }
    return addTab(ws);
  });
}
