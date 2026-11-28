// App-level commands: used by the command palette, keyboard shortcuts and the
// intent executor. Each is a deterministic action over existing APIs.

import { signal } from '@preact/signals';
import { allPanes, cyclePane, removePane, splitPane, type PaneTarget } from '../layout/model';
import type { EntityRef, IntentAction, TargetSet } from '../palette/intent';
import type { ShortcutAction } from '../shortcuts/shortcuts';
import { controllerForSession, getController } from '../terminal/registry';
import * as act from '../terminal/sessionActions';
import { broadcastOn, broadcastSelection, selectPanes, toggleBroadcast } from './broadcast';
import { adapterForDevice, sessionsById } from './data';
import { attempt, toast } from './toasts';
import {
  activeSessionId,
  applyLayout,
  currentView,
  openMany,
  openTarget,
  targetForAdapter,
  updateWorkspace,
  workspace,
} from './workspace';

export const paletteOpen = signal(false);
export const settingsOpen = signal(false);

export function resolveTargets(refs: EntityRef[]): { targets: PaneTarget[]; missing: string[] } {
  const targets: PaneTarget[] = [];
  const missing: string[] = [];
  for (const r of refs) {
    if (r.kind === 'adapter') targets.push(targetForAdapter(r.id));
    else {
      const a = adapterForDevice(r.id);
      if (a) targets.push({ ...targetForAdapter(a.id), title: r.name });
      else missing.push(r.name);
    }
  }
  return { targets, missing };
}

/** Session ids for a target set, relative to the current workspace. */
export function sessionsFor(t: TargetSet | undefined, opened: string[]): string[] {
  const ws = workspace.value;
  if (t === undefined || t === 'current') return activeSessionId.value ? [activeSessionId.value] : [];
  if (t === 'opened') return opened;
  if (t === 'all') return [...new Set(allPanes(ws).map((p) => p.sessionId).filter((x): x is string => !!x))];
  const { targets } = resolveTargets(t);
  const out: string[] = [];
  for (const tg of targets) {
    for (const s of sessionsById.value.values()) if (s.kind === tg.kind && s.target === tg.target && s.state !== 'closed') out.push(s.id);
  }
  return [...new Set(out)];
}

function paneIdsForSessions(ids: string[]): string[] {
  const set = new Set(ids);
  return allPanes(workspace.value)
    .filter((p) => p.sessionId && set.has(p.sessionId))
    .map((p) => p.id);
}

/** Execute a parsed intent sequence. Returns the number of actions executed. */
export async function executeIntent(actions: IntentAction[]): Promise<number> {
  let opened: string[] = [];
  let n = 0;
  for (const a of actions) {
    switch (a.type) {
      case 'open': {
        const { targets, missing } = resolveTargets(a.targets);
        if (missing.length) toast(`No adapter is assigned to ${missing.join(', ')}`, 'warning');
        if (targets.length === 0) break;
        if (targets.length === 1 && !a.layout) {
          const s = await attempt(() => openTarget(targets[0]!, 'auto'), 'Open');
          if (s) opened = [s.id];
        } else {
          const ss = await attempt(() => openMany(targets, a.layout ?? { kind: 'grid' }), 'Open');
          if (ss) opened = ss.map((s) => s.id);
        }
        n++;
        break;
      }
      case 'close': {
        const ids = sessionsFor(a.targets, opened);
        const pids = paneIdsForSessions(ids);
        updateWorkspace((ws) => pids.reduce((w, p) => removePane(w, p), ws));
        n++;
        break;
      }
      case 'logging': {
        for (const id of sessionsFor(a.targets, opened)) {
          const s = sessionsById.value.get(id);
          if (s) await act.setLogging(s, a.on, controllerForSession(id));
        }
        n++;
        break;
      }
      case 'bookmark': {
        for (const id of sessionsFor(a.targets, opened)) {
          const s = sessionsById.value.get(id);
          if (s) await act.addBookmark(s, controllerForSession(id), a.comment || undefined);
        }
        n++;
        break;
      }
      case 'broadcast': {
        if (a.targets !== undefined && a.on !== false) {
          const ids = sessionsFor(a.targets, opened);
          selectPanes(paneIdsForSessions(ids));
        }
        toggleBroadcast(a.on === 'toggle' ? undefined : a.on);
        n++;
        break;
      }
      case 'layout':
        applyLayout(a.layout);
        currentView.value = 'terminals';
        n++;
        break;
      case 'view':
        currentView.value = a.view === 'settings' ? currentView.value : a.view;
        if (a.view === 'settings') settingsOpen.value = true;
        n++;
        break;
    }
  }
  return n;
}

function activeSession() {
  const id = activeSessionId.value;
  return id ? sessionsById.value.get(id) : undefined;
}

/** Run a keyboard-shortcut action. Returns true if handled. */
export function runShortcut(a: ShortcutAction): boolean {
  const s = activeSession();
  const c = workspace.value.activePane ? getController(workspace.value.activePane) : undefined;
  switch (a) {
    case 'palette':
      paletteOpen.value = !paletteOpen.value;
      return true;
    case 'nextTerminal':
    case 'prevTerminal':
      currentView.value = 'terminals';
      updateWorkspace((ws) => cyclePane(ws, a === 'nextTerminal' ? 1 : -1));
      return true;
    case 'broadcastToggle': {
      const on = toggleBroadcast();
      if (on && broadcastSelection.value.size === 0) toast('Broadcast is ON but no panes are selected — tick the checkbox in pane headers', 'warning');
      return true;
    }
    case 'bookmark':
      if (s) void act.addBookmark(s, c);
      else toast('No active terminal', 'info');
      return true;
    case 'loggingToggle':
      if (s) void act.setLogging(s, !s.logging, c);
      else toast('No active terminal', 'info');
      return true;
    case 'break':
      if (s) void act.sendBreak(s, c);
      return true;
    case 'search':
      // Pane owns the search bar; emulate a click on its search button.
      document.querySelector<HTMLButtonElement>(`[data-pane="${workspace.value.activePane}"] button[title="Search"]`)?.click();
      return true;
    case 'fullscreen':
      document.querySelector<HTMLButtonElement>(`[data-pane="${workspace.value.activePane}"] button[title="Fullscreen"]`)?.click();
      return true;
    case 'splitRow':
    case 'splitColumn':
      if (workspace.value.activePane) {
        const pid = workspace.value.activePane;
        updateWorkspace((ws) => splitPane(ws, pid, a === 'splitRow' ? 'row' : 'column').ws);
      }
      return true;
    case 'newTab':
      applyLayout({ kind: 'tabs' });
      return true;
    case 'clearTerminal':
      if (c) c.clear();
      else toast('No active terminal', 'info');
      return true;
    case 'closePane':
      if (workspace.value.activePane) {
        const pid = workspace.value.activePane;
        updateWorkspace((ws) => removePane(ws, pid));
      }
      return true;
  }
}

export function broadcastSummary(): string {
  const n = broadcastSelection.value.size;
  return broadcastOn.value ? `BROADCAST ON → ${n} pane${n === 1 ? '' : 's'}` : 'Broadcast off';
}

