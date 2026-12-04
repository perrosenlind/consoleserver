// Registry of live terminal controllers (one per pane) and the input router
// that implements broadcast fan-out.

import { canWriteTerminal } from '../state/auth';
import { signal } from '@preact/signals';
import type { ITheme } from '@xterm/xterm';
import { allPanes, uid } from '../layout/model';
import { broadcastOn, broadcastSelection, planInput, type BroadcastPlan } from '../state/broadcast';
import { sessionsById, upsertSession } from '../state/data';
import { api, services } from '../state/services';
import { effectiveTimeZone, settings } from '../state/settings';
import { toast } from '../state/toasts';
import { workspace } from '../state/workspace';
import { isReservedForApp } from '../shortcuts/shortcuts';
import { confirmDialog, promptDialog } from '../ui/dialogs';
import { formatFrameTs } from '../util/format';
import { TermController, type ControllerDeps } from './controller';
import { copyText, readClipboard } from './clipboard';

const controllers = new Map<string, TermController>();
/** Bumped when controllers are added/removed so views can re-render. */
export const registryVersion = signal(0);

export function getController(paneId: string): TermController | undefined {
  return controllers.get(paneId);
}

export function controllerForSession(sessionId: string): TermController | undefined {
  for (const c of controllers.values()) if (c.sessionId === sessionId && !c.isDisposed) return c;
  return undefined;
}

export function listControllers(): TermController[] {
  return [...controllers.values()];
}

/** CSS-variable driven xterm theme so Light/Dark/Auto apply to terminals too. */
export function cssTermTheme(root: HTMLElement = document.documentElement): ITheme {
  const cs = getComputedStyle(root);
  const v = (n: string, d: string) => cs.getPropertyValue(n).trim() || d;
  return {
    background: v('--term-bg', '#0d1117'),
    foreground: v('--term-fg', '#d6dde6'),
    cursor: v('--term-cursor', '#39d353'),
    cursorAccent: v('--term-bg', '#0d1117'),
    selectionBackground: v('--term-selection', 'rgba(88,166,255,0.35)'),
    black: v('--ansi-black', '#1b1f24'),
    red: v('--ansi-red', '#ff6b6b'),
    green: v('--ansi-green', '#3fb950'),
    yellow: v('--ansi-yellow', '#d29922'),
    blue: v('--ansi-blue', '#58a6ff'),
    magenta: v('--ansi-magenta', '#bc8cff'),
    cyan: v('--ansi-cyan', '#39c5cf'),
    white: v('--ansi-white', '#b1bac4'),
    brightBlack: v('--ansi-bright-black', '#6e7681'),
    brightRed: v('--ansi-bright-red', '#ffa198'),
    brightGreen: v('--ansi-bright-green', '#56d364'),
    brightYellow: v('--ansi-bright-yellow', '#e3b341'),
    brightBlue: v('--ansi-bright-blue', '#79c0ff'),
    brightMagenta: v('--ansi-bright-magenta', '#d2a8ff'),
    brightCyan: v('--ansi-bright-cyan', '#56d4dd'),
    brightWhite: v('--ansi-bright-white', '#f0f6fc'),
  };
}

export function paneSessionLookup(paneId: string): string | null | undefined {
  return allPanes(workspace.value).find((p) => p.id === paneId)?.sessionId;
}

/** Decide where input typed into a pane goes. */
export function currentPlan(sourcePaneId: string): BroadcastPlan {
  return planInput({
    sourcePaneId,
    on: broadcastOn.value,
    selected: broadcastSelection.value,
    paneSession: (id) => (controllers.has(id) ? controllers.get(id)!.sessionId : paneSessionLookup(id)),
    session: (sid) => controllerForSession(sid)?.session.value ?? sessionsById.value.get(sid),
    clientId: api().clientId,
  });
}

let lastDeniedToast = 0;

/** Route user input from a pane, fanning out when broadcasting. */
export function routeInput(sourcePaneId: string, data: Uint8Array): void {
  if (!canWriteTerminal.value) {
    if (Date.now() - lastDeniedToast > 3000) {
      lastDeniedToast = Date.now();
      toast('Read-only: viewers cannot send input to terminals', 'warning');
    }
    return;
  }
  const plan = currentPlan(sourcePaneId);
  // One broadcast id per fan-out so the server can correlate the sends.
  const bid = plan.broadcasting ? uid('bc') : undefined;
  let failed = 0;
  for (const paneId of plan.panes) {
    const c = controllers.get(paneId);
    if (!c || !c.sendRaw(data, bid)) failed++;
  }
  if (failed && Date.now() - lastDeniedToast > 3000) {
    lastDeniedToast = Date.now();
    toast(failed === plan.panes.length ? 'Not connected — input dropped' : `Input not delivered to ${failed} pane(s)`, 'warning');
  }
}

/** Global keyboard shortcuts must not be swallowed by xterm. */
function keyFilter(e: KeyboardEvent): boolean {
  return !isReservedForApp(settings.value.bindings, e);
}

export function tsFormatter(): (ns: number) => string {
  const tz = effectiveTimeZone();
  const ms = settings.value.timestampsMs;
  return (ns) => formatFrameTs(ns, tz, ms);
}

async function pasteWithFallback(paneId: string): Promise<string | null> {
  let text = await readClipboard();
  if (text === null) {
    text = await promptDialog({
      title: 'Paste',
      label: 'Clipboard access is unavailable (insecure context). Paste the text here:',
      multiline: true,
      confirmLabel: 'Send',
    });
  }
  if (!text) return null;
  const plan = currentPlan(paneId);
  if (plan.broadcasting && settings.value.confirmBroadcastPaste && /[\r\n]/.test(text)) {
    const ok = await confirmDialog({
      title: 'Broadcast multi-line paste?',
      body: `This paste has ${text.split(/\r\n|\r|\n/).length} lines and will be sent to ${plan.panes.length} sessions.`,
      confirmLabel: 'Paste to all',
      danger: true,
    });
    if (!ok) return null;
  }
  return text;
}

export function controllerDeps(paneId: string): ControllerDeps {
  return {
    openStream: (sid, h) => services().openStream(sid, h),
    onInput: routeInput,
    keyFilter,
    onSession: (s) => upsertSession(s),
    refetchSession: (id) => api().getSession(id),
    copy: async (t) => {
      const ok = await copyText(t);
      if (!ok) toast('Copy failed', 'error');
    },
    paste: () => pasteWithFallback(paneId),
    theme: () => cssTermTheme(),
    createTerminal: services().createTerminal,
  };
}

/** Get or create the controller for a pane showing a session. */
export function ensureController(paneId: string, sessionId: string, deps: ControllerDeps = controllerDeps(paneId)): TermController {
  const existing = controllers.get(paneId);
  if (existing && existing.sessionId === sessionId && !existing.isDisposed) return existing;
  existing?.dispose();
  const s = settings.value;
  const c = new TermController(paneId, sessionId, deps, { scrollback: s.scrollback, fontSize: s.fontSize, macOptionIsMeta: s.optionIsMeta });
  c.setTimestampDisplay(s.showTimestamps, tsFormatter());
  controllers.set(paneId, c);
  registryVersion.value++;
  return c;
}

export function disposeController(paneId: string): void {
  const c = controllers.get(paneId);
  if (!c) return;
  c.dispose();
  controllers.delete(paneId);
  registryVersion.value++;
}

/** Dispose controllers whose pane is gone or now shows another session. */
export function reconcileControllers(live: Map<string, string | null>): void {
  for (const [paneId, c] of controllers) {
    const sid = live.get(paneId);
    if (sid !== c.sessionId) disposeController(paneId);
  }
}

export function disposeAll(): void {
  for (const id of [...controllers.keys()]) disposeController(id);
}

export function applyThemeToTerminals(): void {
  const t = cssTermTheme();
  for (const c of controllers.values()) c.setTheme(t);
}
