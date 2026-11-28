// Broadcast input (§15): keystrokes typed into a selected pane go to every
// selected pane's session. Typing into an unselected pane stays local, so an
// accidental broadcast needs both the global toggle AND a selected source.

import { computed, signal } from '@preact/signals';
import type { Session } from '../api/types';

export const broadcastOn = signal(false);
/** Pane ids selected for broadcast (checkbox in pane header). */
export const broadcastSelection = signal<ReadonlySet<string>>(new Set());

export const broadcastCount = computed(() => broadcastSelection.value.size);

export function toggleBroadcast(on?: boolean): boolean {
  broadcastOn.value = on ?? !broadcastOn.value;
  return broadcastOn.value;
}

export function setSelected(paneId: string, selected: boolean): void {
  const s = new Set(broadcastSelection.value);
  if (selected) s.add(paneId);
  else s.delete(paneId);
  broadcastSelection.value = s;
}

export function selectPanes(paneIds: string[], replace = true): void {
  const s = replace ? new Set<string>() : new Set(broadcastSelection.value);
  for (const p of paneIds) s.add(p);
  broadcastSelection.value = s;
}

/** Drop selections for panes that no longer exist. */
export function pruneSelection(existing: Set<string>): void {
  const cur = broadcastSelection.value;
  if ([...cur].every((p) => existing.has(p))) return;
  broadcastSelection.value = new Set([...cur].filter((p) => existing.has(p)));
}

/** May this client write to the session under its TX mode? */
export function canWrite(s: Session | undefined, clientId: string): boolean {
  if (!s || s.state === 'closed') return false;
  if (s.tx_mode === 'readonly') return false;
  if (s.tx_mode === 'exclusive') return s.tx_owner === clientId;
  return true;
}

export interface BroadcastPlan {
  /** True when the input fans out (more than the source pane). */
  broadcasting: boolean;
  /** Pane ids to send the input to, source first. */
  panes: string[];
  /** Selected panes skipped (no session / not writable / duplicate session). */
  skipped: { paneId: string; reason: 'no-session' | 'not-writable' | 'duplicate' }[];
}

export interface PlanInput {
  sourcePaneId: string;
  on: boolean;
  selected: ReadonlySet<string>;
  /** paneId -> sessionId (null = empty pane) */
  paneSession: (paneId: string) => string | null | undefined;
  session: (sessionId: string) => Session | undefined;
  clientId: string;
}

export function planInput(p: PlanInput): BroadcastPlan {
  const plan: BroadcastPlan = { broadcasting: false, panes: [p.sourcePaneId], skipped: [] };
  if (!p.on || !p.selected.has(p.sourcePaneId)) return plan;
  const seen = new Set<string>();
  const src = p.paneSession(p.sourcePaneId);
  if (src) seen.add(src);
  for (const paneId of p.selected) {
    if (paneId === p.sourcePaneId) continue;
    const sid = p.paneSession(paneId);
    if (!sid) {
      plan.skipped.push({ paneId, reason: 'no-session' });
      continue;
    }
    if (seen.has(sid)) {
      plan.skipped.push({ paneId, reason: 'duplicate' });
      continue;
    }
    if (!canWrite(p.session(sid), p.clientId)) {
      plan.skipped.push({ paneId, reason: 'not-writable' });
      continue;
    }
    seen.add(sid);
    plan.panes.push(paneId);
  }
  plan.broadcasting = plan.panes.length > 1;
  return plan;
}
