// Responsive pane toolbar: the identity (title) always wins; lower-priority
// controls move into the "⋯" overflow menu as the header gets narrower.

export type HeaderControl = 'timestamps' | 'search' | 'export' | 'cli' | 'bookmark' | 'popout' | 'fullscreen' | 'copy' | 'clear' | 'lines' | 'break' | 'settings';

/** Order in which controls are hidden (first goes first). LOCK, LOG, TX and ⋯ are never hidden. */
export const HIDE_ORDER: HeaderControl[] = ['timestamps', 'search', 'export', 'cli', 'bookmark', 'popout', 'fullscreen', 'clear', 'copy', 'lines', 'break', 'settings'];

/** Approximate rendered widths in px. */
const COST: Record<HeaderControl, number> = {
  timestamps: 28,
  search: 28,
  export: 28,
  cli: 28,
  bookmark: 28,
  popout: 28,
  fullscreen: 28,
  copy: 28,
  clear: 28,
  lines: 76,
  break: 54,
  settings: 28,
};
const CHAR_PX = 8;
const FIXED_LEFT = 60; // broadcast check + grip + status dot + gaps
const FIXED_TOOLS = 270; // TX select + owner/RO + LOCK + LOG + ⋯ + padding
const SETTINGS_SUB = 84;

export interface LayoutInput {
  /** Header width in px; null/0 when unknown (everything stays visible). */
  width: number | null;
  /** Characters of the identity text that must stay readable. */
  titleChars: number;
  /** Controls that exist for this pane (serial-only, plus-loaded, not standalone...). */
  present: HeaderControl[];
  standalone?: boolean;
}

/** Controls to move into the overflow menu for the given header width. */
export function hiddenControls(i: LayoutInput): Set<HeaderControl> {
  const hidden = new Set<HeaderControl>();
  if (!i.width || i.width <= 0) return hidden;
  const present = new Set(i.present);
  const left = i.standalone ? FIXED_LEFT - 36 : FIXED_LEFT;
  let need = left + Math.max(i.titleChars, 10) * CHAR_PX + SETTINGS_SUB + FIXED_TOOLS;
  for (const c of HIDE_ORDER) if (present.has(c)) need += COST[c];
  for (const c of HIDE_ORDER) {
    if (need <= i.width) break;
    if (!present.has(c)) continue;
    hidden.add(c);
    need -= COST[c];
  }
  return hidden;
}
