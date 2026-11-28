// Inline autocomplete popup bound to the current input line (§25).
// Mount inside the pane's terminal container (position: relative) and wire:
//   term.onData(d => model.onInput(d))          // user keystrokes only
//   keyFilter: e => model.handleKey(e)          // Tab / arrows / Esc / Ctrl+Space

import type { CliAssistModel } from './assist';

export interface CliAssistProps {
  model: CliAssistModel;
  /** Pixel position (relative to the container) of the cursor cell, if known. */
  anchor?: { left: number; top: number; lineHeight?: number } | null;
}

/** Cursor cell position for anchoring the popup; null when the terminal isn't laid out. */
export function cursorAnchor(
  screen: { clientWidth: number; clientHeight: number } | null | undefined,
  term: { cols: number; rows: number; buffer: { active: { cursorX?: number; cursorY: number } } },
): { left: number; top: number; lineHeight: number } | null {
  if (!screen || !term.cols || !term.rows || !screen.clientWidth || !screen.clientHeight) return null;
  const cw = screen.clientWidth / term.cols;
  const ch = screen.clientHeight / term.rows;
  const b = term.buffer.active;
  return { left: Math.round((b.cursorX ?? 0) * cw), top: Math.round((b.cursorY + 1) * ch), lineHeight: ch };
}

export function CliAssist({ model, anchor }: CliAssistProps) {
  if (!model.open.value) return null;
  const items = model.items.value;
  const sel = model.selected.value;
  const style = anchor ? { left: `${anchor.left}px`, top: `${anchor.top}px` } : undefined;
  return (
    <div class={`tp-assist ${anchor ? 'tp-assist-anchored' : ''}`} style={style} role="listbox" aria-label="Command suggestions" onMouseDown={(e) => e.preventDefault()}>
      {items.map((it, i) => (
        <div
          key={`${it.start}:${it.text}:${i}`}
          role="option"
          aria-selected={i === sel}
          class={`tp-assist-item ${i === sel ? 'sel' : ''} ${it.param ? 'param' : ''}`}
          onMouseEnter={() => (model.selected.value = i)}
          onClick={() => model.accept(i)}
        >
          <span class="tp-assist-text">{it.text}</span>
          {it.template && it.template !== it.text && <span class="tp-assist-tpl">{it.template}</span>}
          {it.description && <span class="tp-assist-desc">{it.description}</span>}
        </div>
      ))}
      <div class="tp-assist-foot">
        <kbd>Tab</kbd> insert · <kbd>↑↓</kbd> select · <kbd>Esc</kbd> close
        {model.vendor.value?.vendor ? <span class="tp-assist-vendor">{model.vendor.value.vendor}</span> : null}
      </div>
    </div>
  );
}
