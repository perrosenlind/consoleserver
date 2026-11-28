// Toolbar menu rendered in a portal on document.body with fixed positioning,
// so containers with overflow: hidden (pane headers) never clip it.
// Keyboard: focus moves to the first item, ArrowUp/Down/Home/End move, Esc
// (or Tab) closes, focus returns to the anchor. Outside clicks close.

import type { ComponentChildren } from 'preact';
import { createPortal } from 'preact/compat';
import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';

export interface MenuPos {
  top: number;
  left?: number;
  right?: number;
}

/** Fixed position below the anchor, right-aligned by default, kept inside the viewport. */
export function menuPosition(r: { top: number; bottom: number; left: number; right: number }, vw: number, align: 'right' | 'left' = 'right'): MenuPos {
  const top = Math.round(r.bottom + 2);
  if (align === 'left') return { top, left: Math.max(4, Math.round(r.left)) };
  return { top, right: Math.max(4, Math.round(vw - r.right)) };
}

const ITEM = 'button:not([disabled]), [role="menuitem"]:not([aria-disabled="true"])';

export interface PopoverMenuProps {
  /** Element the menu belongs to (focus returns here on close). */
  anchor: HTMLElement | null;
  onClose: () => void;
  label: string;
  align?: 'right' | 'left';
  class?: string;
  children: ComponentChildren;
}

export function PopoverMenu({ anchor, onClose, label, align = 'right', class: cls, children }: PopoverMenuProps) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<MenuPos | null>(null);

  useLayoutEffect(() => {
    const place = () => {
      if (anchor) setPos(menuPosition(anchor.getBoundingClientRect(), window.innerWidth, align));
    };
    place();
    window.addEventListener('resize', place);
    window.addEventListener('scroll', place, true);
    return () => {
      window.removeEventListener('resize', place);
      window.removeEventListener('scroll', place, true);
    };
  }, [anchor, align]);

  useEffect(() => {
    ref.current?.querySelector<HTMLElement>(ITEM)?.focus();
    const onDown = (e: MouseEvent) => {
      const t = e.target as Node | null;
      if (t && (ref.current?.contains(t) || anchor?.contains(t))) return;
      onClose();
    };
    document.addEventListener('mousedown', onDown, true);
    return () => {
      document.removeEventListener('mousedown', onDown, true);
      if (anchor && document.contains(anchor)) anchor.focus();
    };
  }, []);

  const onKey = (e: KeyboardEvent) => {
    const items = [...(ref.current?.querySelectorAll<HTMLElement>(ITEM) ?? [])];
    const i = items.indexOf(document.activeElement as HTMLElement);
    const go = (n: number) => {
      e.preventDefault();
      items[(n + items.length) % items.length]?.focus();
    };
    switch (e.key) {
      case 'Escape':
      case 'Tab':
        e.preventDefault();
        e.stopPropagation();
        onClose();
        break;
      case 'ArrowDown':
        go(i + 1);
        break;
      case 'ArrowUp':
        go(i < 0 ? items.length - 1 : i - 1);
        break;
      case 'Home':
        go(0);
        break;
      case 'End':
        go(items.length - 1);
        break;
    }
  };

  const style = pos ? { position: 'fixed', top: `${pos.top}px`, ...(pos.left !== undefined ? { left: `${pos.left}px`, right: 'auto' } : { right: `${pos.right}px`, left: 'auto' }) } : { position: 'fixed', visibility: 'hidden' };
  return createPortal(
    <div
      ref={ref}
      class={`menu popover${cls ? ` ${cls}` : ''}`}
      role="menu"
      aria-label={label}
      style={style}
      onKeyDown={onKey}
      // Item clicks close the menu (after their own handler ran).
      onClick={(e) => {
        if ((e.target as HTMLElement).closest('button')) onClose();
      }}
    >
      {children}
    </div>,
    document.body,
  );
}
