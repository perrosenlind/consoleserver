import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { useRef, useState } from 'preact/hooks';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { allPanes, setPaneSession } from '../layout/model';
import { sessions } from '../state/data';
import { workspace } from '../state/workspace';
import { TerminalPane } from '../terminal/TerminalPane';
import { resetAll, session, sessionRoutes, streams, type FakeBackend } from '../test/fakes';
import { menuPosition, PopoverMenu } from './Popover';

let be: FakeBackend;
beforeEach(() => {
  be = resetAll();
});
afterEach(cleanup);

function Harness({ onPick }: { onPick: (v: string) => void }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLButtonElement>(null);
  return (
    <div class="pane-header" style={{ overflow: 'hidden', height: '28px' }}>
      <button ref={ref} onClick={() => setOpen(!open)}>
        Open
      </button>
      {open && (
        <PopoverMenu anchor={ref.current} label="Test menu" onClose={() => setOpen(false)}>
          <div class="menu-info">info</div>
          <button onClick={() => onPick('a')}>A</button>
          <button disabled>Disabled</button>
          <button onClick={() => onPick('b')}>B</button>
        </PopoverMenu>
      )}
    </div>
  );
}

describe('PopoverMenu', () => {
  it('positions below the anchor inside the viewport', () => {
    expect(menuPosition({ top: 10, bottom: 38, left: 100, right: 140 }, 1000)).toEqual({ top: 40, right: 860 });
    expect(menuPosition({ top: 10, bottom: 38, left: 100, right: 1200 }, 1000)).toEqual({ top: 40, right: 4 });
    expect(menuPosition({ top: 10, bottom: 38, left: -5, right: 40 }, 1000, 'left')).toEqual({ top: 40, left: 4 });
  });

  it('renders outside the clipping header, is keyboard accessible and returns focus', async () => {
    const pick = vi.fn();
    render(<Harness onPick={pick} />);
    const opener = screen.getByText('Open');
    opener.focus();
    fireEvent.click(opener);
    const menu = screen.getByRole('menu', { name: 'Test menu' });
    expect(menu.closest('.pane-header')).toBeNull();
    expect(menu.parentElement).toBe(document.body);
    expect(menu.style.position).toBe('fixed');
    await waitFor(() => expect(document.activeElement?.textContent).toBe('A'));
    fireEvent.keyDown(menu, { key: 'ArrowDown' }); // skips the disabled item
    expect(document.activeElement?.textContent).toBe('B');
    fireEvent.keyDown(menu, { key: 'ArrowDown' });
    expect(document.activeElement?.textContent).toBe('A');
    fireEvent.keyDown(menu, { key: 'ArrowUp' });
    expect(document.activeElement?.textContent).toBe('B');
    fireEvent.keyDown(menu, { key: 'Home' });
    expect(document.activeElement?.textContent).toBe('A');
    fireEvent.keyDown(menu, { key: 'End' });
    expect(document.activeElement?.textContent).toBe('B');
    fireEvent.keyDown(menu, { key: 'x' });
    fireEvent.keyDown(menu, { key: 'Escape' });
    expect(screen.queryByRole('menu')).toBeNull();
    expect(document.activeElement).toBe(opener);
    // item click runs the action and closes
    fireEvent.click(opener);
    fireEvent.click(screen.getByText('B'));
    expect(pick).toHaveBeenCalledWith('b');
    expect(screen.queryByRole('menu')).toBeNull();
    // outside click closes; clicks inside the info area keep it open
    fireEvent.click(opener);
    fireEvent.mouseDown(screen.getByText('info'));
    fireEvent.click(screen.getByText('info'));
    expect(screen.getByRole('menu')).toBeTruthy();
    fireEvent.mouseDown(document.body);
    expect(screen.queryByRole('menu')).toBeNull();
    // ArrowUp with nothing focused goes to the last item; resize/scroll re-place
    fireEvent.click(opener);
    (document.activeElement as HTMLElement).blur();
    fireEvent.keyDown(screen.getByRole('menu'), { key: 'ArrowUp' });
    expect(document.activeElement?.textContent).toBe('B');
    window.dispatchEvent(new Event('resize'));
    fireEvent.keyDown(screen.getByRole('menu'), { key: 'Tab' });
    expect(screen.queryByRole('menu')).toBeNull();
  });

  it('pane LOCK and ⋯ menus are not clipped by .pane-header', async () => {
    const s = session({ id: 's1', target: 'a1' });
    sessionRoutes(be, s);
    sessions.value = [s];
    const pid = allPanes(workspace.value)[0]!.id;
    workspace.value = setPaneSession(workspace.value, pid, 's1', { kind: 'serial', target: 'a1' });
    render(<TerminalPane paneId={pid} sessionId="s1" />);
    streams[0]!.h.onHello!(s, 0, false);
    fireEvent.click(await screen.findByText('LOCK'));
    const lockMenu = screen.getByRole('menu', { name: 'Config lock' });
    expect(lockMenu.closest('.pane-header')).toBeNull();
    expect(screen.getByText('Acquire lock')).toBeTruthy();
    fireEvent.keyDown(lockMenu, { key: 'Escape' });
    fireEvent.click(screen.getByTitle('More'));
    const more = screen.getByRole('menu', { name: 'Pane actions' });
    expect(more.closest('.pane-header')).toBeNull();
    expect(more.parentElement).toBe(document.body);
  });
});
