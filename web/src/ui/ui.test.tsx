import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { paletteOpen, settingsOpen } from '../state/commands';
import { DEFAULT_SETTINGS, settings } from '../state/settings';
import { toast, toasts } from '../state/toasts';
import { currentView, workspace } from '../state/workspace';
import { Palette, buildItems } from '../palette/Palette';
import { resetAll, session, sessionRoutes, tick, type FakeBackend } from '../test/fakes';
import { closeTopDialog, confirmDialog, DialogHost, dialogs, openDialog, promptDialog } from './dialogs';
import { Icon } from './Icon';
import { SettingsModal } from './SettingsModal';
import { ToastHost } from './Toasts';
import { allPanes } from '../layout/model';
import { broadcastOn } from '../state/broadcast';
import { sessions } from '../state/data';

let be: FakeBackend;
beforeEach(() => {
  be = resetAll();
});
afterEach(() => {
  cleanup();
  settings.value = { ...DEFAULT_SETTINGS };
  paletteOpen.value = false;
  settingsOpen.value = false;
});

describe('dialogs', () => {
  it('confirm resolves true/false; Escape and backdrop dismiss', async () => {
    render(<DialogHost />);
    let p = confirmDialog({ title: 'Really?', body: 'details', confirmLabel: 'Yes', danger: true });
    await screen.findByText('Really?');
    fireEvent.click(screen.getByText('Yes'));
    expect(await p).toBe(true);
    p = confirmDialog({ title: 'Again?' });
    await screen.findByText('Again?');
    fireEvent.click(screen.getByText('Cancel'));
    expect(await p).toBe(false);
    p = confirmDialog({ title: 'Esc?' });
    await screen.findByText('Esc?');
    await tick(60); // useEffect runs after paint
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(await p).toBe(false);
    p = confirmDialog({ title: 'Backdrop?' });
    await screen.findByText('Backdrop?');
    fireEvent.mouseDown(document.querySelector('.dlg-backdrop')!);
    expect(await p).toBe(false);
  });

  it('type-to-confirm gates the button', async () => {
    render(<DialogHost />);
    const p = confirmDialog({ title: 'Danger', typeToConfirm: 'BREAK', confirmLabel: 'Go' });
    const btn = (await screen.findByText('Go')) as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('confirmation text'), { target: { value: 'break' } });
    expect(btn.disabled).toBe(false);
    fireEvent.submit(btn.closest('form')!);
    expect(await p).toBe(true);
  });

  it('prompt returns text, validates, supports multiline Ctrl+Enter', async () => {
    render(<DialogHost />);
    let p = promptDialog({ title: 'Name', label: 'Label', initial: 'x', validate: (v) => (v ? null : 'required'), body: 'b' });
    const input = (await screen.findByDisplayValue('x')) as HTMLInputElement;
    fireEvent.input(input, { target: { value: '' } });
    expect(await screen.findByText('required')).toBeTruthy();
    fireEvent.input(input, { target: { value: 'ok' } });
    fireEvent.submit(input.closest('form')!);
    expect(await p).toBe('ok');
    p = promptDialog({ title: 'Paste', multiline: true });
    const ta = (await screen.findByRole('textbox')) as HTMLTextAreaElement;
    fireEvent.input(ta, { target: { value: 'a\nb' } });
    fireEvent.keyDown(ta, { key: 'Enter', ctrlKey: true });
    expect(await p).toBe('a\nb');
    p = promptDialog({ title: 'Cancel me' });
    fireEvent.click(await screen.findByText('Cancel'));
    expect(await p).toBeNull();
  });

  it('openDialog custom content and closeTopDialog', async () => {
    render(<DialogHost />);
    const p = openDialog<number>((close) => <button onClick={() => close(7)}>seven</button>, -1, { wide: true });
    await screen.findByText('seven');
    expect(document.querySelector('.dlg-wide')).toBeTruthy();
    closeTopDialog();
    expect(await p).toBe(-1);
    closeTopDialog();
    expect(dialogs.value).toHaveLength(0);
  });
});

describe('toasts & icon', () => {
  it('renders and dismisses toasts', async () => {
    render(<ToastHost />);
    toast('hello', 'success', 0);
    fireEvent.click(await screen.findByText('hello'));
    expect(toasts.value).toHaveLength(0);
  });

  it('renders icons with optional title', () => {
    const { container } = render(
      <>
        <Icon name="star" title="Star" />
        <Icon name="nonexistent" />
      </>,
    );
    expect(container.querySelectorAll('svg')).toHaveLength(2);
    expect(container.querySelector('title')!.textContent).toBe('Star');
  });
});

describe('palette', () => {
  it('lists commands, filters fuzzily and runs with Enter', async () => {
    paletteOpen.value = true;
    render(<Palette />);
    const input = screen.getByLabelText('Command');
    fireEvent.input(input, { target: { value: 'go to events' } });
    await tick();
    fireEvent.keyDown(input, { key: 'ArrowDown' });
    fireEvent.keyDown(input, { key: 'ArrowUp' });
    fireEvent.keyDown(input, { key: 'Enter' });
    await tick();
    expect(paletteOpen.value).toBe(false);
    expect(currentView.value).toBe('events');
  });

  it('interprets natural language and shows warnings', async () => {
    const s1 = session({ id: 's1', target: 'a1' });
    sessionRoutes(be, s1);
    be.on('PUT', '/sessions/s1/logging', () => ({ status: 204 }));
    paletteOpen.value = true;
    render(<Palette />);
    const input = screen.getByLabelText('Command');
    fireEvent.input(input, { target: { value: 'open FGT-LAB-A and start logging' } });
    expect(await screen.findByText(/Open FGT-LAB-A\s+→\s+Start logging on those terminals/)).toBeTruthy();
    fireEvent.input(input, { target: { value: 'open zebra router' } });
    expect(await screen.findByText(/no device, group or adapter matches/)).toBeTruthy();
    fireEvent.input(input, { target: { value: 'open FGT-LAB-A' } });
    await tick();
    fireEvent.keyDown(input, { key: 'Enter' });
    await waitFor(() => expect(allPanes(workspace.value)[0]!.sessionId).toBe('s1'));
  });

  it('click, hover, empty and Escape', async () => {
    paletteOpen.value = true;
    render(<Palette />);
    const input = screen.getByLabelText('Command');
    fireEvent.input(input, { target: { value: 'qqqqqqqqzzzz' } });
    expect(await screen.findByText('No matching commands')).toBeTruthy();
    fireEvent.input(input, { target: { value: 'Broadcast: turn ON' } });
    const item = await screen.findByText('Broadcast: turn ON');
    fireEvent.mouseEnter(item.closest('button')!);
    fireEvent.click(item);
    expect(broadcastOn.value).toBe(true);
    paletteOpen.value = true;
    fireEvent.keyDown(input, { key: 'Escape' });
    expect(paletteOpen.value).toBe(false);
    fireEvent.mouseDown(document.querySelector('.pal-backdrop')!);
  });

  it('builds items for adapters, groups, terminals, layouts, views and themes', async () => {
    sessions.value = [session({ id: 's1' })];
    workspace.value = { ...workspace.value, tabs: [{ ...workspace.value.tabs[0]!, root: { type: 'pane', id: 'p1', sessionId: 's1' } }] };
    const items = buildItems();
    const labels = items.map((i) => i.label);
    expect(labels).toContain('Open terminal: CONSOLE-07 → FGT-LAB-A');
    expect(labels).toContain('Open group in grid: FortiGate (2)');
    expect(labels).toContain('Switch to: FGT-LAB-A');
    expect(labels).toContain('Grid 2×2');
    expect(labels).toContain('Go to: USB Topology');
    for (const id of ['theme-light', 'theme-dark', 'theme-auto', 'settings', 'grid-2x2', 'split-row', 'split-col', 'new-tab', 'focus-p1', 'next', 'prev', 'log', 'view-events']) {
      await items.find((i) => i.id === id)!.run();
    }
    expect(settings.value.theme).toBe('auto');
    expect(settingsOpen.value).toBe(true);
  });
});

describe('settings modal', () => {
  it('edits general settings and saves', async () => {
    settingsOpen.value = true;
    render(<SettingsModal />);
    fireEvent.click(screen.getByText(/Dark/));
    fireEvent.change(screen.getByLabelText('Timezone'), { target: { value: 'UTC' } });
    fireEvent.input(screen.getByLabelText('Scrollback'), { target: { value: '5' } });
    fireEvent.input(screen.getByLabelText('Font size'), { target: { value: '15' } });
    fireEvent.change(screen.getByLabelText('BREAK duration'), { target: { value: '1s' } });
    fireEvent.click(screen.getByText('Millisecond precision'));
    fireEvent.click(screen.getByText(/Show RX timestamps/));
    fireEvent.click(screen.getByText(/Confirm multi-line paste/));
    fireEvent.click(screen.getByText('Save'));
    expect(settings.value).toMatchObject({ theme: 'dark', timezone: 'UTC', scrollback: 100, fontSize: 15, breakDuration: '1s', timestampsMs: false, showTimestamps: true, confirmBroadcastPaste: false });
    expect(settingsOpen.value).toBe(false);
  });

  it('records, clears and resets shortcuts; blocks conflicts', async () => {
    settingsOpen.value = true;
    render(<SettingsModal />);
    fireEvent.click(screen.getByText('Keyboard shortcuts'));
    const brk = screen.getByLabelText('Shortcut for Send BREAK (asks for confirmation)');
    fireEvent.click(brk);
    expect(brk.textContent).toBe('press keys…');
    fireEvent.keyDown(window, { key: 'x', code: 'KeyX' }); // no modifier: ignored
    expect(brk.textContent).toBe('press keys…');
    fireEvent.keyDown(window, { key: 'b', code: 'KeyB', ctrlKey: true, altKey: true }); // conflicts with broadcast
    await tick();
    expect(screen.getByText(/Conflicting shortcuts/)).toBeTruthy();
    expect((screen.getByText('Save') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(brk);
    fireEvent.keyDown(window, { key: 'Backspace' });
    await tick();
    expect(brk.textContent).toBe('—');
    fireEvent.click(brk);
    fireEvent.keyDown(window, { key: 'Escape' });
    const pal = screen.getByLabelText('Shortcut for Command palette');
    fireEvent.click(pal);
    fireEvent.keyDown(window, { key: 'F2', code: 'F2' });
    await tick();
    fireEvent.click(screen.getAllByText('reset')[0]!);
    fireEvent.click(screen.getByText('Reset all to defaults'));
    fireEvent.click(screen.getByText('Save'));
    expect(settings.value.bindings.break).toBeNull();
  });

  it('Escape and Cancel close without saving', () => {
    settingsOpen.value = true;
    render(<SettingsModal />);
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(settingsOpen.value).toBe(false);
    settingsOpen.value = true;
    fireEvent.click(screen.getByText('Cancel'));
    expect(settingsOpen.value).toBe(false);
    fireEvent.mouseDown(document.querySelector('.dlg-backdrop')!);
  });
});
