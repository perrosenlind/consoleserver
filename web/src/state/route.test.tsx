import { cleanup, fireEvent, render, screen } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { applyRoute, formatHash, joinSub, parseHash, segmentRef, setSubSegment, splitSub, subRoute, subSegment, syncHash, useSubTab } from './route';
import { currentView } from './workspace';

beforeEach(() => {
  currentView.value = 'terminals';
  subRoute.value = '';
});
afterEach(cleanup);

describe('parse/format', () => {
  it('parses view and sub-route', () => {
    expect(parseHash('#/settings/wireless')).toEqual({ view: 'settings', sub: 'wireless' });
    expect(parseHash('#/network/captures/rings/')).toEqual({ view: 'network', sub: 'captures/rings' });
    expect(parseHash('#/usb')).toEqual({ view: 'usb', sub: '' });
    expect(parseHash('')).toEqual({ view: '', sub: '' });
    expect(parseHash('#usb')).toEqual({ view: 'usb', sub: '' });
  });
  it('formats hashes', () => {
    expect(formatHash('usb')).toBe('#/usb');
    expect(formatHash('settings', 'wireless')).toBe('#/settings/wireless');
  });
  it('splits, decodes and joins segments safely', () => {
    expect(splitSub('')).toEqual([]);
    expect(splitSub('a/b%20c')).toEqual(['a', 'b c']);
    expect(splitSub('a/%E0%A4%A')).toEqual(['a', '']);
    expect(joinSub(['a b', 'c/d'])).toBe('a%20b/c%2Fd');
    expect(joinSub(['a', '', ''])).toBe('a');
    expect(splitSub(joinSub(['x/y', 'z']))).toEqual(['x/y', 'z']);
  });
});

describe('segments and routing', () => {
  it('sets a segment, truncates deeper ones and writes the hash with replaceState', () => {
    currentView.value = 'network';
    const len = history.length;
    setSubSegment(0, 'captures');
    setSubSegment(1, 'rings');
    expect(subRoute.value).toBe('captures/rings');
    expect(location.hash).toBe('#/network/captures/rings');
    setSubSegment(0, 'tools');
    expect(subRoute.value).toBe('tools');
    expect(location.hash).toBe('#/network/tools');
    expect(history.length).toBe(len);
    setSubSegment(1, 'x'); // pads nothing below index 0
    expect(subSegment(1)).toBe('x');
    subRoute.value = '';
    setSubSegment(1, 'rings'); // padded with an empty parent segment
    expect(subRoute.value).toBe('/rings');
    syncHash();
  });

  it('applyRoute keeps the sub-route; changing the view clears it; aliases canonicalize', () => {
    applyRoute('settings', 'wireless');
    expect(currentView.value).toBe('settings');
    expect(subRoute.value).toBe('wireless');
    currentView.value = 'usb';
    expect(subRoute.value).toBe('');
    currentView.value = 'approvals';
    expect(currentView.value).toBe('policy');
    expect(subRoute.value).toBe('approvals');
    applyRoute('captures');
    expect([currentView.value, subRoute.value]).toEqual(['network', 'captures']);
    applyRoute('approvals', 'risk');
    expect([currentView.value, subRoute.value]).toEqual(['policy', 'risk']);
    applyRoute('workflow-editor');
    expect([currentView.value, subRoute.value]).toEqual(['workflows', '']);
    // programmatic alias while already on the view re-selects its sub-tab
    currentView.value = 'health';
    expect([currentView.value, subRoute.value]).toEqual(['ops', 'health']);
  });

  it('segmentRef validates, falls back (lazily) and writes', () => {
    let fb = 'a';
    const r = segmentRef(['a', 'b', 'c'] as const, () => fb as 'a');
    expect(r.value).toBe('a');
    fb = 'b';
    expect(r.value).toBe('b');
    subRoute.value = 'c';
    expect(r.value).toBe('c');
    subRoute.value = 'zzz';
    expect(r.value).toBe('b');
    r.value = 'a';
    expect(subRoute.value).toBe('a');
    (r as { value: string }).value = 'nope';
    expect(subRoute.value).toBe('a');
    expect(segmentRef(['a'] as const, 'a').value).toBe('a');
  });
});

describe('useSubTab', () => {
  const TABS = ['one', 'two', 'three'] as const;
  function Probe({ index = 0, fallback = 'one' }: { index?: number; fallback?: (typeof TABS)[number] }) {
    const [t, set] = useSubTab(TABS, fallback, index);
    return (
      <div>
        <span data-testid="t">{t}</span>
        <button onClick={() => set('three')}>go</button>
        <button onClick={() => set('bogus' as 'one')}>bad</button>
      </div>
    );
  }

  it('uses the fallback when the segment is missing or invalid', () => {
    render(<Probe fallback="two" />);
    expect(screen.getByTestId('t').textContent).toBe('two');
    cleanup();
    subRoute.value = 'nope';
    render(<Probe />);
    expect(screen.getByTestId('t').textContent).toBe('one');
  });

  it('reads the segment, reacts to changes and writes the URL', () => {
    currentView.value = 'settings';
    subRoute.value = 'two';
    render(<Probe />);
    expect(screen.getByTestId('t').textContent).toBe('two');
    fireEvent.click(screen.getByText('go'));
    expect(screen.getByTestId('t').textContent).toBe('three');
    expect(location.hash).toBe('#/settings/three');
    fireEvent.click(screen.getByText('bad'));
    expect(subRoute.value).toBe('three');
  });

  it('supports deeper segments', () => {
    currentView.value = 'network';
    subRoute.value = 'captures/two';
    render(<Probe index={1} />);
    expect(screen.getByTestId('t').textContent).toBe('two');
    fireEvent.click(screen.getByText('go'));
    expect(location.hash).toBe('#/network/captures/three');
  });
});
