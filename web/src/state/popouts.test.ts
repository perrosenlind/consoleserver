import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryKV } from '../layout/store';
import {
  checkClosed,
  closePopout,
  dismissRestorable,
  focusPopout,
  listenPopoutChannel,
  loadRestorable,
  MAX_POPOUTS,
  openPopout,
  parsePopoutPath,
  popoutClosed,
  popouts,
  popoutUrl,
  resetPopouts,
  restorablePopouts,
  restorePopouts,
  setPopoutEnv,
  makeChannel,
  type ChannelLike,
  type PopoutEnv,
  type WindowLike,
} from './popouts';

function env() {
  const wins: (WindowLike & { url: string; focused: number })[] = [];
  let interval: (() => void) | null = null;
  const e: PopoutEnv & { block: boolean } = {
    block: false,
    kv: new MemoryKV(),
    open: (url) => {
      if (e.block) return null;
      const w = { url, closed: false, focused: 0, focus() { w.focused++; }, close() { w.closed = true; } };
      wins.push(w);
      return w;
    },
    setInterval: (fn) => ((interval = fn), 1),
    clearInterval: () => (interval = null),
  };
  return { e, wins, tickPoll: () => interval?.(), hasPoll: () => interval !== null };
}

let E: ReturnType<typeof env>;
beforeEach(() => {
  E = env();
  setPopoutEnv(E.e);
  resetPopouts();
});
afterEach(() => setPopoutEnv(null));

describe('popouts', () => {
  it('parses routes', () => {
    expect(popoutUrl('s 1')).toBe('/popout/session/s%201');
    expect(parsePopoutPath('/popout/session/s%201')).toBe('s 1');
    expect(parsePopoutPath('/popout/session/abc/')).toBe('abc');
    expect(parsePopoutPath('/popout/session/')).toBeNull();
    expect(parsePopoutPath('/popout/session/a/b')).toBeNull();
    expect(parsePopoutPath('/popout/session/%E0%A4%A')).toBeNull();
    expect(parsePopoutPath('/')).toBeNull();
  });

  it('opens, focuses existing, tracks closure by polling, persists', () => {
    expect(openPopout('s1')).toBe(true);
    expect(E.wins[0]!.url).toBe('/popout/session/s1');
    expect(popouts.value.has('s1')).toBe(true);
    expect(JSON.parse(E.e.kv!.getItem('csd.popouts')!)).toEqual(['s1']);
    expect(openPopout('s1')).toBe(true);
    expect(E.wins).toHaveLength(1);
    expect(E.wins[0]!.focused).toBe(1);
    focusPopout('s1');
    expect(E.wins[0]!.focused).toBe(2);
    E.wins[0]!.closed = true;
    E.tickPoll();
    expect(popouts.value.size).toBe(0);
    expect(E.hasPoll()).toBe(false);
    checkClosed();
  });

  it('reports blocked pop-ups and enforces the bound', () => {
    E.e.block = true;
    expect(openPopout('s1')).toBe(false);
    E.e.block = false;
    for (let i = 0; i < MAX_POPOUTS; i++) openPopout(`s${i}`);
    expect(openPopout('one-more')).toBe(false);
  });

  it('closePopout and channel-notified closure', () => {
    openPopout('a');
    openPopout('b');
    closePopout('a');
    expect(E.wins[0]!.closed).toBe(true);
    expect([...popouts.value]).toEqual(['b']);
    popoutClosed('zzz');
    const ch: ChannelLike = { postMessage: () => {}, close: vi.fn(), onmessage: null };
    const stop = listenPopoutChannel(ch);
    ch.onmessage!({ data: { t: 'popout-closed', sessionId: 'b' } });
    ch.onmessage!({ data: null });
    expect(popouts.value.size).toBe(0);
    stop();
    expect(ch.close).toHaveBeenCalled();
    expect(listenPopoutChannel(null)).toBeTypeOf('function');
  });

  it('restores remembered pop-outs after reload', () => {
    E.e.kv!.setItem('csd.popouts', JSON.stringify(['s1', 's2', 5]));
    expect(loadRestorable()).toEqual(['s1', 's2']);
    expect(restorePopouts((id) => id === 's1')).toBe(1);
    expect(restorablePopouts.value).toEqual([]);
    E.e.kv!.setItem('csd.popouts', '{bad');
    expect(loadRestorable()).toEqual([]);
    E.e.kv!.setItem('csd.popouts', '{"x":1}');
    expect(loadRestorable()).toEqual([]);
    restorablePopouts.value = ['x'];
    dismissRestorable();
    expect(restorablePopouts.value).toEqual([]);
  });

  it('makeChannel uses BroadcastChannel when available', () => {
    const c = makeChannel();
    if (typeof BroadcastChannel === 'function') {
      expect(c).not.toBeNull();
      c!.close();
    } else expect(c).toBeNull();
  });
});
