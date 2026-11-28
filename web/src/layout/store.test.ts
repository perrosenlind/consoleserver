import { describe, expect, it } from 'vitest';
import { applyGrid, emptyWorkspace } from './model';
import { LocalWorkspaceStore, MAX_SAVED_WORKSPACES, MemoryKV } from './store';

const fixed = () => new Date('2026-01-02T03:04:05Z');

describe('LocalWorkspaceStore', () => {
  it('persists and restores the current layout', async () => {
    const kv = new MemoryKV();
    const st = new LocalWorkspaceStore(kv, fixed);
    expect(await st.loadCurrent()).toBeNull();
    let ws = emptyWorkspace();
    ws = applyGrid(ws, ws.activeTab, 2, 2);
    await st.saveCurrent(ws);
    expect(await new LocalWorkspaceStore(kv).loadCurrent()).toEqual(ws);
  });

  it('ignores corrupt JSON', async () => {
    const kv = new MemoryKV();
    kv.setItem('csd.layout.current', '{not json');
    kv.setItem('csd.workspaces.index', '{"a":1}');
    const st = new LocalWorkspaceStore(kv);
    expect(await st.loadCurrent()).toBeNull();
    expect(await st.list()).toEqual([]);
  });

  it('saves, lists (sorted), loads, overwrites and removes named workspaces', async () => {
    const kv = new MemoryKV();
    const st = new LocalWorkspaceStore(kv, fixed);
    const a = emptyWorkspace('Zeta lab');
    const b = emptyWorkspace('Alpha HA');
    expect(await st.save(a)).toEqual({ id: a.id, name: 'Zeta lab', updatedAt: '2026-01-02T03:04:05.000Z' });
    await st.save(b);
    await st.save({ ...a, name: 'Zeta lab 2' });
    const list = await st.list();
    expect(list.map((x) => x.name)).toEqual(['Alpha HA', 'Zeta lab 2']);
    expect((await st.load(b.id))!.name).toBe('Alpha HA');
    expect(await st.load('nope')).toBeNull();
    await st.remove(b.id);
    expect((await st.list()).map((x) => x.id)).toEqual([a.id]);
    expect(await st.load(b.id)).toBeNull();
  });

  it('filters malformed index entries', async () => {
    const kv = new MemoryKV();
    kv.setItem('csd.workspaces.index', JSON.stringify([{ id: 'x', name: 'ok', updatedAt: 'now' }, { id: 1 }, null]));
    expect(await new LocalWorkspaceStore(kv).list()).toEqual([{ id: 'x', name: 'ok', updatedAt: 'now' }]);
  });

  it('bounds the number of saved workspaces', async () => {
    const st = new LocalWorkspaceStore(new MemoryKV());
    for (let i = 0; i < MAX_SAVED_WORKSPACES; i++) await st.save(emptyWorkspace(`w${i}`));
    await expect(st.save(emptyWorkspace('one too many'))).rejects.toThrow(/at most/);
  });

  it('MemoryKV removes items', () => {
    const kv = new MemoryKV();
    kv.setItem('a', '1');
    kv.removeItem('a');
    expect(kv.getItem('a')).toBeNull();
  });
});
