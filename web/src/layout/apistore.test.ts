import { describe, expect, it } from 'vitest';
import { ApiError } from '../api/client';
import type { WorkspaceRecord } from '../api/types';
import { fakeBackend } from '../test/fakes';
import { emptyWorkspace, serializeWorkspace, type Workspace } from './model';
import { ApiWorkspaceStore, isFallbackError, LocalWorkspaceStore, MAX_SAVED_WORKSPACES, MemoryKV, WORKSPACE_ID_RE } from './store';

const T = '2026-03-04T05:06:07Z';

/** A fake /workspaces backend; `down` makes every call fail with the given status. */
function server() {
  const be = fakeBackend();
  const db = new Map<string, WorkspaceRecord>();
  const st = { down: 0 };
  const guard = <T>(f: () => T) => (st.down ? { status: st.down, body: st.down === 503 ? { error: { code: 'unavailable', message: 'down' } } : undefined } : f());
  be.on('GET', '/workspaces', () => guard(() => ({ items: [...db.values()] })));
  be.on('GET', '*', (_b, url) =>
    guard(() => {
      const r = db.get(decodeURIComponent(url.pathname.split('/').pop()!));
      return r ?? { status: 404, body: { error: { code: 'not_found', message: 'nope' } } };
    }),
  );
  be.on('PUT', '*', (b, url) =>
    guard(() => {
      const id = decodeURIComponent(url.pathname.split('/').pop()!);
      const body = b as { name: string; layout: unknown };
      const r: WorkspaceRecord = { id, name: body.name, layout: body.layout, updated_at: T };
      db.set(id, r);
      return r;
    }),
  );
  be.on('DELETE', '*', (_b, url) =>
    guard(() => {
      const id = decodeURIComponent(url.pathname.split('/').pop()!);
      return db.delete(id) ? { status: 204 } : { status: 404, body: { error: { code: 'not_found', message: 'nope' } } };
    }),
  );
  const kv = new MemoryKV();
  const cache = new LocalWorkspaceStore(kv, () => new Date('2026-01-01T00:00:00Z'));
  const store = new ApiWorkspaceStore(be.api, cache, kv);
  return { be, db, st, kv, cache, store };
}

const named = (name: string): Workspace => ({ ...emptyWorkspace(name), id: `w-${name.replace(/\W/g, '')}` });

describe('isFallbackError', () => {
  it('classifies errors', () => {
    expect(isFallbackError(new Error('x'))).toBe(true);
    expect(isFallbackError(new ApiError(0, { code: 'unavailable', message: '' }))).toBe(true);
    expect(isFallbackError(new ApiError(404, { code: 'not_found', message: '' }))).toBe(true);
    expect(isFallbackError(new ApiError(503, { code: 'unavailable', message: '' }))).toBe(true);
    expect(isFallbackError(new ApiError(502, { code: 'internal', message: '' }))).toBe(true);
    expect(isFallbackError(new ApiError(400, { code: 'invalid_argument', message: '' }))).toBe(false);
    expect(isFallbackError(new ApiError(409, { code: 'conflict', message: '' }))).toBe(false);
    expect(isFallbackError(new ApiError(500, { code: 'internal', message: '' }))).toBe(false);
  });

  it('id pattern', () => {
    expect(WORKSPACE_ID_RE.test('w-abc.1:2_3')).toBe(true);
    expect(WORKSPACE_ID_RE.test('bad id')).toBe(false);
    expect(WORKSPACE_ID_RE.test('x'.repeat(129))).toBe(false);
  });
});

describe('ApiWorkspaceStore', () => {
  it('saves to the server with the whole workspace in layout and caches it', async () => {
    const { be, db, store, cache } = server();
    const ws = named('HA Lab');
    expect(await store.save(ws)).toEqual({ id: ws.id, name: 'HA Lab', updatedAt: T });
    expect(db.get(ws.id)!.layout).toEqual(JSON.parse(serializeWorkspace(ws)));
    expect(be.calls.at(-1)).toMatchObject({ method: 'PUT', path: `/workspaces/${ws.id}` });
    expect((await cache.list()).map((x) => x.id)).toEqual([ws.id]);
    expect(await store.list()).toEqual([{ id: ws.id, name: 'HA Lab', updatedAt: T }]);
    expect(store.source).toBe('server');
    expect(await store.load(ws.id)).toEqual(ws);
  });

  it('uses the server record name and drops unparseable layouts', async () => {
    const { db, store } = server();
    const ws = named('A');
    db.set(ws.id, { id: ws.id, name: 'Renamed elsewhere', layout: JSON.parse(serializeWorkspace(ws)), updated_at: T });
    db.set('junk', { id: 'junk', name: 'Junk', layout: { nope: 1 }, updated_at: T });
    expect((await store.list()).map((x) => x.name)).toEqual(['Renamed elsewhere']);
    expect((await store.load(ws.id))!.name).toBe('Renamed elsewhere');
    expect(await store.load('junk')).toBeNull();
  });

  it('prunes cached workspaces deleted on the server', async () => {
    const { db, store, cache } = server();
    const a = named('A');
    const b = named('B');
    await store.save(a);
    await store.save(b);
    await store.list(); // first contact: one-time migration done
    db.delete(b.id);
    expect((await store.list()).map((x) => x.id)).toEqual([a.id]);
    expect(await cache.load(b.id)).toBeNull();
  });

  it('falls back to localStorage when the API is unavailable and syncs later', async () => {
    const { st, db, store, kv } = server();
    const ws = named('Offline');
    st.down = 503;
    expect((await store.save(ws)).updatedAt).toBe('2026-01-01T00:00:00.000Z');
    expect(db.size).toBe(0);
    expect(JSON.parse(kv.getItem('csd.workspaces.pending')!)).toEqual([ws.id]);
    expect((await store.list()).map((x) => x.id)).toEqual([ws.id]);
    expect(store.source).toBe('local');
    expect(await store.load(ws.id)).toEqual(ws);
    // pending ids are served from the cache even when the API is back
    st.down = 0;
    expect(await store.load(ws.id)).toEqual(ws);
    // the next successful list uploads it
    expect((await store.list()).map((x) => x.id)).toEqual([ws.id]);
    expect(db.has(ws.id)).toBe(true);
    expect(kv.getItem('csd.workspaces.pending')).toBeNull();
  });

  it('keeps pending workspaces when their upload fails', async () => {
    const { be, st, db, store, kv } = server();
    const ws = named('Stuck');
    st.down = 404; // e.g. an older backend without /workspaces
    await store.save(ws);
    st.down = 0;
    be.on('PUT', '*', () => ({ status: 400, body: { error: { code: 'invalid_argument', message: 'bad' } } }));
    expect((await store.list()).map((x) => x.id)).toEqual([ws.id]);
    expect(db.size).toBe(0);
    expect(JSON.parse(kv.getItem('csd.workspaces.pending')!)).toEqual([ws.id]);
  });

  it('pending offline edits overwrite the server copy; ids it cannot store remotely stay local', async () => {
    const { st, db, store, kv } = server();
    const ws = named('Both');
    await store.save(ws);
    st.down = 503;
    await store.save({ ...ws, name: 'Both (edited offline)' });
    st.down = 0;
    kv.setItem('csd.workspaces.pending', JSON.stringify([ws.id, 'ghost', 7]));
    expect((await store.list()).map((x) => x.name)).toEqual(['Both (edited offline)']);
    expect(db.get(ws.id)!.name).toBe('Both (edited offline)');
    expect(kv.getItem('csd.workspaces.pending')).toBeNull();
    // invalid server id → stays local, and survives the next list
    const bad = { ...emptyWorkspace('Bad'), id: 'has space' };
    await store.save(bad);
    expect(db.has('has space')).toBe(false);
    expect(JSON.parse(kv.getItem('csd.workspaces.pending')!)).toEqual(['has space']);
    expect((await store.list()).map((x) => x.id).sort()).toEqual(['has space', ws.id].sort());
  });

  it('migrates workspaces saved by the localStorage-only store once', async () => {
    const { db, store, cache, kv } = server();
    const old = named('M1 saved');
    await cache.save(old);
    expect((await store.list()).map((x) => x.id)).toEqual([old.id]);
    expect(db.has(old.id)).toBe(true);
    expect(await cache.load(old.id)).toEqual(old);
    expect(kv.getItem('csd.workspaces.migrated')).toBe('1');
    // after migration the server is authoritative
    db.delete(old.id);
    expect(await store.list()).toEqual([]);
    expect(await cache.load(old.id)).toBeNull();
  });

  it('rethrows non-fallback errors', async () => {
    const { be, store } = server();
    be.on('GET', '/workspaces', () => ({ status: 400, body: { error: { code: 'invalid_argument', message: 'bad cursor' } } }));
    await expect(store.list()).rejects.toThrow(/bad cursor/);
    be.on('GET', '*', () => ({ status: 409, body: { error: { code: 'conflict', message: 'c' } } }));
    await expect(store.load('x')).rejects.toThrow();
    be.on('PUT', '*', () => ({ status: 409, body: { error: { code: 'conflict', message: 'c' } } }));
    await expect(store.save(named('X'))).rejects.toThrow();
    be.on('DELETE', '*', () => ({ status: 409, body: { error: { code: 'conflict', message: 'c' } } }));
    await expect(store.remove('x')).rejects.toThrow();
  });

  it('load falls back to the cache when the API fails', async () => {
    const { st, store } = server();
    const ws = named('C');
    await store.save(ws);
    st.down = 503;
    expect(await store.load(ws.id)).toEqual(ws);
  });

  it('removes on the server and in the cache (404 and offline tolerated)', async () => {
    const { st, db, store, cache, kv } = server();
    const ws = named('D');
    await store.save(ws);
    await store.remove(ws.id);
    expect(db.size).toBe(0);
    expect(await cache.list()).toEqual([]);
    await store.remove('never-existed');
    st.down = 503;
    await store.save(ws);
    await store.remove(ws.id);
    expect(kv.getItem('csd.workspaces.pending')).toBeNull();
  });

  it('keeps the live layout local only', async () => {
    const { be, store } = server();
    const ws = named('Live');
    await store.saveCurrent(ws);
    expect(await store.loadCurrent()).toEqual(ws);
    expect(be.calls).toHaveLength(0);
  });

  it('tolerates a full cache when mirroring server records', async () => {
    const { db, store } = server();
    for (let i = 0; i <= MAX_SAVED_WORKSPACES; i++) {
      const ws = named(`n${i}`);
      db.set(ws.id, { id: ws.id, name: ws.name, layout: JSON.parse(serializeWorkspace(ws)), updated_at: T });
    }
    expect(await store.list()).toHaveLength(MAX_SAVED_WORKSPACES + 1);
  });
});
