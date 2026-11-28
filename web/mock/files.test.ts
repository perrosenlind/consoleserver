// @vitest-environment node
import { EventEmitter } from 'node:events';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { describe, expect, it } from 'vitest';
import { FilesMock, filesMockPlugin, mockDiff, toUnified } from './files.ts';

const q = (s = '') => new URLSearchParams(s);
const none = Buffer.from('');

function r(m: FilesMock, method: string, path: string, query = '', body: Record<string, unknown> = {}, raw = none, h: Record<string, string> = {}) {
  return m.route(method, path, q(query), body, raw, h)!;
}

describe('files mock', () => {
  it('uses documentation-safe addresses only', () => {
    const m = new FilesMock();
    const json = JSON.stringify([...m.files.keys(), ...m.services.values(), r(m, 'GET', '/network/interfaces').body]);
    expect(json).not.toMatch(/\b(10|172|192\.168)\.\d+\.\d+/);
  });

  it('lists, uploads, edits with etag, moves, trashes and restores', () => {
    const m = new FilesMock();
    expect((r(m, 'GET', '/files/categories').body as { items: unknown[] }).items).toHaveLength(7);
    expect((r(m, 'GET', '/files/list', 'path=').body as { items: { name: string }[] }).items.map((e) => e.name)).toContain('firmware');
    expect(r(m, 'GET', '/files/list', 'path=../x').status).toBe(400);
    expect(r(m, 'GET', '/files/list', 'path=nope').status).toBe(404);
    expect(r(m, 'PUT', '/files/upload', 'path=x.bin', {}, Buffer.from('a')).status).toBe(400);
    const up = r(m, 'PUT', '/files/upload', 'path=misc/a.txt', {}, Buffer.from('hello'));
    expect(up.status).toBe(201);
    expect(r(m, 'PUT', '/files/upload', 'path=misc/a.txt', {}, Buffer.from('x')).status).toBe(409);
    expect(r(m, 'PUT', '/files/upload', 'path=misc/b.txt', {}, Buffer.from('x'), { 'x-expected-sha256': '0'.repeat(64) }).status).toBe(400);
    const t = r(m, 'GET', '/files/text', 'path=misc/a.txt').body as { etag: string };
    expect(r(m, 'PUT', '/files/text', 'path=misc/a.txt', { content: 'x', etag: '"bad"' }).status).toBe(409);
    expect(r(m, 'PUT', '/files/text', 'path=misc/a.txt', { content: 'x' }).status).toBe(409);
    expect(r(m, 'PUT', '/files/text', 'path=misc/a.txt', { content: 'v2', etag: t.etag }).status).toBe(200);
    expect(r(m, 'PUT', '/files/text', 'path=misc/gone.txt', { content: 'v2', etag: '"x"' }).status).toBe(404);
    expect(r(m, 'GET', '/files/text', 'path=firmware/FGT60F-v7.4.3-build2573.out').status).toBe(400);
    expect(r(m, 'GET', '/files/text', 'path=misc/none').status).toBe(404);
    expect(r(m, 'GET', '/files/stat', 'path=misc/a.txt').status).toBe(200);
    expect(r(m, 'GET', '/files/stat', 'path=misc/zz').status).toBe(404);
    expect(r(m, 'GET', '/files/download', 'path=misc/a.txt').text).toBe('v2');
    expect(r(m, 'GET', '/files/download', 'path=misc/zz').status).toBe(404);
    const sums = r(m, 'GET', '/files/checksum', 'path=misc/a.txt&algo=sha256,md5,sha1').body as Record<string, string>;
    expect(Object.keys(sums)).toEqual(['sha256', 'md5', 'sha1']);
    expect(r(m, 'GET', '/files/checksum', 'path=misc/zz').status).toBe(404);
    expect(r(m, 'POST', '/files/mkdir', '', { path: 'misc/d' }).status).toBe(201);
    expect(r(m, 'POST', '/files/mkdir', '', { path: 'misc/d' }).status).toBe(409);
    expect(r(m, 'POST', '/files/mkdir', '', { path: 'top' }).status).toBe(400);
    expect(r(m, 'POST', '/files/move', '', { from: 'misc/a.txt', to: 'misc/d/a.txt' }).status).toBe(200);
    expect(r(m, 'POST', '/files/move', '', { from: 'misc/zz', to: 'misc/y' }).status).toBe(404);
    expect(r(m, 'POST', '/files/move', '', { from: 'misc/d', to: 'bad' }).status).toBe(400);
    expect(r(m, 'POST', '/files/rename', '', { from: 'misc/d', to: 'misc/notes.yaml' }).status).toBe(409);
    expect(r(m, 'DELETE', '/files', 'path=misc/d').status).toBe(409);
    expect(r(m, 'DELETE', '/files', 'path=misc').status).toBe(400);
    expect(r(m, 'DELETE', '/files', 'path=misc/zz').status).toBe(404);
    expect(r(m, 'DELETE', '/files', 'path=misc/d&recursive=1').status).toBe(204);
    expect(m.exists('misc/d/a.txt')).toBe(false);
    const trash = (r(m, 'GET', '/files/trash').body as { items: { id: string }[] }).items;
    expect(trash).toHaveLength(1);
    expect(r(m, 'POST', `/files/trash/${trash[0]!.id}/restore`).status).toBe(200);
    expect(m.exists('misc/d/a.txt')).toBe(true);
    expect(r(m, 'POST', '/files/trash/nope/restore').status).toBe(404);
    r(m, 'DELETE', '/files', 'path=misc/notes.yaml');
    m.put('misc/notes.yaml', 'x');
    const t2 = (r(m, 'GET', '/files/trash').body as { items: { id: string }[] }).items;
    expect(r(m, 'POST', `/files/trash/${t2[0]!.id}/restore`).status).toBe(409);
    expect(r(m, 'DELETE', '/files/trash').body).toEqual({ removed: 1 });
    expect(r(m, 'DELETE', '/files', 'path=misc/notes.yaml&permanent=1').status).toBe(204);
    expect(r(m, 'GET', '/files/bogus').status).toBe(404);
  });

  it('diffs paths and text, unified and with ignored comments', () => {
    const m = new FilesMock();
    const d = r(m, 'POST', '/diff', '', { left: { text: '#a\nx 1\ny\n' }, right: { text: '#b\nx 2\ny\nz\n' }, ignore_comments: true }).body as { stats: Record<string, number>; rows: { op: string; ignored?: boolean }[] };
    expect(d.stats).toMatchObject({ modified: 1, added: 1, ignored: 1 });
    const u = r(m, 'POST', '/diff', '', { left: { path: 'scripts/backup.sh' }, right: { text: 'x\n' }, format: 'unified' }).body as { unified: string };
    expect(u.unified).toMatch(/^--- scripts\/backup.sh/);
    expect(r(m, 'POST', '/diff', '', { left: { path: 'nope' }, right: { text: '' } }).status).toBe(404);
    expect(r(m, 'POST', '/diff', '', { left: { text: '' }, right: { path: 'nope' } }).status).toBe(404);
    expect(r(m, 'POST', '/diff', '', { right: { text: '' } }).status).toBe(400);
    expect(mockDiff('a\n', 'a\n').identical).toBe(true);
    expect(toUnified(mockDiff('a', 'a'), 'l', 'r')).toBe('');
    expect((mockDiff('a  b', 'a b', true) as { identical: boolean }).identical).toBe(true);
    expect(mockDiff('a\nb\nc', 'a\nc').stats).toMatchObject({ removed: 1 });
  });

  it('runs transfer jobs and services', () => {
    const m = new FilesMock();
    expect(r(m, 'POST', '/transfers', '', {}).status).toBe(400);
    const j = r(m, 'POST', '/transfers', '', { protocol: 'tftp', direction: 'get', host: '192.0.2.10', remote_path: '/a', local_path: 'firmware/a.out' }).body as { id: string };
    const bad = r(m, 'POST', '/transfers', '', { protocol: 'tftp', direction: 'get', host: '192.0.2.99', remote_path: '/a', local_path: 'firmware/b.out' }).body as { id: string };
    for (let i = 0; i < 9; i++) r(m, 'GET', '/transfers');
    expect((r(m, 'GET', `/transfers/${j.id}`).body as { state: string }).state).toBe('succeeded');
    expect(m.files.has('firmware/a.out')).toBe(true);
    expect((r(m, 'GET', `/transfers/${bad.id}`).body as { state: string }).state).toBe('failed');
    const c = r(m, 'POST', '/transfers', '', { protocol: 'sftp', direction: 'put', host: '192.0.2.11', remote_path: '/a', local_path: 'firmware/a.out' }).body as { id: string };
    expect(r(m, 'DELETE', `/transfers/${c.id}`).status).toBe(204);
    expect((r(m, 'GET', `/transfers/${c.id}`).body as { state: string }).state).toBe('canceled');
    expect(r(m, 'GET', '/transfers/nope').status).toBe(404);
    expect(r(m, 'PUT', `/transfers/${c.id}`).status).toBe(404);

    expect(r(m, 'POST', '/transfer/services', '', {}).status).toBe(400);
    expect(r(m, 'POST', '/transfer/services', '', { name: 'fw-tftp' }).status).toBe(409);
    expect(r(m, 'POST', '/transfer/services', '', { name: 'w', protocol: 'http', bind: ['0.0.0.0:80'], root: 'firmware' }).status).toBe(400);
    const s = r(m, 'POST', '/transfer/services', '', { name: 'web', protocol: 'http', bind: ['192.0.2.1'], root: 'firmware', persistent: true }).body as { state: string; listening: string[] };
    expect(s).toMatchObject({ state: 'running', listening: ['192.0.2.1:80'] });
    const all = r(m, 'POST', '/transfer/services', 'start=0', { name: 'all', protocol: 'ftp', allow_all_interfaces: true, interfaces: ['eth0'], root: 'misc' }).body as { state: string };
    expect(all.state).toBe('stopped');
    expect((r(m, 'POST', '/transfer/services/all/start').body as { listening: string[] }).listening).toEqual(['0.0.0.0:21']);
    expect((r(m, 'POST', '/transfer/services/all/stop').body as { state: string }).state).toBe('stopped');
    expect(r(m, 'GET', '/transfer/services/all').status).toBe(200);
    expect(r(m, 'DELETE', '/transfer/services/all').status).toBe(204);
    expect(r(m, 'GET', '/transfer/services/all').status).toBe(404);
    expect(r(m, 'PUT', '/transfer/services/web').status).toBe(404);
    m.now = () => Date.now() + 7200e3;
    expect((r(m, 'GET', '/transfer/services/fw-tftp').body as { state: string }).state).toBe('stopped');
  });

  it('captures, previews and deploys through the change state machine', () => {
    const m = new FilesMock();
    const list = (r(m, 'GET', '/configs/captured', 'device_id=d-fgta').body as { items: { id: string }[] }).items;
    expect(list).toHaveLength(2);
    expect(r(m, 'GET', `/configs/captured/${list[0]!.id}`).status).toBe(200);
    expect(r(m, 'GET', `/configs/captured/${list[0]!.id}/content`).text).toContain('config system global');
    expect(r(m, 'GET', '/configs/captured/nope').status).toBe(404);
    const cj = r(m, 'POST', '/configs/capture', '', { device_id: 'd-fgta' }).body as { id: string };
    expect(r(m, 'POST', '/configs/capture', '', { device_id: 'd-fgta' }).status).toBe(409);
    r(m, 'GET', '/configs/jobs');
    expect((r(m, 'GET', `/configs/jobs/${cj.id}`).body as { state: string }).state).toBe('succeeded');
    expect(r(m, 'GET', '/configs/jobs/nope').status).toBe(404);
    expect(r(m, 'POST', '/configs/preview', '', { device_id: 'd-fgta', content: ' ' }).status).toBe(400);
    expect(r(m, 'POST', '/configs/preview', '', { device_id: 'd-fgta', config_id: 'nope' }).status).toBe(404);

    const blocked = r(m, 'POST', '/configs/preview', '', { device_id: 'd-fgta', content: 'execute factoryreset\n' }).body as { id: string };
    expect(r(m, 'POST', '/configs/deploy', '', { change_id: blocked.id }).status).toBe(403);
    const ap = r(m, 'POST', '/configs/preview', '', { device_id: 'd-fgta', content: 'config firewall policy\npurge\nend\n' }).body as { id: string };
    const res = r(m, 'POST', '/configs/deploy', '', { change_id: ap.id });
    expect(res.status).toBe(202);
    expect((res.body as { error: { code: string } }).error.code).toBe('approval_required');
    expect(r(m, 'POST', '/configs/deploy', '', { change_id: 'nope' }).status).toBe(404);

    const ok = r(m, 'POST', '/configs/preview', '', { device_id: 'd-fgta', config_id: list[1]!.id }).body as { id: string };
    expect(r(m, 'POST', '/configs/deploy', '', { change_id: ok.id, acknowledge_no_backup: true }).status).toBe(400);
    expect(r(m, 'POST', '/configs/deploy', '', { change_id: ok.id }).status).toBe(202);
    expect(r(m, 'POST', '/configs/deploy', '', { change_id: ok.id }).status).toBe(409);
    const states: string[] = [];
    for (let i = 0; i < 6; i++) states.push((r(m, 'GET', `/configs/changes/${ok.id}`).body as { state: string }).state);
    expect(states).toContain('succeeded');
    expect(r(m, 'POST', '/configs/deploy', '', { change_id: ok.id }).status).toBe(409);

    const bad = r(m, 'POST', '/configs/preview', '', { device_id: 'd-fgta', content: 'config system ntp\nset fail 1\nend\n' }).body as { id: string };
    r(m, 'POST', '/configs/deploy', '', { change_id: bad.id });
    const seen: string[] = [];
    for (let i = 0; i < 9; i++) seen.push((r(m, 'GET', `/configs/changes/${bad.id}`).body as { state: string }).state);
    expect(seen).toEqual(expect.arrayContaining(['failed', 'rolling_back', 'rolled_back']));
    expect((r(m, 'GET', '/configs/changes', 'device_id=d-fgta').body as { items: unknown[] }).items.length).toBe(4);
    expect(r(m, 'GET', '/configs/changes/nope').status).toBe(404);
    expect(r(m, 'GET', '/configs/bogus').status).toBe(404);
    expect(r(m, 'GET', '/secrets').status).toBe(200);
    expect(m.route('GET', '/elsewhere', q(), {}, none, {})).toBeNull();
  });

  it('serves over http and falls through for other paths', async () => {
    const m = new FilesMock();
    const call = async (method: string, url: string, body?: string, headers: Record<string, string> = {}) => {
      const req = Object.assign(new EventEmitter(), { method, url, headers }) as unknown as IncomingMessage;
      (req as unknown as { [Symbol.asyncIterator]: () => AsyncGenerator<Buffer> })[Symbol.asyncIterator] = async function* () {
        if (body) yield Buffer.from(body);
      };
      const out: { status?: number; body?: string; headers: Record<string, string> } = { headers: {} };
      const res = {
        set statusCode(v: number) {
          out.status = v;
        },
        setHeader: (k: string, v: string) => (out.headers[k] = v),
        end: (b?: string) => (out.body = b),
      } as unknown as ServerResponse;
      const handled = await m.handle(req, res);
      return { handled, ...out };
    };
    expect((await call('GET', '/other')).handled).toBe(false);
    expect((await call('GET', '/api/v1/devices')).handled).toBe(false);
    const cats = await call('GET', '/api/v1/files/categories');
    expect(cats.status).toBe(200);
    expect(JSON.parse(cats.body!).items).toHaveLength(7);
    const mk = await call('POST', '/api/v1/files/mkdir', JSON.stringify({ path: 'misc/new' }), { 'content-type': 'application/json' });
    expect(mk.status).toBe(201);
    const badJson = await call('POST', '/api/v1/files/mkdir', '{', { 'content-type': 'application/json' });
    expect(badJson.status).toBe(400);
    const up = await call('PUT', '/api/v1/files/upload?path=misc/up.bin', 'raw-bytes');
    expect(up.status).toBe(201);
    const del = await call('DELETE', '/api/v1/files?path=misc/up.bin');
    expect(del.status).toBe(204);
    const txt = await call('GET', '/api/v1/files/download?path=scripts/backup.sh');
    expect(txt.body).toContain('#!/bin/sh');
    expect((await call('GET', '/api/v1/files/nothing')).status).toBe(404);
    expect((await call('GET', '/api/v1/network/other')).handled).toBe(false);
    expect(filesMockPlugin().name).toBe('csd-files-mock');
  });
});
