import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../api/client';
import { dispositionName, items, ops, saveBlob, setOpsFetch } from './api';
import { file, opsBackend, type OpsBackend } from './testkit';

let be: OpsBackend;
beforeEach(() => {
  be = opsBackend();
});
afterEach(() => setOpsFetch(null));

describe('ops api helpers', () => {
  it('normalizes lists', () => {
    expect(items(null)).toEqual([]);
    expect(items([1, 2])).toEqual([1, 2]);
    expect(items({ items: [3] })).toEqual([3]);
    expect(items({})).toEqual([]);
  });

  it('parses content-disposition', () => {
    expect(dispositionName(null, 'f')).toBe('f');
    expect(dispositionName('attachment; filename="a b.zip"', 'f')).toBe('a b.zip');
    expect(dispositionName("attachment; filename*=UTF-8''x%20y.zip", 'f')).toBe('x y.zip');
    expect(dispositionName("attachment; filename*=UTF-8''%E0%A4%A", 'f')).toBe('f');
    expect(dispositionName('attachment', 'f')).toBe('f');
  });

  it('uploads multipart with headers and query', async () => {
    let headers: Record<string, string> = {};
    setOpsFetch(async (_u, init) => {
      headers = init!.headers as Record<string, string>;
      return new Response(JSON.stringify({ bundle_id: 'b9' }), { status: 201 });
    });
    expect(await ops.uploadBundle(file('b.tar'))).toEqual({ bundle_id: 'b9' });
    expect(headers['Idempotency-Key']).toBeTruthy();
    expect(headers['X-CSD-Client']).toBe('web');
    expect(headers['Content-Type']).toBeUndefined();
  });

  it('sends import options as query and skips secrets', async () => {
    be.on('POST', '/backup/import', () => ({ sections: [] }));
    await ops.importBackup(file(), { mode: 'replace', dry_run: false, sections: ['a', 'b'] });
    const q = be.raw[0]!.query;
    expect(q.get('mode')).toBe('replace');
    expect(q.get('dry_run')).toBe('0');
    expect(q.get('sections')).toBe('a,b');
    expect(q.get('skip_secrets')).toBe('1');
    expect(be.raw[0]!.form!.get('file')).toBeTruthy();
  });

  it('maps error envelopes, plain errors and network failures', async () => {
    be.on('POST', '/plugins', () => ({ status: 413, body: { error: { code: 'resource_limit', message: 'too big' } } }));
    await expect(ops.installPlugin(file())).rejects.toMatchObject({ code: 'resource_limit', message: 'too big' });
    setOpsFetch(async () => new Response('nope', { status: 413 }));
    await expect(ops.installPlugin(file())).rejects.toMatchObject({ code: 'resource_limit', message: 'nope' });
    setOpsFetch(async () => new Response('', { status: 404 }));
    await expect(ops.installPlugin(file())).rejects.toMatchObject({ code: 'not_found' });
    setOpsFetch(async () => new Response('', { status: 502 }));
    await expect(ops.installPlugin(file())).rejects.toMatchObject({ code: 'internal' });
    setOpsFetch(async () => new Response('', { status: 400 }));
    await expect(ops.installPlugin(file())).rejects.toMatchObject({ code: 'invalid_argument' });
    setOpsFetch(async () => new Response(JSON.stringify({ error: { code: 'approval_required', message: 'q' } }), { status: 202 }));
    await expect(ops.installPlugin(file())).rejects.toBeInstanceOf(ApiError);
    setOpsFetch(async () => {
      throw new Error('down');
    });
    await expect(ops.installPlugin(file())).rejects.toMatchObject({ code: 'unavailable' });
    setOpsFetch(async () => new Response('', { status: 200 }));
    expect(await ops.installPlugin(file())).toBeUndefined();
  });

  it('downloads backups with json body and filename', async () => {
    let sent: unknown;
    setOpsFetch(async (_u, init) => {
      sent = JSON.parse(String(init!.body));
      return new Response('ZIP', { status: 200, headers: { 'Content-Disposition': 'attachment; filename="b.zip"' } });
    });
    const d = await ops.exportBackup(['adapters']);
    expect(sent).toEqual({ sections: ['adapters'] });
    expect(d.filename).toBe('b.zip');
    expect(await d.blob.text()).toBe('ZIP');
  });

  it('saveBlob clicks a temporary link', () => {
    vi.useFakeTimers();
    const create = vi.fn(() => 'blob:x');
    const revoke = vi.fn();
    Object.assign(URL, { createObjectURL: create, revokeObjectURL: revoke });
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    saveBlob({ blob: new Blob(['a']), filename: 'a.zip' });
    expect(click).toHaveBeenCalled();
    vi.runAllTimers();
    expect(revoke).toHaveBeenCalledWith('blob:x');
    click.mockRestore();
    vi.useRealTimers();
  });

  it('json endpoints hit documented paths', async () => {
    be.on('POST', '/storage/retention/run', (_b, u) => ({ dry_run: u.searchParams.get('dry_run') === '1' }));
    expect((await ops.runRetention(true)).dry_run).toBe(true);
    expect((await ops.runRetention(false)).dry_run).toBe(false);
    be.on('DELETE', '/storage/targets/usb', (_b, u) => ({ status: 200, body: { q: u.search } }));
    expect(await ops.deleteTarget('usb', { orphan: true })).toEqual({ q: '?orphan=1' });
    be.on('PUT', '/storage/routes', (b) => b);
    expect(await ops.putRoutes([{ category: 'logs', target_id: 'ssd' }])).toEqual([{ category: 'logs', target_id: 'ssd' }]);
    be.on('POST', '/plugins/install-from-git', (b) => ({ id: 'x', b }));
    expect(await ops.installFromGit('https://g', '')).toEqual({ id: 'x', b: { url: 'https://g' } });
    expect(await ops.installFromGit('https://g', 'v1')).toEqual({ id: 'x', b: { url: 'https://g', ref: 'v1' } });
    be.on('POST', '/plugins/p/update', (b) => b);
    expect(await ops.updatePluginGit('p', 'https://g', '')).toEqual({ url: 'https://g' });
    expect(await ops.updatePluginGit('p', 'https://g', 'r')).toEqual({ url: 'https://g', ref: 'r' });
    be.on('POST', '/plugins/p/approve', (b) => b);
    expect(await ops.approvePlugin('p')).toEqual({});
    be.on('POST', '/system/reboot', (b) => b);
    expect(await ops.power('reboot', 'why')).toEqual({ reason: 'why', confirm: true });
    be.on('GET', '/system/services', () => [{ name: 'a' }]);
    expect(await ops.services()).toEqual([{ name: 'a' }]);
    expect(ops.diagDownloadUrl('d 1')).toBe('/api/v1/diagnostics/bundles/d%201/download');
  });
});
