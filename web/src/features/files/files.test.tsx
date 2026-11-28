import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../api/client';
import { toasts } from '../../state/toasts';
import { answer, tick } from '../../test/fakes';
import { DialogHost, dialogs } from '../../ui/dialogs';
import { apiErrorFrom, fetchText, filesApi, joinPath, listInterfaces, listSecrets, normalizeInterface, uploadFile } from './api';
import { CodeEditor, loadEditor, setEditorLoader } from './CodeEditor';
import { buildDiffRequest, DiffPanel, unifiedLineClass, vendorPreset } from './DiffView';
import { DiffTab, initialSource, sideFrom } from './DiffTab';
import { EditorTab, resolveConflict } from './Editor';
import { crumbs, deleteEntry, FileBrowser, isEditable, mkdirIn, moveEntry, renameEntry, validateName, validatePath } from './FileBrowser';
import FilesPage from './index';
import { currentDir, diffPreset, editorBuffer, editorPath, filesTab, openDiff, openInEditor } from './store';
import { fakeEditorModule, setupKit, type Kit } from './testkit';
import type { Entry } from './types';

let kit: Kit;
let ed: ReturnType<typeof fakeEditorModule>;
beforeEach(async () => {
  kit = await setupKit();
  ed = fakeEditorModule();
  setEditorLoader(() => Promise.resolve(ed.module as never));
});
afterEach(cleanup);

const entry = (p: Partial<Entry> & { name: string }): Entry => ({ path: `misc/${p.name}`, dir: false, size: 1, mod_time: '2026-01-01T00:00:00Z', ...p });
const withDialogs = (n: preact.ComponentChildren) => (
  <>
    {n}
    <DialogHost />
  </>
);

describe('helpers', () => {
  it('validates names and paths', () => {
    expect(validateName('')).toMatch(/required/);
    expect(validateName('a/b')).toMatch(/path/);
    expect(validateName('..')).toMatch(/Invalid/);
    expect(validateName('.csd-trash')).toMatch(/Reserved/);
    expect(validateName('x'.repeat(300))).toMatch(/long/);
    expect(validateName('ok.cfg')).toBeNull();
    expect(validatePath('')).toMatch(/required/);
    expect(validatePath('/abs')).toMatch(/relative/);
    expect(validatePath('a/../b')).toMatch(/Invalid/);
    expect(validatePath('top')).toMatch(/category/);
    expect(validatePath('misc/a')).toBeNull();
  });

  it('detects editable files and builds crumbs', () => {
    expect(isEditable(entry({ name: 'a.cfg', language: 'config' }))).toBe(true);
    expect(isEditable(entry({ name: 'a.txt', language: 'plaintext' }))).toBe(true);
    expect(isEditable(entry({ name: 'a.bin', language: 'plaintext' }))).toBe(false);
    expect(isEditable(entry({ name: 'a.sh' }))).toBe(true);
    expect(isEditable(entry({ name: 'd', dir: true }))).toBe(false);
    expect(crumbs('configs/r1')).toEqual([
      { name: 'files', path: '' },
      { name: 'configs', path: 'configs' },
      { name: 'r1', path: 'configs/r1' },
    ]);
    expect(joinPath('', 'a')).toBe('a');
    expect(joinPath('misc/', 'a')).toBe('misc/a');
  });

  it('normalizes interfaces and errors', async () => {
    expect(normalizeInterface({})).toBeNull();
    expect(normalizeInterface({ id: 'eth1', observed: { addresses: ['192.0.2.5/24', { address: '198.51.100.9' }, 5] } })).toEqual({ name: 'eth1', addresses: ['192.0.2.5', '198.51.100.9'] });
    expect(apiErrorFrom(404, 'nope').code).toBe('not_found');
    expect(apiErrorFrom(409, '').code).toBe('conflict');
    expect(apiErrorFrom(429, '').code).toBe('resource_limit');
    expect(apiErrorFrom(500, '').code).toBe('internal');
    expect(apiErrorFrom(400, '').message).toBe('HTTP 400');
    expect(apiErrorFrom(400, JSON.stringify({ error: { code: 'forbidden', message: 'no' } })).code).toBe('forbidden');
    expect((await listSecrets()).map((s) => s.name)).toEqual(['fgt-admin', 'lab-sftp-key']);
    expect((await listInterfaces()).map((i) => i.addresses[0])).toEqual(['198.51.100.2', '192.0.2.1']);
    globalThis.fetch = (async () => new Response('{"error":{"code":"unavailable","message":"x"}}', { status: 503 })) as typeof fetch;
    await expect(fetchText('/x')).rejects.toBeInstanceOf(ApiError);
    kit = await setupKit();
    const failing = new (await import('../../api/client')).ApiClient({ clientId: 'x', fetch: async () => new Response('', { status: 503 }) });
    (await import('../../state/services')).setServices({ api: failing });
    expect(await listSecrets()).toEqual([]);
    expect(await listInterfaces()).toEqual([]);
  });

  it('uploads through XHR with progress, checksum and abort', async () => {
    const progress: number[] = [];
    const h = uploadFile({ dir: 'misc', file: new File(['hello'], 'h.txt'), expectedSha256: ' ' + 'A'.repeat(64), onProgress: (l) => progress.push(l) });
    expect(kit.xhrs[0]!.headers['x-expected-sha256']).toBe('a'.repeat(64));
    await kit.xhrs[0]!.flush();
    await expect(h.promise).rejects.toMatchObject({ code: 'invalid_argument' });
    const ok = uploadFile({ dir: 'misc', file: new File(['hello'], 'h.txt'), overwrite: true });
    await kit.xhrs[1]!.flush();
    expect((await ok.promise).sha256).toHaveLength(64);
    const ab = uploadFile({ dir: 'misc', file: new File(['x'], 'x.txt') });
    ab.abort();
    await expect(ab.promise).rejects.toMatchObject({ message: 'upload canceled' });
    const ne = uploadFile({ dir: 'misc', file: new File(['x'], 'x.txt') });
    kit.xhrs[3]!.fail();
    await expect(ne.promise).rejects.toMatchObject({ code: 'unavailable' });
    const bad = uploadFile({ dir: 'misc', file: new File(['x'], 'y.txt') });
    kit.xhrs[4]!.status = 201;
    kit.xhrs[4]!.responseText = 'not json';
    kit.xhrs[4]!.onload!();
    await expect(bad.promise).rejects.toMatchObject({ message: 'bad upload response' });
    expect(progress.length).toBe(1);
  });
});

describe('file browser', () => {
  it('shows categories with protected badges and navigates', async () => {
    render(withDialogs(<FileBrowser />));
    await screen.findByLabelText('Expand firmware');
    expect(screen.getAllByText('protected').length).toBeGreaterThanOrEqual(4);
    fireEvent.click(screen.getAllByText('configs')[0]!);
    await waitFor(() => expect(currentDir.value).toBe('configs'));
    await waitFor(() => expect(screen.getAllByText('fgt-lab-a').length).toBe(2));
    fireEvent.click(screen.getAllByText('fgt-lab-a').at(-1)!);
    await screen.findByText('running.conf');
    fireEvent.click(screen.getByText('..'));
    await waitFor(() => expect(currentDir.value).toBe('configs'));
    fireEvent.click(screen.getByLabelText('Collapse configs'));
    fireEvent.click(screen.getByLabelText('Expand configs'));
    fireEvent.click(screen.getAllByText('files')[0]!);
    await waitFor(() => expect(currentDir.value).toBe(''));
  });

  it('computes sha256 lazily, shows checksums and copies', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    currentDir.value = 'scripts';
    render(withDialogs(<FileBrowser />));
    fireEvent.click(await screen.findByLabelText('Compute SHA-256 of backup.sh'));
    await waitFor(() => expect(screen.getByTitle(/^[0-9a-f]{64}$/)).toBeTruthy());
    fireEvent.click(screen.getByLabelText('Checksums backup.sh'));
    await screen.findByText('MD5');
    await waitFor(() => expect((screen.getByLabelText('Copy MD5') as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByLabelText('Copy MD5'));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(expect.stringMatching(/^[0-9a-f]{32}$/)));
    fireEvent.click(screen.getByText('Close'));
    expect(screen.getByLabelText('Download backup.sh').getAttribute('href')).toBe('/api/v1/files/download?path=scripts%2Fbackup.sh');
    fireEvent.click(screen.getByLabelText('Edit backup.sh'));
    expect(editorPath.value).toBe('scripts/backup.sh');
    expect(filesTab.value).toBe('editor');
    fireEvent.click(screen.getByLabelText('Diff backup.sh'));
    expect(diffPreset.value?.left?.path).toBe('scripts/backup.sh');
  });

  it('checksum panel shows errors', async () => {
    currentDir.value = 'scripts';
    render(withDialogs(<FileBrowser />));
    await screen.findByText('backup.sh');
    kit.mock.files.delete('scripts/backup.sh');
    fireEvent.click(screen.getByLabelText('Checksums backup.sh'));
    await screen.findByText(/not_found/);
  });

  it('uploads by input and drag & drop with progress and errors', async () => {
    currentDir.value = 'misc';
    render(withDialogs(<FileBrowser />));
    await screen.findByText('notes.yaml');
    const input = screen.getByLabelText('Upload files') as HTMLInputElement;
    fireEvent.input(screen.getByLabelText('Expected SHA-256'), { target: { value: 'zz' } });
    expect(screen.getByText(/64 hex/)).toBeTruthy();
    Object.defineProperty(input, 'files', { value: [new File(['abc'], 'a.txt')], configurable: true });
    fireEvent.change(input);
    expect(toasts.value.at(-1)!.text).toMatch(/64 hex/);
    fireEvent.input(screen.getByLabelText('Expected SHA-256'), { target: { value: '' } });
    fireEvent.change(input);
    expect(screen.getByLabelText('Upload a.txt')).toBeTruthy();
    await kit.xhrs[0]!.flush();
    await screen.findByText(/^done/);
    await screen.findByText('a.txt');
    const drop = screen.getByTestId('drop-zone');
    fireEvent.dragOver(drop);
    expect(drop.className).toMatch(/fx-dragging/);
    fireEvent.dragLeave(drop);
    fireEvent.drop(drop, { dataTransfer: { files: [new File(['x'], 'a.txt'), new File(['y'], 'b.txt')] } });
    await kit.xhrs[1]!.flush();
    await screen.findByText(/file exists/);
    fireEvent.click(screen.getByText('Cancel'));
    await screen.findByText(/upload canceled/);
    fireEvent.click(screen.getByText('Clear finished'));
    expect(screen.queryByText(/file exists/)).toBeNull();
    // checksum mismatch message
    fireEvent.input(screen.getByLabelText('Expected SHA-256'), { target: { value: 'a'.repeat(64) } });
    fireEvent.click(screen.getByLabelText('Overwrite existing'));
    fireEvent.drop(drop, { dataTransfer: { files: [new File(['q'], 'q.txt'), new File(['r'], 'r.txt')] } });
    expect(toasts.value.at(-1)!.text).toMatch(/single-file/);
    fireEvent.drop(drop, { dataTransfer: { files: [new File(['q'], 'q.txt')] } });
    await kit.xhrs[5]!.flush();
    await screen.findByText(/checksum mismatch/);
  });

  it('refuses uploads at the root', async () => {
    render(withDialogs(<FileBrowser />));
    await screen.findByLabelText('Expand firmware');
    fireEvent.drop(screen.getByTestId('drop-zone'), { dataTransfer: { files: [new File(['x'], 'a')] } });
    expect(toasts.value.at(-1)!.text).toMatch(/Pick a category/);
  });

  it('mkdir, rename, move and delete via dialogs, then restore from trash', async () => {
    currentDir.value = 'misc';
    render(withDialogs(<FileBrowser />));
    await screen.findByText('notes.yaml');
    fireEvent.click(screen.getByText('Folder'));
    await answer('lab');
    await screen.findByText('lab');
    fireEvent.click(screen.getByLabelText('Rename notes.yaml'));
    await answer('n2.yaml');
    await screen.findByText('n2.yaml');
    fireEvent.click(screen.getByLabelText('Move n2.yaml'));
    await answer('misc/lab/n2.yaml');
    await waitFor(() => expect(screen.queryByText('n2.yaml')).toBeNull());
    fireEvent.click(screen.getByLabelText('Delete lab'));
    await answer(true);
    await waitFor(() => expect(screen.queryByText('lab')).toBeNull());
    fireEvent.click(screen.getAllByText('Trash')[0]!);
    await screen.findByText('misc/lab');
    fireEvent.click(screen.getByText('Restore'));
    await screen.findByText('Trash is empty.');
    expect(kit.mock.exists('misc/lab/n2.yaml')).toBe(true);
  });

  it('empties trash with confirmation', async () => {
    kit.mock.trash.push({ id: 't1', path: 'misc/x', deleted_at: '2026-01-01T00:00:00Z' });
    render(withDialogs(<FileBrowser />));
    fireEvent.click(screen.getByText('Trash'));
    await screen.findByText('misc/x');
    fireEvent.click(screen.getByText('Empty trash'));
    await answer(true);
    await screen.findByText('Trash is empty.');
    expect(toasts.value.at(-1)!.text).toMatch(/Removed 1/);
  });

  it('operation helpers handle cancel and errors', async () => {
    const e = entry({ name: 'notes.yaml', path: 'misc/notes.yaml' });
    let p: Promise<boolean> = mkdirIn('misc');
    await answer(null);
    expect(await p).toBe(false);
    p = renameEntry(e);
    await answer(null);
    expect(await p).toBe(false);
    p = moveEntry(e);
    await answer(null);
    expect(await p).toBe(false);
    p = deleteEntry(e);
    await answer(false);
    expect(await p).toBe(false);
    p = moveEntry(e);
    await answer('misc/scripts-not-there/x');
    expect(await p).toBe(true); // mock allows moves into new paths
    p = deleteEntry({ ...e, path: 'misc/gone' });
    await answer(true);
    expect(await p).toBe(false);
    expect(toasts.value.at(-1)!.kind).toBe('error');
  });

  it('shows list errors', async () => {
    currentDir.value = 'nope';
    render(<FileBrowser />);
    await screen.findByText(/not_found/);
  });
});

describe('diff', () => {
  it('builds requests and maps vendors', () => {
    expect(buildDiffRequest({ path: 'a' }, { text: 'b' }, { ignoreWhitespace: true, ignoreComments: true, vendor: 'cisco', unified: true })).toEqual({
      left: { path: 'a' },
      right: { text: 'b' },
      ignore_whitespace: true,
      ignore_comments: true,
      vendor: 'cisco',
      format: 'unified',
    });
    expect(buildDiffRequest({ text: '' }, { text: '' }, { ignoreWhitespace: false, ignoreComments: false, vendor: 'cisco', unified: false }).vendor).toBeUndefined();
    expect(['FortiGate', 'Cisco IOS', 'Arista EOS', 'Juniper', 'MikroTik', 'Debian Linux', 'Acme', undefined].map(vendorPreset)).toEqual(['fortinet', 'cisco', 'arista', 'juniper', 'mikrotik', 'linux', 'generic', 'generic']);
    expect(['+++ b', '--- a', '@@ x', '+x', '-y', ' z'].map(unifiedLineClass)).toEqual(['fx-u-head', 'fx-u-head', 'fx-u-hunk', 'fx-u-add', 'fx-u-remove', '']);
  });

  it('renders side by side with spans, toggles unified and options', async () => {
    const { container } = render(<DiffPanel left={{ text: '# c1\nset hostname "A"\nkeep\nold\n', label: 'L' }} right={{ text: '# c2\nset hostname "B"\nkeep\nnew\nextra\n', label: 'R' }} />);
    await waitFor(() => expect(container.querySelectorAll('tr[data-op="modify"]').length).toBe(3));
    expect(container.querySelectorAll('.fx-span-remove')[1]!.textContent).toBe('A');
    expect(container.querySelectorAll('.fx-span-add')[1]!.textContent).toBe('B');
    expect(container.querySelector('tr[data-op="add"] .fx-l.fx-empty')).toBeTruthy();
    expect(screen.getByText('+1')).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Ignore comments'));
    await waitFor(() => expect(container.querySelector('.fx-ignored')).toBeTruthy());
    expect(screen.getByText(/1 ignored/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Comment preset'), { target: { value: 'fortinet' } });
    await waitFor(() => expect(kit.calls.at(-1)!.body).toMatchObject({ vendor: 'fortinet', ignore_comments: true }));
    fireEvent.click(screen.getByLabelText('Ignore whitespace'));
    fireEvent.click(screen.getByText('Unified'));
    await waitFor(() => expect(container.querySelector('.fx-u-add')).toBeTruthy());
    fireEvent.click(screen.getByText('Side by side'));
    await waitFor(() => expect(container.querySelector('.fx-diff')).toBeTruthy());
  });

  it('shows identical and errors', async () => {
    const { container } = render(<DiffPanel left={{ text: 'a\n' }} right={{ text: 'a\n' }} />);
    await screen.findByText('identical');
    fireEvent.click(screen.getByText('Unified'));
    await screen.findByText('No differences.');
    cleanup();
    render(<DiffPanel left={{ path: 'nope' }} right={{ text: 'a' }} />);
    await screen.findByText(/not_found/);
    void container;
  });

  it('diff tab: files, buffer, paste, swap and presets', async () => {
    render(<DiffTab />);
    expect((screen.getAllByText('Editor buffer')[0] as HTMLButtonElement).disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('Left file'), { target: { value: 'scripts/' } });
    await waitFor(() => expect(document.querySelector('datalist option[value="scripts/backup.sh"]')).toBeTruthy());
    fireEvent.input(screen.getByLabelText('Left file'), { target: { value: 'scripts/backup.sh' } });
    fireEvent.click(screen.getAllByText('Paste')[1]!);
    fireEvent.input(screen.getByLabelText('Right text'), { target: { value: '#!/bin/sh\necho hi\n' } });
    fireEvent.click(screen.getByText('Compare'));
    await screen.findByText('pasted text');
    fireEvent.click(screen.getByText('Swap'));
    await waitFor(() => expect(kit.calls.filter((c) => c.path === '/diff').length).toBe(2));
    editorBuffer.value = { path: 'misc/notes.yaml', content: 'lab: 2\n', dirty: true };
    openDiff({ path: 'misc/notes.yaml' }, { text: 'lab: 2\n', label: 'editor buffer' });
    await screen.findByText('misc/notes.yaml (unsaved changes)');
    expect(sideFrom({ kind: 'buffer', path: '', text: '' })).toMatchObject({ label: 'misc/notes.yaml (editor, unsaved)' });
    editorBuffer.value = null;
    expect(sideFrom({ kind: 'buffer', path: '', text: '' })).toBeNull();
    expect(sideFrom({ kind: 'file', path: ' ', text: '' })).toBeNull();
    expect(initialSource({ text: 'x', label: 'mine' })).toEqual({ kind: 'text', path: '', text: 'x' });
    expect(initialSource()).toEqual({ kind: 'file', path: '', text: '' });
  });
});

describe('editor', () => {
  it('shows the empty state', () => {
    render(<EditorTab />);
    fireEvent.click(screen.getByText('Browse files'));
    expect(filesTab.value).toBe('browse');
  });

  it('loads, edits, searches, saves and diffs vs saved', async () => {
    openInEditor('misc/notes.yaml');
    render(withDialogs(<EditorTab />));
    await waitFor(() => expect(ed.created.length).toBe(1));
    expect(ed.created[0]!.lang).toBe('yaml');
    const ta = ed.created[0]!.el;
    expect(ta.value).toContain('rack: 1');
    expect((screen.getByText('Save') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.input(ta, { target: { value: 'lab:\n  rack: 2\n' } });
    expect(screen.getByText('modified')).toBeTruthy();
    expect(editorBuffer.value).toMatchObject({ dirty: true, path: 'misc/notes.yaml' });
    fireEvent.click(screen.getByText('Find / replace'));
    expect(ed.created[0]!.searches).toBe(1);
    fireEvent.change(screen.getByLabelText('Syntax'), { target: { value: 'json' } });
    await waitFor(() => expect(ed.created[0]!.lang).toBe('json'));
    fireEvent.click(screen.getByText('Save'));
    await waitFor(() => expect(screen.queryByText('modified')).toBeNull());
    expect(kit.mock.files.get('misc/notes.yaml')!.data.toString()).toBe('lab:\n  rack: 2\n');
    fireEvent.keyDown(ta, { key: 's', ctrlKey: true });
    fireEvent.click(screen.getByText('Diff vs saved'));
    expect(filesTab.value).toBe('diff');
    expect(diffPreset.value?.right?.label).toBe('editor buffer');
  });

  it('resolves ETag conflicts: reload, overwrite, keep editing', async () => {
    openInEditor('misc/notes.yaml');
    render(withDialogs(<EditorTab />));
    await waitFor(() => expect(ed.created.length).toBe(1));
    const ta = ed.created[0]!.el;
    kit.mock.put('misc/notes.yaml', 'server: 1\n');
    fireEvent.input(ta, { target: { value: 'mine: 1\n' } });
    fireEvent.click(screen.getByText('Save'));
    await screen.findByText(/changed on the server/);
    await screen.findByText('server');
    fireEvent.click(screen.getByText('Keep editing'));
    expect(screen.getByText('modified')).toBeTruthy();
    fireEvent.click(screen.getByText('Save'));
    await screen.findByText(/changed on the server/);
    fireEvent.click(screen.getByText('Discard mine, load server version'));
    await waitFor(() => expect(ta.value).toBe('server: 1\n'));
    fireEvent.input(ta, { target: { value: 'mine: 2\n' } });
    kit.mock.put('misc/notes.yaml', 'server: 2\n');
    fireEvent.click(screen.getByText('Save'));
    await screen.findByText(/changed on the server/);
    fireEvent.click(screen.getByText('Overwrite server with mine'));
    await waitFor(() => expect(kit.mock.files.get('misc/notes.yaml')!.data.toString()).toBe('mine: 2\n'));
  });

  it('re-creates a file deleted on the server', async () => {
    openInEditor('misc/notes.yaml');
    render(withDialogs(<EditorTab />));
    await waitFor(() => expect(ed.created.length).toBe(1));
    kit.mock.files.delete('misc/notes.yaml');
    fireEvent.input(ed.created[0]!.el, { target: { value: 'again\n' } });
    fireEvent.click(screen.getByText('Save'));
    await screen.findByText(/deleted or can no longer be read/);
    fireEvent.click(screen.getByText('Overwrite server with mine'));
    await waitFor(() => expect(kit.mock.files.get('misc/notes.yaml')?.data.toString()).toBe('again\n'));
  });

  it('shows the size cap message and generic errors', async () => {
    openInEditor('firmware/FGT60F-v7.4.3-build2573.out');
    render(<EditorTab />);
    await screen.findByText(/cannot be edited in the browser/);
    cleanup();
    openInEditor('misc/none.txt');
    render(<EditorTab />);
    await screen.findByText(/not_found/);
  });

  it('refuses to save over the cap and reports save errors', async () => {
    openInEditor('misc/notes.yaml');
    render(withDialogs(<EditorTab />));
    await waitFor(() => expect(ed.created.length).toBe(1));
    fireEvent.input(ed.created[0]!.el, { target: { value: 'x'.repeat(5 * 1024 * 1024 + 1) } });
    fireEvent.click(screen.getByText('Save'));
    expect(toasts.value.at(-1)!.text).toMatch(/5 MiB/);
    fireEvent.input(ed.created[0]!.el, { target: { value: 'ok' } });
    const spy = vi.spyOn(filesApi, 'saveText').mockRejectedValueOnce(new ApiError(503, { code: 'unavailable', message: 'down' }));
    fireEvent.click(screen.getByText('Save'));
    await waitFor(() => expect(toasts.value.at(-1)!.text).toMatch(/down/));
    spy.mockRestore();
  });

  it('conflict dialog defaults to cancel', async () => {
    const p = resolveConflict('a', 'x', 'y');
    await tick();
    dialogs.value.at(-1)!.resolve(dialogs.value.at(-1)!.dismissValue);
    expect(await p).toBe('cancel');
  });

  it('CodeEditor falls back to a textarea when the chunk fails', async () => {
    setEditorLoader(() => Promise.reject(new Error('chunk 404')));
    const changes: string[] = [];
    render(<CodeEditor value="abc" language="plaintext" onChange={(v) => changes.push(v)} />);
    await screen.findByText(/chunk 404/);
    fireEvent.input(screen.getByLabelText('Editor fallback'), { target: { value: 'abcd' } });
    expect(changes).toEqual(['abcd']);
    setEditorLoader(() => Promise.resolve(ed.module as never));
    await expect(loadEditor()).resolves.toBeTruthy();
  });

  it('CodeEditor syncs value on revision and destroys on unmount', async () => {
    const ready: unknown[] = [];
    const { rerender, unmount } = render(<CodeEditor value="a" language="config" revision={0} onReady={(h) => ready.push(h)} />);
    await waitFor(() => expect(ed.created.length).toBe(1));
    rerender(<CodeEditor value="b" language="shell" revision={1} onReady={(h) => ready.push(h)} />);
    await waitFor(() => expect(ed.created[0]!.el.value).toBe('b'));
    expect(ed.created[0]!.lang).toBe('shell');
    unmount();
    await waitFor(() => expect(ed.created[0]!.destroyed).toBe(true));
    expect(ready.at(-1)).toBeNull();
  });

  it('CodeEditor loads the real CodeMirror chunk by default', async () => {
    setEditorLoader(() => import('./cm'));
    const { container } = render(<CodeEditor value="set x 1" language="config" />);
    await waitFor(() => expect(container.querySelector('.cm-editor')).toBeTruthy());
  });
});

describe('page', () => {
  it('switches tabs and marks unsaved editor buffers', async () => {
    render(withDialogs(<FilesPage />));
    await screen.findByLabelText('Expand firmware');
    fireEvent.click(screen.getByRole('tab', { name: /Editor/ }));
    await screen.findByText('No file open');
    editorBuffer.value = { path: 'a', content: '', dirty: true };
    await screen.findByTitle('Unsaved changes');
    fireEvent.click(screen.getByRole('tab', { name: /Diff/ }));
    await screen.findByText('Compare');
    fireEvent.click(screen.getByRole('tab', { name: /Transfers/ }));
    await screen.findByText('Transfer services');
    fireEvent.click(screen.getByRole('tab', { name: /Browse/ }));
  });
});
