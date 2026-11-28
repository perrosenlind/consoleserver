import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { adapters, sessions } from '../../state/data';
import { toasts } from '../../state/toasts';
import { adapter, session, tick } from '../../test/fakes';
import { DialogHost } from '../../ui/dialogs';
import { setOpsFetch, type ImportReport } from './api';
import { BackupTab } from './BackupTab';
import { BundleView, DiagnosticsTab, toLocalInput, toRequest, validateDiag, type DiagForm } from './DiagnosticsTab';
import { file, opsBackend, type OpsBackend } from './testkit';

let be: OpsBackend;
beforeEach(() => {
  be = opsBackend();
  Object.assign(URL, { createObjectURL: vi.fn(() => 'blob:x'), revokeObjectURL: vi.fn() });
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
});
afterEach(() => {
  cleanup();
  setOpsFetch(null);
  vi.restoreAllMocks();
});

const Host = ({ c }: { c: preact.ComponentChildren }) => (
  <>
    {c}
    <DialogHost />
  </>
);

const report = (dry: boolean, mode = 'merge', secrets = false): ImportReport => ({
  manifest: { format_version: 1, product_version: '1.4.1', created_at: '2026-11-20T08:00:00Z', sections: ['adapters', 'macros', 'x'], secrets_included: secrets, checksums: {} },
  mode: mode as 'merge',
  dry_run: dry,
  migrated_from: 0,
  sections: [
    { name: 'adapters', added: 2, changed: 1, removed: mode === 'replace' ? 3 : 0, unchanged: 4 },
    { name: 'macros', added: 0, changed: 0, removed: 0, unchanged: 9, note: 'same' },
    { name: 'x', added: 0, changed: 0, removed: 0, unchanged: 0, skipped: true },
  ],
});

describe('BackupTab', () => {
  it('explains the secrets policy and never offers including secrets', async () => {
    be.on('GET', '/backup/sections', () => ({ items: [{ name: 'adapters' }, { name: 'macros', description: 'Macros' }] }));
    render(<BackupTab />);
    await screen.findByText('macros');
    expect(screen.getByText(/Secrets are not included/)).toBeTruthy();
    expect(screen.getAllByText(/csdctl backup export --include-secrets/).length).toBeGreaterThan(0);
    expect(screen.queryByLabelText(/passphrase/i)).toBeNull();
    expect(screen.queryByText(/include secrets/i)).toBeNull();
    expect(document.querySelector('input[type=password]')).toBeNull();
  });

  it('exports all or selected sections', async () => {
    be.on('GET', '/backup/sections', () => ({ items: [{ name: 'adapters' }, { name: 'macros' }] }));
    be.on('POST', '/backup/export', () => new Response('Z', { status: 200, headers: { 'Content-Disposition': 'attachment; filename="b.zip"' } }));
    render(<BackupTab />);
    await screen.findByText('macros');
    fireEvent.click(screen.getByText('Export all sections'));
    await waitFor(() => expect(be.raw).toHaveLength(1));
    expect(be.raw[0]!.body).toEqual({ sections: [] });
    await waitFor(() => expect(toasts.value.some((t) => /b.zip/.test(t.text))).toBe(true));
    fireEvent.click(screen.getByText('none'));
    expect((screen.getByText(/Export 0 sections/).closest('button') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByLabelText(/macros/));
    fireEvent.click(screen.getByText('Export 1 section'));
    await waitFor(() => expect(be.raw).toHaveLength(2));
    expect(be.raw[1]!.body).toEqual({ sections: ['macros'] });
    fireEvent.click(screen.getByText('all'));
    fireEvent.click(screen.getByLabelText(/adapters/));
    fireEvent.click(screen.getByLabelText(/adapters/));
    expect(screen.getByText('Export all sections')).toBeTruthy();
  });

  it('export still works when the section list fails', async () => {
    be.on('GET', '/backup/sections', () => ({ status: 404, body: { error: { code: 'not_found', message: 'no' } } }));
    be.on('POST', '/backup/export', () => new Response('Z', { status: 200 }));
    render(<BackupTab />);
    await screen.findByText(/Could not load backup sections/);
    fireEvent.click(screen.getByText('Export all sections'));
    await waitFor(() => expect(be.raw).toHaveLength(1));
  });

  it('imports: dry-run diff, deselect, merge apply', async () => {
    be.on('GET', '/backup/sections', () => ({ items: [] }));
    be.on('POST', '/backup/import', (_b, u) => report(u.searchParams.get('dry_run') === '1', u.searchParams.get('mode') ?? 'merge', true));
    render(<Host c={<BackupTab />} />);
    const btn = screen.getByText(/Preview changes/).closest('button') as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText('Backup archive'), { target: { files: [file('b.zip')] } });
    fireEvent.click(btn);
    await screen.findByText('dry run — nothing changed');
    expect(screen.getByText('+2')).toBeTruthy();
    expect(screen.getByText('~1')).toBeTruthy();
    expect(screen.getByText(/skipped \(unknown section\)/)).toBeTruthy();
    expect(screen.getByText(/contains sealed secrets/)).toBeTruthy();
    expect((screen.getByLabelText('Restore x') as HTMLInputElement).disabled).toBe(true);
    fireEvent.click(screen.getByLabelText('Restore macros'));
    fireEvent.click(screen.getByLabelText('Restore macros'));
    fireEvent.click(screen.getByLabelText('Restore macros'));
    fireEvent.click(screen.getByText('Apply restore'));
    await screen.findByText('Restore 1 section (merge)?');
    expect(screen.getByText(/pre-restore backup/)).toBeTruthy();
    fireEvent.click(within(screen.getByRole('dialog')).getByText('Restore'));
    await screen.findByText('applied');
    const last = be.raw.at(-1)!;
    expect(last.query.get('dry_run')).toBe('0');
    expect(last.query.get('sections')).toBe('adapters');
    expect(screen.queryByText('Apply restore')).toBeNull();
  });

  it('replace requires typed confirmation and warns about removals', async () => {
    be.on('GET', '/backup/sections', () => ({ items: [] }));
    be.on('POST', '/backup/import', (_b, u) => report(u.searchParams.get('dry_run') === '1', u.searchParams.get('mode') ?? 'merge'));
    render(<Host c={<BackupTab />} />);
    fireEvent.change(screen.getByLabelText('Backup archive'), { target: { files: [file('b.zip')] } });
    fireEvent.click(screen.getByText(/Replace/));
    fireEvent.click(screen.getByText(/Preview changes/));
    await screen.findByText('−3');
    fireEvent.click(screen.getByText('Apply restore'));
    await screen.findByText(/3 existing items will be removed/);
    const ok = within(screen.getByRole('dialog')).getByText('Restore').closest('button') as HTMLButtonElement;
    expect(ok.disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('confirmation text'), { target: { value: 'replace' } });
    expect(ok.disabled).toBe(false);
    fireEvent.click(screen.getByText('Cancel'));
    await tick();
    expect(be.raw.filter((r) => r.query.get('dry_run') === '0')).toHaveLength(0);
    fireEvent.click(screen.getByText(/Merge/));
    expect(screen.queryByText('Apply restore')).toBeNull();
  });
});

describe('diagnostics helpers', () => {
  const base: DiagForm = { from: '2026-11-28T09:00', to: '2026-11-28T10:00', sessions: [], adapters: [], events: true, eventCategories: ' serial, ,storage ', bookmarks: false, pcaps: [], pcapAck: false, logs: [], maxMiB: 10 };
  it('validates', () => {
    expect(validateDiag(base)).toBeNull();
    expect(validateDiag({ ...base, from: 'x' })).toMatch(/valid time/);
    expect(validateDiag({ ...base, from: base.to })).toMatch(/before/);
    expect(validateDiag({ ...base, events: false })).toMatch(/at least one/);
    expect(validateDiag({ ...base, pcaps: ['p'] })).toMatch(/unredacted/);
    expect(validateDiag({ ...base, maxMiB: 0 })).toMatch(/Size limit/);
  });
  it('builds requests', () => {
    const r = toRequest({ ...base, sessions: ['s1'], adapters: ['a1'], pcaps: ['p1'], logs: ['csd-app'] });
    expect(r.console_logs).toEqual([{ session_id: 's1' }, { adapter_id: 'a1' }]);
    expect(r.event_categories).toEqual(['serial', 'storage']);
    expect(r.max_bytes).toBe(10 * 2 ** 20);
    expect(r.bookmarks).toBeUndefined();
    expect(r.from).toBe(new Date('2026-11-28T09:00').toISOString());
    expect(toRequest({ ...base, events: false, eventCategories: '' }).events).toBeUndefined();
    expect(toLocalInput(new Date(2026, 0, 2, 3, 4))).toBe('2026-01-02T03:04');
  });
});

describe('DiagnosticsTab', () => {
  it('builds a bundle and shows the manifest', async () => {
    sessions.value = [session({ id: 's1', title: 'FGT' })];
    adapters.value = [adapter({ id: 'a1', name: 'CONSOLE-07' }), adapter({ id: 'a2', name: 'NEW', configured: false })];
    be.on('GET', '/diagnostics/sources', () => ({ pcaps: [{ id: 'pc1', name: 'cap.pcap', size: 2048 }], logs: ['csd-app'], event_categories: ['serial'] }));
    be.on('POST', '/diagnostics/bundles', (b) => ({
      id: 'd1',
      size: 4096,
      filename: 'diag-d1.zip',
      manifest: {
        format_version: 1,
        product_version: '1.4.2',
        created_at: '2026-11-28T10:00:00Z',
        from: (b as { from: string }).from,
        to: (b as { to: string }).to,
        max_bytes: (b as { max_bytes: number }).max_bytes,
        truncated: true,
        total_redactions: 9,
        notes: ['note one'],
        entries: [
          { path: 'console/s1.txt', kind: 'console_log', source: 's1', bytes: 100, lines: 3, redactions: 9, redacted: true },
          { path: 'pcap/pc1.pcap', kind: 'pcap', bytes: 2048, redactions: 0, redacted: false },
          { path: 'logs/csd-app.log', kind: 'log', bytes: 0, redactions: 0, redacted: true, skipped: true },
          { path: 'events.jsonl', kind: 'events', bytes: 10, redactions: 0, redacted: true, truncated: true },
          { path: 'bookmarks.jsonl', kind: 'bookmarks', bytes: 10, redactions: 0, redacted: true, error: 'db locked' },
        ],
      },
    }));
    render(<DiagnosticsTab />);
    await screen.findByText('cap.pcap');
    expect(screen.queryByText(/Adapter NEW/)).toBeNull();
    fireEvent.click(screen.getByText(/Session FGT/));
    fireEvent.click(screen.getByText(/Adapter CONSOLE-07/));
    fireEvent.click(screen.getByText('csd-app'));
    fireEvent.input(screen.getByLabelText('Event categories'), { target: { value: 'serial' } });
    fireEvent.click(screen.getByText('cap.pcap'));
    expect(screen.getByText(/cannot be redacted/)).toBeTruthy();
    const build = screen.getByText('Build bundle').closest('button') as HTMLButtonElement;
    expect(build.disabled).toBe(true);
    fireEvent.click(screen.getByLabelText('Include PCAPs unredacted'));
    fireEvent.click(screen.getByText('1d'));
    fireEvent.input(screen.getByLabelText('Size limit MiB'), { target: { value: '64' } });
    fireEvent.click(build);
    await screen.findByText('Bundle diag-d1.zip');
    const req = be.calls.find((c) => c.method === 'POST')!.body as Record<string, unknown>;
    expect(req.console_logs).toEqual([{ session_id: 's1' }, { adapter_id: 'a1' }]);
    expect(req.pcaps).toEqual(['pc1']);
    expect(req.logs).toEqual(['csd-app']);
    expect(req.event_categories).toEqual(['serial']);
    expect(req.max_bytes).toBe(64 * 2 ** 20);
    expect(Date.parse(req.to as string) - Date.parse(req.from as string)).toBeGreaterThan(23 * 3600_000);
    expect(screen.getByText('not redacted (binary)')).toBeTruthy();
    expect(screen.getByText('truncated by size limit')).toBeTruthy();
    expect(screen.getByText('db locked')).toBeTruthy();
    expect(screen.getByText('note one')).toBeTruthy();
    expect((screen.getByText('Download').closest('a') as HTMLAnchorElement).getAttribute('href')).toBe('/api/v1/diagnostics/bundles/d1/download');
    // toggling off again
    fireEvent.click(screen.getByText(/Session FGT/));
    fireEvent.click(screen.getByText('Events'));
    fireEvent.click(screen.getByText('Bookmarks'));
  });

  it('falls back to default units and shows empty states', async () => {
    sessions.value = [];
    adapters.value = [];
    be.on('GET', '/diagnostics/sources', () => ({ status: 404, body: { error: { code: 'not_found', message: 'x' } } }));
    be.on('POST', '/diagnostics/bundles', () => ({ status: 429, body: { error: { code: 'resource_limit', message: 'over cap' } } }));
    render(<DiagnosticsTab />);
    await screen.findByText('PCAP list unavailable.');
    expect(screen.getByText('csd-agent')).toBeTruthy();
    expect(screen.getByText('No sessions or adapters.')).toBeTruthy();
    fireEvent.input(screen.getByLabelText('From'), { target: { value: '2026-11-28T09:00' } });
    fireEvent.input(screen.getByLabelText('To'), { target: { value: '2026-11-28T10:00' } });
    fireEvent.click(screen.getByText('Build bundle'));
    await waitFor(() => expect(toasts.value.some((t) => /over cap/.test(t.text))).toBe(true));
  });

  it('bundle view without filename', () => {
    render(<BundleView b={{ id: 'z', size: 1, manifest: { format_version: 1, product_version: '', created_at: '', from: '', to: '', max_bytes: 1, truncated: false, total_redactions: 0, entries: [], notes: null } }} />);
    expect(screen.getByText('Bundle z')).toBeTruthy();
  });
});
