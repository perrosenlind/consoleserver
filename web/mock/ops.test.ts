// @vitest-environment node
import { describe, expect, it } from 'vitest';
import { normalizeDashboard } from '../src/features/ops/healthWire';
import { OpsMock, opsMiddleware } from './ops.ts';

const q = (s = '') => new URLSearchParams(s);

describe('ops mock', () => {
  it('uses documentation-safe fixtures', () => {
    const st = new OpsMock();
    const json = JSON.stringify([st.dashboard(), st.targets, st.handle('GET', '/storage/health', q(), null)]);
    expect(json).not.toMatch(/\b(10|172|192\.168)\.\d+\.\d+/);
  });

  it('runs an update job to commit', () => {
    const st = new OpsMock();
    const { bundle_id } = st.handle('POST', '/system/updates/upload', q(), null)!.body as { bundle_id: string };
    const insp = st.handle('POST', `/system/updates/${bundle_id}/inspect`, q(), {})!.body as { signature: { status: string } };
    expect(insp.signature.status).toBe('trusted');
    const job = st.handle('POST', `/system/updates/${bundle_id}/apply`, q(), { confirm: true })!.body as { id: string };
    let state = 'running';
    for (let i = 0; i < 10 && state === 'running'; i++) state = (st.handle('GET', `/system/updates/jobs/${job.id}`, q(), null)!.body as { state: string }).state;
    expect(state).toBe('succeeded');
    expect(st.current).toBe('1.5.0');
    expect(st.previous).toBe('1.4.2');
  });

  it('plugins: approve pending update, enable gating', () => {
    const st = new OpsMock();
    const r = st.handle('POST', '/plugins/cfg-archiver/approve', q(), { version: '0.4.0' })!.body as { version: string };
    expect(r.version).toBe('0.4.0');
    st.handle('POST', '/plugins', q(), null);
    expect(st.handle('POST', '/plugins/syslog-tagger/enable', q(), {})!.status).toBe(409);
    expect(st.handle('GET', '/plugins/nope', q(), null)!.status).toBe(404);
  });

  it('retention dry run vs apply, protected forced', () => {
    const st = new OpsMock();
    expect((st.handle('POST', '/storage/retention/run', q('dry_run=1'), null)!.body as { dry_run: boolean }).dry_run).toBe(true);
    expect((st.handle('POST', '/storage/retention/run', q('dry_run=0'), null)!.body as { dry_run: boolean }).dry_run).toBe(false);
    st.handle('PUT', '/storage/retention', q(), { items: [{ category: 'firmware', protected: false }] });
    expect(st.policies.find((p) => p.category === 'firmware')!.protected).toBe(true);
  });

  it('middleware falls through for non-ops paths', async () => {
    const mw = opsMiddleware();
    let nexted = false;
    mw({ url: '/api/v1/adapters', method: 'GET', headers: {} } as never, {} as never, () => (nexted = true));
    expect(nexted).toBe(true);
    nexted = false;
    mw({ url: '/assets/x.js', method: 'GET', headers: {} } as never, {} as never, () => (nexted = true));
    expect(nexted).toBe(true);
  });

  it('serves the real internal/app/health Dashboard shape (normalises cleanly)', () => {
    const d = normalizeDashboard(new OpsMock().dashboard());
    expect(d.snapshot.storage[1]).toMatchObject({ name: '/var/lib/csd/mnt/ssd', used_bytes: 214 * 2 ** 30 });
    expect(d.series.cpu.length).toBeGreaterThan(100);
    expect(d.server_thresholds!.sustain).toBe(3);
    const st = new OpsMock();
    st.handle('PUT', '/health/thresholds', q(), { temp_warn_c: 60 });
    expect(st.thresholds).toMatchObject({ temp_warn_c: 60, temp_crit_c: 80 });
  });
});
