import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { sessions } from '../../state/data';
import { currentView } from '../../state/workspace';
import { session } from '../../test/fakes';
import { DialogHost } from '../../ui/dialogs';
import { setNetApi } from './api';
import { captureErrors, captureProgress, captureSpec, CapturesTab, Converter, ringErrors, ringQuota, ringSpec, type CaptureForm, type RingForm } from './CapturesTab';
import { harness, lastCall, type Harness } from './harness.test-util';
import type { Capture, PcapLimitsResponse, Ring } from './types';

let h: Harness;
beforeEach(() => {
  h = harness();
});
afterEach(() => {
  cleanup();
  setNetApi(null);
});

const LIMITS: PcapLimitsResponse = {
  limits: { max_concurrent: 2, max_capture_bytes: 100e6, ring_quota_bytes: 256e6, max_ring_file_mb: 64, max_ring_files: 32, max_duration: '24h0m0s', default_duration: '5m0s', max_window: '1h0m0s' },
  usage: { running: 1, ring_bytes: 200e6 },
};
const cap = (p: Partial<Capture> = {}): Capture => ({ spec: { id: 'c1', interface: 'eth1', filter: 'port 443', duration: '10m', max_bytes: 10e6 }, state: 'running', file: 'c1.pcap', bytes: 5e6, started_at: new Date(Date.now() - 60_000).toISOString(), ...p });
const ring = (p: Partial<Ring> = {}): Ring => ({ spec: { id: 'r1', interface: 'eth1', pre_window: '60s', post_window: '30s', file_mb: 8, file_count: 8, rearm: true, persistent: true }, state: 'armed', started_at: '2026-11-28T09:00:00Z', quota_bytes: 64e6, ...p });

const withHost = (c: preact.ComponentChildren) =>
  render(
    <>
      {c}
      <DialogHost />
    </>,
  );

describe('pure helpers', () => {
  const f: CaptureForm = { iface: 'eth1', filter: ' tcp ', duration: '5m', sizeMb: '10', count: '100', snaplen: '128', background: true, persistent: true };
  it('capture validation and spec', () => {
    expect(captureErrors(f, LIMITS)).toEqual([]);
    expect(captureErrors({ ...f, iface: '', duration: '48h', sizeMb: '500', count: '1.5', snaplen: '-1' }, LIMITS)).toEqual(
      expect.arrayContaining(['Interface is required']),
    );
    expect(captureErrors({ ...f, iface: '', duration: '48h', sizeMb: '500', count: '1.5', snaplen: '-1' }, LIMITS)).toHaveLength(5);
    expect(captureErrors({ ...f, sizeMb: '-3' })).toContain('Size limit must be a positive number of MB');
    expect(captureSpec(f)).toEqual({ interface: 'eth1', filter: 'tcp', duration: '5m', max_bytes: 10e6, count: 100, snaplen: 128, background: true, persistent: true });
    expect(captureSpec({ ...f, filter: '', duration: '', sizeMb: '', count: '', snaplen: '', background: false })).toEqual({ interface: 'eth1' });
  });
  it('progress', () => {
    const started_at = '2026-11-28T10:00:00Z';
    const now = Date.parse(started_at) + 300_000;
    expect(captureProgress(cap({ started_at }), LIMITS, now)).toEqual({ size: 50, time: 50 });
    expect(captureProgress(cap({ spec: { id: 'c', interface: 'e' } }), LIMITS, now).time).toBe(0);
    expect(captureProgress(cap({ spec: { id: 'c', interface: 'e' }, bytes: 50e6 }), LIMITS, now).size).toBe(50);
  });
  it('ring validation, quota and spec', () => {
    const r: RingForm = { id: 'r2', iface: 'eth1', filter: '', pre: '60s', post: '', fileMb: '8', fileCount: '8', rearm: false, persistent: false };
    expect(ringErrors(r, LIMITS, [])).toEqual([]);
    expect(ringQuota(r)).toBe(64e6);
    expect(ringQuota({ ...r, fileMb: '', fileCount: '' })).toBe(64e6);
    expect(ringErrors({ ...r, id: 'r1', iface: '', pre: '', fileMb: '100', fileCount: '1' }, LIMITS, [ring()])).toEqual(
      expect.arrayContaining(['A ring with ID r1 already exists', 'Interface is required', 'Pre-trigger window is required', 'File size must be 1–64 MB', 'File count must be 2–32']),
    );
    expect(ringErrors({ ...r, pre: '2h', post: 'x' }, LIMITS).length).toBe(2);
    expect(ringSpec({ ...r, filter: 'udp', post: '10s', rearm: true, persistent: true })).toEqual({ id: 'r2', interface: 'eth1', pre_window: '60s', filter: 'udp', post_window: '10s', file_mb: 8, file_count: 8, rearm: true, persistent: true });
  });
});

describe('captures', () => {
  it('shows quota meters, validates filters server-side and starts a capture', async () => {
    let list: Capture[] = [];
    h.be.on('GET', '/captures/limits', () => LIMITS);
    h.be.on('GET', '/captures/captures', () => ({ items: list }));
    h.be.on('GET', '/captures/rings', () => ({ items: [] }));
    h.be.on('POST', '/captures/validate-filter', (b) => ((b as { filter: string }).filter.includes('bogus') ? { status: 400, body: { error: { code: 'invalid_argument', message: 'syntax error in filter expression' } } } : { valid: true, program: '(000) ret #262144' }));
    h.be.on('POST', '/captures/captures', (b) => ((list = [cap({ spec: { ...(b as object), id: 'c9' } as Capture['spec'], bytes: 0 })]), { status: 201, body: list[0] }));
    withHost(<CapturesTab />);
    await screen.findByText('1 / 2');
    expect(screen.getByRole('meter', { name: 'Ring disk quota' })).toBeTruthy();
    const start = screen.getByText('Start capture').closest('button') as HTMLButtonElement;
    expect(start.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText('Interface'), { target: { value: 'eth0' } });
    expect(screen.getByText(/includes this UI's own traffic/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('BPF filter'), { target: { value: 'bogus and' } });
    await screen.findByText(/syntax error in filter expression/, {}, { timeout: 2000 });
    expect(start.disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('BPF filter'), { target: { value: 'not port 443' } });
    await screen.findByText(/✓ valid/, {}, { timeout: 2000 });
    expect(lastCall(h.be, 'POST', '/captures/validate-filter')!.body).toEqual({ interface: 'eth0', filter: 'not port 443' });
    fireEvent.input(screen.getByLabelText('Size limit MB'), { target: { value: '500' } });
    expect(screen.getByText(/exceeds the per-capture maximum/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Size limit MB'), { target: { value: '20' } });
    fireEvent.input(screen.getByLabelText('Packet count'), { target: { value: '1000' } });
    fireEvent.input(screen.getByLabelText('Snaplen'), { target: { value: '96' } });
    fireEvent.input(screen.getByLabelText('Time limit'), { target: { value: '2m' } });
    const persist = screen.getByLabelText('Persistent') as HTMLInputElement;
    expect(persist.disabled).toBe(true);
    fireEvent.click(screen.getByLabelText('Background capture'));
    fireEvent.click(persist);
    fireEvent.click(start);
    await waitFor(() => expect(lastCall(h.be, 'POST', '/captures/captures')).toBeTruthy());
    expect(lastCall(h.be, 'POST', '/captures/captures')!.body).toEqual({ interface: 'eth0', filter: 'not port 443', duration: '2m', max_bytes: 20e6, count: 1000, snaplen: 96, background: true, persistent: true });
    await screen.findByText('c9');
  });

  it('explains resource_limit refusals', async () => {
    h.be.on('GET', '/captures/limits', () => ({ ...LIMITS, usage: { running: 2, ring_bytes: 0 } }));
    h.be.on('GET', '/captures/captures', () => ({ items: [] }));
    h.be.on('POST', '/captures/captures', () => ({ status: 429, body: { error: { code: 'resource_limit', message: 'concurrent tcpdump limit reached: 2/2 running' } } }));
    withHost(<CapturesTab />);
    await screen.findByText('2 / 2');
    fireEvent.change(screen.getByLabelText('Interface'), { target: { value: 'eth1' } });
    fireEvent.click(screen.getByText('Start capture'));
    await screen.findByText('Resource limit reached');
    expect(screen.getByText('concurrent tcpdump limit reached: 2/2 running')).toBeTruthy();
    expect(screen.getByText(/Stop or delete another capture\/ring/)).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Dismiss error'));
    expect(screen.queryByText('Resource limit reached')).toBeNull();
  });

  it('lists captures with progress, stop, download and remove', async () => {
    let list = [cap(), cap({ spec: { id: 'c2', interface: 'eth0', background: true, persistent: true, count: 50 }, state: 'completed', stop_reason: 'count', bytes: 1234, ended_at: new Date().toISOString(), file: 'c2.pcap' }), cap({ spec: { id: 'c3', interface: 'eth1' }, state: 'failed', bytes: 0, error: 'tcpdump: eth1: No such device' })];
    h.be.on('GET', '/captures/limits', () => LIMITS);
    h.be.on('GET', '/captures/captures', () => ({ items: list }));
    h.be.on('POST', '/captures/captures/c1/stop', () => ((list = list.map((c) => (c.spec.id === 'c1' ? { ...c, state: 'stopped', stop_reason: 'stopped' } : c))), list[0]));
    h.be.on('DELETE', '/captures/captures/c2', () => ((list = list.filter((c) => c.spec.id !== 'c2')), { status: 204 }));
    withHost(<CapturesTab />);
    const t = await screen.findByRole('table', { name: 'Captures' });
    await within(t).findByText('c2');
    expect(within(t).getByRole('progressbar', { name: 'c1 size' }).getAttribute('aria-valuenow')).toBe('50');
    expect(within(t).getByText('tcpdump: eth1: No such device')).toBeTruthy();
    expect(within(t).getByText(/≤50 pkts/)).toBeTruthy();
    const dl = within(t).getByLabelText('Download c1.pcap') as HTMLAnchorElement;
    expect(dl.getAttribute('href')).toBe('/api/v1/captures/captures/c1/file');
    expect(within(t).queryByLabelText('Download c3.pcap')).toBeNull();
    fireEvent.click(within(t).getByLabelText('Stop capture c1'));
    await within(t).findByText(/· stopped/);
    fireEvent.click(within(t).getByLabelText('Remove capture c2'));
    await screen.findByText('Remove capture c2?');
    fireEvent.click(screen.getByText('Remove'));
    await waitFor(() => expect(within(t).queryByText('c2')).toBeNull());
    expect(h.be.calls.some((c) => c.method === 'DELETE' && c.path === '/captures/captures/c2')).toBe(true);
  });
});

describe('rings', () => {
  it('arms a ring with a quota preview, triggers and stops it', async () => {
    let rings: Ring[] = [ring({ outputs: [{ file: 'r1-20261128T100000Z.pcap', triggered_at: '2026-11-28T10:00:00Z', stats: { files: 3, packets: 1834, dropped: 211, truncated: 2 }, error: 'merge partial' }] })];
    h.be.on('GET', '/captures/limits', () => LIMITS);
    h.be.on('GET', '/captures/captures', () => ({ items: [] }));
    h.be.on('GET', '/captures/rings', () => ({ items: rings }));
    h.be.on('POST', '/captures/rings', (b) => {
      const spec = b as Ring['spec'];
      if ((spec.file_mb ?? 8) * (spec.file_count ?? 8) * 1e6 > 56e6) return { status: 429, body: { error: { code: 'resource_limit', message: 'ring quota exceeded: requested 128 MB, 56 MB of 256 MB free' } } };
      rings = [...rings, ring({ spec, quota_bytes: 48e6 })];
      return { status: 201, body: rings.at(-1) };
    });
    h.be.on('POST', '/captures/rings/r1/trigger', () => ((rings = rings.map((r) => (r.spec.id === 'r1' ? { ...r, state: 'triggered', triggered_at: new Date().toISOString() } : r))), rings[0]));
    h.be.on('POST', '/captures/rings/r1/stop', () => ((rings = rings.map((r) => (r.spec.id === 'r1' ? { ...r, state: 'stopped' } : r))), rings[0]));
    h.be.on('DELETE', '/captures/rings/r1', () => ((rings = rings.filter((r) => r.spec.id !== 'r1')), { status: 204 }));
    withHost(<CapturesTab initial="rings" />);
    await screen.findByText('r1-20261128T100000Z.pcap');
    expect(screen.getByText(/1834 pkts · 211 outside window · 2 truncated/)).toBeTruthy();
    expect(screen.getByText('merge partial')).toBeTruthy();
    expect(screen.getByText('re-arms')).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Ring ID'), { target: { value: 'r2' } });
    fireEvent.change(screen.getByLabelText('Interface'), { target: { value: 'eth1' } });
    fireEvent.input(screen.getByLabelText('Ring file MB'), { target: { value: '16' } });
    await waitFor(() => expect(screen.getByText(/exceeds the remaining quota/)).toBeTruthy());
    fireEvent.click(screen.getByText('Arm ring'));
    await screen.findByText(/ring quota exceeded: requested 128 MB/);
    expect(screen.getByText('Resource limit reached')).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Ring file MB'), { target: { value: '6' } });
    fireEvent.input(screen.getByLabelText('Pre-trigger window'), { target: { value: '2m' } });
    fireEvent.input(screen.getByLabelText('Post-trigger window'), { target: { value: '1m' } });
    fireEvent.click(screen.getByLabelText('Re-arm after trigger'));
    fireEvent.click(screen.getByLabelText('Persistent'));
    fireEvent.click(screen.getByText('Arm ring'));
    await screen.findByText('r2');
    expect(lastCall(h.be, 'POST', '/captures/rings')!.body).toEqual({ id: 'r2', interface: 'eth1', pre_window: '2m', post_window: '1m', file_mb: 6, file_count: 8, rearm: true, persistent: true });
    fireEvent.click(screen.getByLabelText('Trigger r1 now'));
    await waitFor(() => expect((screen.getByLabelText('Trigger r1 now') as HTMLButtonElement).disabled).toBe(true));
    fireEvent.click(screen.getByLabelText('Stop ring r1'));
    await screen.findByText('Stop ring r1?');
    fireEvent.click(screen.getByText('Stop', { selector: '.dlg button' }));
    fireEvent.click(await screen.findByLabelText('Delete ring r1'));
    await waitFor(() => expect(screen.queryByLabelText('Trigger r1 now')).toBeNull());
  });
});

describe('files', () => {
  it('lists, downloads and deletes capture files', async () => {
    let files = [{ name: 'boot.pcap', size: 2048, mod_time: '2026-11-28T08:00:00Z' }];
    h.be.on('GET', '/captures/limits', () => LIMITS);
    h.be.on('GET', '/captures/files', () => ({ items: files }));
    h.be.on('DELETE', '/captures/files/boot.pcap', () => ((files = []), { status: 204 }));
    withHost(<CapturesTab initial="files" />);
    await screen.findByText('boot.pcap');
    expect((screen.getByLabelText('Download boot.pcap') as HTMLAnchorElement).getAttribute('href')).toBe('/api/v1/captures/files/boot.pcap');
    fireEvent.click(screen.getByLabelText('Delete boot.pcap'));
    await screen.findByText('Delete boot.pcap?');
    fireEvent.click(screen.getByText('Delete'));
    await screen.findByText('No files.');
    fireEvent.click(screen.getByText('Refresh'));
  });
});

describe('console → PCAP', () => {
  it('converts pasted text and explains skipped packets', async () => {
    h.raw.set('POST /captures/convert', () => new Response(JSON.stringify({ file: { path: 'pcap/fgt.pcapng', name: 'fgt.pcapng', size: 4096 }, parser: 'fortigate.sniffer', format: 'pcapng', stats: { lines: 40, long_lines: 1, packets: 7, bytes: 900, truncated: 1, synthesized: 2, skipped: 3, skip_reasons: { no_data: 2, weird: 1 }, interfaces: ['port1', 'port2'] } })));
    withHost(<Converter />);
    const btn = screen.getByText('Convert') as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('Console output'), { target: { value: '0x0000\t 4500 ...' } });
    fireEvent.change(screen.getByLabelText('Format'), { target: { value: 'pcap' } });
    fireEvent.input(screen.getByLabelText('Output file name'), { target: { value: 'bad name' } });
    expect(screen.getByText(/File name:/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Output file name'), { target: { value: 'fgt.pcap' } });
    fireEvent.click(btn);
    await screen.findByText('fgt.pcapng');
    const form = h.rawCalls[0]!.init!.body as FormData;
    expect(form.get('format')).toBe('pcap');
    expect(form.get('name')).toBe('fgt.pcap');
    expect(screen.getByText('fortigate.sniffer')).toBeTruthy();
    expect(screen.getByText('3 packets skipped:')).toBeTruthy();
    expect(screen.getByText(/use verbosity 3\/6/)).toBeTruthy();
    expect(screen.getByText(/unknown reason/)).toBeTruthy();
    expect(screen.getByText(/long lines dropped 1/)).toBeTruthy();
    expect(screen.getByText(/port1, port2/)).toBeTruthy();
    expect((screen.getByText('Download').closest('a') as HTMLAnchorElement).getAttribute('href')).toBe('/api/v1/files/content?path=pcap%2Ffgt.pcapng');
    fireEvent.click(screen.getByText('Open in Files'));
    expect(currentView.value).toBe('files');
  });

  it('converts a session time range and reports empty results and errors', async () => {
    h.be.on('GET', '/sessions', () => ({ items: [session({ id: 's1', title: 'FGT-LAB-A' }), session({ id: 's2', title: 'old', state: 'closed' })] }));
    h.be.on('POST', '/captures/convert', () => ({ file: { path: 'pcap/s.pcapng', name: 's.pcapng' }, stats: { packets: 0 } }));
    withHost(<Converter />);
    fireEvent.click(screen.getByRole('tab', { name: 'From session log' }));
    await waitFor(() => expect(sessions.value).toHaveLength(2));
    const btn = screen.getByText('Convert') as HTMLButtonElement;
    expect(screen.getByText('Pick a session')).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Session'), { target: { value: 's1' } });
    fireEvent.input(screen.getByLabelText('From'), { target: { value: '2026-11-28T10:05:00' } });
    fireEvent.input(screen.getByLabelText('To'), { target: { value: '2026-11-28T10:00:00' } });
    expect(screen.getByText('“From” must be before “to”')).toBeTruthy();
    fireEvent.input(screen.getByLabelText('To'), { target: { value: '2026-11-28T10:10:00' } });
    fireEvent.click(btn);
    await screen.findByText(/No packets found/);
    const b = lastCall(h.be, 'POST', '/captures/convert')!.body as Record<string, string>;
    expect(b.session_id).toBe('s1');
    expect(b.format).toBe('pcapng');
    expect(b.from).toBe(new Date('2026-11-28T10:05:00').toISOString());
    expect(b.to).toBe(new Date('2026-11-28T10:10:00').toISOString());
    h.be.on('POST', '/captures/convert', () => ({ status: 400, body: { error: { code: 'invalid_argument', message: 'no parser recognizes the input' } } }));
    fireEvent.click(screen.getByText('Convert'));
    await screen.findByText('no parser recognizes the input');
  });
});
