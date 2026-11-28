import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { setNetApi } from './api';
import { harness, ndjson, type Harness } from './harness.test-util';
import { DnsTool, hostError, NeighborsTool, PingTool, TcpTool, ToolsTab, TracerouteTool } from './ToolsTab';

let h: Harness;
beforeEach(() => {
  h = harness();
});
afterEach(() => {
  cleanup();
  setNetApi(null);
});

const body = (i = -1) => JSON.parse(String(h.rawCalls.at(i)!.init!.body)) as Record<string, unknown>;

describe('tools', () => {
  it('validates host names', () => {
    expect(hostError('')).toMatch(/required/);
    expect(hostError('192.0.2.1')).toBeNull();
    expect(hostError('2001:db8::1')).toBeNull();
    expect(hostError('fortimanager.lab')).toBeNull();
    expect(hostError('bad host')).toMatch(/Not a valid/);
  });

  it('ping streams replies and the summary, with interface selection', async () => {
    h.raw.set('POST /network/tools/ping', () =>
      ndjson([
        { type: 'reply', seq: 1, from: '192.0.2.1', bytes: 64, rtt_ms: 0.52 },
        { type: 'timeout', seq: 2 },
        { type: 'summary', host: '192.0.2.1', addr: '192.0.2.1', sent: 2, received: 1, loss_pct: 50, min_ms: 0.52, avg_ms: 0.52, max_ms: 0.52 },
      ]),
    );
    render(<PingTool />);
    const run = screen.getByText('Ping').closest('button') as HTMLButtonElement;
    expect(run.disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('Host'), { target: { value: 'bad host' } });
    expect(screen.getByText('Not a valid host name or IP address')).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Host'), { target: { value: '192.0.2.1' } });
    fireEvent.input(screen.getByLabelText('Count'), { target: { value: '500' } });
    expect(screen.getByText('Count must be 1–100')).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Count'), { target: { value: '2' } });
    fireEvent.input(screen.getByLabelText('Size'), { target: { value: '2' } });
    expect(screen.getByText(/Size must be/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Size'), { target: { value: '100' } });
    fireEvent.input(screen.getByLabelText('Interval'), { target: { value: '50ms' } });
    expect(screen.getByText(/Interval: must be between/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Interval'), { target: { value: '500ms' } });
    const sel = screen.getByLabelText('Interface') as HTMLSelectElement;
    expect([...sel.options].map((o) => o.value)).not.toContain('lo');
    expect([...sel.options].find((o) => o.value === 'eth0')!.textContent).toMatch(/management/);
    fireEvent.change(sel, { target: { value: 'eth1' } });
    fireEvent.click(screen.getByLabelText('IPv6'));
    fireEvent.click(run);
    await screen.findByText(/50% loss/);
    expect(body()).toEqual({ host: '192.0.2.1', iface: 'eth1', count: 2, interval: '500ms', size: 100, ipv6: true });
    const t = screen.getByRole('table', { name: 'Ping replies' });
    expect(within(t).getByText('64 bytes from 192.0.2.1')).toBeTruthy();
    expect(within(t).getByText('timeout')).toBeTruthy();
    expect(within(t).getByText('0.52 ms')).toBeTruthy();
  });

  it.each([
    ['ping', 'Ping', <PingTool />, 'Host', '192.0.2.1'],
    ['traceroute', 'Trace', <TracerouteTool />, 'Host', '192.0.2.1'],
    ['dns', 'Lookup', <DnsTool />, 'Name', 'host.example'],
    ['tcp-test', 'Test', <TcpTool />, 'Host', '192.0.2.1'],
  ] as const)('%s sends iface "auto" for the default interface', async (tool, label, el, field, val) => {
    h.raw.set(`POST /network/tools/${tool}`, () => ndjson([]));
    render(el);
    const sel = screen.getByLabelText('Interface') as HTMLSelectElement;
    expect(sel.value).toBe('auto');
    expect([...sel.options].map((o) => o.value)).not.toContain('');
    fireEvent.input(screen.getByLabelText(field), { target: { value: val } });
    fireEvent.click(screen.getByText(label).closest('button') as HTMLButtonElement);
    await waitFor(() => expect(h.rawCalls.length).toBeGreaterThan(0));
    expect(body().iface).toBe('auto');
  });

  it('stop aborts a running stream', async () => {
    h.raw.set('POST /network/tools/ping', (init) => ndjson([{ type: 'reply', seq: 1, from: '192.0.2.1', bytes: 64, rtt_ms: 1 }], { hang: true, signal: init?.signal }));
    render(<PingTool />);
    fireEvent.input(screen.getByLabelText('Host'), { target: { value: '192.0.2.1' } });
    fireEvent.click(screen.getByText('Ping'));
    await screen.findByText('64 bytes from 192.0.2.1');
    expect(screen.getByText(/running/)).toBeTruthy();
    fireEvent.click(screen.getByText('Stop'));
    await screen.findByText('Stopped.');
    expect((h.rawCalls[0]!.init!.signal as AbortSignal).aborted).toBe(true);
    expect(screen.getByText('Ping')).toBeTruthy();
  });

  it('shows server errors from the stream', async () => {
    h.raw.set('POST /network/tools/traceroute', () => ndjson([{ type: 'hop', ttl: 1, addr: '192.0.2.1', rtt_ms: 1.1 }, { error: { code: 'unavailable', message: 'traceroute not installed' } }]));
    render(<TracerouteTool />);
    fireEvent.input(screen.getByLabelText('Host'), { target: { value: '198.51.100.20' } });
    fireEvent.input(screen.getByLabelText('Max hops'), { target: { value: '99' } });
    expect(screen.getByText('Max hops must be 1–64')).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Max hops'), { target: { value: '10' } });
    fireEvent.click(screen.getByLabelText('IPv6'));
    fireEvent.change(screen.getByLabelText('Interface'), { target: { value: 'eth1' } });
    fireEvent.click(screen.getByText('Trace'));
    await screen.findByText('traceroute not installed');
    expect(screen.getByText('Agent unavailable')).toBeTruthy();
    expect(body()).toEqual({ host: '198.51.100.20', iface: 'eth1', max_hops: 10, wait: '2s', ipv6: true });
  });

  it('traceroute renders hops, timeouts and summary', async () => {
    h.raw.set('POST /network/tools/traceroute', () =>
      ndjson([{ type: 'hop', ttl: 1, addr: '192.0.2.1', rtt_ms: 1.1 }, { type: 'hop', ttl: 2, timeout: true }, { type: 'hop', ttl: 3, addr: '198.51.100.20', rtt_ms: 4, note: '!H' }, { type: 'summary', host: 'x', hops: 3, reached: false, header: 'traceroute to x' }]),
    );
    render(<TracerouteTool />);
    fireEvent.input(screen.getByLabelText('Host'), { target: { value: 'x.example' } });
    fireEvent.click(screen.getByText('Trace'));
    await screen.findByText(/destination not reached/);
    expect(screen.getByText('traceroute to x')).toBeTruthy();
    expect(screen.getByText('*')).toBeTruthy();
    expect(screen.getByText('!H')).toBeTruthy();
  });

  it('DNS lookup renders records and rcode', async () => {
    h.raw.set('POST /network/tools/dns', () =>
      ndjson([{ type: 'record', section: 'answer', name: 'fortimanager.lab.', rr_type: 'A', ttl: 300, data: '198.51.100.10' }, { type: 'summary', name: 'fortimanager.lab', qtype: 'A', server: '192.0.2.53:53', rcode: 'NOERROR', rtt_ms: 3.1, truncated: true }]),
    );
    render(<DnsTool />);
    fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'fortimanager.lab' } });
    fireEvent.change(screen.getByLabelText('Record type'), { target: { value: 'AAAA' } });
    fireEvent.input(screen.getByLabelText('Server (default: system resolver)'), { target: { value: '192.0.2.53' } });
    fireEvent.change(screen.getByLabelText('Transport'), { target: { value: 'tcp' } });
    fireEvent.change(screen.getByLabelText('Interface'), { target: { value: 'eth0' } });
    fireEvent.click(screen.getByText('Lookup'));
    await screen.findByText('198.51.100.10');
    expect(screen.getByText('NOERROR')).toBeTruthy();
    expect(screen.getByText(/truncated/)).toBeTruthy();
    expect(body()).toEqual({ name: 'fortimanager.lab', type: 'AAAA', server: '192.0.2.53', transport: 'tcp', iface: 'eth0' });
    h.raw.set('POST /network/tools/dns', () => ndjson([{ type: 'summary', name: 'nx.lab', qtype: 'A', server: 's', rcode: 'NXDOMAIN', rtt_ms: 1 }]));
    fireEvent.click(await screen.findByText('Lookup'));
    await screen.findByText('No records.');
  });

  it('TCP port test shows open / refused', async () => {
    h.raw.set('POST /network/tools/tcp-test', () => ndjson([{ type: 'summary', host: 'h.example', addr: '192.0.2.10', port: 443, open: true, rtt_ms: 1.5, local: '192.0.2.5:40000', result: 'open' }]));
    render(<TcpTool />);
    fireEvent.input(screen.getByLabelText('Host'), { target: { value: 'h.example' } });
    fireEvent.input(screen.getByLabelText('Port'), { target: { value: '70000' } });
    expect(screen.getByText('Port must be 1–65535')).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Port'), { target: { value: '443' } });
    fireEvent.input(screen.getByLabelText('Timeout'), { target: { value: '40s' } });
    expect(screen.getByText(/Timeout: must be/)).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Timeout'), { target: { value: '3s' } });
    fireEvent.click(screen.getByLabelText('IPv6'));
    fireEvent.change(screen.getByLabelText('Interface'), { target: { value: 'eth1' } });
    fireEvent.click(screen.getByText('Test'));
    await screen.findByText('OPEN');
    expect(screen.getByText(/from 192.0.2.5:40000/)).toBeTruthy();
    expect(body()).toEqual({ host: 'h.example', port: 443, iface: 'eth1', timeout: '3s', ipv6: true });
    h.raw.set('POST /network/tools/tcp-test', () => ndjson([{ type: 'summary', host: 'h', addr: 'h', port: 1, open: false, error: 'connection refused', result: 'refused' }]));
    fireEvent.click(await screen.findByText('Test'));
    await screen.findByText('REFUSED');
  });

  it('neighbour table filters and reloads per interface', async () => {
    h.be.on('GET', '/network/tools/neighbors', (_b, url) => ({
      items: [
        { link: 'eth0', ip: '192.0.2.1', mac: '02:00:5e:00:00:01', state: 'reachable' },
        { link: 'eth1', ip: '198.51.100.21', state: 'failed' },
      ].filter((n) => !url.searchParams.get('iface') || n.link === url.searchParams.get('iface')),
    }));
    render(<NeighborsTool />);
    await screen.findByText('192.0.2.1');
    fireEvent.input(screen.getByLabelText('Filter neighbours'), { target: { value: 'failed' } });
    expect(screen.queryByText('192.0.2.1')).toBeNull();
    expect(screen.getByText('198.51.100.21')).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Filter neighbours'), { target: { value: 'zzz' } });
    expect(screen.getByText('No entries.')).toBeTruthy();
    fireEvent.input(screen.getByLabelText('Filter neighbours'), { target: { value: '' } });
    fireEvent.change(screen.getByLabelText('Interface'), { target: { value: 'eth0' } });
    await waitFor(() => expect(screen.queryByText('198.51.100.21')).toBeNull());
    h.be.on('GET', '/network/tools/neighbors', () => ({ status: 503, body: { error: { code: 'unavailable', message: 'ip neigh failed' } } }));
    fireEvent.click(screen.getByText('Refresh'));
    await screen.findByText('ip neigh failed');
  });

  it('tab bar switches tools', () => {
    render(<ToolsTab />);
    fireEvent.click(screen.getByRole('tab', { name: 'DNS lookup' }));
    expect(screen.getByLabelText('Record type')).toBeTruthy();
    fireEvent.click(screen.getByRole('tab', { name: 'TCP port test' }));
    expect(screen.getByLabelText('Port')).toBeTruthy();
    fireEvent.click(screen.getByRole('tab', { name: 'Traceroute' }));
    expect(screen.getByLabelText('Max hops')).toBeTruthy();
  });
});
