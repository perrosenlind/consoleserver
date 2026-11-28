import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { DialogHost } from '../../ui/dialogs';
import { setNetApi } from './api';
import { clean, DnsmasqCard, emptyDnsmasq, validateDnsmasq } from './DnsmasqCard';
import { harness, lastCall, type Harness } from './harness.test-util';
import { NatCard, validateNat } from './NatCard';
import { fmtOffset, NtpCard, validateNtp } from './NtpCard';
import { ServicesTab } from './ServicesTab';
import { filterMessages, SyslogCard, validateReceiver } from './SyslogCard';
import type { DnsmasqSpec, DnsmasqStatus, NtpStatus, SyslogMessage, SyslogReceiverStatus } from './types';
import { passphraseError, validateAp, validateNetwork, WifiCard, wizardRequest, type WizardState } from './WifiCard';

let h: Harness;
beforeEach(() => {
  h = harness();
});
afterEach(() => {
  cleanup();
  setNetApi(null);
});

const withHost = (c: preact.ComponentChildren) =>
  render(
    <>
      {c}
      <DialogHost />
    </>,
  );

const dnsSpec = (p: Partial<DnsmasqSpec> = {}): DnsmasqSpec => ({
  id: 'lab',
  interface: 'eth1',
  dhcp: { enabled: true, subnet: '198.51.100.0/24', range_start: '198.51.100.100', range_end: '198.51.100.199', gateway: '198.51.100.1', dns_servers: ['198.51.100.1'], lease_time: '12h' },
  dns: { enabled: true, records: [{ name: 'fortimanager.lab', addrs: ['198.51.100.10'] }], upstreams: ['192.0.2.53'] },
  persistent: false,
  ...p,
});
const dnsStatus = (s = dnsSpec()): DnsmasqStatus => ({ spec: s, process: { state: 'running', restarts: 2, last_error: 'exit 2' } });

describe('DHCP & DNS', () => {
  it('validates like the agent', () => {
    expect(validateDnsmasq(dnsSpec(), [], false)).toEqual([]);
    const mg = validateDnsmasq(dnsSpec({ interface: 'eth0', dhcp: { ...dnsSpec().dhcp, subnet: '192.0.2.0/24', range_start: '', range_end: '', gateway: '' } }), [], false);
    expect(mg.some((e) => /management interface eth0 is refused/.test(e))).toBe(true);
    // DNS-only on management is fine
    expect(validateDnsmasq(dnsSpec({ interface: 'eth0', dhcp: { enabled: false, subnet: '' } }), [], false)).toEqual([]);
    const bad = validateDnsmasq(
      dnsSpec({ id: '', interface: '', dhcp: { enabled: true, subnet: '10.0.0.0/8', range_start: '1.2.3.4', range_end: 'x', gateway: '', dns_servers: ['nope'], lease_time: '30s' }, dns: { enabled: true, records: [{ name: '', addrs: [] }, { name: 'a', addrs: ['zz'] }] } }),
      [],
      false,
    );
    expect(bad).toEqual(
      expect.arrayContaining([
        'ID is required',
        'Interface is required',
        'Pool start 1.2.3.4 is outside 10.0.0.0/8',
        'Pool end: not an IPv4 address',
        'DNS server nope: not an IP address',
        'Every DNS record needs a name',
        'Record (unnamed) needs an address',
        'Record a: zz is not an IP address',
      ]),
    );
    expect(bad.some((e) => /Lease time/.test(e))).toBe(true);
    expect(validateDnsmasq(dnsSpec({ dhcp: { ...dnsSpec().dhcp, subnet: '2001:db8::/64' } }), [], false)).toContain('Subnet must be IPv4');
    expect(validateDnsmasq(dnsSpec({ dhcp: { ...dnsSpec().dhcp, subnet: 'x' } }), [], false)[0]).toMatch(/Subnet/);
    expect(validateDnsmasq(dnsSpec({ dhcp: { ...dnsSpec().dhcp, subnet: '203.0.113.0/24', range_start: '', range_end: '', gateway: '' } }), [], false)).toContain('eth1 has no address in 203.0.113.0/24; configure one first');
    expect(validateDnsmasq(dnsSpec({ dhcp: { enabled: false, subnet: '' }, dns: { enabled: false } }), [], false)).toContain('Enable DHCP, DNS or both');
    expect(validateDnsmasq(dnsSpec(), [dnsStatus()], false)).toEqual(expect.arrayContaining(['An instance with ID lab already exists', 'eth1 already has a DHCP/DNS instance (one per interface)']));
    expect(validateDnsmasq(dnsSpec(), [dnsStatus()], true)).toEqual([]);
    expect(emptyDnsmasq('eth1').id).toBe('dhcp-eth1');
    expect(clean(dnsSpec({ dhcp: { enabled: true, subnet: '198.51.100.0/24', range_start: '', gateway: '' }, dns: { enabled: true, records: [{ name: '', addrs: [] }] } }))).toMatchObject({ dhcp: { enabled: true, subnet: '198.51.100.0/24' }, dns: { records: [] } });
  });

  it('lists instances with leases, persistence, edit and delete', async () => {
    let list = [dnsStatus()];
    h.be.on('GET', '/services/dnsmasq', () => ({ items: list }));
    h.be.on('GET', '/services/dnsmasq/lab/leases', () => ({ items: [{ ip: '198.51.100.101', mac: '00:09:0f:aa:00:01', hostname: 'FGT-LAB-A', expires: '2026-11-28T12:00:00Z' }, { ip: '198.51.100.102', infinite: true, iaid: 'abcd' }] }));
    h.be.on('POST', '/services/dnsmasq', (b) => ((list = [{ spec: b as DnsmasqSpec, process: { state: 'running', restarts: 0 } }]), list[0]));
    h.be.on('DELETE', '/services/dnsmasq/lab', () => ((list = []), { status: 204 }));
    withHost(<DnsmasqCard />);
    await screen.findByText('exit 2');
    const t = screen.getByRole('table', { name: 'DHCP and DNS instances' });
    expect(within(t).getByText(/198.51.100.0\/24/)).toBeTruthy();
    expect(within(t).getByText('temporary')).toBeTruthy();
    expect(within(t).getByText('exit 2')).toBeTruthy();
    fireEvent.click(within(t).getByText('Leases'));
    await screen.findByText('FGT-LAB-A');
    expect(screen.getByText('never')).toBeTruthy();
    fireEvent.click(screen.getAllByText('Refresh')[0]!);
    // persistence toggle re-posts the spec
    fireEvent.click(within(t).getByLabelText('Persistent'));
    await waitFor(() => expect((lastCall(h.be, 'POST', '/services/dnsmasq')!.body as DnsmasqSpec).persistent).toBe(true));
    await screen.findByText('persistent');
    // edit
    fireEvent.click(screen.getByLabelText('Edit lab'));
    const lease = await screen.findByLabelText('Lease time');
    expect((screen.getByLabelText('ID') as HTMLInputElement).disabled).toBe(true);
    fireEvent.input(lease, { target: { value: '1h' } });
    fireEvent.click(screen.getByText('Apply'));
    await waitFor(() => expect((lastCall(h.be, 'POST', '/services/dnsmasq')!.body as DnsmasqSpec).dhcp.lease_time).toBe('1h'));
    // delete
    fireEvent.click(screen.getByLabelText('Remove lab'));
    await screen.findByText('Stop and remove lab?');
    fireEvent.click(screen.getByText('Remove'));
    await screen.findByText('No DHCP/DNS servers running.');
  });

  it('creates a new instance through the form and refuses DHCP on management', async () => {
    h.be.on('GET', '/services/dnsmasq', () => ({ items: [] }));
    h.be.on('POST', '/services/dnsmasq', (b) => ({ spec: b, process: { state: 'running', restarts: 0 } }));
    withHost(<DnsmasqCard />);
    fireEvent.click(await screen.findByText('New'));
    const ifc = await screen.findByLabelText('Interface');
    fireEvent.change(ifc, { target: { value: 'eth0' } });
    expect(screen.getByText(/DHCP serving is refused here/)).toBeTruthy();
    expect((screen.getByText('Start') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(ifc, { target: { value: 'eth1' } });
    fireEvent.input(screen.getByLabelText('ID'), { target: { value: 'lab2' } });
    fireEvent.input(screen.getByLabelText('Subnet'), { target: { value: '198.51.100.0/24' } });
    fireEvent.input(screen.getByLabelText('Gateway'), { target: { value: '198.51.100.1' } });
    fireEvent.input(screen.getByLabelText('Pool start'), { target: { value: '198.51.100.100' } });
    fireEvent.input(screen.getByLabelText('Pool end'), { target: { value: '198.51.100.150' } });
    fireEvent.input(screen.getByLabelText('DNS servers'), { target: { value: '198.51.100.1' } });
    fireEvent.input(screen.getByLabelText('Domain'), { target: { value: 'lab' } });
    fireEvent.click(screen.getByLabelText('DNS server enabled'));
    fireEvent.click(screen.getByText('Record'));
    fireEvent.input(screen.getByLabelText('Record 1 name'), { target: { value: 'fmg.lab' } });
    fireEvent.input(screen.getByLabelText('Record 1 addresses'), { target: { value: '198.51.100.10' } });
    fireEvent.click(screen.getByLabelText('Record 1 wildcard'));
    fireEvent.click(screen.getByText('Record'));
    fireEvent.click(screen.getByLabelText('Remove record 2'));
    fireEvent.input(screen.getByLabelText('Upstream resolvers'), { target: { value: '192.0.2.53' } });
    fireEvent.click(screen.getByLabelText('Use system resolv.conf'));
    fireEvent.click(screen.getByLabelText('Persistent (restore after reboot)'));
    fireEvent.click(screen.getByText('Start'));
    await waitFor(() => expect(lastCall(h.be, 'POST', '/services/dnsmasq')).toBeTruthy());
    expect(lastCall(h.be, 'POST', '/services/dnsmasq')!.body).toEqual({
      id: 'lab2',
      interface: 'eth1',
      dhcp: { enabled: true, subnet: '198.51.100.0/24', range_start: '198.51.100.100', range_end: '198.51.100.150', gateway: '198.51.100.1', dns_servers: ['198.51.100.1'], lease_time: '12h', domain: 'lab' },
      dns: { enabled: true, records: [{ name: 'fmg.lab', addrs: ['198.51.100.10'], wildcard: true }], upstreams: ['192.0.2.53'], use_system_resolv: true },
      persistent: true,
    });
  });
});

describe('NAT', () => {
  it('validates explicit enablement', () => {
    expect(validateNat({ id: 'r', from_interface: 'eth1', to: 'wlan0', masquerade: true, persistent: false }, [], true)).toEqual([]);
    expect(validateNat({ id: 'r', to: '', masquerade: true, persistent: false }, [{ id: 'r', to: 'x', masquerade: true, persistent: false }], false)).toEqual(
      expect.arrayContaining(['A rule with ID r already exists', 'Select a source interface and/or subnet', 'Upstream interface is required', 'Tick the confirmation to enable forwarding explicitly']),
    );
    expect(validateNat({ id: '', from_subnet: 'bad', from_interface: 'a', to: 'a', masquerade: true, persistent: false }, [], true)).toEqual(expect.arrayContaining(['ID is required', 'Source and upstream must differ']));
  });

  it('adds, lists, toggles persistence, shows ruleset and removes rules', async () => {
    let rules: unknown[] = [];
    h.be.on('GET', '/services/nat', () => ({ rules, ip_forward_managed: rules.length > 0, previous_ip_forward: rules.length ? '0' : '' }));
    h.be.on('POST', '/services/nat', (b) => ((rules = [b]), b));
    h.be.on('DELETE', '/services/nat/eth0-to-wlan0', () => ((rules = []), { status: 204 }));
    h.raw.set('GET /services/nat/ruleset', () => new Response('table ip csd_nat {}'));
    withHost(<NatCard />);
    await screen.findByText(/nothing is routed/);
    fireEvent.click(screen.getByText('New rule'));
    fireEvent.change(await screen.findByLabelText('From (service interface)'), { target: { value: 'eth0' } });
    fireEvent.change(screen.getByLabelText('To (upstream interface)'), { target: { value: 'wlan0' } });
    expect(screen.getByText(/Forwarding/)).toBeTruthy(); // mgmt source flagged
    expect((screen.getByLabelText('Rule ID') as HTMLInputElement).value).toBe('eth0-to-wlan0');
    fireEvent.input(screen.getByLabelText('From subnet'), { target: { value: '192.0.2.0/24' } });
    const enable = screen.getByText('Enable rule') as HTMLButtonElement;
    expect(enable.disabled).toBe(true);
    fireEvent.click(screen.getByLabelText('Enable forwarding explicitly'));
    fireEvent.click(enable);
    await screen.findByText('enabled by csd');
    expect(lastCall(h.be, 'POST', '/services/nat')!.body).toEqual({ id: 'eth0-to-wlan0', from_interface: 'eth0', from_subnet: '192.0.2.0/24', to: 'wlan0', masquerade: true, persistent: false });
    expect(screen.getByText(/restored when the last rule goes/)).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Persistent'));
    await waitFor(() => expect((lastCall(h.be, 'POST', '/services/nat')!.body as { persistent: boolean }).persistent).toBe(true));
    fireEvent.click(screen.getByText('Ruleset'));
    await screen.findByText('table ip csd_nat {}');
    fireEvent.click(screen.getByText('Close'));
    fireEvent.click(screen.getByLabelText('Remove NAT eth0-to-wlan0'));
    await screen.findByText('Remove NAT rule eth0-to-wlan0?');
    fireEvent.click(screen.getByText('Remove'));
    await screen.findByText(/nothing is routed/);
  });
});

describe('Wi-Fi AP', () => {
  const ap = { id: 'ap1', interface: 'wlan0', ssid: 'csd', security: 'wpa2' as const, channel: 6, country: 'SE', persistent: false };
  it('validates radio, passphrase and network', () => {
    expect(passphraseError('short')).toMatch(/8–63/);
    expect(passphraseError('längre lösenord')).toMatch(/ASCII/);
    expect(passphraseError('correct horse')).toBeNull();
    expect(validateAp(ap, 'correct horse')).toEqual([]);
    expect(validateAp({ ...ap, id: '', interface: '', ssid: '', country: 'se1', channel: 14 }, 'x', [])).toHaveLength(6);
    expect(validateAp(ap, 'correct horse', [{ spec: { id: 'ap1' } }])[0]).toMatch(/already exists/);
    expect(validateAp({ ...ap, interface: 'eth0' }, 'correct horse').some((e) => /management/.test(e))).toBe(true);
    const w: WizardState = { ap, address: '192.168.73.1/24', range_start: '192.168.73.100', range_end: '192.168.74.1', lease_time: '1m', dns: false, records: [], upstreams: '', nat: true, upstream: '', persistent: false };
    expect(validateNetwork(w)).toEqual(expect.arrayContaining(['Pool end 192.168.74.1 is outside 192.168.73.1/24', 'Pick an upstream interface for NAT, or turn NAT off']));
    expect(validateNetwork({ ...w, address: 'x' })[0]).toMatch(/Gateway address/);
    expect(validateNetwork({ ...w, address: '2001:db8::1/64' })).toContain('Gateway address must be IPv4');
    expect(validateNetwork({ ...w, range_start: 'q', nat: true, upstream: 'wlan0' })).toEqual(expect.arrayContaining(['Pool start: not an IPv4 address', 'Upstream must differ from the AP interface']));
    expect(wizardRequest({ ...w, range_start: '', range_end: '', lease_time: '', dns: true, records: [{ name: '', addrs: [] }], upstreams: '', nat: false }, 'pw')).toEqual({ id: 'ap1', ap: { ...ap }, passphrase: 'pw', address: '192.168.73.1/24', persistent: false });
  });

  it('runs the service AP wizard and never stores the passphrase', async () => {
    let saps: unknown[] = [];
    h.be.on('GET', '/services/wifiap', () => ({ items: [] }));
    h.be.on('GET', '/services/service-ap', () => ({ items: saps }));
    h.be.on('POST', '/services/service-ap', (b) => {
      const { passphrase: _p, ...spec } = b as Record<string, unknown>;
      saps = [{ spec, state: 'running', address_added: true, nat: { id: 'sap', to: 'eth1', masquerade: true, persistent: false }, dnsmasq: { spec: { dns: { enabled: true } } } }];
      return saps[0];
    });
    withHost(<WifiCard />);
    await screen.findByText(/No access points/);
    fireEvent.click(screen.getByText('Service AP wizard'));
    await screen.findByText('Service AP wizard', { selector: 'h2' });
    const pass = screen.getByLabelText('Passphrase') as HTMLInputElement;
    expect(pass.type).toBe('password');
    expect(pass.value).toBe('');
    expect((screen.getByText('Next') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('SSID'), { target: { value: 'lab-service' } });
    fireEvent.change(screen.getByLabelText('Security'), { target: { value: 'wpa2-wpa3' } });
    fireEvent.change(screen.getByLabelText('Channel'), { target: { value: '36' } });
    fireEvent.input(screen.getByLabelText('Country'), { target: { value: 'de' } });
    fireEvent.click(screen.getByLabelText('Hidden SSID'));
    fireEvent.input(pass, { target: { value: 'correct horse battery' } });
    fireEvent.click(screen.getByText('Next'));
    await screen.findByLabelText('Gateway address');
    fireEvent.click(screen.getByText('Back'));
    expect((screen.getByLabelText('Passphrase') as HTMLInputElement).value).toBe('correct horse battery');
    fireEvent.click(screen.getByText('Next'));
    fireEvent.input(screen.getByLabelText('Lease time'), { target: { value: '2h' } });
    fireEvent.click(screen.getByText('Record'));
    fireEvent.input(screen.getByLabelText('Record 1 name'), { target: { value: 'fmg.lab' } });
    fireEvent.input(screen.getByLabelText('Record 1 addresses'), { target: { value: '192.168.73.10' } });
    fireEvent.input(screen.getByLabelText('Upstream resolvers'), { target: { value: '192.0.2.53' } });
    fireEvent.click(screen.getByLabelText('NAT to upstream'));
    fireEvent.change(screen.getByLabelText('Upstream'), { target: { value: 'eth1' } });
    fireEvent.click(screen.getByText('Next'));
    await screen.findByRole('table', { name: 'Service AP summary' });
    expect(screen.getByText('masquerade → eth1')).toBeTruthy();
    expect(screen.queryByText('correct horse battery')).toBeNull();
    fireEvent.click(screen.getByLabelText('Persistent (restore after reboot)'));
    fireEvent.click(screen.getByText('Bring up service AP'));
    await screen.findByText('service AP');
    expect(lastCall(h.be, 'POST', '/services/service-ap')!.body).toEqual({
      id: 'service-ap',
      ap: { id: 'service-ap', interface: 'wlan0', ssid: 'lab-service', security: 'wpa2-wpa3', channel: 36, country: 'DE', hidden: true, persistent: true },
      passphrase: 'correct horse battery',
      address: '192.168.73.1/24',
      range_start: '192.168.73.100',
      range_end: '192.168.73.199',
      lease_time: '2h',
      records: [{ name: 'fmg.lab', addrs: ['192.168.73.10'] }],
      dns_upstreams: ['192.0.2.53'],
      upstream: 'eth1',
      persistent: true,
    });
    expect(screen.getByText(/NAT → eth1/)).toBeTruthy();
    expect(document.body.textContent).not.toContain('correct horse battery');
  });

  it('creates a plain AP, supplies a missing secret, toggles persistence and stops', async () => {
    let aps: unknown[] = [{ spec: { ...ap, id: 'old', persistent: true }, state: 'needs_secret' }];
    let saps: unknown[] = [{ spec: { id: 'sap1', ap: { ...ap, id: 'sap1' }, address: '192.168.73.1/24', persistent: true }, state: 'needs_secret', address_added: false }];
    h.be.on('GET', '/services/wifiap', () => ({ items: aps }));
    h.be.on('GET', '/services/service-ap', () => ({ items: saps }));
    h.be.on('POST', '/services/wifiap', (b) => {
      const { passphrase: _p, ...spec } = b as Record<string, unknown>;
      aps = [...aps.filter((a) => (a as { spec: { id: string } }).spec.id !== spec.id), { spec, state: 'running' }];
      return aps.at(-1);
    });
    h.be.on('POST', '/services/wifiap/old/secret', () => ((aps = [{ spec: { ...ap, id: 'old', persistent: true }, state: 'running', process: { state: 'running', restarts: 0, last_error: 'flap' } }]), aps[0]));
    h.be.on('POST', '/services/service-ap/sap1/secret', () => ((saps = [{ ...(saps[0] as object), state: 'running' }]), saps[0]));
    h.be.on('DELETE', '/services/wifiap/old', () => ((aps = aps.filter((a) => (a as { spec: { id: string } }).spec.id !== 'old')), { status: 204 }));
    h.be.on('DELETE', '/services/wifiap/ap1', () => ({ status: 204 }));
    h.be.on('DELETE', '/services/service-ap/sap1', () => ((saps = []), { status: 204 }));
    withHost(<WifiCard />);
    await screen.findByText('old');
    // supply passphrase for the restored AP
    fireEvent.click(screen.getAllByText('Supply passphrase')[1]!);
    const p1 = await screen.findByLabelText('Passphrase');
    fireEvent.input(p1, { target: { value: 'short' } });
    expect(screen.getByText(/8–63/)).toBeTruthy();
    fireEvent.input(p1, { target: { value: 'long enough pw' } });
    fireEvent.click(screen.getByText('Supply'));
    await screen.findByText('flap');
    fireEvent.click(screen.getByText('Supply passphrase'));
    fireEvent.input(await screen.findByLabelText('Passphrase'), { target: { value: 'long enough pw' } });
    fireEvent.click(screen.getByText('Supply'));
    await waitFor(() => expect(screen.queryByText('Supply passphrase')).toBeNull());
    // new plain AP on the management interface needs explicit confirmation
    fireEvent.click(screen.getByText('AP only'));
    const ifc = await screen.findByLabelText('Wi-Fi interface');
    expect([...(ifc as HTMLSelectElement).options].map((o) => o.value)).toEqual(['wlan0']);
    fireEvent.input(screen.getByLabelText('Passphrase'), { target: { value: 'another secret' } });
    fireEvent.click(screen.getByLabelText('Persistent (restore after reboot)'));
    expect(screen.getByText(/restored without its passphrase/)).toBeTruthy();
    fireEvent.click(screen.getByText('Start AP'));
    await screen.findByText('ap1');
    expect(lastCall(h.be, 'POST', '/services/wifiap')!.body).toMatchObject({ id: 'ap1', interface: 'wlan0', passphrase: 'another secret', persistent: true });
    // persistence toggle re-creates with a fresh passphrase
    const row = screen.getByText('old').closest('tr')!;
    fireEvent.click(within(row).getByLabelText('Persistent'));
    fireEvent.input(await screen.findByLabelText('Passphrase'), { target: { value: 'long enough pw' } });
    fireEvent.click(screen.getByText('Supply'));
    await waitFor(() => expect(lastCall(h.be, 'POST', '/services/wifiap')!.body).toMatchObject({ id: 'old', persistent: false, passphrase: 'long enough pw' }));
    // stop
    fireEvent.click(screen.getByLabelText('Stop service AP sap1'));
    await screen.findByText('Stop service AP sap1?');
    fireEvent.click(screen.getByText('Stop'));
    await waitFor(() => expect(screen.queryByText('sap1')).toBeNull());
    fireEvent.click(screen.getByLabelText('Stop AP ap1'));
    await screen.findByText('Stop AP ap1?');
    fireEvent.click(screen.getByText('Stop'));
    await waitFor(() => expect(lastCall(h.be, 'DELETE', '/services/wifiap/ap1')).toBeTruthy());
  });
});

describe('NTP', () => {
  const st = (p: Partial<NtpStatus> = {}): NtpStatus => ({
    config: { servers: [{ host: '0.pool.ntp.example', pool: true, iburst: true }], serve_interfaces: [], persistent: false },
    tracking: { ref_id: 'C0000201', ref_name: '192.0.2.1', stratum: 3, system_offset_s: 0.000123, last_offset_s: 0, rms_offset_s: 2e-6, frequency_ppm: 0, residual_freq_ppm: 0, skew_ppm: 0, root_delay_s: 0, root_dispersion_s: 0, update_interval_s: 64, leap: 'Normal', synced: true },
    sources: [{ mode: 'server', state: 'synced', name: '192.0.2.1', stratum: 2, poll_log2: 6, reach: 255, last_rx_s: 12, adjusted_offset_s: 1.5, measured_offset_s: 0, error_s: 0.002 }],
    timezone: 'Europe/Stockholm',
    errors: ['chronyc: timeout'],
    ...p,
  });

  it('formats and validates', () => {
    expect(fmtOffset(undefined)).toBe('—');
    expect(fmtOffset(1.5)).toBe('1.500 s');
    expect(fmtOffset(0.0021)).toBe('2.100 ms');
    expect(fmtOffset(2e-6)).toBe('2.0 µs');
    expect(validateNtp({ servers: [{ host: '' }, { host: 'a b' }], persistent: false })).toHaveLength(2);
  });

  it('shows sync status and applies config and timezone', async () => {
    let cur = st();
    h.be.on('GET', '/services/ntp', () => cur);
    h.be.on('PUT', '/services/ntp/config', (b) => ((cur = st({ config: b as NtpStatus['config'] })), cur));
    h.be.on('PUT', '/services/ntp/timezone', (b) => ((cur = st({ timezone: (b as { timezone: string }).timezone })), b));
    withHost(<NtpCard />);
    await screen.findByText('Synchronised');
    expect(screen.getByText('chronyc: timeout')).toBeTruthy();
    expect(screen.getByText('377')).toBeTruthy(); // reach in octal
    expect(screen.getByText('temporary')).toBeTruthy();
    fireEvent.click(await screen.findByText('Server'));
    fireEvent.input(screen.getByLabelText('Server 2 host'), { target: { value: 'ntp.lab' } });
    fireEvent.click(screen.getByLabelText('Server 2 prefer'));
    fireEvent.click(screen.getByLabelText('Server 1 pool'));
    fireEvent.click(screen.getByLabelText('Server 1 iburst'));
    fireEvent.click(screen.getByText('Server'));
    fireEvent.click(screen.getByLabelText('Remove server 3'));
    fireEvent.click(screen.getByLabelText('Serve NTP on: eth0'));
    expect(screen.getByText(/Serving NTP on the management interface eth0/)).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Serve NTP on: eth1'));
    fireEvent.click(screen.getByLabelText('Serve NTP on: eth0'));
    fireEvent.click(screen.getByLabelText('Persistent (restore after reboot)'));
    fireEvent.click(screen.getByText('Apply NTP config'));
    await waitFor(() => expect(lastCall(h.be, 'PUT', '/services/ntp/config')).toBeTruthy());
    expect(lastCall(h.be, 'PUT', '/services/ntp/config')!.body).toEqual({ servers: [{ host: '0.pool.ntp.example', pool: false, iburst: false }, { host: 'ntp.lab', iburst: true, prefer: true }], serve_interfaces: ['eth1'], persistent: true });
    await screen.findByText('persistent');
    const tz = screen.getByLabelText('Timezone') as HTMLInputElement;
    expect(tz.value).toBe('Europe/Stockholm');
    fireEvent.input(tz, { target: { value: 'UTC' } });
    fireEvent.click(screen.getByText('Set timezone'));
    await screen.findByText('Set system timezone to UTC?');
    fireEvent.click(screen.getByText('Set timezone', { selector: '.dlg button' }));
    await waitFor(() => expect(lastCall(h.be, 'PUT', '/services/ntp/timezone')!.body).toEqual({ timezone: 'UTC' }));
    h.be.on('PUT', '/services/ntp/config', () => ({ status: 400, body: { error: { code: 'invalid_argument', message: 'bad server' } } }));
    fireEvent.click(screen.getByText('Apply NTP config'));
    await screen.findByText('bad server');
    fireEvent.click(screen.getByLabelText('Dismiss error'));
    fireEvent.click(screen.getByText('Refresh'));
  });

  it('handles an unsynced clock without sources', async () => {
    h.be.on('GET', '/services/ntp', () => st({ tracking: undefined, sources: null, timezone: undefined, errors: undefined }));
    withHost(<NtpCard />);
    await screen.findByText('Not synchronised');
    expect(screen.getByText('No sources.')).toBeTruthy();
  });
});

describe('Syslog', () => {
  const rcv = (p: Partial<SyslogReceiverStatus> = {}): SyslogReceiverStatus => ({
    config: { id: 'lab', interfaces: ['eth1', 'eth0'], port: 5514, udp: true, tcp: false, persistent: false },
    state: 'running',
    listen: ['udp 198.51.100.1:5514'],
    stats: { received: 12, dropped: 1, oversize: 0, errors: 0, tcp_conns: 0, tcp_rejected: 0 },
    ...p,
  });
  const msg = (seq: number, p: Partial<SyslogMessage> = {}): SyslogMessage => ({ seq, received: '2026-11-28T10:00:00Z', receiver: 'lab', transport: 'udp', remote: '198.51.100.20:514', local: '', format: 'rfc3164', facility: 23, severity: 6, hostname: 'FGT-LAB-A', app: 'kernel', message: `msg ${seq}`, ...p });

  it('validates and filters', () => {
    expect(validateReceiver(rcv().config, [], false)).toEqual([]);
    expect(validateReceiver({ id: 'lab', interfaces: [], port: 70000, udp: false, tcp: false, max_message: 10, persistent: false }, [rcv()], false)).toHaveLength(5);
    const list = [msg(1), msg(2, { severity: 3, hostname: 'FGT-LAB-B', message: 'link down' }), msg(3, { receiver: 'x' })];
    expect(filterMessages(list, { receiver: '', maxSev: 7, host: '', text: '' })).toHaveLength(3);
    expect(filterMessages(list, { receiver: 'lab', maxSev: 4, host: '', text: '' }).map((m) => m.seq)).toEqual([2]);
    expect(filterMessages(list, { receiver: '', maxSev: 7, host: 'lab-b', text: 'down' }).map((m) => m.seq)).toEqual([2]);
  });

  it('lists receivers, tails messages and manages lifecycle', async () => {
    let list = [rcv(), rcv({ config: { ...rcv().config, id: 'off', tcp: true }, state: 'stopped', listen: [], error: 'bind: address in use' })];
    h.be.on('GET', '/services/syslog/receivers', () => ({ items: list }));
    h.be.on('GET', '/services/syslog/stats', () => ({ received: 12, dropped_out: 3, out_len: 0, out_cap: 1024, ring_size: 512, last_seq: 2, receivers: {} }));
    let polls = 0;
    h.be.on('GET', '/services/syslog/messages', (_b, url) => {
      polls++;
      if (!url.searchParams.get('since')) return { items: [msg(1), msg(2, { severity: 2, message: 'port3 link down' })], next_seq: 2, missed: 4 };
      return { items: [], next_seq: 2 };
    });
    h.be.on('PUT', '/services/syslog/receivers/new1', (b) => ((list = [...list, rcv({ config: b as SyslogReceiverStatus['config'] })]), list.at(-1)));
    h.be.on('PUT', '/services/syslog/receivers/lab', (b) => ((list = list.map((r) => (r.config.id === 'lab' ? { ...r, config: b as SyslogReceiverStatus['config'] } : r))), list[0]));
    h.be.on('POST', '/services/syslog/receivers/lab/stop', () => ((list = list.map((r) => (r.config.id === 'lab' ? { ...r, state: 'stopped' } : r))), list[0]));
    h.be.on('POST', '/services/syslog/receivers/off/start', () => list[1]);
    h.be.on('DELETE', '/services/syslog/receivers/off', () => ((list = list.filter((r) => r.config.id !== 'off')), { status: 204 }));
    withHost(<SyslogCard />);
    await screen.findByText('port3 link down');
    expect(screen.getByText(/4 missed/)).toBeTruthy();
    expect(screen.getByText('bind: address in use')).toBeTruthy();
    expect(screen.getByRole('table', { name: 'Syslog receivers' }).textContent).toMatch(/mgmt/);
    expect(screen.getByLabelText('Syslog stats').textContent).toMatch(/dropped 3/);
    // filters
    fireEvent.change(screen.getByLabelText('Minimum severity'), { target: { value: '3' } });
    expect(screen.queryByText('msg 1')).toBeNull();
    fireEvent.change(screen.getByLabelText('Minimum severity'), { target: { value: '7' } });
    fireEvent.input(screen.getByLabelText('Text filter'), { target: { value: 'msg' } });
    expect(screen.queryByText('port3 link down')).toBeNull();
    fireEvent.input(screen.getByLabelText('Text filter'), { target: { value: '' } });
    fireEvent.input(screen.getByLabelText('Host filter'), { target: { value: 'nobody' } });
    expect(screen.getByText('Waiting for messages…')).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Receiver filter'), { target: { value: 'lab' } });
    fireEvent.click(screen.getByText('Pause'));
    expect(screen.getByText('Paused.')).toBeTruthy();
    fireEvent.click(screen.getByText('Clear'));
    fireEvent.click(screen.getByText('Resume'));
    expect(polls).toBeGreaterThan(0);
    // lifecycle
    fireEvent.click(screen.getByLabelText('Stop lab'));
    await screen.findByLabelText('Start lab');
    fireEvent.click(screen.getByLabelText('Start off'));
    const row = screen.getByText('lab', { selector: 'td.mono.strong' }).closest('tr')!;
    fireEvent.click(within(row).getByLabelText('Persistent'));
    await waitFor(() => expect((lastCall(h.be, 'PUT', '/services/syslog/receivers/lab')!.body as { persistent: boolean }).persistent).toBe(true));
    fireEvent.click(screen.getByLabelText('Delete off'));
    await screen.findByText('Delete receiver off?');
    fireEvent.click(screen.getByText('Delete'));
    await waitFor(() => expect(screen.queryByText('bind: address in use')).toBeNull());
    // edit existing
    fireEvent.click(screen.getByLabelText('Edit lab'));
    fireEvent.input(await screen.findByLabelText('Max message bytes'), { target: { value: '2048' } });
    fireEvent.click(screen.getByText('Apply & restart'));
    await waitFor(() => expect((lastCall(h.be, 'PUT', '/services/syslog/receivers/lab')!.body as { max_message: number }).max_message).toBe(2048));
    // new receiver
    fireEvent.click(screen.getByText('New receiver'));
    fireEvent.input(await screen.findByLabelText('Receiver ID'), { target: { value: 'new1' } });
    expect(screen.getByText('Select at least one interface')).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Listen on: eth0'));
    expect(screen.getByText(/accepts syslog from anything/)).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Listen on: eth1'));
    fireEvent.click(screen.getByLabelText('Listen on: eth0'));
    fireEvent.click(screen.getByLabelText('TCP'));
    fireEvent.input(screen.getByLabelText('Port'), { target: { value: '' } });
    fireEvent.click(screen.getByText('Start receiver'));
    await waitFor(() => expect(lastCall(h.be, 'PUT', '/services/syslog/receivers/new1')).toBeTruthy());
    expect(lastCall(h.be, 'PUT', '/services/syslog/receivers/new1')!.body).toEqual({ id: 'new1', interfaces: ['eth1'], udp: true, tcp: true, persistent: false });
  });

  it('shows tail errors', async () => {
    h.be.on('GET', '/services/syslog/receivers', () => ({ items: [] }));
    h.be.on('GET', '/services/syslog/stats', () => ({ status: 503, body: { error: { code: 'unavailable', message: 'x' } } }));
    h.be.on('GET', '/services/syslog/messages', () => ({ status: 503, body: { error: { code: 'unavailable', message: 'syslog down' } } }));
    withHost(<SyslogCard />);
    await screen.findByText('syslog down');
    expect(screen.getByText('No receivers.')).toBeTruthy();
  });
});

describe('services tab', () => {
  it('switches between services', async () => {
    h.be.on('GET', '/services/dnsmasq', () => ({ items: [] }));
    h.be.on('GET', '/services/nat', () => ({ rules: null, ip_forward_managed: false }));
    render(<ServicesTab />);
    await screen.findByText('DHCP & DNS server');
    fireEvent.click(screen.getByRole('tab', { name: 'NAT / routing' }));
    await screen.findByText(/nothing is routed/);
  });
});
