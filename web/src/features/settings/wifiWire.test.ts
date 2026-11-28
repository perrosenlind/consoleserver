import { describe, expect, it } from 'vitest';
import { goDuration, parseDur, unknownField } from '../../../mock/settings';
import {
  apFromWire,
  apIdFor,
  apToWire,
  bandOf,
  chunks,
  durationSeconds,
  profileFromWire,
  profileToWire,
  radioFromWire,
  roamingFromWire,
  roamingToWire,
  scanFromWire,
  signalsByUuid,
  statusFromWire,
} from './wifiWire';

const UUID = '0b6a5c1e-0000-4000-8000-000000000001';

describe('wifi wire layer', () => {
  it('maps agent profiles (managed, autoconnect_priority, any-device) to the view model', () => {
    const p = profileFromWire(
      {
        id: UUID,
        name: 'lab',
        managed: false,
        storage: 'netplan',
        ssid: 'Lab',
        security: 'wpa2-psk',
        has_passphrase: true,
        autoconnect: true,
        autoconnect_priority: 690,
        interface: '',
        active_device: 'wlan0',
        ipv4: { method: 'manual', address: '192.0.2.5/24', gateway: '192.0.2.1', dns: ['192.0.2.53', 7] },
        active: true,
        is_management: true,
        unknown_future_field: 1,
      },
      new Map([[UUID, 81]]),
    );
    expect(p).toMatchObject({ id: UUID, name: 'lab', csd_managed: false, priority: 690, interface: 'wlan0', any_interface: true, signal: 81, storage: 'netplan' });
    expect(p.ipv4).toEqual({ method: 'manual', address: '192.0.2.5/24', gateway: '192.0.2.1', dns: ['192.0.2.53'] });
    // tolerant of the older UI-mock shape and of garbage
    expect(profileFromWire({ id: 'x', ssid: 'X', csd_managed: false, priority: 5, interface: 'wlan1' })).toMatchObject({ csd_managed: false, priority: 5, interface: 'wlan1', any_interface: false });
    expect(profileFromWire(null)).toMatchObject({ id: '', ssid: '', csd_managed: true, priority: 0, ipv4: { method: 'auto' } });
  });

  it('builds ProfileRequest bodies from an explicit field list', () => {
    expect(
      profileToWire({ ssid: 'A', security: 'wpa2-psk', hidden: false, autoconnect: true, interface: '', ipv4: { method: 'auto', address: 'stale/24', gateway: 'x' }, passphrase: 'p4ssphrase', passphrase_ref: 'ignored' }),
    ).toEqual({ ssid: 'A', security: 'wpa2-psk', ipv4: { method: 'auto' }, autoconnect: true, passphrase: 'p4ssphrase' });
    expect(
      profileToWire({ name: 'n', ssid: 'B', security: 'none', hidden: true, autoconnect: false, priority: 5000, interface: 'wlan1', ipv4: { method: 'manual', address: '192.0.2.9/24', dns: ['', '192.0.2.53'] }, passphrase_ref: 'v1' }),
    ).toEqual({ name: 'n', ssid: 'B', security: 'none', hidden: true, autoconnect: false, priority: 999, interface: 'wlan1', ipv4: { method: 'manual', address: '192.0.2.9/24', dns: ['192.0.2.53'] }, passphrase_ref: 'v1' });
  });

  it('maps radios, status and scan results', () => {
    expect(radioFromWire({ interface: 'wlan0', phy: 'phy0', modes: ['managed', 'AP'], supports_ap: true, concurrent_ap_station: true, bands: ['2.4GHz', 3], nm_state: 'connected', management: true })).toEqual({
      name: 'wlan0',
      driver: 'phy0',
      capabilities: { sta: true, ap: true, ap_sta_concurrent: true, bands: ['2.4GHz'] },
      state: 'connected',
      management: true,
    });
    expect(radioFromWire({ interface: 'wlan9', modes: ['monitor'] }).capabilities).toMatchObject({ sta: false, ap: false });
    expect(radioFromWire({ interface: 'wlan9' }).capabilities!.sta).toBe(true);
    const st = { devices: [{ interface: 'wlan0', state: 'connected', connection_uuid: UUID, ssid: 'Lab', signal: 70, addresses: ['2001:db8::5/64', '192.0.2.77/24'], management: true }, { interface: 'wlan1', state: 'disconnected' }] };
    expect(statusFromWire(st)).toEqual({
      interfaces: [
        { interface: 'wlan0', state: 'connected', ssid: 'Lab', signal: 70, ipv4: '192.0.2.77/24', profile_id: UUID },
        { interface: 'wlan1', state: 'disconnected', ssid: undefined, signal: undefined, ipv4: undefined, profile_id: undefined },
      ],
      management_interface: 'wlan0',
    });
    expect(statusFromWire(undefined)).toEqual({ interfaces: [], management_interface: undefined });
    expect([...signalsByUuid(st)]).toEqual([[UUID, 70]]);
    expect(scanFromWire({ ssid: 'G', bssid: '02:00:00:00:00:09', signal: 40, channel: 6, freq_mhz: 2437, security: 'none', interface: 'wlan0', known_profile: UUID })).toEqual({
      ssid: 'G',
      bssid: '02:00:00:00:00:09',
      signal: 40,
      channel: 6,
      frequency: 2437,
      security: 'none',
      interface: 'wlan0',
      known_profile: UUID,
    });
    expect(scanFromWire({})).toMatchObject({ ssid: '', signal: 0, security: '' });
  });

  it('maps AP profiles both ways (security names, unknown passphrase, ids)', () => {
    const a = apFromWire({ spec: { id: 'rescue', interface: 'wlan1', ssid: 'csd', security: 'wpa3', channel: 36, country: 'SE', persistent: true }, active: true, state: 'running' });
    expect(a).toEqual({ id: 'rescue', name: 'rescue', interface: 'wlan1', ssid: 'csd', security: 'wpa3-sae', has_passphrase: undefined, passphrase_ref: undefined, channel: 36, band: '5GHz', hidden: false, country: 'SE', persistent: true, active: true, state: 'running' });
    expect(apFromWire({ id: 'bare', security: 'wpa2-wpa3', has_passphrase: true })).toMatchObject({ id: 'bare', security: 'wpa2-wpa3', has_passphrase: true, active: false });
    expect(apFromWire({ spec: { id: 'x', security: 'odd' }, has_passphrase: false })).toMatchObject({ security: 'odd', has_passphrase: false });
    expect(bandOf(undefined)).toBeUndefined();
    expect(bandOf(11)).toBe('2.4GHz');
    expect(apToWire('rescue', { name: 'Rescue', interface: 'wlan1', ssid: 'csd', security: 'wpa2-psk', channel: 6, hidden: true, country: 'se', persistent: true, passphrase: 'ap-pass-1' })).toEqual({
      id: 'rescue',
      interface: 'wlan1',
      ssid: 'csd',
      security: 'wpa2',
      country: 'SE',
      channel: 6,
      hidden: true,
      persistent: true,
      passphrase: 'ap-pass-1',
    });
    expect(apToWire('r', { name: 'r', interface: 'w', ssid: 's', security: 'wpa2-wpa3', passphrase_ref: 'v' })).toEqual({ id: 'r', interface: 'w', ssid: 's', security: 'wpa2-wpa3', country: '', passphrase_ref: 'v' });
    expect(apIdFor('Site AP')).toBe('Site-AP');
    expect(apIdFor('Site AP', ['Site-AP', 'Site-AP-2'])).toBe('Site-AP-3');
    expect(apIdFor('-- ÅP! --')).toBe('AP');
    expect(apIdFor('___')).toBe('ap');
    expect(apIdFor('_x')).toBe('x');
  });

  it('maps roaming status and builds the PUT body (whole fallback block, serve_ui both places, one secret)', () => {
    const r = roamingFromWire({
      config: { fallback: { enabled: true, interface: 'wlan0', ap_profile: 'rescue', address: '192.0.2.1/24', range_start: '192.0.2.10', range_end: '192.0.2.50', after: '2m0s', retry_interval: '5m0s', client_window: '1m0s', serve_ui: true } },
      has_ap_passphrase: true,
      phase: 'client',
      candidates: [{ id: UUID, ssid: 'Lab', last_seen: '2026-01-02T03:04:05Z' }, {}],
      would_win: UUID,
      serve_ui: true,
    });
    expect(r.config.fallback).toMatchObject({ enabled: true, range_start: '192.0.2.10', serve_ui: true });
    expect(r.candidates!.map((c) => c.id)).toEqual([UUID, '']);
    expect(r.phase).toBe('client');
    expect(roamingFromWire(null)).toMatchObject({ config: { fallback: { enabled: false } }, candidates: [], serve_ui: undefined });
    expect(roamingToWire(r.config.fallback, { ap_passphrase: 'fallback-1', ap_passphrase_ref: 'ignored' })).toEqual({
      fallback: { enabled: true, interface: 'wlan0', ap_profile: 'rescue', address: '192.0.2.1/24', range_start: '192.0.2.10', range_end: '192.0.2.50', after: '2m0s', retry_interval: '5m0s', client_window: '1m0s', serve_ui: true },
      serve_ui: true,
      ap_passphrase: 'fallback-1',
    });
    expect(roamingToWire({ enabled: false }, { ap_passphrase_ref: 'v1' })).toEqual({ fallback: { enabled: false, serve_ui: false }, serve_ui: false, ap_passphrase_ref: 'v1' });
  });

  it('parses durations and splits bulk batches', () => {
    expect(['2m0s', '120s', '1h0m0s', '1m30s', '500ms', '', undefined, '2 minutes', '5x'].map(durationSeconds)).toEqual([120, 120, 3600, 90, 1, NaN, NaN, NaN, NaN]);
    expect(chunks([1, 2, 3, 4, 5], 2)).toEqual([[1, 2], [3, 4], [5]]);
    expect(chunks([])).toEqual([]);
    expect(chunks(Array.from({ length: 33 }, (_, i) => i)).map((c) => c.length)).toEqual([32, 1]);
  });

  it('mock helpers mirror the agent (strict fields, Go durations)', () => {
    expect(unknownField({ ssid: 'a', passphrase_ref: 'r', serve_ui: true }, ['ssid'])).toBeUndefined();
    expect(unknownField({ ssid: 'a', ap_profile_id: 'x' }, ['ssid'])).toBe('ap_profile_id');
    expect([45, 120, 300, 3600, 3725].map(goDuration)).toEqual(['45s', '2m0s', '5m0s', '1h0m0s', '1h2m5s']);
    expect([parseDur('1h2m5s'), parseDur('250ms'), parseDur(5), parseDur('x')]).toEqual([3725, 0.25, NaN, NaN]);
  });
});
