// Wire layer for the Wi-Fi API as csd-app proxies it from the host agent
// (internal/agent/netsvc/wificlient, internal/agent/netsvc/wifiap,
// internal/app/netapi/wifi*.go). The agent rejects unknown request fields, so
// every outgoing body is built from an explicit field list — never by
// spreading a view model. Incoming shapes are mapped to the view models in
// wifi.ts; unknown fields are ignored and missing ones are tolerated.

import type { ApProfile, ApProfileInput, Ipv4Config, ScanResult, WifiInterface, WifiProfile, WifiProfileInput, WifiStatus } from './wifi';

type Json = Record<string, unknown>;
const obj = (v: unknown): Json => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Json) : {});
const str = (v: unknown): string | undefined => (typeof v === 'string' && v !== '' ? v : undefined);
const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

// ---------------------------------------------------------------- client profiles

/** wificlient.Profile → view model. */
export function profileFromWire(v: unknown, signalByUuid: Map<string, number> = new Map()): WifiProfile {
  const p = obj(v);
  const ip = obj(p.ipv4);
  const ipv4: Ipv4Config = { method: ip.method === 'manual' ? 'manual' : 'auto' };
  if (str(ip.address)) ipv4.address = str(ip.address);
  if (str(ip.gateway)) ipv4.gateway = str(ip.gateway);
  if (Array.isArray(ip.dns)) ipv4.dns = ip.dns.filter((d): d is string => typeof d === 'string');
  const id = String(p.id ?? '');
  return {
    id,
    name: str(p.name),
    ssid: String(p.ssid ?? ''),
    hidden: p.hidden === true,
    security: String(p.security ?? 'none'),
    has_passphrase: p.has_passphrase === true,
    passphrase_ref: str(p.passphrase_ref),
    autoconnect: p.autoconnect !== false,
    priority: num(p.autoconnect_priority) ?? num(p.priority) ?? 0,
    // "" = any Wi-Fi device; the active device is the better grouping key then.
    interface: str(p.interface) ?? str(p.active_device) ?? '',
    any_interface: !str(p.interface),
    ipv4,
    active: p.active === true,
    signal: signalByUuid.get(id) ?? num(p.signal),
    is_management: p.is_management === true,
    csd_managed: typeof p.managed === 'boolean' ? p.managed : p.csd_managed !== false,
    storage: str(p.storage),
  };
}

/** View input → wificlient.ProfileRequest (+ passphrase_ref, resolved by the proxy). */
export function profileToWire(i: WifiProfileInput): Json {
  const ipv4: Json = { method: i.ipv4.method === 'manual' ? 'manual' : 'auto' };
  if (ipv4.method === 'manual') {
    if (i.ipv4.address) ipv4.address = i.ipv4.address;
    if (i.ipv4.gateway) ipv4.gateway = i.ipv4.gateway;
  }
  const dns = (i.ipv4.dns ?? []).filter(Boolean);
  if (dns.length) ipv4.dns = dns;
  const out: Json = { ssid: i.ssid, security: i.security, ipv4 };
  if (i.name) out.name = i.name;
  if (i.hidden) out.hidden = true;
  out.autoconnect = i.autoconnect !== false;
  if (typeof i.priority === 'number') out.priority = Math.max(-999, Math.min(999, Math.round(i.priority)));
  if (i.interface) out.interface = i.interface;
  if (i.passphrase) out.passphrase = i.passphrase;
  else if (i.passphrase_ref) out.passphrase_ref = i.passphrase_ref;
  return out;
}

// ---------------------------------------------------------------- radios / status / scan

/** wificlient.Radio → view model. */
export function radioFromWire(v: unknown): WifiInterface {
  const r = obj(v);
  const modes = arr(r.modes).filter((m): m is string => typeof m === 'string');
  return {
    name: String(r.interface ?? r.name ?? ''),
    driver: str(r.driver) ?? str(r.phy),
    capabilities: {
      sta: modes.length ? modes.some((m) => /managed|station/i.test(m)) : true,
      ap: r.supports_ap === true || modes.some((m) => m.toUpperCase() === 'AP'),
      ap_sta_concurrent: r.concurrent_ap_station === true,
      bands: arr(r.bands).filter((b): b is string => typeof b === 'string'),
    },
    state: str(r.nm_state),
    management: r.management === true,
  };
}

/** wificlient.Status {devices:[…]} → view model. */
export function statusFromWire(v: unknown): WifiStatus {
  const s = obj(v);
  const devices = arr(s.devices).map(obj);
  return {
    interfaces: devices.map((d) => ({
      interface: String(d.interface ?? ''),
      state: str(d.state),
      ssid: str(d.ssid),
      signal: num(d.signal),
      ipv4: str(arr(d.addresses).find((a) => typeof a === 'string' && !a.includes(':'))),
      profile_id: str(d.connection_uuid),
    })),
    management_interface: str(devices.find((d) => d.management === true)?.interface),
  };
}

/** Signal per active profile UUID (status devices), for the profile list. */
export function signalsByUuid(st: unknown): Map<string, number> {
  const m = new Map<string, number>();
  for (const d of arr(obj(st).devices).map(obj)) {
    const u = str(d.connection_uuid);
    const s = num(d.signal);
    if (u && s !== undefined) m.set(u, s);
  }
  return m;
}

/** wificlient.ScanResult → view model (signal 0..100). */
export function scanFromWire(v: unknown): ScanResult {
  const s = obj(v);
  return {
    ssid: String(s.ssid ?? ''),
    bssid: str(s.bssid),
    signal: num(s.signal) ?? 0,
    channel: num(s.channel),
    frequency: num(s.freq_mhz) ?? num(s.frequency),
    security: String(s.security ?? ''),
    interface: str(s.interface),
    known_profile: str(s.known_profile),
  };
}

// ---------------------------------------------------------------- AP profiles (wifiap)

const AP_SEC_FROM: Record<string, string> = { wpa2: 'wpa2-psk', wpa3: 'wpa3-sae', 'wpa2-wpa3': 'wpa2-wpa3' };
const AP_SEC_TO: Record<string, string> = { 'wpa2-psk': 'wpa2', 'wpa3-sae': 'wpa3', 'wpa2-wpa3': 'wpa2-wpa3', wpa2: 'wpa2', wpa3: 'wpa3' };
/** AP security choices (the agent has no open AP). */
export const AP_SECURITY = ['wpa2-psk', 'wpa3-sae', 'wpa2-wpa3'] as const;
export const AP_SECURITY_LABEL: Record<string, string> = { 'wpa2-psk': 'WPA2-PSK', 'wpa3-sae': 'WPA3-SAE', 'wpa2-wpa3': 'WPA2/WPA3 transition' };
/** wifiap profile ids. */
export const AP_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;

export function bandOf(ch: number | undefined): string | undefined {
  if (!ch) return undefined;
  return ch <= 14 ? '2.4GHz' : '5GHz';
}

/** wifiap.ProfileStatus {spec, active, state} (or a bare spec) → view model. */
export function apFromWire(v: unknown): ApProfile {
  const w = obj(v);
  const s = w.spec ? obj(w.spec) : w;
  const ch = num(s.channel);
  const sec = String(s.security ?? '');
  const has = typeof w.has_passphrase === 'boolean' ? w.has_passphrase : typeof s.has_passphrase === 'boolean' ? s.has_passphrase : undefined;
  return {
    id: String(s.id ?? ''),
    name: String(s.id ?? ''),
    interface: String(s.interface ?? ''),
    ssid: String(s.ssid ?? ''),
    security: AP_SEC_FROM[sec] ?? sec,
    has_passphrase: has,
    passphrase_ref: str(w.passphrase_ref) ?? str(s.passphrase_ref),
    channel: ch,
    band: bandOf(ch),
    hidden: s.hidden === true,
    country: str(s.country),
    persistent: s.persistent === true,
    active: w.active === true,
    state: str(w.state),
  };
}

/** Derive a wifiap id from a display name (letters, digits, - and _). */
export function apIdFor(name: string, taken: Iterable<string> = []): string {
  const used = new Set(taken);
  let base = name
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^A-Za-z0-9_-]+/g, '-')
    .replace(/^[-_]+|[-_]+$/g, '')
    .slice(0, 56);
  if (!base || !/^[A-Za-z0-9]/.test(base)) base = `ap${base ? '-' + base : ''}`;
  let id = base;
  for (let n = 2; used.has(id); n++) id = `${base}-${n}`;
  return id;
}

/** View input → wifiap.Spec (+ passphrase | passphrase_ref, stored in the vault by the proxy). */
export function apToWire(id: string, i: ApProfileInput): Json {
  const out: Json = { id, interface: i.interface, ssid: i.ssid, security: AP_SEC_TO[i.security] ?? i.security, country: (i.country ?? '').toUpperCase() };
  if (i.channel) out.channel = i.channel;
  if (i.hidden) out.hidden = true;
  if (i.persistent) out.persistent = true;
  if (i.passphrase) out.passphrase = i.passphrase;
  else if (i.passphrase_ref) out.passphrase_ref = i.passphrase_ref;
  return out;
}

// ---------------------------------------------------------------- roaming

export interface FallbackConfig {
  enabled: boolean;
  /** Client radio the fallback AP replaces (e.g. wlan0). */
  interface?: string;
  /** wifiap profile id. */
  ap_profile?: string;
  /** Gateway address on the fallback AP, e.g. 192.0.2.1/24. */
  address?: string;
  range_start?: string;
  range_end?: string;
  /** Go durations: after 30s..1h (default 2m), retry_interval 1m..24h (default 5m), client_window 20s..10m (default 1m). */
  after?: string;
  retry_interval?: string;
  client_window?: string;
  /** App-side opt-in: also serve the web UI/API on the fallback AP address. */
  serve_ui?: boolean;
}

export interface RoamingCandidate {
  id: string;
  name?: string;
  ssid: string;
  priority?: number;
  managed?: boolean;
  in_range?: boolean;
  last_seen?: string;
  signal?: number;
  active?: boolean;
}

/** GET /network/wifi/roaming (wificlient.RoamingStatus + app-side serve_ui). */
export interface RoamingStatus {
  config: { fallback: FallbackConfig };
  has_ap_passphrase?: boolean;
  phase?: 'disabled' | 'client' | 'ap' | 'probe' | 'suspended' | string;
  phase_since?: string;
  connected?: boolean;
  active_profile?: string;
  fallback_active?: boolean;
  fallback_interface?: string;
  fallback_address?: string;
  concurrent_ap_station?: boolean;
  last_scan?: string;
  candidates?: RoamingCandidate[];
  would_win?: string;
  last_error?: string;
  serve_ui?: boolean;
}

export const FALLBACK_LIMITS = {
  after: { lo: 30, hi: 3600, def: 120 },
  retry_interval: { lo: 60, hi: 86400, def: 300 },
  client_window: { lo: 20, hi: 600, def: 60 },
} as const;

export function roamingFromWire(v: unknown): RoamingStatus {
  const r = obj(v);
  const f = obj(obj(r.config).fallback);
  const fallback: FallbackConfig = { enabled: f.enabled === true };
  for (const k of ['interface', 'ap_profile', 'address', 'range_start', 'range_end', 'after', 'retry_interval', 'client_window'] as const) {
    const s = str(f[k]);
    if (s) fallback[k] = s;
  }
  if (typeof f.serve_ui === 'boolean') fallback.serve_ui = f.serve_ui;
  return {
    ...(r as Partial<RoamingStatus>),
    config: { fallback },
    candidates: arr(r.candidates).map(obj).map((c) => ({ ...(c as unknown as RoamingCandidate), id: String(c.id ?? ''), ssid: String(c.ssid ?? '') })),
    serve_ui: typeof r.serve_ui === 'boolean' ? r.serve_ui : undefined,
  };
}

export interface RoamingSecret {
  /** One-time plaintext (vault-stored by the proxy). */
  ap_passphrase?: string;
  /** Vault secret id. */
  ap_passphrase_ref?: string;
}

/** PUT /network/wifi/roaming body. The fallback block is replaced as a whole, so range_* are sent back. */
export function roamingToWire(f: FallbackConfig, secret: RoamingSecret = {}): Json {
  const fallback: Json = { enabled: f.enabled };
  for (const k of ['interface', 'ap_profile', 'address', 'range_start', 'range_end', 'after', 'retry_interval', 'client_window'] as const) {
    if (f[k]) fallback[k] = f[k];
  }
  const serve_ui = f.serve_ui === true;
  fallback.serve_ui = serve_ui;
  const out: Json = { fallback, serve_ui };
  if (secret.ap_passphrase) out.ap_passphrase = secret.ap_passphrase;
  else if (secret.ap_passphrase_ref) out.ap_passphrase_ref = secret.ap_passphrase_ref;
  return out;
}

/** Go duration → whole seconds ("2m0s" → 120); NaN when unparseable. */
export function durationSeconds(d: string | undefined): number {
  if (!d) return NaN;
  const re = /(\d+(?:\.\d+)?)(ms|h|m|s)/g;
  let total = 0;
  let seen = '';
  let m: RegExpExecArray | null;
  while ((m = re.exec(d))) {
    seen += m[0];
    const n = Number(m[1]);
    total += m[2] === 'h' ? n * 3600 : m[2] === 'm' ? n * 60 : m[2] === 's' ? n : n / 1000;
  }
  return seen === d ? Math.round(total) : NaN;
}

// ---------------------------------------------------------------- bulk / export

export const MAX_BULK = 32;

export interface BulkItem {
  name: string;
  id?: string;
  error?: { code?: string; message?: string };
  passphrase_ref?: string;
  has_passphrase?: boolean;
}

export function chunks<T>(xs: T[], n = MAX_BULK): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < xs.length; i += n) out.push(xs.slice(i, i + n));
  return out;
}

/** GET /network/wifi/profiles/export: {version, profiles: ProfileRequest[]} (no passphrases). */
export interface ProfileExport {
  version: number;
  profiles: Json[];
}
