// Wireless (roaming client networks, scan, AP profiles, fallback AP) — view
// models, calls and pure logic. Backend (agent wificlient/wifiap proxied by
// csd-app): /api/v1/network/wifi/*, /api/v1/services/wifiap/profiles/*,
// /api/v1/network/transactions/{id}/confirm|revert. Wire shapes and the
// request field lists live in wifiWire.ts.
// Passphrases are WRITE-ONLY: sent once (stored in the vault server-side) or
// referenced by vault secret id; never read back (only has_passphrase).

import { api } from '../../state/services';
import { enc, get, list, post, put } from '../policy/lib/http';
import {
  apFromWire,
  apToWire,
  chunks,
  durationSeconds,
  FALLBACK_LIMITS,
  profileFromWire,
  profileToWire,
  radioFromWire,
  roamingFromWire,
  roamingToWire,
  scanFromWire,
  signalsByUuid,
  statusFromWire,
  type BulkItem,
  type FallbackConfig,
  type ProfileExport,
  type RoamingSecret,
  type RoamingStatus,
} from './wifiWire';

export type { BulkItem, FallbackConfig, RoamingStatus, RoamingSecret } from './wifiWire';

export type WifiSecurity = 'none' | 'wpa2-psk' | 'wpa3-sae' | 'wpa2-enterprise' | 'wpa3-enterprise';
export const EDITABLE_SECURITY: WifiSecurity[] = ['none', 'wpa2-psk', 'wpa3-sae'];
export const SECURITY_LABEL: Record<string, string> = {
  none: 'Open',
  'wpa2-psk': 'WPA2-PSK',
  'wpa3-sae': 'WPA3-SAE',
  'wpa2-enterprise': 'WPA2-Enterprise',
  'wpa3-enterprise': 'WPA3-Enterprise',
};

export function isEnterprise(s: string | undefined): boolean {
  return !!s && /enterprise|eap/i.test(s);
}
export function needsPassphrase(s: string | undefined): boolean {
  return s === 'wpa2-psk' || s === 'wpa3-sae';
}

export interface WifiInterface {
  name: string;
  driver?: string;
  /** PROVISIONAL capability block */
  capabilities?: { sta?: boolean; ap?: boolean; ap_sta_concurrent?: boolean; bands?: string[] };
  mode?: string;
  state?: string;
  management?: boolean;
}

export interface Ipv4Config {
  method: 'auto' | 'manual';
  address?: string;
  gateway?: string;
  dns?: string[];
}

export interface WifiProfile {
  /** NetworkManager connection UUID. */
  id: string;
  name?: string;
  ssid: string;
  hidden: boolean;
  security: WifiSecurity | string;
  has_passphrase: boolean;
  passphrase_ref?: string;
  autoconnect: boolean;
  priority: number;
  interface: string;
  ipv4: Ipv4Config;
  active: boolean;
  signal?: number;
  is_management: boolean;
  /** wire: `managed` — false for netplan / other NetworkManager connections (read-only until adopted). */
  csd_managed: boolean;
  /** True when the profile is not bound to a device ("" on the wire: any Wi-Fi device). */
  any_interface?: boolean;
  storage?: string;
}

/** Write body: one-time `passphrase` (vault-stored by the server) or `passphrase_ref`. */
export interface WifiProfileInput {
  name?: string;
  ssid: string;
  hidden: boolean;
  security: WifiSecurity | string;
  autoconnect: boolean;
  priority?: number;
  interface: string;
  ipv4: Ipv4Config;
  passphrase?: string;
  passphrase_ref?: string;
}

export interface ScanResult {
  ssid: string;
  bssid?: string;
  signal: number;
  channel?: number;
  frequency?: number;
  security: string;
  interface?: string;
  known_profile?: string;
}

export interface WifiStatus {
  interfaces?: { interface: string; state?: string; ssid?: string; signal?: number; ipv4?: string; profile_id?: string }[];
  /** PROVISIONAL: interface the UI is reached through (if Wi-Fi) */
  management_interface?: string;
}

export interface Transaction {
  id: string;
  expires_at: string;
  interface?: string;
  /** /network/transactions lists interface and Wi-Fi transactions together. */
  kind?: 'iface' | 'wifi' | string;
  /** Interface transactions carry `deadline` instead of `expires_at`. */
  deadline?: string;
  description?: string;
  state?: string;
}

export interface ApProfile {
  /** wifiap profile id (also shown as its name). */
  id: string;
  name: string;
  interface: string;
  ssid: string;
  security: WifiSecurity | string;
  /** Unknown (undefined) for listed profiles: the passphrase lives in the vault only. */
  has_passphrase?: boolean;
  passphrase_ref?: string;
  channel?: number;
  band?: string;
  hidden?: boolean;
  country?: string;
  persistent?: boolean;
  active: boolean;
  state?: string;
}
export interface ApProfileInput {
  /** Display name; a new profile's id is derived from it. */
  name: string;
  interface: string;
  ssid: string;
  security: WifiSecurity | string;
  channel?: number;
  hidden?: boolean;
  /** ISO 3166-1 alpha-2 regulatory domain (required by the agent). */
  country?: string;
  persistent?: boolean;
  passphrase?: string;
  passphrase_ref?: string;
}

/** Back-compat alias for the roaming view (GET /network/wifi/roaming). */
export type RoamingConfig = RoamingStatus;

export type WriteResult<T> = T | { transaction: Transaction } | undefined;

export function txnOf<T>(r: WriteResult<T>): Transaction | null {
  if (r && typeof r === 'object' && 'transaction' in r && r.transaction && typeof (r.transaction as Transaction).id === 'string') return r.transaction as Transaction;
  return null;
}

const W = '/network/wifi';
const AP = '/services/wifiap/profiles';

export interface BulkOutcome {
  items: BulkItem[];
  created: number;
  errors: { index: number; name: string; error: string }[];
}

export const wifiApi = {
  interfaces: async () => (await list<unknown>(`${W}/interfaces`)).map(radioFromWire),
  status: async () => statusFromWire(await get<unknown>(`${W}/status`)),
  scan: async (iface?: string) => (await list<unknown>(`${W}/scan`, { interface: iface })).map(scanFromWire),
  /** Profiles with the live signal of the active ones (from /status). */
  profiles: async () => {
    const [ps, st] = await Promise.all([list<unknown>(`${W}/profiles`), get<unknown>(`${W}/status`).catch(() => null)]);
    const sig = signalsByUuid(st);
    return ps.map((p) => profileFromWire(p, sig));
  },
  create: (p: WifiProfileInput) => post<WriteResult<WifiProfile>>(`${W}/profiles`, profileToWire(p)),
  update: (id: string, p: WifiProfileInput) => put<WriteResult<WifiProfile>>(`${W}/profiles/${enc(id)}`, profileToWire(p)),
  remove: (id: string) => api().del<WriteResult<void>>(`${W}/profiles/${enc(id)}`),
  connect: (id: string) => post<WriteResult<WifiProfile>>(`${W}/profiles/${enc(id)}/connect`, {}),
  disconnect: (id: string) => post<WriteResult<WifiProfile>>(`${W}/profiles/${enc(id)}/disconnect`, {}),
  /** Take over a connection csd does not manage yet (netplan / other NetworkManager profile). Ids are NM UUIDs. */
  adopt: (id: string) => post<WriteResult<WifiProfile>>(`${W}/profiles/${enc(id)}/adopt`, {}),
  /** Every csd-managed profile exactly once, most preferred first (see orderIds). Returns the reordered profiles. */
  order: (ids: string[]) => put<WriteResult<unknown>>(`${W}/profiles/order`, { ids }),
  /** Bulk create in batches of ≤ 32 (the agent limit); per-item results. */
  bulk: async (profiles: WifiProfileInput[]): Promise<BulkOutcome> => {
    const out: BulkOutcome = { items: [], created: 0, errors: [] };
    let base = 0;
    for (const batch of chunks(profiles)) {
      const r = await post<{ items?: BulkItem[] } | BulkItem[]>(`${W}/profiles/bulk`, { profiles: batch.map(profileToWire) });
      const items = Array.isArray(r) ? r : (r?.items ?? []);
      items.forEach((it, i) => {
        out.items.push(it);
        if (it.error) out.errors.push({ index: base + i, name: it.name, error: it.error.message ?? it.error.code ?? 'failed' });
        else out.created++;
      });
      base += batch.length;
    }
    return out;
  },
  /** csd-managed profiles as importable requests (no passphrases). */
  exportProfiles: () => get<ProfileExport>(`${W}/profiles/export`),
  roaming: async () => roamingFromWire(await get<unknown>(`${W}/roaming`)),
  putRoaming: async (f: FallbackConfig, secret?: RoamingSecret) => roamingFromWire(await put<unknown>(`${W}/roaming`, roamingToWire(f, secret))),
  confirmTxn: (id: string) => post<void>(`/network/transactions/${enc(id)}/confirm`, {}),
  revertTxn: (id: string) => post<void>(`/network/transactions/${enc(id)}/revert`, {}),
  /** Pending interface and Wi-Fi transactions (kind "iface" | "wifi"). */
  pendingTxns: () => list<Transaction>('/network/transactions', { state: 'pending' }),
  apProfiles: async () => (await list<unknown>(AP)).map(apFromWire),
  /** Create = PUT with a new client-chosen id (see apIdFor). */
  createAp: async (id: string, p: ApProfileInput) => put<WriteResult<ApProfile>>(`${AP}/${enc(id)}`, apToWire(id, p)),
  updateAp: (id: string, p: ApProfileInput) => put<WriteResult<ApProfile>>(`${AP}/${enc(id)}`, apToWire(id, p)),
  deleteAp: (id: string) => api().del<void>(`${AP}/${enc(id)}`),
  activateAp: (id: string) => post<WriteResult<ApProfile>>(`${AP}/${enc(id)}/activate`, {}),
  deactivateAp: (id: string) => post<WriteResult<ApProfile>>(`${AP}/${enc(id)}/deactivate`, {}),
};

export const DEFAULT_TXN_SECONDS = 90;

// ---------------------------------------------------------------- logic

/** 0–4 bars from dBm (negative) or percent (0–100). */
export function signalBars(s: number | undefined): number {
  if (s === undefined || Number.isNaN(s)) return 0;
  if (s < 0) return s >= -55 ? 4 : s >= -65 ? 3 : s >= -75 ? 2 : s >= -85 ? 1 : 0;
  return Math.max(0, Math.min(4, Math.ceil(s / 25)));
}

/** The order endpoint wants every csd-managed profile exactly once (and nothing else). */
export function orderIds(ordered: WifiProfile[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const p of ordered) {
    if (p.csd_managed === false || seen.has(p.id)) continue;
    seen.add(p.id);
    out.push(p.id);
  }
  return out;
}

export function byPriority(ps: WifiProfile[]): WifiProfile[] {
  return [...ps].sort((a, b) => b.priority - a.priority);
}

/** Highest-priority autoconnect profile in range, per interface ("highest available wins"). */
export function wouldConnect(ordered: WifiProfile[], inRange: Set<string>): Map<string, string> {
  const out = new Map<string, string>();
  for (const p of ordered) {
    if (!p.autoconnect || out.has(p.interface)) continue;
    if (p.active || inRange.has(p.ssid)) out.set(p.interface, p.id);
  }
  return out;
}

/** Priorities for an ordered id list: first = highest. */
export function prioritiesFor(ids: string[]): Map<string, number> {
  return new Map(ids.map((id, i) => [id, (ids.length - i) * 10]));
}

export function moveItem<T>(arr: T[], from: number, to: number): T[] {
  if (from === to || from < 0 || to < 0 || from >= arr.length || to >= arr.length) return arr;
  const n = [...arr];
  const [x] = n.splice(from, 1);
  n.splice(to, 0, x!);
  return n;
}

export function isActiveManagement(p: WifiProfile): boolean {
  return p.is_management && p.active;
}

/** Deleting is blocked for the management network when no other saved network can take over on its interface. */
export function canDelete(p: WifiProfile, all: WifiProfile[]): boolean {
  if (!p.is_management) return true;
  return all.some((o) => o.id !== p.id && o.interface === p.interface && o.autoconnect);
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
export function isIpv4(s: string): boolean {
  return IPV4.test(s.trim());
}

export function validateProfile(p: WifiProfileInput, existing: WifiProfile | undefined, all: WifiProfile[]): string | null {
  const ssid = p.ssid;
  if (!ssid.trim()) return 'SSID is required';
  if (new TextEncoder().encode(ssid).length > 32) return 'SSID is at most 32 bytes';
  if (all.some((o) => o.id !== existing?.id && o.ssid === ssid && o.interface === p.interface)) return `“${ssid}” is already saved for ${p.interface || 'this interface'}`;
  if (!p.interface && !existing?.any_interface) return 'Choose an interface';
  if (isEnterprise(p.security) && !existing) return 'Enterprise networks cannot be added here';
  if (needsPassphrase(p.security)) {
    const has = !!p.passphrase || !!p.passphrase_ref || (!!existing?.has_passphrase && existing.security === p.security);
    if (!has) return 'A passphrase is required for this security mode';
    if (p.passphrase !== undefined && p.passphrase !== '' && (p.passphrase.length < 8 || p.passphrase.length > 63)) return 'Passphrase must be 8–63 characters';
  }
  if (p.ipv4.method === 'manual') {
    const m = /^(.+)\/(\d{1,2})$/.exec(p.ipv4.address ?? '');
    if (!m || !isIpv4(m[1]!) || Number(m[2]) > 32) return 'Address must be IPv4/prefix, e.g. 192.0.2.50/24';
    if (p.ipv4.gateway && !isIpv4(p.ipv4.gateway)) return 'Gateway must be an IPv4 address';
    for (const d of p.ipv4.dns ?? []) if (!isIpv4(d)) return `DNS “${d}” is not an IPv4 address`;
  }
  return null;
}

export function validateAp(p: ApProfileInput, existing?: ApProfile): string | null {
  if (!p.name.trim()) return 'Name is required';
  if (!p.ssid.trim() || new TextEncoder().encode(p.ssid).length > 32) return 'SSID is required (≤ 32 bytes)';
  if (!p.interface) return 'Choose a radio';
  if (!['wpa2-psk', 'wpa3-sae', 'wpa2-wpa3'].includes(String(p.security))) return 'An access point must use WPA2 or WPA3';
  if (!/^[A-Z]{2}$/.test((p.country ?? '').toUpperCase())) return 'Country is required (two letters, e.g. SE)';
  // has_passphrase is unknown for listed profiles (vault only): only a brand-new profile must bring one.
  if (!existing && !p.passphrase && !p.passphrase_ref) return 'A passphrase is required';
  if (p.passphrase && (p.passphrase.length < 8 || p.passphrase.length > 63)) return 'Passphrase must be 8–63 characters';
  return null;
}

/** serve_ui from the roaming view (config.fallback or top level); false unless explicitly true. */
export function roamingServeUi(r: Pick<RoamingStatus, 'config' | 'serve_ui'>): boolean {
  const f = r.config?.fallback?.serve_ui;
  return f === true || (f === undefined && r.serve_ui === true);
}

const IPV4_HOST = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/;

export function validateRoaming(f: FallbackConfig, aps: ApProfile[]): string | null {
  if (!f.enabled) return null;
  if (!f.interface) return 'Choose the client radio the fallback AP replaces';
  const ap = aps.find((a) => a.id === f.ap_profile);
  if (!ap) return 'Choose the access point profile to start';
  if (!['wpa2-psk', 'wpa3-sae', 'wpa2-wpa3'].includes(String(ap.security))) return 'The fallback AP must be secured with a passphrase';
  const m = IPV4_HOST.exec(f.address ?? '');
  if (!m || m.slice(1, 5).some((o) => Number(o) > 255) || Number(m[5]) < 8 || Number(m[5]) > 30) return 'AP address must be an IPv4 host address with prefix /8–/30, e.g. 192.0.2.1/24';
  for (const [k, label] of [
    ['after', 'Start after'],
    ['retry_interval', 'Retry interval'],
    ['client_window', 'Client window'],
  ] as const) {
    const v = durationSeconds(f[k] ?? `${FALLBACK_LIMITS[k].def}s`);
    const { lo, hi } = FALLBACK_LIMITS[k];
    if (!Number.isFinite(v) || v < lo || v > hi) return `${label} must be ${lo}–${hi} s`;
  }
  return null;
}

// ---------------------------------------------------------------- import/export

export interface ImportRow {
  line: number;
  input?: WifiProfileInput;
  error?: string;
}

const SEC_ALIASES: Record<string, WifiSecurity> = {
  none: 'none',
  open: 'none',
  wpa2: 'wpa2-psk',
  'wpa2-psk': 'wpa2-psk',
  psk: 'wpa2-psk',
  wpa3: 'wpa3-sae',
  sae: 'wpa3-sae',
  'wpa3-sae': 'wpa3-sae',
};

function splitCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    if (q) {
      if (c === '"' && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else if (c === '"') q = false;
      else cur += c;
    } else if (c === '"') q = true;
    else if (c === ',' || c === '\t') {
      out.push(cur);
      cur = '';
    } else cur += c;
  }
  out.push(cur);
  return out.map((s) => s.trim());
}

/**
 * Parse a pasted list: CSV/TSV `ssid,security[,passphrase[,hidden]]` (header row
 * optional) or a JSON array of {ssid, security, passphrase?, hidden?}.
 */
export function parseImport(text: string, iface: string): ImportRow[] {
  const t = text.trim();
  if (!t) return [];
  const mk = (line: number, ssid: string, sec: string, pass?: string, hidden?: boolean): ImportRow => {
    const security = SEC_ALIASES[(sec || 'wpa2-psk').toLowerCase()];
    if (!ssid) return { line, error: 'missing SSID' };
    if (!security) return { line, error: `unsupported security “${sec}”` };
    if (pass && (pass.length < 8 || pass.length > 63)) return { line, error: 'passphrase must be 8–63 characters' };
    return { line, input: { ssid, security, hidden: !!hidden, autoconnect: true, interface: iface, ipv4: { method: 'auto' }, ...(pass ? { passphrase: pass } : {}) } };
  };
  if (t.startsWith('[')) {
    try {
      const arr = JSON.parse(t) as unknown;
      if (!Array.isArray(arr)) return [{ line: 1, error: 'JSON must be an array' }];
      return arr.map((o, i) => {
        const r = (o ?? {}) as Record<string, unknown>;
        return mk(i + 1, String(r.ssid ?? ''), String(r.security ?? ''), r.passphrase ? String(r.passphrase) : undefined, r.hidden === true);
      });
    } catch (e) {
      return [{ line: 1, error: `invalid JSON: ${(e as Error).message}` }];
    }
  }
  const rows: ImportRow[] = [];
  t.split(/\r?\n/).forEach((raw, i) => {
    if (!raw.trim() || raw.trim().startsWith('#')) return;
    const [ssid = '', sec = '', pass, hidden] = splitCsvLine(raw);
    if (i === 0 && ssid.toLowerCase() === 'ssid') return;
    rows.push(mk(i + 1, ssid, sec, pass || undefined, /^(1|true|yes|hidden)$/i.test(hidden ?? '')));
  });
  return rows;
}

function csvCell(s: string): string {
  return /[",\t\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** Export without passphrases (they cannot be read back anyway). */
export function exportProfiles(ps: WifiProfile[]): string {
  const lines = ['ssid,security,hidden,autoconnect,priority,interface,ipv4'];
  for (const p of byPriority(ps)) {
    lines.push([csvCell(p.ssid), p.security, String(p.hidden), String(p.autoconnect), String(p.priority), p.interface, p.ipv4.method === 'manual' ? `manual ${p.ipv4.address ?? ''}` : 'auto'].join(','));
  }
  return lines.join('\n') + '\n';
}

export function toInput(p: WifiProfile): WifiProfileInput {
  return { ...(p.name && p.name !== p.ssid ? { name: p.name } : {}), ssid: p.ssid, hidden: p.hidden, security: p.security, autoconnect: p.autoconnect, priority: p.priority, interface: p.any_interface ? '' : p.interface, ipv4: { ...p.ipv4, dns: p.ipv4.dns ? [...p.ipv4.dns] : undefined }, passphrase_ref: p.passphrase_ref };
}
