// Wireless (roaming client networks, scan, AP profiles, fallback AP) — wire
// types, calls and pure logic. Backend: /api/v1/network/wifi/*,
// /api/v1/services/wifiap, /api/v1/network/transactions/{id}/confirm|revert.
// Passphrases are WRITE-ONLY: sent once (stored in the vault server-side) or
// referenced by vault secret id; never read back (only has_passphrase).

import { api } from '../../state/services';
import { del, enc, get, list, post, put } from '../policy/lib/http';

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
}

export interface Ipv4Config {
  method: 'auto' | 'manual';
  address?: string;
  gateway?: string;
  dns?: string[];
}

export interface WifiProfile {
  id: string;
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
  csd_managed: boolean;
}

/** Write body: one-time `passphrase` (vault-stored by the server) or `passphrase_ref`. */
export interface WifiProfileInput {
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
  id: string;
  name: string;
  interface: string;
  ssid: string;
  security: WifiSecurity | string;
  has_passphrase: boolean;
  passphrase_ref?: string;
  channel?: number;
  band?: string;
  hidden?: boolean;
  country?: string;
  address_cidr?: string;
  active: boolean;
}
export type ApProfileInput = Omit<ApProfile, 'id' | 'active' | 'has_passphrase'> & { passphrase?: string };

export interface RoamingConfig {
  fallback: {
    enabled: boolean;
    ap_profile_id?: string;
    timeout_s: number;
    retry_interval_s: number;
    /** Opt-in: also bind the web UI/API listener on the fallback AP address (default false). */
    serve_ui?: boolean;
  };
  /** Same flag at the top level of the roaming body; the UI writes both. */
  serve_ui?: boolean;
  status?: { state?: 'client' | 'fallback_ap' | 'searching'; last_seen?: Record<string, string>; candidate?: string };
}

export type WriteResult<T> = T | { transaction: Transaction } | undefined;

export function txnOf<T>(r: WriteResult<T>): Transaction | null {
  if (r && typeof r === 'object' && 'transaction' in r && r.transaction && typeof (r.transaction as Transaction).id === 'string') return r.transaction as Transaction;
  return null;
}

const W = '/network/wifi';

export const wifiApi = {
  interfaces: () => list<WifiInterface>(`${W}/interfaces`),
  status: () => get<WifiStatus>(`${W}/status`),
  scan: (iface?: string) => list<ScanResult>(`${W}/scan`, { interface: iface }),
  profiles: () => list<WifiProfile>(`${W}/profiles`),
  create: (p: WifiProfileInput) => post<WriteResult<WifiProfile>>(`${W}/profiles`, p),
  update: (id: string, p: WifiProfileInput) => put<WriteResult<WifiProfile>>(`${W}/profiles/${enc(id)}`, p),
  remove: (id: string) => api().del<WriteResult<void>>(`${W}/profiles/${enc(id)}`),
  connect: (id: string) => post<WriteResult<WifiProfile>>(`${W}/profiles/${enc(id)}/connect`, {}),
  disconnect: (id: string) => post<WriteResult<WifiProfile>>(`${W}/profiles/${enc(id)}/disconnect`, {}),
  /** Take over a connection csd does not manage yet (netplan / other NetworkManager profile). Ids are NM UUIDs. */
  adopt: (id: string) => post<WriteResult<WifiProfile>>(`${W}/profiles/${enc(id)}/adopt`, {}),
  order: (ids: string[]) => put<WriteResult<{ ids: string[] }>>(`${W}/profiles/order`, { ids }),
  bulk: (profiles: WifiProfileInput[]) => post<{ created?: number; profiles?: WifiProfile[]; errors?: { index: number; error: string }[] }>(`${W}/profiles/bulk`, { profiles }),
  roaming: () => get<RoamingConfig>(`${W}/roaming`),
  putRoaming: (r: RoamingConfig) => {
    const serve_ui = roamingServeUi(r);
    return put<RoamingConfig>(`${W}/roaming`, { fallback: { ...r.fallback, serve_ui }, serve_ui });
  },
  confirmTxn: (id: string) => post<void>(`/network/transactions/${enc(id)}/confirm`, {}),
  revertTxn: (id: string) => post<void>(`/network/transactions/${enc(id)}/revert`, {}),
  /** ASSUMED: lists pending transactions so another origin/tab can confirm. */
  pendingTxns: () => list<Transaction>('/network/transactions', { state: 'pending' }),
  apProfiles: () => list<ApProfile>('/services/wifiap'),
  createAp: (p: ApProfileInput) => post<WriteResult<ApProfile>>('/services/wifiap', p),
  updateAp: (id: string, p: ApProfileInput) => put<WriteResult<ApProfile>>(`/services/wifiap/${enc(id)}`, p),
  deleteAp: (id: string) => del(`/services/wifiap/${enc(id)}`),
  activateAp: (id: string) => post<WriteResult<ApProfile>>(`/services/wifiap/${enc(id)}/activate`, {}),
  deactivateAp: (id: string) => post<WriteResult<ApProfile>>(`/services/wifiap/${enc(id)}/deactivate`, {}),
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
  if (!p.interface) return 'Choose an interface';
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
  if (needsPassphrase(p.security)) {
    const has = !!p.passphrase || !!p.passphrase_ref || !!existing?.has_passphrase;
    if (!has) return 'A passphrase is required';
    if (p.passphrase && (p.passphrase.length < 8 || p.passphrase.length > 63)) return 'Passphrase must be 8–63 characters';
  }
  if (p.address_cidr && !/^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(p.address_cidr)) return 'AP address must be IPv4/prefix';
  return null;
}

/** serve_ui from either place in the roaming body; false unless explicitly true. */
export function roamingServeUi(r: Pick<RoamingConfig, 'fallback' | 'serve_ui'>): boolean {
  return r.fallback?.serve_ui === true || (r.fallback?.serve_ui === undefined && r.serve_ui === true);
}

export function validateRoaming(r: RoamingConfig, aps: ApProfile[]): string | null {
  const f = r.fallback;
  if (!f.enabled) return null;
  const ap = aps.find((a) => a.id === f.ap_profile_id);
  if (!ap) return 'Choose the access point profile to start';
  if (!needsPassphrase(ap.security) || !ap.has_passphrase) return 'The fallback AP must be secured with a passphrase';
  if (!Number.isInteger(f.timeout_s) || f.timeout_s < 30 || f.timeout_s > 3600) return 'Timeout must be 30–3600 s';
  if (!Number.isInteger(f.retry_interval_s) || f.retry_interval_s < 30 || f.retry_interval_s > 86400) return 'Retry interval must be 30–86400 s';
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
  return { ssid: p.ssid, hidden: p.hidden, security: p.security, autoconnect: p.autoconnect, priority: p.priority, interface: p.interface, ipv4: { ...p.ipv4, dns: p.ipv4.dns ? [...p.ipv4.dns] : undefined }, passphrase_ref: p.passphrase_ref };
}
