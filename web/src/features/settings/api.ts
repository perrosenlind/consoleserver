// Settings feature: wire types + calls. Most endpoints are PROVISIONAL (being
// wired concurrently on the backend); see the report / README gap list.

import { del, enc, get, list, post, postMultipart, put } from '../policy/lib/http';

export type ListenerService = 'web' | 'api' | 'mcp';
export type TlsMode = 'self-signed' | 'uploaded' | 'acme';

export interface Listener {
  service: ListenerService;
  address: string;
  tls: TlsMode;
  allow_any?: boolean;
}

export interface PendingListenerChange {
  id: string;
  revert_at: string;
  confirm_url?: string;
}

export interface ListenersResponse {
  listeners?: Listener[];
  items?: Listener[];
  pending?: PendingListenerChange;
}

export interface CertInfo {
  subject?: string;
  sans?: string[];
  not_before?: string;
  not_after?: string;
  fingerprint?: string;
  issuer?: string;
}

export type AcmeChallenge = 'http-01' | 'dns-01-hook';

export interface AcmeSettings {
  directory_url: string;
  email: string;
  domains: string[];
  challenge: AcmeChallenge;
  enabled: boolean;
  /** PEM root certificate(s) of a private ACME CA (e.g. step-ca), trusted for the CA's own HTTPS endpoint. */
  ca_pem?: string;
  /** read-only status fields */
  status?: string;
  last_renewal?: string;
  next_renewal?: string;
  last_error?: string;
}

export interface GeneralSettings {
  timezone: string;
  display_ms: boolean;
  scrollback_default: number;
  /** How a held critical risk rule is confirmed: click only, type RUN (default) or type the device name. */
  critical_confirmation: CriticalConfirmation;
}

export type CriticalConfirmation = 'click' | 'phrase_run' | 'phrase_device';

export interface InventorySettings {
  /** Fingerprinting may create and link a device for an adapter that has none. */
  auto_create_devices: boolean;
}

export type SoipProtocol = 'raw' | 'rfc2217';

export interface SerialOverIp {
  enabled: boolean;
  protocol: SoipProtocol;
  bind_address: string;
  port: number;
  max_clients: number;
}

export type ProfileKind = 'ssh' | 'telnet';

export interface ConnectionProfile {
  id: string;
  name: string;
  host: string;
  port: number;
  username?: string;
  password_secret_id?: string;
  private_key_secret_id?: string;
  key_passphrase_secret_id?: string;
  bind_interface?: string;
  device_id?: string;
}

export type ProfileInput = Omit<ConnectionProfile, 'id'>;

export const SECRET_KINDS = ['password', 'ssh_private_key', 'token', 'wifi_psk', 'tls_private_key', 'generic'] as const;
export type SecretKind = (typeof SECRET_KINDS)[number];

/** Metadata only: the vault never returns values (§71). */
export interface SecretMeta {
  id: string;
  name: string;
  kind: SecretKind;
  created_at: string;
  updated_at: string;
  fingerprint: string;
  has_passphrase?: boolean;
  integrity?: 'ok' | 'failed' | string;
}

export interface SecretCreate {
  name: string;
  kind: SecretKind;
  value: string;
  passphrase?: string;
}

export function listenersOf(r: ListenersResponse | Listener[] | null | undefined): Listener[] {
  if (!r) return [];
  if (Array.isArray(r)) return r;
  return r.listeners ?? r.items ?? [];
}

export const settingsApi = {
  getInventory: () => get<InventorySettings>('/inventory/settings'),
  putInventory: (s: InventorySettings) => put<InventorySettings>('/inventory/settings', s),
  getListeners: () => get<ListenersResponse | Listener[]>('/settings/listeners'),
  putListeners: (listeners: Listener[], confirmWithin?: string) =>
    put<ListenersResponse>('/settings/listeners', confirmWithin ? { listeners, confirm_within: confirmWithin } : { listeners }),
  confirmListeners: (id: string) => post<void>('/settings/listeners/confirm', { id }),
  revertListeners: (id: string) => post<void>('/settings/listeners/revert', { id }),
  uploadTls: (cert: Blob, key: Blob) => {
    const f = new FormData();
    f.append('cert', cert, 'cert.pem');
    f.append('key', key, 'key.pem');
    return postMultipart<CertInfo | undefined>('/settings/tls/upload', f);
  },
  getAcme: () => get<AcmeSettings>('/settings/acme'),
  putAcme: (a: AcmeSettings) => put<AcmeSettings>('/settings/acme', a),
  getGeneral: () => get<GeneralSettings>('/settings/general'),
  putGeneral: (g: GeneralSettings) => put<GeneralSettings>('/settings/general', g),
  getSoip: (adapterId: string) => get<SerialOverIp>(`/adapters/${enc(adapterId)}/serial-over-ip`),
  putSoip: (adapterId: string, s: SerialOverIp) => put<SerialOverIp>(`/adapters/${enc(adapterId)}/serial-over-ip`, s),
  listProfiles: (k: ProfileKind) => list<ConnectionProfile>(`/profiles/${k}`),
  createProfile: (k: ProfileKind, p: ProfileInput) => post<ConnectionProfile>(`/profiles/${k}`, p),
  updateProfile: (k: ProfileKind, id: string, p: ProfileInput) => put<ConnectionProfile>(`/profiles/${k}/${enc(id)}`, p),
  deleteProfile: (k: ProfileKind, id: string) => del(`/profiles/${k}/${enc(id)}`),
  listSecrets: () => list<SecretMeta>('/secrets'),
  createSecret: (s: SecretCreate) => post<SecretMeta>('/secrets', s),
  replaceSecret: (id: string, value: string, passphrase?: string) =>
    put<SecretMeta>(`/secrets/${enc(id)}`, passphrase ? { value, passphrase } : { value }),
  deleteSecret: (id: string) => del(`/secrets/${enc(id)}`),
};

// ---- validation ----

const WILDCARD_HOSTS = new Set(['', '0.0.0.0', '::', '[::]', '*']);

export interface ParsedAddress {
  host: string;
  port: number;
}

export function parseAddress(addr: string): ParsedAddress | null {
  const a = addr.trim();
  let host: string;
  let portS: string;
  const v6 = /^\[([^\]]*)\]:(\d+)$/.exec(a);
  if (v6) {
    host = v6[1] === '' ? '[::]' : `[${v6[1]}]`;
    if (v6[1] === '::') host = '[::]';
    portS = v6[2]!;
  } else {
    const i = a.lastIndexOf(':');
    if (i < 0) return null;
    host = a.slice(0, i);
    portS = a.slice(i + 1);
    if (host.includes(':') && host !== '::') return null; // bare IPv6 must be bracketed
  }
  if (!/^\d+$/.test(portS)) return null;
  return { host, port: Number(portS) };
}

export function isWildcardHost(host: string): boolean {
  return WILDCARD_HOSTS.has(host.trim());
}

/** Validates a listener address; wildcard binds need allow_any AND an explicit acknowledgement. */
export function validateBind(addr: string, allowAny: boolean, acknowledged: boolean): string | null {
  const p = parseAddress(addr);
  if (!p) return 'Use host:port (IPv6 as [addr]:port)';
  if (p.port < 1 || p.port > 65535) return 'Port must be 1–65535';
  if (isWildcardHost(p.host)) {
    if (!allowAny) return 'Binding to all interfaces is refused — pick a management interface address, or enable "allow any"';
    if (!acknowledged) return 'Tick the acknowledgement to bind to all interfaces';
  } else if (!/^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)$/.test(p.host)) {
    return 'Invalid host';
  }
  return null;
}

export interface LocationLike {
  host: string;
  hostname: string;
  port: string;
  protocol: string;
}

/** True when the browser is talking to this listener (web or api serve this page). */
export function isCurrentListener(l: Listener, loc: LocationLike): boolean {
  if (l.service === 'mcp') return false;
  const p = parseAddress(l.address);
  if (!p) return false;
  const locPort = Number(loc.port || (loc.protocol === 'https:' ? 443 : 80));
  if (p.port !== locPort) return false;
  if (isWildcardHost(p.host)) return true;
  const h = p.host.replace(/^\[|\]$/g, '').toLowerCase();
  const lh = loc.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  return h === lh;
}

export function listenerUrl(l: Listener, loc: LocationLike): string {
  const p = parseAddress(l.address);
  const host = p && !isWildcardHost(p.host) ? p.host : loc.hostname;
  const port = p?.port ?? '';
  return `https://${host}:${port}/`;
}

export function validatePem(text: string, what: 'cert' | 'key'): string | null {
  const t = text.trim();
  if (!t) return `${what === 'cert' ? 'Certificate' : 'Private key'} is required`;
  if (what === 'cert' && !/-----BEGIN CERTIFICATE-----/.test(t)) return 'Expected a PEM certificate (-----BEGIN CERTIFICATE-----)';
  if (what === 'key' && !/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(t)) return 'Expected a PEM private key';
  return null;
}

export function validatePort(n: number): string | null {
  if (!Number.isInteger(n) || n < 1 || n > 65535) return 'Port must be 1–65535';
  return null;
}
