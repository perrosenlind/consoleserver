// Operations API: health dashboard, storage/retention, backup, diagnostics,
// updates, plugins and system. JSON calls go through the shared ApiClient;
// multipart uploads and binary downloads use opsFetch (same headers, same
// error envelope) because the shared client only speaks JSON.
//
// Shapes for storage (internal/app/storage/API.md), plugins (ABI.md §9),
// backup (internal/app/backup) and diag (internal/app/diag) mirror the Go
// structs. Health dashboard, updates and system services are coded to the
// contract agreed for the concurrent backend work and are marked PROVISIONAL.

import { ApiError } from '../../api/client';
import type { ErrorBody, Page } from '../../api/types';
import { api } from '../../state/services';
import { normalizeDashboard, type ServerThresholds } from './healthWire';

const enc = encodeURIComponent;

// ---------------------------------------------------------------- transport

export type OpsFetch = (input: string, init?: RequestInit) => Promise<Response>;
let fetchImpl: OpsFetch = (i, init) => globalThis.fetch(i, init);

/** Test seam for multipart/binary requests. */
export function setOpsFetch(f: OpsFetch | null): void {
  fetchImpl = f ?? ((i, init) => globalThis.fetch(i, init));
}

function idemKey(): string {
  const c = globalThis.crypto;
  if (c && typeof c.randomUUID === 'function') return c.randomUUID();
  return Date.now().toString(36) + Math.random().toString(36).slice(2);
}

async function raw(method: string, path: string, body: FormData | unknown, query?: Record<string, string | number | boolean | undefined>): Promise<Response> {
  const a = api();
  const headers = a.headers();
  if (method === 'POST') headers['Idempotency-Key'] = idemKey();
  let payload: BodyInit | undefined;
  if (body instanceof FormData) payload = body;
  else if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  let res: Response;
  try {
    res = await fetchImpl(a.url(path, query), { method, headers, body: payload, credentials: 'same-origin' });
  } catch (e) {
    throw new ApiError(0, { code: 'unavailable', message: 'network error: ' + String((e as Error)?.message ?? e) });
  }
  if (!res.ok) throw await toError(res);
  return res;
}

async function toError(res: Response): Promise<ApiError> {
  const text = await res.text().catch(() => '');
  try {
    const p = JSON.parse(text) as { error?: ErrorBody };
    if (p?.error?.code) return new ApiError(res.status, p.error);
  } catch {
    /* not JSON */
  }
  const code = res.status === 413 ? 'resource_limit' : res.status === 404 ? 'not_found' : res.status >= 500 ? 'internal' : 'invalid_argument';
  return new ApiError(res.status, { code, message: text ? text.slice(0, 300) : `HTTP ${res.status}` });
}

async function rawJson<T>(method: string, path: string, body: FormData | unknown, query?: Record<string, string | number | boolean | undefined>): Promise<T> {
  const res = await raw(method, path, body, query);
  const text = await res.text();
  const parsed = text ? (JSON.parse(text) as unknown) : undefined;
  if (parsed && typeof parsed === 'object' && 'error' in parsed) {
    const e = (parsed as { error: ErrorBody }).error;
    if (e && typeof e.code === 'string') throw new ApiError(res.status, e);
  }
  return parsed as T;
}

function fileForm(file: Blob, name = 'file', extra: Record<string, string> = {}): FormData {
  const fd = new FormData();
  fd.append(name, file, (file as File).name ?? 'upload');
  for (const [k, v] of Object.entries(extra)) fd.append(k, v);
  return fd;
}

/** Filename from Content-Disposition, or the fallback. */
export function dispositionName(h: string | null, fallback: string): string {
  if (!h) return fallback;
  const star = /filename\*=(?:UTF-8'')?([^;]+)/i.exec(h);
  if (star?.[1]) {
    try {
      return decodeURIComponent(star[1].trim().replace(/^"|"$/g, ''));
    } catch {
      /* fall through */
    }
  }
  const m = /filename="?([^";]+)"?/i.exec(h);
  return m?.[1]?.trim() || fallback;
}

export interface Download {
  blob: Blob;
  filename: string;
}

async function download(method: string, path: string, body: unknown, fallback: string): Promise<Download> {
  const res = await raw(method, path, body);
  return { blob: await res.blob(), filename: dispositionName(res.headers.get('Content-Disposition'), fallback) };
}

/** Hand a blob to the browser as a file download. */
export function saveBlob(d: Download): void {
  const url = URL.createObjectURL(d.blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = d.filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Accept Page<T>, a bare array, or {items}. */
export function items<T>(v: Page<T> | T[] | { items?: T[] } | null | undefined): T[] {
  if (!v) return [];
  if (Array.isArray(v)) return v;
  return v.items ?? [];
}

// ---------------------------------------------------------------- health (PROVISIONAL)

export type Severity = 'info' | 'notice' | 'warning' | 'error' | 'critical';
export type Point = [number | string, number];

export interface MemInfo {
  percent?: number;
  used_bytes?: number;
  total_bytes?: number;
}
export interface StorageUse {
  id?: string;
  name?: string;
  target_id?: string;
  mount_point?: string;
  total_bytes?: number;
  used_bytes?: number;
  used_percent?: number;
  status?: string;
}
export interface NetIface {
  name: string;
  state?: string;
  up?: boolean;
  mac?: string;
  addresses?: string[];
  speed_mbps?: number;
  rx_bytes?: number;
  tx_bytes?: number;
}
export interface UsbDev {
  path?: string;
  vendor_id?: string;
  product_id?: string;
  manufacturer?: string;
  product?: string;
  serial?: string;
  speed?: string;
  adapter_id?: string;
}
export interface ServiceState {
  name: string;
  unit?: string;
  state?: string;
  active_state?: string;
  sub_state?: string;
  health?: string;
  since?: string;
  restarts?: number;
  version?: string;
  restartable?: boolean;
}
export interface PowerFlags {
  available?: boolean;
  /** Where the flags came from: sysfs, vcgencmd or hwmon. */
  source?: string;
  /** Only under-voltage is known (hwmon rpi_volt); other flags are unknown, not clear. */
  partial?: boolean;
  undervoltage: boolean;
  throttled: boolean;
  freq_capped: boolean;
  soft_temp_limit: boolean;
  undervoltage_occurred: boolean;
  throttled_occurred: boolean;
  freq_capped_occurred: boolean;
  soft_temp_limit_occurred: boolean;
}
export interface HealthSnapshot {
  ts?: string;
  cpu: number | { percent: number; load?: number[]; cores?: number };
  mem: number | MemInfo;
  temp_c: number | null;
  storage: StorageUse[];
  interfaces: NetIface[];
  usb: UsbDev[];
  services: ServiceState[];
  power?: PowerFlags | null;
}
export interface Condition {
  id: string;
  severity: Severity | string;
  message: string;
  since: string;
}
export interface Level {
  warning: number;
  critical: number;
}
export interface Thresholds {
  cpu_percent: Level;
  mem_percent: Level;
  temp_c: Level;
  storage_percent: Level;
}
export interface HealthDashboard {
  snapshot: HealthSnapshot;
  conditions: Condition[];
  series: { cpu: Point[]; mem: Point[]; temp: Point[] };
  thresholds?: Thresholds;
}

export const DEFAULT_THRESHOLDS: Thresholds = {
  cpu_percent: { warning: 85, critical: 95 },
  mem_percent: { warning: 85, critical: 95 },
  temp_c: { warning: 70, critical: 80 },
  storage_percent: { warning: 85, critical: 95 },
};

// ---------------------------------------------------------------- storage (API.md)

export type TargetKind = 'local' | 'usb' | 'ssd' | 'smb' | 'nfs';
export const TARGET_KINDS: TargetKind[] = ['local', 'usb', 'ssd', 'smb', 'nfs'];
export interface Target {
  id: string;
  name?: string;
  kind: TargetKind;
  mount_point: string;
  source?: string;
  options?: string[];
  credential_ref?: string;
  read_only?: boolean;
}
export interface Route {
  category: string;
  target_id: string;
  subdir?: string;
}
export interface TargetHealth {
  target_id: string;
  kind: TargetKind;
  mount_point: string;
  mounted: boolean;
  usage: { total: number; free: number; avail: number };
  used_percent: number;
  status: 'ok' | 'degraded' | 'failing' | string;
  message?: string;
  checked_at: string;
}
export interface Policy {
  category: string;
  max_age?: string;
  quota_bytes?: number;
  rotate_size?: number;
  purge_above_disk_percent?: number;
  protected: boolean;
}
export interface RetentionAction {
  path: string;
  category: string;
  target_id: string;
  size: number;
  mtime: string;
  reason: 'max_age' | 'quota' | 'disk_pressure' | string;
  done?: boolean;
  error?: string;
}
export interface RetentionReport {
  generated_at: string;
  dry_run: boolean;
  actions: RetentionAction[] | null;
  freed_bytes: number;
  skipped_protected: number;
  skipped_protected_bytes: number;
  skipped_in_use: number;
  truncated?: string[];
  errors?: string[];
}
export const CATEGORIES = ['logs', 'pcap', 'firmware', 'backups', 'histories', 'exports', 'uploads', 'configs'];
/** firmware and uploads are always protected (storage.Category.ForcedProtected). */
export const FORCED_PROTECTED = new Set(['firmware', 'uploads']);

export interface SecretRef {
  id: string;
  name: string;
  kind?: string;
}

// ---------------------------------------------------------------- backup (internal/app/backup)

export type ImportMode = 'merge' | 'replace';
export interface BackupSection {
  name: string;
  description?: string;
}
export interface BackupManifest {
  format_version: number;
  product_version: string;
  created_at: string;
  sections: string[];
  secrets_included: boolean;
  secrets_encryption?: string;
  checksums: Record<string, string>;
}
export interface SectionDiff {
  name: string;
  added: number;
  changed: number;
  removed: number;
  unchanged: number;
  note?: string;
  skipped?: boolean;
}
export interface ImportReport {
  manifest: BackupManifest;
  mode: ImportMode;
  dry_run: boolean;
  migrated_from?: number;
  sections: SectionDiff[];
  secrets?: { added: number; updated: number; removed: number; applied: boolean } | null;
}

// ---------------------------------------------------------------- diagnostics (internal/app/diag)

export interface ConsoleLogSelector {
  adapter_id?: string;
  session_id?: string;
}
export interface DiagRequest {
  from: string;
  to: string;
  console_logs?: ConsoleLogSelector[];
  events?: boolean;
  event_categories?: string[];
  bookmarks?: boolean;
  pcaps?: string[];
  logs?: string[];
  max_bytes?: number;
}
export interface DiagEntry {
  path: string;
  kind: string;
  source?: string;
  bytes: number;
  lines?: number;
  redactions: number;
  redacted: boolean;
  truncated?: boolean;
  skipped?: boolean;
  error?: string;
}
export interface DiagManifest {
  format_version: number;
  product_version: string;
  created_at: string;
  from: string;
  to: string;
  max_bytes: number;
  truncated: boolean;
  total_redactions: number;
  entries: DiagEntry[];
  notes: string[] | null;
}
export interface DiagBundle {
  id: string;
  size: number;
  filename?: string;
  manifest: DiagManifest;
}
export interface DiagSources {
  pcaps?: { id: string; name: string; size?: number }[];
  logs?: string[];
  event_categories?: string[];
}

// ---------------------------------------------------------------- updates (PROVISIONAL)

export interface BundleTarget {
  type: 'core' | 'images' | 'vendor-lib' | 'plugin' | 'os' | 'recovery' | string;
  id?: string;
  component?: string;
  version: string;
  arch?: string;
  size?: number;
  sha256?: string;
  applicable?: boolean;
}
export interface BundleManifest {
  schema?: string;
  bundle_id: string;
  created_at?: string;
  release_seq?: number;
  channel?: string;
  version?: string;
  requires?: { min_from_version?: string; arch?: string[]; min_free_bytes?: number; db_schema_from?: number; db_schema_to?: number };
  targets: BundleTarget[];
  notes?: string;
  breaking_schema?: boolean;
  health_gate?: { timeout?: string; required_checks?: string[] };
}
export type TrustStatus = 'trusted' | 'untrusted' | 'revoked' | 'invalid' | 'unsigned' | string;
export interface BundleSignature {
  status: TrustStatus;
  key_id?: string;
  message?: string;
}
export interface InspectResult {
  bundle_id: string;
  manifest: BundleManifest;
  signature: BundleSignature;
  current_version?: string;
  /** Problems that block apply (version too old, arch, free space…). */
  blockers?: string[];
  warnings?: string[];
  impact?: string[];
}
export type JobState = 'queued' | 'running' | 'succeeded' | 'failed' | 'rolled_back' | 'cancelled' | string;
export interface UpdateJob {
  id: string;
  kind?: string;
  state: JobState;
  /** Update state machine step: staged|backing_up|installing|activating|health_gate|committed|rolling_back|rolled_back|recovery */
  step?: string;
  progress?: number;
  message?: string;
  started_at?: string;
  finished_at?: string;
  backup_id?: string;
  health?: { check: string; status: string; message?: string }[];
  log?: string[];
  reboot_required?: boolean;
}
export interface UpdateStatus {
  current_version: string;
  previous_version?: string;
  rollback_available?: boolean;
  job?: UpdateJob | null;
  staged?: { bundle_id: string; version?: string } | null;
}
/** Extra fields of the server's status document (internal/app/update Status). */
interface UpdateStatusWire {
  version?: string;
  install?: { current?: string; previous?: string };
}
/** Fills current/previous from the agent's install state (or the running version) when the flat fields are absent. */
export function normalizeUpdateStatus(s: UpdateStatus & UpdateStatusWire): UpdateStatus {
  const current_version = s.current_version || s.install?.current || s.version || '';
  const previous_version = s.previous_version || s.install?.previous || undefined;
  return { ...s, current_version, previous_version, rollback_available: s.rollback_available ?? !!previous_version };
}
export interface UpdateHistoryEntry {
  id: string;
  at: string;
  kind?: string;
  from_version?: string;
  to_version?: string;
  result: string;
  message?: string;
  by?: string;
}
export interface OsPackage {
  name: string;
  installed: string;
  candidate?: string;
  upgradable: boolean;
  security?: boolean;
  reboot_required?: boolean;
}

// ---------------------------------------------------------------- plugins (ABI.md §9)

export type Risk = 'low' | 'medium' | 'high';
export interface Permission {
  capability: string;
  risk: Risk;
  text: string;
}
export interface PermissionSummary {
  plugin_id: string;
  version: string;
  permissions: Permission[] | null;
  limits: string[] | null;
  warnings?: string[] | null;
  max_risk: Risk;
  text: string;
}
export interface SignatureStatus {
  signed: boolean;
  key_id?: string;
  digest: string;
  warning?: string;
}
export interface Capabilities {
  'serial.read'?: boolean;
  'serial.write'?: boolean;
  shell?: boolean;
  'network.tools'?: boolean;
  'network.raw'?: boolean;
  filesystem?: { path: string; mode: 'ro' | 'rw' | string }[];
  secrets?: { names: string[]; read?: boolean } | null;
  'mcp.expose'?: boolean;
  'http.outbound'?: { hosts: string[] } | null;
}
export interface PluginLimits {
  memory_pages: number;
  call_timeout: string | number;
  max_instances: number;
  host_call_budget: number;
  kv_quota_bytes: number;
}
export type PluginStatus = 'pending_approval' | 'disabled' | 'enabled' | 'error' | 'update_pending_approval' | string;
export interface PendingUpdate {
  version: string;
  escalations: string[] | null;
  permissions: PermissionSummary;
  signature: SignatureStatus;
}
export interface PluginInfo {
  id: string;
  name: string;
  version: string;
  author?: string;
  description?: string;
  extension_points: string[] | null;
  status: PluginStatus;
  enabled: boolean;
  approved: boolean;
  signature: SignatureStatus;
  source?: string;
  permissions: PermissionSummary;
  granted?: Capabilities | null;
  limits: PluginLimits;
  previous_version?: string;
  pending_update?: PendingUpdate | null;
  error?: string;
  installed_at: string;
  updated_at: string;
  stats?: { instantiations: number; calls: number; failures: number; last_init_ns: number; idle_instances: number } | null;
}
export interface PluginPermissions {
  plugin_id: string;
  version: string;
  approved: boolean;
  permissions: PermissionSummary;
  granted?: Capabilities | null;
  signature: SignatureStatus;
  pending_update?: PendingUpdate | null;
  /** Not in ABI.md: the requested capabilities, when the server includes them. */
  requested?: Capabilities | null;
}
export interface PluginInspect {
  manifest: { id: string; name: string; version: string; author?: string; description?: string; capabilities: Capabilities; limits: PluginLimits; extension_points?: string[] };
  permissions: PermissionSummary;
  signature: SignatureStatus;
}

// ---------------------------------------------------------------- system (PROVISIONAL)

export interface SystemInfoFull {
  version: string;
  hostname: string;
  platform: string;
  uptime: string;
  timezone?: string;
  kernel?: string;
  os?: string;
  model?: string;
  arch?: string;
  serial?: string;
  boot_time?: string;
  previous_version?: string;
  recovery_version?: string;
  db?: string;
}

// ---------------------------------------------------------------- calls

export const ops = {
  // health
  /** internal/app/health Dashboard, normalised for the Health tab (see healthWire.ts). */
  dashboard: async () => normalizeDashboard(await api().get<unknown>('/health/dashboard')),
  /** PUT the full internal/app/health Thresholds object (merged with what the server sent). */
  putServerThresholds: (t: ServerThresholds) => api().put<ServerThresholds>('/health/thresholds', t),
  putThresholds: (t: Thresholds) => api().put<Thresholds>('/health/thresholds', t),

  // storage
  targets: async () => items(await api().get<Page<Target>>('/storage/targets')),
  createTarget: (t: Target) => api().post<Target>('/storage/targets', t),
  updateTarget: (t: Target) => api().put<Target>(`/storage/targets/${enc(t.id)}`, t),
  deleteTarget: (id: string, q: { migrate_to?: string; orphan?: boolean } = {}) =>
    api().request<void>('DELETE', `/storage/targets/${enc(id)}`, undefined, { query: { migrate_to: q.migrate_to, orphan: q.orphan ? 1 : undefined } }),
  routes: async () => items(await api().get<Page<Route>>('/storage/routes')),
  putRoutes: async (rs: Route[]) => items(await api().put<Page<Route>>('/storage/routes', { items: rs })),
  storageHealth: async () => items(await api().get<Page<TargetHealth>>('/storage/health')),
  retention: async () => items(await api().get<Page<Policy>>('/storage/retention')),
  putRetention: async (ps: Policy[]) => items(await api().put<Page<Policy>>('/storage/retention', { items: ps })),
  runRetention: (dryRun: boolean) => api().post<RetentionReport>('/storage/retention/run', undefined, { query: { dry_run: dryRun ? 1 : 0 } }),
  secrets: async () => items(await api().get<Page<SecretRef>>('/secrets')),

  // backup
  backupSections: async () => items(await api().get<Page<BackupSection>>('/backup/sections')),
  exportBackup: (sections: string[]) => download('POST', '/backup/export', { sections }, 'csd-backup.zip'),
  importBackup: (file: Blob, o: { mode: ImportMode; dry_run: boolean; sections?: string[] }) =>
    rawJson<ImportReport>('POST', '/backup/import', fileForm(file), { mode: o.mode, dry_run: o.dry_run ? 1 : 0, sections: o.sections?.join(',') || undefined, skip_secrets: 1 }),

  // diagnostics
  diagSources: () => api().get<DiagSources>('/diagnostics/sources'),
  buildDiag: (r: DiagRequest) => api().post<DiagBundle>('/diagnostics/bundles', r),
  diagDownloadUrl: (id: string) => api().url(`/diagnostics/bundles/${enc(id)}/download`),

  // updates
  uploadBundle: (file: Blob) => rawJson<{ bundle_id: string }>('POST', '/system/updates/upload', fileForm(file)),
  inspectBundle: (id: string) => api().post<InspectResult>(`/system/updates/${enc(id)}/inspect`, {}),
  applyBundle: (id: string) => api().post<UpdateJob>(`/system/updates/${enc(id)}/apply`, { confirm: true }),
  discardBundle: (id: string) => api().del(`/system/updates/${enc(id)}`),
  updateStatus: async () => normalizeUpdateStatus(await api().get<UpdateStatus & UpdateStatusWire>('/system/updates/status')),
  updateJob: (id: string) => api().get<UpdateJob>(`/system/updates/jobs/${enc(id)}`),
  updateHistory: async () => items(await api().get<Page<UpdateHistoryEntry>>('/system/updates/history')),
  rollback: (reason: string) => api().post<UpdateJob>('/system/updates/rollback', { reason, confirm: true }),
  osPackages: async () => items(await api().get<Page<OsPackage>>('/system/updates/os-packages')),
  upgradeOs: (packages: string[]) => api().post<UpdateJob>('/system/updates/os-packages/upgrade', { packages, confirm: true }),

  // plugins
  plugins: async () => items(await api().get<Page<PluginInfo>>('/plugins')),
  inspectPlugin: (file: Blob) => rawJson<PluginInspect>('POST', '/plugins/inspect', fileForm(file)),
  installPlugin: (file: Blob) => rawJson<PluginInfo>('POST', '/plugins', fileForm(file)),
  installFromGit: (url: string, ref: string) => api().post<PluginInfo>('/plugins/install-from-git', ref ? { url, ref } : { url }),
  pluginPermissions: (id: string) => api().get<PluginPermissions>(`/plugins/${enc(id)}/permissions`),
  approvePlugin: (id: string, version?: string) => api().post<PluginInfo>(`/plugins/${enc(id)}/approve`, version ? { version } : {}),
  enablePlugin: (id: string) => api().post<PluginInfo>(`/plugins/${enc(id)}/enable`, {}),
  disablePlugin: (id: string) => api().post<PluginInfo>(`/plugins/${enc(id)}/disable`, {}),
  updatePluginFile: (id: string, file: Blob) => rawJson<PluginInfo>('POST', `/plugins/${enc(id)}/update`, fileForm(file)),
  updatePluginGit: (id: string, url: string, ref: string) => api().post<PluginInfo>(`/plugins/${enc(id)}/update`, ref ? { url, ref } : { url }),
  rollbackPlugin: (id: string) => api().post<PluginInfo>(`/plugins/${enc(id)}/rollback`, {}),
  removePlugin: (id: string) => api().del(`/plugins/${enc(id)}`),

  // system
  systemInfo: () => api().get<SystemInfoFull>('/system/info'),
  services: async () => items(await api().get<Page<ServiceState> | ServiceState[]>('/system/services')),
  restartService: (name: string) => api().post<void>(`/system/services/${enc(name)}/restart`, { confirm: true }),
  power: (action: 'reboot' | 'shutdown', reason: string) => api().post<void>(`/system/${action}`, { reason, confirm: true }),
};
