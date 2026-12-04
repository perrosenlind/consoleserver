// JSON wire types mirroring internal/contracts (Go). Field names ARE the wire
// format; keep them in sync with internal/contracts/*.go and
// docs/02-interfaces.md §5.
//
// Conventions:
//   - time.Time          -> RFC3339(Nano) string, UTC
//   - contracts.Duration -> Go duration string ("30s", "250ms")
//   - []byte             -> base64 string
//   - Frame.ts           -> unix nanoseconds (number; exceeds 2^53 so it is only
//                           millisecond-accurate after JSON.parse — order by seq)
//
// Types for services not (yet) in internal/contracts (macros, workflows) are
// tolerant: unknown fields are ignored and most fields are optional. Remaining
// gaps are listed in web/README.md.

export type RFC3339 = string;
export type GoDuration = string;
export type Base64 = string;

export type Source =
  | 'WEB'
  | 'REST'
  | 'MCP'
  | 'MACRO'
  | 'WORKFLOW'
  | 'RFC2217'
  | 'TCP'
  | 'TRIGGER'
  | 'SYSTEM';

export interface Principal {
  name: string;
  source: Source;
  client_id?: string;
  remote?: string;
}

export type ErrorCode =
  | 'not_found'
  | 'invalid_argument'
  | 'conflict'
  | 'locked'
  | 'tx_denied'
  | 'risk_blocked'
  | 'approval_required'
  | 'resource_limit'
  | 'unavailable'
  | 'internal'
  | 'forbidden'
  | 'unauthenticated';

export interface ErrorBody {
  code: ErrorCode;
  message: string;
  details?: Record<string, unknown>;
}

export interface ErrorEnvelope {
  error: ErrorBody;
}

export interface Page<T> {
  items: T[];
  next_cursor?: string;
}

// ---- serial.go -------------------------------------------------------------

export type Parity = 'none' | 'odd' | 'even' | 'mark' | 'space';
export type FlowControl = 'none' | 'rtscts' | 'xonxoff' | 'dtrdsr';

export interface SerialSettings {
  baud: number;
  data_bits: number; // 5..8
  parity: Parity;
  stop_bits: number; // 1, 1.5, 2
  flow: FlowControl;
}

export const DEFAULT_SERIAL_SETTINGS: SerialSettings = {
  baud: 9600,
  data_bits: 8,
  parity: 'none',
  stop_bits: 1,
  flow: 'none',
};

export interface ModemLines {
  dtr: boolean;
  rts: boolean;
  cts?: boolean;
  dsr?: boolean;
  dcd?: boolean;
  ri?: boolean;
}

export interface AdapterIdentity {
  key: string;
  vendor_id?: string;
  product_id?: string;
  serial_number?: string;
  manufacturer?: string;
  product?: string;
  interface: number;
  usb_path?: string;
  driver?: string;
}

export type AdapterState = 'present' | 'absent';

export interface Adapter {
  id: string;
  name: string;
  identity: AdapterIdentity;
  configured: boolean;
  state: AdapterState;
  dev_node?: string;
  settings: SerialSettings;
  background_logging: boolean;
  device_id?: string;
  first_seen: RFC3339;
  last_seen: RFC3339;
  reconnect_count: number;
}

/** PATCH /api/v1/adapters/{id} body; all fields optional. */
export interface AdapterPatch {
  name?: string;
  settings?: SerialSettings;
  background_logging?: boolean;
  /** "" clears the assignment. */
  device_id?: string;
  configured?: boolean;
  /** With `settings`: also push them to the open session's live port (default true). */
  apply_live?: boolean;
}

/** `live` outcome returned by PATCH /adapters/{id} when settings were sent. */
export interface LiveApply {
  applied: boolean;
  reason?: string;
  session_id?: string;
}

export type AdapterPatchResult = Adapter & { live?: LiveApply };

export interface BaudCandidate {
  baud: number;
  score: number;
  bytes: number;
  preview: string;
  probed: boolean;
  error?: string;
}

export interface BaudDetectRequest {
  allow_probe?: boolean;
  accept?: boolean;
}

export interface BaudDetectResult {
  candidates: BaudCandidate[];
  recommended?: SerialSettings;
  reason?: string;
  original: SerialSettings;
  restored: boolean;
  applied: boolean;
}

export interface InventoryField {
  value?: string;
  source?: string; // "fingerprint" | "manual"
  locked?: boolean;
}

export interface DeviceInventory {
  vendor: InventoryField;
  platform: InventoryField;
  hostname: InventoryField;
  model: InventoryField;
  serial: InventoryField;
  version: InventoryField;
  ha_role: InventoryField;
}

export const INVENTORY_KEYS = [
  'vendor',
  'platform',
  'hostname',
  'model',
  'serial',
  'version',
  'ha_role',
] as const satisfies readonly (keyof DeviceInventory)[];

export interface Device {
  id: string;
  name: string;
  /** auto: name follows the fingerprinted hostname; user: chosen by a user (default). */
  name_source?: 'auto' | 'user';
  /** Group ids (contracts.Device.Groups). Older data may hold names; the UI accepts both. */
  groups?: string[];
  inventory: DeviceInventory;
  labels?: Record<string, string>;
}

export type DeviceInput = Omit<Device, 'id'>;

/** contracts.DeviceGroup (§14). */
export interface Group {
  id: string;
  name: string;
  description?: string;
  labels?: Record<string, string>;
}

export type GroupInput = Omit<Group, 'id'>;

export interface USBNode {
  kind: 'root' | 'hub' | 'port' | 'device' | string;
  path: string;
  bus: number;
  port?: number;
  vendor_id?: string;
  product_id?: string;
  product?: string;
  manufacturer?: string;
  serial?: string;
  speed?: string;
  adapter_key?: string;
  children?: USBNode[];
  unstable?: boolean;
  identifiable?: boolean;
}

// ---- session.go ------------------------------------------------------------

export type SessionKind = 'serial' | 'ssh' | 'telnet' | 'shell';
export type TXMode = 'shared' | 'exclusive' | 'readonly';
export type SessionState = 'starting' | 'active' | 'degraded' | 'closed';

export interface Attachment {
  client_id: string;
  source: Source;
  remote?: string;
  attached_at: RFC3339;
  interactive: boolean;
}

export interface Lease {
  holder: string;
  source: Source;
  acquired_at: RFC3339;
  expires_at: RFC3339;
  ttl: GoDuration;
}

export interface Session {
  id: string;
  kind: SessionKind;
  target: string;
  title: string;
  state: SessionState;
  tx_mode: TXMode;
  tx_owner?: string;
  logging: boolean;
  clients: Attachment[];
  config_lock?: Lease | null;
  created_at: RFC3339;
  cols?: number;
  rows?: number;
  /** Current DTR/RTS modem lines; absent when the broker does not know (yet). */
  lines?: { dtr: boolean; rts: boolean };
  /** Current (live) serial settings of the port; absent for non-serial sessions or older brokers. */
  settings?: SerialSettings;
}

export interface OpenSessionRequest {
  kind: SessionKind;
  target: string;
  title?: string;
  cols?: number;
  rows?: number;
}

export type Direction = 'rx' | 'tx' | 'event';

export type SessionEventType =
  | 'gap'
  | 'log_overflow'
  | 'tx_mode_changed'
  | 'lock_changed'
  | 'settings_changed'
  | 'break'
  | 'lines_changed'
  | 'attach'
  | 'detach'
  | 'device_gone'
  | 'device_back'
  | 'bookmark'
  | 'closed';

export interface SessionEvent {
  type: SessionEventType;
  count?: number;
  message?: string;
  data?: Record<string, unknown>;
}

export interface Frame {
  seq: number;
  ts: number;
  dir: Direction;
  source?: Source;
  client?: string;
  data?: Base64;
  event?: SessionEvent;
}

export interface OutputResponse {
  frames: Frame[];
  next_seq: number;
}

export interface Bookmark {
  id: string;
  session_id: string;
  adapter_id?: string;
  ts: RFC3339;
  comment?: string;
  created_by: Source;
}

// ---- events.go -------------------------------------------------------------

export type Severity = 'debug' | 'info' | 'notice' | 'warning' | 'error' | 'critical';

export const EVENT_CATEGORIES = [
  'audit',
  'trigger',
  'health',
  'usb',
  'lock',
  'workflow',
  'risk',
  'syslog',
] as const;

export interface CsdEvent {
  id: string;
  ts: RFC3339;
  severity: Severity | string;
  category: string;
  type: string;
  message: string;
  session_id?: string;
  adapter_id?: string;
  device_id?: string;
  source?: Source;
  data?: Record<string, unknown>;
}

// ---- agent.go / system -----------------------------------------------------

export interface Health {
  component: string;
  status: 'ok' | 'degraded' | 'failing' | string;
  version: string;
  uptime: GoDuration;
  checks?: Record<string, string>;
}

/** GET /api/v1/health. Older backends answered with a single Health; still accepted. */
export type HealthResponse = Health | { status: 'ok' | 'degraded' | 'down' | string; components: Health[] };

/** GET /api/v1/system/info. */
export interface SystemInfo {
  version: string;
  hostname: string;
  /** e.g. "linux/arm64". */
  platform: string;
  arch?: string;
  go_version?: string;
  /** Go duration string ("73h12m5s"). */
  uptime: GoDuration;
  uptime_seconds?: number;
  /** Configured display timezone (csd.yaml `timezone`). */
  timezone?: string;
  started_at?: RFC3339;
}

// ---- WebSocket stream protocol (docs/02-interfaces.md §5) -------------------

export interface WsHello {
  t: 'hello';
  session: Session;
  head_seq: number;
}

export interface WsData {
  t: 'rx' | 'tx' | 'ev';
  seq: number;
  ts: number;
  src?: Source;
  cid?: string;
  d?: Base64;
  ev?: SessionEvent;
}

export interface WsPong {
  t: 'pong';
}

/**
 * Reply to a refused client message (e.g. an `in` blocked by a risk rule or
 * held for confirmation/approval). Carries no seq and is not part of the
 * session stream.
 */
export interface WsError {
  t: 'error';
  error: ErrorBody;
}

export type WsServerMessage = WsHello | WsData | WsPong | WsError;

export type WsClientMessage =
  | { t: 'in'; d: Base64; bid?: string }
  | { t: 'resize'; cols: number; rows: number }
  | { t: 'ping' };

// ---- workspaces -------------------------------------------------------------
// The layout document itself lives in src/layout/model.ts; the server stores
// it opaquely in `layout`.

export interface WorkspaceRecord {
  id: string;
  name: string;
  layout: unknown;
  updated_at: RFC3339;
}

// ---- auth (ADR-028 §9) ------------------------------------------------------

export type Role = 'admin' | 'operator' | 'viewer';
export const ROLES: readonly Role[] = ['viewer', 'operator', 'admin'];

export interface Me {
  id: string;
  username: string;
  display_name: string;
  role: Role;
  provider: string;
  auth_method?: string;
  must_change_password: boolean;
  passkey_enrollment_required: boolean;
  has_password: boolean;
  passkey_count: number;
  created_at?: string;
  last_login_at?: string;
}

export interface AuthProvider {
  id: string;
  kind: string;
  display_name: string;
  /** 'password' for local/LDAP/RADIUS; anything else (e.g. 'redirect') is begun via /auth/providers/{id}/begin. */
  type: string;
}

export interface AuthProviders {
  providers: AuthProvider[];
  passkeys: { available: boolean; rp_id?: string; reason?: string };
}

/** WebAuthn options as sent by the server: JSON with base64url binary fields, wrapped in `publicKey`. */
export interface WebAuthnOptionsJSON {
  publicKey: Record<string, unknown>;
  mediation?: string;
}

export interface CeremonyStart {
  ceremony_id: string;
  options: WebAuthnOptionsJSON;
}

export type LoginResult = { status: 'ok'; user: Me } | ({ status: 'passkey_required' } & CeremonyStart);

export interface PasskeyItem {
  id: string;
  name: string;
  created_at?: string;
  last_used_at?: string;
  backup_eligible?: boolean;
  backup_state?: boolean;
  transports?: string[];
  aaguid?: string;
}

export interface TokenItem {
  id: string;
  name: string;
  role: Role;
  created_at?: string;
  expires_at?: string;
  last_used_at?: string;
}

export interface TokenCreated extends TokenItem {
  /** Shown exactly once. */
  token: string;
}

export interface AuthSessionItem {
  id: string;
  created_at?: string;
  last_seen_at?: string;
  remote?: string;
  user_agent?: string;
  auth_method?: string;
  current?: boolean;
}

export interface AuthUser {
  id: string;
  username: string;
  display_name: string;
  role: Role;
  provider: string;
  has_password: boolean;
  must_change_password: boolean;
  passkey_count: number;
  token_count: number;
  disabled: boolean;
  created_at?: string;
  last_login_at?: string;
}

export interface AuthUserInput {
  username: string;
  display_name?: string;
  role: Role;
  password?: string;
}

export type RequirePasskey = 'off' | 'admins' | 'all';

export interface AuthSettings {
  webauthn: { rp_id: string; rp_display_name: string; origins: string[] };
  policy: { require_passkey: RequirePasskey };
  session?: { idle_timeout: string | number; max_lifetime: string | number };
  confirm_invalidate?: boolean;
}
