// JSON mirror of internal/app/files, internal/app/diff and internal/app/transfer
// (see their API.md). Kept feature-local so the shared api/types.ts stays M1-only.

export interface Category {
  name: string;
  description?: string;
  protected: boolean;
}

export interface Entry {
  name: string;
  path: string;
  dir: boolean;
  symlink?: boolean;
  size: number;
  mod_time: string;
  mode?: string;
  category?: string;
  protected?: boolean;
  language?: string;
}

export interface UploadResult extends Entry {
  sha256: string;
}

export interface TextFile {
  path: string;
  content: string;
  etag: string;
  language?: string;
  size: number;
  mod_time: string;
}

export interface Checksums {
  sha256?: string;
  md5?: string;
  sha1?: string;
}

export interface TrashItem {
  id: string;
  path: string;
  deleted_at: string;
}

// ---- diff ----

export type DiffOp = 'equal' | 'add' | 'remove' | 'modify';

export interface DiffSide {
  path?: string;
  text?: string;
  label?: string;
}

export interface DiffRequest {
  left: DiffSide;
  right: DiffSide;
  ignore_whitespace?: boolean;
  ignore_comments?: boolean;
  vendor?: string;
  comment_patterns?: string[];
  context?: number;
  format?: 'side_by_side' | 'unified';
}

export interface Span {
  op: 'equal' | 'add' | 'remove';
  text: string;
}

export interface DiffRow {
  op: DiffOp;
  left_no?: number;
  right_no?: number;
  left?: string;
  right?: string;
  left_spans?: Span[];
  right_spans?: Span[];
  ignored?: boolean;
}

export interface DiffStats {
  equal: number;
  added: number;
  removed: number;
  modified: number;
  ignored: number;
}

export interface DiffResponse {
  rows?: DiffRow[];
  unified?: string;
  stats: DiffStats;
  identical: boolean;
  approximate?: boolean;
  left_label?: string;
  right_label?: string;
}

export const DIFF_VENDORS = ['generic', 'fortinet', 'cisco', 'arista', 'juniper', 'mikrotik', 'linux'] as const;

// ---- transfer clients ----

export type TransferProtocol = 'tftp' | 'ftp' | 'ftps' | 'ftps-implicit' | 'sftp' | 'scp';
export type TransferDirection = 'get' | 'put';
export type TransferState = 'queued' | 'running' | 'succeeded' | 'failed' | 'canceled';

export interface TransferRequest {
  protocol: TransferProtocol;
  direction: TransferDirection;
  host: string;
  port?: number;
  remote_path: string;
  local_path: string;
  overwrite?: boolean;
  credential_ref?: string;
  username?: string;
  source_address?: string;
  interface?: string;
  timeout?: string;
  rate_limit?: number;
  host_key_fingerprint?: string;
  insecure_ignore_host_key?: boolean;
  tls_insecure_skip_verify?: boolean;
  block_size?: number;
}

export interface ApiErr {
  code: string;
  message: string;
  details?: Record<string, unknown>;
}

export interface TransferJob {
  id: string;
  state: TransferState;
  request: TransferRequest;
  source?: string;
  bytes?: number;
  total?: number;
  error?: ApiErr;
  created_at: string;
  started_at?: string;
  finished_at?: string;
}

// ---- transfer servers ----

export type ServiceProtocol = 'tftp' | 'http' | 'https' | 'ftp' | 'ftps' | 'ftps-implicit' | 'sftp';
export type ServiceState = 'stopped' | 'running' | 'failed';

export interface ServiceUser {
  username: string;
  password_ref?: string;
  authorized_keys?: string[];
  read_only?: boolean;
}

export interface ServerConfig {
  name: string;
  protocol: ServiceProtocol;
  bind?: string[];
  interfaces?: string[];
  port?: number;
  allow_all_interfaces?: boolean;
  root: string;
  persistent?: boolean;
  duration?: string;
  allow_upload?: boolean;
  upload_quota?: number;
  max_file_size?: number;
  users?: ServiceUser[];
  anonymous?: boolean;
  listing?: boolean;
}

export interface ServiceStatus {
  name: string;
  protocol: ServiceProtocol;
  state: ServiceState;
  persistent?: boolean;
  listening?: string[];
  started_at?: string;
  expires_at?: string;
  error?: string;
  downloads?: number;
  uploads?: number;
  bytes_uploaded?: number;
  upload_quota?: number;
  config?: ServerConfig;
}

// ---- supporting lookups (other features own these endpoints) ----

/** GET /secrets: metadata only (docs/06-rest-api.md §5.14). Values are never returned. */
export interface SecretMeta {
  id: string;
  name: string;
  kind?: string;
  description?: string;
}

/** GET /network/interfaces: shape not fixed yet, read leniently. */
export interface NetInterface {
  name: string;
  addresses: string[];
}
