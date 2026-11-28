// JSON mirror of internal/app/configmgmt (API.md, change.go, preview.go, jobs.go, verify.go).

export type CaptureReason = 'manual' | 'pre-change' | 'scheduled' | 'candidate';

export interface ConfigMeta {
  id: string;
  device_id: string;
  vendor?: string;
  platform?: string;
  method?: string;
  session_id?: string;
  reason: CaptureReason | string;
  change_id?: string;
  sha256: string;
  size: number;
  lines: number;
  captured_at: string;
  captured_by?: string;
  path: string;
}

export interface CaptureRequest {
  device_id: string;
  session_id?: string;
  vendor?: string;
  reason?: string;
}

export type Strategy = 'paste' | 'merge' | 'replace' | 'commit';

export type CheckType = 'ping' | 'ssh' | 'prompt' | 'expect';

export interface Check {
  type: CheckType;
  target?: string;
  count?: number;
  command?: string;
  expect?: string;
  timeout?: string;
  delay?: string;
  retries?: number;
}

export interface Pacing {
  line_delay?: string;
  chunk_size?: number;
  char_delay?: string;
  line_timeout?: string;
}

export interface PreviewRequest {
  device_id: string;
  session_id?: string;
  vendor?: string;
  config_id?: string;
  content?: string;
  strategy?: Strategy;
  confirm_minutes?: number;
  save?: boolean;
  pacing?: Pacing;
  verification?: Check[];
}

export interface DeployRequest {
  change_id: string;
  acknowledge_no_backup?: boolean;
  no_backup_reason?: string;
  approval_id?: string;
  no_rollback?: boolean;
}

export type RiskAction = 'allow' | 'approval' | 'confirm' | 'block';

export interface RiskDecision {
  action: RiskAction;
  rule_id?: string;
  reason?: string;
}

export interface PreviewCommand {
  index: number;
  phase: string;
  command: string;
  risk: RiskDecision;
}

export interface RiskSummary {
  highest: RiskAction | '';
  blocked: number;
  approval: number;
  rules?: string[];
  flagged?: PreviewCommand[];
}

export interface ConfigDiff {
  unified: string;
  added: number;
  removed: number;
  unchanged: number;
  approximate?: boolean;
  truncated?: boolean;
}

export interface Preview {
  device_id: string;
  vendor: string;
  platform?: string;
  session_id: string;
  method: string;
  target: string;
  strategy: Strategy | string;
  operation: string;
  candidate_id: string;
  candidate_sha256: string;
  candidate_lines: number;
  base_config_id?: string;
  base_captured_at?: string;
  diff: ConfigDiff;
  already_present?: number;
  commands: PreviewCommand[];
  commands_total: number;
  commands_truncated?: boolean;
  risk: RiskSummary;
  estimated_duration: string;
  confirm_minutes?: number;
  pacing?: Pacing;
  verification: Check[];
  save?: boolean;
  warnings?: string[];
  generated_at: string;
}

export type ChangeState = 'previewed' | 'backing_up' | 'deploying' | 'verifying' | 'succeeded' | 'failed' | 'rolling_back' | 'rolled_back' | 'rollback_failed';

export interface BackupInfo {
  config_id?: string;
  sha256?: string;
  skipped?: boolean;
  skip_reason?: string;
  capture_error?: string;
  checkpoint?: boolean;
  checkpoint_err?: string;
}

export interface DeployResult {
  session_id: string;
  method: string;
  strategy: string;
  lines_total: number;
  lines_sent: number;
  committed?: boolean;
  error_line?: string;
  failed_at?: string;
  compare?: string;
  started_at?: string;
  finished_at?: string;
  error?: string;
  error_code?: string;
  tx_mode_error?: string;
}

export interface CheckResult {
  check: Check;
  ok: boolean;
  message?: string;
  /** Go time.Duration: nanoseconds. */
  duration: number;
}

export interface VerifyResult {
  ok: boolean;
  checks: CheckResult[];
}

export interface RollbackResult {
  path: 'vendor' | 'generic' | 'discard' | 'none' | string;
  session_id?: string;
  method?: string;
  config_id?: string;
  ok: boolean;
  message?: string;
  commands?: string[];
  verify?: VerifyResult;
}

export interface ChangeEvent {
  ts: string;
  state: ChangeState;
  level: 'info' | 'warning' | 'error' | string;
  message: string;
  data?: Record<string, unknown>;
}

export interface Change {
  id: string;
  device_id: string;
  vendor: string;
  platform?: string;
  session_id: string;
  principal?: { name?: string; source?: string } | Record<string, unknown>;
  state: ChangeState;
  created_at: string;
  updated_at: string;
  preview: Preview;
  backup: BackupInfo;
  deploy?: DeployResult;
  verify?: VerifyResult;
  rollback?: RollbackResult;
  error?: string;
  approval_id?: string;
  events: ChangeEvent[];
  events_dropped?: number;
}

export type JobState = 'queued' | 'running' | 'succeeded' | 'failed';

export interface ConfigJob {
  id: string;
  kind: 'capture' | 'deploy';
  device_id: string;
  state: JobState;
  created_at: string;
  started_at?: string;
  finished_at?: string;
  config_id?: string;
  change_id?: string;
  error?: { code: string; message: string; details?: Record<string, unknown> };
}
