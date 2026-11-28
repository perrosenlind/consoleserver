// Wire types and calls for the Policy & Automation page.
//
// Sources:
//   - risk/approvals/maintenance windows/redaction: docs/06-rest-api.md §5.7 +
//     internal/contracts (RiskRule, Approval, RedactionRule) + internal/app/risk
//     (Window, PreAuthorization). No REST handler exists yet; fields marked
//     PROVISIONAL are the frontend's guess.
//   - triggers: internal/app/trigger/API.md
//   - notifications: internal/app/notify/API.md
//   - scripts: internal/app/script/API.md
//   - timeline: internal/app/timeline/API.md

import type { RFC3339, Source } from '../../api/types';
import { del, enc, get, list, patch, post, put } from './lib/http';

export const SOURCES: readonly Source[] = ['WEB', 'REST', 'MCP', 'MACRO', 'WORKFLOW', 'RFC2217', 'TCP', 'TRIGGER', 'SYSTEM'];

// ---------------------------------------------------------------- approvals

export type ApprovalState = 'pending' | 'approved' | 'denied' | 'expired';

export interface Approval {
  id: string;
  created_at: RFC3339;
  expires_at: RFC3339;
  state: ApprovalState;
  source: Source;
  session_id?: string;
  device_id?: string;
  action: string;
  /** Already redacted by the server. */
  command?: string;
  rule_id: string;
  /** PROVISIONAL: rule display name if the server includes it. */
  rule_name?: string;
  context?: Record<string, unknown>;
  decided_by?: string;
  decided_at?: RFC3339;
  comment?: string;
}

export const listApprovals = (state?: ApprovalState) => list<Approval>('/approvals', { state, limit: 200 });
/** `confirm` is the typed confirm phrase, required for critical approvals (context.confirm_phrase). */
export const approve = (id: string, comment = '', confirm?: string) =>
  post<Approval>(`/approvals/${enc(id)}/approve`, confirm !== undefined && confirm !== '' ? { comment, confirm } : { comment });
export const deny = (id: string, comment = '') => post<Approval>(`/approvals/${enc(id)}/deny`, { comment });
export const APPROVALS_STREAM = '/approvals/stream';

// ---------------------------------------------------------------- risk rules

/** confirm: the typing user confirms it in the terminal; automation needs an approval. */
export type RiskAction = 'block' | 'confirm' | 'approval' | 'allow';

export interface RiskRule {
  id: string;
  name: string;
  pattern: string;
  /** global | vendor:<id> | device:<id> | profile:<id> */
  scope: string;
  action: RiskAction;
  sources?: Source[];
  maintenance_window?: string;
  enabled: boolean;
  priority?: number;
  description?: string;
  /** What happens if the command runs (shown in the terminal prompt / block notice). */
  consequence?: string;
  /** Critical: confirming requires typing a phrase (the device name, or RUN). */
  critical?: boolean;
  /** Built-in rule (vendor profile, plugin or global default): only `enabled` and `action` are patchable; DELETE reverts both. */
  builtin?: boolean;
  vendor?: string;
  /** vendor | plugin | user (built-in rules report where they come from). */
  origin?: string;
  /** Built-in rule whose enabled/action differs from its default. */
  overridden?: boolean;
  /** Built-in rule: the action set by the operator (differs from the default). */
  action_override?: RiskAction;
}

export type RiskRuleInput = Omit<RiskRule, 'id' | 'builtin' | 'vendor' | 'origin' | 'overridden' | 'action_override'>;

export interface EvaluateResult {
  action: RiskAction;
  rule_id?: string;
  matched_rules?: { rule_id: string; name?: string; action?: RiskAction; scope?: string }[];
  reason?: string;
}

export const listRiskRules = () => list<RiskRule>('/risk-rules');
export const createRiskRule = (r: RiskRuleInput) => post<RiskRule>('/risk-rules', r);
export const patchRiskRule = (id: string, r: Partial<RiskRuleInput>) => patch<RiskRule>(`/risk-rules/${enc(id)}`, r);
export const deleteRiskRule = (id: string) => del(`/risk-rules/${enc(id)}`);
export const evaluateRisk = (b: { text: string; source: Source; device_id?: string; session_id?: string }) => post<EvaluateResult>('/risk-rules/evaluate', b);

/** Action rules carry the "action:" prefix in their pattern (internal/app/risk). */
export const ACTION_PREFIX = 'action:';

// -------------------------------------------------------- maintenance windows

export interface WeeklySpan {
  /** time.Weekday: 0 = Sunday … 6 = Saturday */
  days: number[];
  /** "HH:MM" wall-clock; end <= start means overnight. */
  start: string;
  end: string;
}

export interface OneOffSpan {
  start: RFC3339;
  end: RFC3339;
}

export interface MaintenanceWindow {
  id: string;
  name: string;
  /** IANA zone; "" = UTC */
  tz: string;
  weekly?: WeeklySpan[];
  one_off?: OneOffSpan[];
  enabled?: boolean;
  /** PROVISIONAL: rules/actions pre-authorized while the window is open (risk.PreAuthorization). */
  pre_authorized_rule_ids?: string[];
  pre_authorized_actions?: string[];
  pre_authorized_sources?: Source[];
  /** PROVISIONAL: server-computed */
  active?: boolean;
  next_open?: RFC3339;
}

export type MaintenanceWindowInput = Omit<MaintenanceWindow, 'id' | 'active' | 'next_open'>;

export const listWindows = () => list<MaintenanceWindow>('/maintenance-windows');
export const listActiveWindows = () => list<MaintenanceWindow>('/maintenance-windows/active');
export const createWindow = (w: MaintenanceWindowInput) => post<MaintenanceWindow>('/maintenance-windows', w);
export const patchWindow = (id: string, w: Partial<MaintenanceWindowInput>) => patch<MaintenanceWindow>(`/maintenance-windows/${enc(id)}`, w);
export const deleteWindow = (id: string) => del(`/maintenance-windows/${enc(id)}`);

// ---------------------------------------------------------------- redaction

export interface RedactionRule {
  id: string;
  name: string;
  pattern: string;
  /** global | vendor:<id> | profile:<id> */
  scope: string;
  enabled: boolean;
  kind?: string;
  replacement?: string;
  /** PROVISIONAL: built-in default (id prefix "builtin.") */
  builtin?: boolean;
}

export type RedactionRuleInput = Omit<RedactionRule, 'id' | 'builtin'>;

export const listRedactionRules = () => list<RedactionRule>('/redaction-rules');
export const createRedactionRule = (r: RedactionRuleInput) => post<RedactionRule>('/redaction-rules', r);
export const patchRedactionRule = (id: string, r: Partial<RedactionRuleInput>) => patch<RedactionRule>(`/redaction-rules/${enc(id)}`, r);
export const deleteRedactionRule = (id: string) => del(`/redaction-rules/${enc(id)}`);
/** PROVISIONAL: `rules` lets the server test an unsaved rule alongside the saved set. */
export const testRedaction = (text: string, rules?: RedactionRuleInput[]) => post<{ text: string; count?: number }>('/redaction-rules/test', { text, rules });

// ---------------------------------------------------------------- triggers

export type TriggerSource = 'console' | 'syslog';

export interface TriggerAction {
  type: string;
  params?: Record<string, unknown>;
}

export interface Trigger {
  id: string;
  name: string;
  enabled: boolean;
  sources: TriggerSource[];
  condition: { type: 'literal' | 'regex'; pattern: string; case_insensitive?: boolean; window_lines?: number; vendor_category?: string };
  scope?: {
    session_ids?: string[];
    adapter_ids?: string[];
    device_ids?: string[];
    groups?: string[];
    vendors?: string[];
    syslog_hosts?: string[];
    max_syslog_severity?: number;
  };
  limits?: { debounce?: string; cooldown?: string; rate_max?: number; rate_per?: string };
  severity?: string;
  actions: TriggerAction[];
  builtin?: boolean;
  created_at?: RFC3339;
  updated_at?: RFC3339;
  stats?: { matches: number; fired: number; suppressed: number; action_errors: number; last_fired?: RFC3339 };
}

export type TriggerInput = Omit<Trigger, 'id' | 'builtin' | 'created_at' | 'updated_at' | 'stats'>;

export interface TriggerTestMatch {
  matched: boolean;
  line: string;
  match?: string;
  groups?: string[];
}

export const listTriggers = () => list<Trigger>('/triggers');
export const createTrigger = (t: TriggerInput) => post<Trigger>('/triggers', t);
export const updateTrigger = (id: string, t: TriggerInput) => put<Trigger>(`/triggers/${enc(id)}`, t);
export const deleteTrigger = (id: string) => del(`/triggers/${enc(id)}`);
export const setTriggerEnabled = (id: string, on: boolean) => post<Trigger>(`/triggers/${enc(id)}/${on ? 'enable' : 'disable'}`, {});
export const testTriggerDef = (text: string, trigger: TriggerInput) => post<{ matches: TriggerTestMatch[] }>('/triggers/test', { text, trigger });
export const triggerActionTypes = () => get<{ actions?: (string | { type: string })[]; dropped_fires?: number }>('/triggers/actions');

/** Macro / workflow pickers (owned by other features; we only list). */
export interface NamedRef {
  id: string;
  name: string;
}
export const listMacros = () => list<NamedRef>('/macros');
export const listWorkflows = () => list<NamedRef>('/workflows');

// ---------------------------------------------------------------- notifications

export interface WebhookCfg {
  method?: string;
  url: string;
  headers?: Record<string, string>;
  template?: string;
  token_ref?: string;
  hmac_secret_ref?: string;
  hmac_header?: string;
}
export interface NtfyCfg {
  server: string;
  topic: string;
  priority?: number;
  tags?: string[];
  token_ref?: string;
  title?: string;
  message?: string;
}

export interface NotifyTarget {
  id: string;
  name: string;
  type: 'webhook' | 'ntfy';
  enabled: boolean;
  webhook?: WebhookCfg;
  ntfy?: NtfyCfg;
  rate_max?: number;
  rate_per?: string;
  max_retries?: number;
  timeout?: string;
}
export type NotifyTargetInput = Omit<NotifyTarget, 'id'>;

export interface NotifyRoute {
  id: string;
  name: string;
  enabled: boolean;
  filter: { categories?: string[]; types?: string[]; min_severity?: string; text?: string };
  targets: string[];
}
export type NotifyRouteInput = Omit<NotifyRoute, 'id'>;

export interface Delivery {
  id: string;
  target_id: string;
  event_id?: string;
  status: string;
  attempts?: number;
  status_code?: number;
  error?: string;
  created_at?: RFC3339;
  updated_at?: RFC3339;
}

export const listTargets = () => list<NotifyTarget>('/notifications/targets');
export const createTarget = (t: NotifyTargetInput) => post<NotifyTarget>('/notifications/targets', t);
export const updateTarget = (id: string, t: NotifyTargetInput) => put<NotifyTarget>(`/notifications/targets/${enc(id)}`, t);
export const deleteTarget = (id: string) => del(`/notifications/targets/${enc(id)}`);
export const testTarget = (id: string) => post<Delivery>(`/notifications/targets/${enc(id)}/test`, {});
export const listRoutes = () => list<NotifyRoute>('/notifications/routes');
export const createRoute = (r: NotifyRouteInput) => post<NotifyRoute>('/notifications/routes', r);
export const updateRoute = (id: string, r: NotifyRouteInput) => put<NotifyRoute>(`/notifications/routes/${enc(id)}`, r);
export const deleteRoute = (id: string) => del(`/notifications/routes/${enc(id)}`);
export const listDeliveries = (target_id?: string) => list<Delivery>('/notifications/deliveries', { target_id, limit: 100 });

/** Secret refs for pickers (metadata only — the vault is write-only). */
export interface SecretMeta {
  id: string;
  name: string;
  kind: string;
  fingerprint?: string;
}
export const listSecretMeta = () => list<SecretMeta>('/secrets');

// ---------------------------------------------------------------- scripts

export const PARAM_TYPES = ['text', 'integer', 'boolean', 'ip', 'subnet', 'interface', 'file', 'device', 'device_group', 'timeout', 'secret'] as const;
export type ParamType = (typeof PARAM_TYPES)[number];

export interface ScriptParam {
  name: string;
  type: ParamType;
  required?: boolean;
  default?: unknown;
  description?: string;
}

export interface Script {
  id: string;
  name: string;
  description?: string;
  language: 'sh' | 'python';
  timeout?: string;
  params?: ScriptParam[];
  body: string;
  created_at?: RFC3339;
  updated_at?: RFC3339;
}
export type ScriptInput = Omit<Script, 'id' | 'created_at' | 'updated_at'>;

export type RunState = 'queued' | 'running' | 'succeeded' | 'failed' | 'timeout' | 'canceled' | 'error';

export interface ScriptRun {
  id: string;
  script_id: string;
  state: RunState;
  params?: Record<string, unknown>;
  exit_code?: number;
  stdout?: string;
  stderr?: string;
  stdout_truncated?: boolean;
  stderr_truncated?: boolean;
  outputs?: Record<string, unknown>;
  output_error?: string;
  error?: string;
  started_at?: RFC3339;
  finished_at?: RFC3339;
}

export const listScripts = () => list<Script>('/scripts');
export const createScript = (s: ScriptInput) => post<Script>('/scripts', s);
export const updateScript = (id: string, s: ScriptInput) => put<Script>(`/scripts/${enc(id)}`, s);
export const deleteScript = (id: string) => del(`/scripts/${enc(id)}`);
export const runScript = (id: string, params: Record<string, unknown>, wait = '10s') => post<ScriptRun>(`/scripts/${enc(id)}/run`, { params, wait });
export const listRuns = (script_id?: string) => list<ScriptRun>('/scripts/runs', { script_id });
export const getRun = (id: string) => get<ScriptRun>(`/scripts/runs/${enc(id)}`);
export const cancelRun = (id: string) => post<void>(`/scripts/runs/${enc(id)}/cancel`, {});
export const interpreters = () => list<{ language: string; path?: string; available: boolean }>('/scripts/interpreters');

// ---------------------------------------------------------------- timeline

export type TimelineKind = 'event' | 'bookmark' | 'syslog' | 'console';
export const TIMELINE_KINDS: readonly TimelineKind[] = ['event', 'bookmark', 'syslog', 'console'];
export const DEFAULT_TIMELINE_KINDS: TimelineKind[] = ['event', 'bookmark', 'syslog'];

export interface TimelineItem {
  ts: RFC3339;
  kind: TimelineKind;
  id: string;
  title?: string;
  text?: string;
  severity?: string;
  session_id?: string;
  adapter_id?: string;
  device_id?: string;
  host?: string;
  data?: Record<string, unknown>;
}

export interface TimelineQuery {
  from?: string;
  to?: string;
  kinds?: TimelineKind[];
  device_id?: string;
  session_id?: string;
  host?: string;
  q?: string;
  limit?: number;
  order?: 'asc' | 'desc';
  cursor?: string;
}

export function timeline(q: TimelineQuery) {
  return get<{ items: TimelineItem[]; next_cursor?: string }>('/timeline', {
    ...q,
    kinds: q.kinds?.join(','),
  });
}
