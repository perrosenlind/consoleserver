// JSON mirror of the Go types in internal/app/workflow, internal/app/macro and
// internal/app/schedule (field names = their `json:` tags). The Go source is
// authoritative where docs/11-workflow-engine.md differs (params/depends_on/
// condition/on_failure+goto, ${...} templates, inputs as an array).

export type GoDuration = string;
export type RFC3339 = string;

// ---------- workflow definition ----------

export const INPUT_TYPES = [
  'text',
  'integer',
  'boolean',
  'ip',
  'subnet',
  'interface',
  'file',
  'device',
  'device_group',
  'timeout',
  'secret',
] as const;
export type InputType = (typeof INPUT_TYPES)[number];

export interface WorkflowInput {
  name: string;
  type: InputType;
  label?: string;
  description?: string;
  required?: boolean;
  default?: unknown;
  enum?: unknown[];
  min?: number;
  max?: number;
  pattern?: string;
}

export interface Retry {
  max: number;
  backoff?: GoDuration;
  factor?: number;
  max_backoff?: GoDuration;
}

export type OnFailure = '' | 'fail' | 'continue' | 'goto';

export interface Step {
  id: string;
  name?: string;
  type: string;
  params?: Record<string, unknown>;
  depends_on?: string[];
  condition?: string;
  timeout?: GoDuration;
  retry?: Retry;
  on_failure?: OnFailure;
  goto?: string;
  outputs?: Record<string, string>;
  idempotent?: boolean;
  ui?: Record<string, unknown>;
}

export interface Point {
  x: number;
  y: number;
}

export interface DefinitionUI {
  positions?: Record<string, Point>;
  [k: string]: unknown;
}

export interface Definition {
  id: string;
  name: string;
  description?: string;
  version?: number;
  inputs?: WorkflowInput[];
  vars?: Record<string, unknown>;
  steps: Step[];
  concurrency?: number;
  timeout?: GoDuration;
  ui?: DefinitionUI;
}

// ---------- node catalog ----------

export interface JSONSchema {
  type?: string | string[];
  description?: string;
  enum?: unknown[];
  properties?: Record<string, JSONSchema>;
  required?: string[];
  items?: JSONSchema;
  additionalProperties?: boolean | JSONSchema;
  default?: unknown;
  [k: string]: unknown;
}

export type NodeCategory = 'terminal' | 'service' | 'flow' | 'data' | 'human' | string;

export interface NodeSpec {
  type: string;
  title: string;
  category: NodeCategory;
  description: string;
  idempotent: boolean;
  terminal: boolean;
  params: JSONSchema;
  outputs: string[];
}

// ---------- validation / dry run ----------

export interface ValidationResult {
  valid: boolean;
  problems: string[];
}

export type RiskAction = 'allow' | 'approval' | 'confirm' | 'block';

export interface RiskMatch {
  rule_id: string;
  name: string;
  action: RiskAction;
}

export interface StepPreview {
  id: string;
  type: string;
  order: number;
  params: Record<string, unknown>;
  unresolved?: string[];
  conditional?: boolean;
  will_skip?: boolean;
  destructive?: boolean;
  sub_workflow?: Impact;
}

export interface TerminalImpact {
  step_id: string;
  session_id?: string;
  device_id?: string;
  group?: string;
  vendor?: string;
  unresolved?: boolean;
}

export interface InterfaceImpact {
  step_id: string;
  name: string;
  unresolved?: boolean;
}

export interface FileImpact {
  step_id: string;
  path: string;
  access: 'read' | 'write' | string;
  unresolved?: boolean;
}

export interface CommandImpact {
  step_id: string;
  target: string;
  text: string;
  unresolved?: boolean;
  secret?: boolean;
  risk?: RiskMatch[];
  destructive?: boolean;
  blocked?: boolean;
}

export interface ServiceImpact {
  step_id: string;
  kind: string;
  name: string;
}

export interface Impact {
  workflow_id: string;
  steps: StepPreview[];
  terminals: TerminalImpact[];
  interfaces: InterfaceImpact[];
  files: FileImpact[];
  commands: CommandImpact[];
  services: ServiceImpact[];
  destructive: boolean;
  warnings: string[];
}

// ---------- runs ----------

export type RunStatus = 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled';
export type StepStatus = 'pending' | 'running' | 'retry_wait' | 'succeeded' | 'failed' | 'skipped' | 'interrupted' | 'cancelled';

export interface RunTrigger {
  type: string;
  principal?: Record<string, unknown>;
  schedule_id?: string;
  parent_run_id?: string;
  parent_step_id?: string;
  chain?: string[];
}

export interface StepState {
  status: StepStatus;
  attempt?: number;
  started_at?: RFC3339;
  finished_at?: RFC3339;
  next_attempt_at?: RFC3339;
  error?: string;
  error_code?: string;
  outputs?: Record<string, unknown>;
  handled?: boolean;
  activated?: boolean;
  reason?: string;
  approval_id?: string;
  child_run_id?: string;
}

export interface Run {
  id: string;
  workflow_id: string;
  workflow_name: string;
  definition?: Definition;
  inputs: Record<string, unknown>;
  vars: Record<string, unknown>;
  status: RunStatus;
  error?: string;
  trigger: RunTrigger;
  steps: Record<string, StepState>;
  gotos?: number;
  created_at: RFC3339;
  started_at?: RFC3339;
  finished_at?: RFC3339;
  resumed?: number;
}

export function runFinished(s: RunStatus): boolean {
  return s === 'succeeded' || s === 'failed' || s === 'cancelled';
}

// ---------- macros ----------

export const MACRO_OPS = ['send', 'sleep', 'wait_for', 'expect_any', 'set_var', 'fail', 'goto'] as const;
export type MacroOp = (typeof MACRO_OPS)[number];
export const CASE_ACTIONS = ['continue', 'goto', 'fail', 'send'] as const;

export interface MacroCase {
  pattern: string;
  regex?: boolean;
  action?: '' | (typeof CASE_ACTIONS)[number];
  goto?: string;
  send?: string;
  message?: string;
  var?: string;
  group?: string;
}

export interface MacroStep {
  label?: string;
  op: MacroOp;
  text?: string;
  newline?: boolean;
  secret?: boolean;
  duration?: GoDuration;
  pattern?: string;
  regex?: boolean;
  timeout?: GoDuration;
  on_timeout?: string;
  cases?: MacroCase[];
  var?: string;
  group?: string;
  value?: string;
  message?: string;
  goto?: string;
}

export interface Macro {
  id: string;
  name: string;
  description?: string;
  vendor?: string;
  newline?: string;
  default_timeout?: GoDuration;
  max_duration?: GoDuration;
  vars?: Record<string, string>;
  steps: MacroStep[];
}

export interface MacroRunRequest {
  session_id?: string;
  device?: string;
  device_group?: string;
  vars?: Record<string, string>;
  inputs?: Record<string, unknown>;
}

export interface MacroTranscriptEntry {
  ts: RFC3339;
  kind: 'tx' | 'rx' | string;
  step: number;
  text: string;
}

export interface MacroResult {
  macro_id?: string;
  session_id: string;
  status: 'succeeded' | 'failed' | 'cancelled';
  error?: string;
  failed_step: number;
  vars: Record<string, string>;
  transcript: MacroTranscriptEntry[];
  transcript_truncated?: boolean;
  started_at: RFC3339;
  finished_at: RFC3339;
}

// ---------- schedules ----------

export type ScheduleKind = 'once' | 'interval' | 'cron';

export interface Schedule {
  id: string;
  name: string;
  workflow_id: string;
  inputs?: Record<string, unknown>;
  enabled: boolean;
  kind: ScheduleKind;
  at?: RFC3339;
  every?: GoDuration;
  cron?: string;
  timezone?: string;
  start_at?: RFC3339;
  end_at?: RFC3339;
  missed_policy?: '' | 'skip' | 'run_once';
  jitter?: GoDuration;
  // runtime state (read-only)
  next_run?: RFC3339;
  next_fire?: RFC3339;
  last_run?: RFC3339;
  last_run_id?: string;
  last_error?: string;
  run_count?: number;
  missed_count?: number;
  created_at?: RFC3339;
  updated_at?: RFC3339;
}

/** Go marshals a zero time.Time (even with omitempty) as year 1. */
export function isZeroTime(t: string | undefined | null): boolean {
  return !t || t.startsWith('0001-01-01');
}

// ---------- pickers ----------

export interface NamedRef {
  id: string;
  name: string;
  description?: string;
}
