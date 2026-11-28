// REST client for workflows, runs, macros and schedules (internal/app/workflowapi).
// It wraps the shared ApiClient (headers, error envelope, Idempotency-Key) and
// keeps every path in one table so the integrator can adjust them in one place.

import { ApiError, type ApiClient } from '../../api/client';
import type { Device, Group } from '../../api/types';
import { api as sharedApi } from '../../state/services';
import type {
  Definition,
  Impact,
  Macro,
  MacroResult,
  MacroRunRequest,
  NamedRef,
  NodeSpec,
  RFC3339,
  Run,
  Schedule,
  ValidationResult,
} from './types';

const enc = encodeURIComponent;

/** All endpoints used by the editor, relative to /api/v1. */
export const ENDPOINTS = {
  workflows: '/workflows',
  workflow: (id: string) => `/workflows/${enc(id)}`,
  catalog: '/workflows/catalog',
  schema: '/workflows/schema',
  validate: '/workflows/validate',
  dryRun: '/workflows/dry-run',
  workflowRuns: (id: string) => `/workflows/${enc(id)}/runs`,
  runs: '/runs',
  run: (id: string) => `/runs/${enc(id)}`,
  cancelRun: (id: string) => `/runs/${enc(id)}/cancel`,
  macros: '/macros',
  macro: (id: string) => `/macros/${enc(id)}`,
  runMacro: (id: string) => `/macros/${enc(id)}/run`,
  schedules: '/schedules',
  schedule: (id: string) => `/schedules/${enc(id)}`,
  enableSchedule: (id: string) => `/schedules/${enc(id)}/enable`,
  disableSchedule: (id: string) => `/schedules/${enc(id)}/disable`,
  schedulePreview: '/schedules/preview',
  // pickers (outside workflowapi; optional)
  interfaces: '/network/interfaces',
  secrets: '/secrets',
} as const;

/** Accepts a bare array, a Page<T> ({items}) or null. */
export function itemsOf<T>(v: unknown): T[] {
  if (Array.isArray(v)) return v as T[];
  if (v && typeof v === 'object' && Array.isArray((v as { items?: unknown }).items)) return (v as { items: T[] }).items;
  return [];
}

/** Extracts validation problems from a 400 error envelope (details.problems). */
export function problemsOf(err: unknown): string[] | null {
  if (!(err instanceof ApiError)) return null;
  const p = err.details?.['problems'];
  if (Array.isArray(p)) return p.map(String);
  if (err.code === 'invalid_argument') {
    // Go ValidationError.Error(): "invalid workflow: a; b"
    const m = /^invalid (?:workflow|macro|schedule): (.*)$/s.exec(err.message);
    return m ? m[1]!.split('; ') : [err.message];
  }
  return null;
}

export interface WorkflowApi {
  listWorkflows(): Promise<Definition[]>;
  getWorkflow(id: string): Promise<Definition>;
  createWorkflow(d: Definition): Promise<Definition>;
  updateWorkflow(d: Definition): Promise<Definition>;
  deleteWorkflow(id: string): Promise<void>;
  catalog(): Promise<NodeSpec[]>;
  schema(): Promise<unknown>;
  validate(d: Definition): Promise<ValidationResult>;
  dryRun(d: Definition, inputs: Record<string, unknown>): Promise<Impact>;
  startRun(workflowId: string, inputs: Record<string, unknown>): Promise<Run>;
  listRuns(workflowId?: string, limit?: number): Promise<Run[]>;
  getRun(id: string): Promise<Run>;
  cancelRun(id: string): Promise<Run | undefined>;
  listMacros(): Promise<Macro[]>;
  getMacro(id: string): Promise<Macro>;
  createMacro(m: Macro): Promise<Macro>;
  updateMacro(m: Macro): Promise<Macro>;
  deleteMacro(id: string): Promise<void>;
  runMacro(id: string, req: MacroRunRequest): Promise<MacroResult>;
  listSchedules(): Promise<Schedule[]>;
  getSchedule(id: string): Promise<Schedule>;
  createSchedule(s: Schedule): Promise<Schedule>;
  updateSchedule(s: Schedule): Promise<Schedule>;
  deleteSchedule(id: string): Promise<void>;
  setScheduleEnabled(id: string, on: boolean): Promise<Schedule>;
  previewSchedule(s: Schedule, n?: number): Promise<RFC3339[]>;
  listDevices(): Promise<Device[]>;
  listGroups(): Promise<Group[]>;
  listInterfaces(): Promise<string[]>;
  listSecrets(): Promise<NamedRef[]>;
}

/** Strips zero/empty time fields: Go cannot unmarshal "" into time.Time. */
export function scheduleBody(s: Schedule): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const readonly = new Set(['next_run', 'next_fire', 'last_run', 'last_run_id', 'last_error', 'run_count', 'missed_count', 'created_at', 'updated_at']);
  for (const [k, v] of Object.entries(s)) {
    if (readonly.has(k)) continue;
    if ((k === 'at' || k === 'start_at' || k === 'end_at') && (!v || String(v).startsWith('0001-01-01'))) continue;
    if (v === undefined || v === '') continue;
    out[k] = v;
  }
  out['enabled'] = !!s.enabled;
  return out;
}

export function createWorkflowApi(client: ApiClient | (() => ApiClient)): WorkflowApi {
  const c = typeof client === 'function' ? client : () => client;
  const E = ENDPOINTS;
  return {
    async listWorkflows() {
      return itemsOf<Definition>(await c().get(E.workflows));
    },
    getWorkflow: (id) => c().get<Definition>(E.workflow(id)),
    createWorkflow: (d) => c().post<Definition>(E.workflows, d),
    updateWorkflow: (d) => c().put<Definition>(E.workflow(d.id), d),
    async deleteWorkflow(id) {
      await c().del(E.workflow(id));
    },
    async catalog() {
      const v = await c().get<unknown>(E.catalog);
      return itemsOf<NodeSpec>(v && typeof v === 'object' && 'nodes' in v ? (v as { nodes: unknown }).nodes : v);
    },
    schema: () => c().get<unknown>(E.schema),
    async validate(d) {
      try {
        const r = await c().post<Partial<ValidationResult> | undefined>(E.validate, d);
        const problems = (r?.problems ?? []).map(String);
        return { valid: r?.valid ?? problems.length === 0, problems };
      } catch (err) {
        const p = problemsOf(err);
        if (p) return { valid: false, problems: p };
        throw err;
      }
    },
    dryRun: (d, inputs) => c().post<Impact>(E.dryRun, { definition: d, inputs }),
    startRun: (id, inputs) => c().post<Run>(E.workflowRuns(id), { inputs }),
    async listRuns(workflowId, limit = 50) {
      const v = await c().get<unknown>(E.runs, { query: { workflow_id: workflowId, limit } });
      return itemsOf<Run>(v);
    },
    getRun: (id) => c().get<Run>(E.run(id)),
    cancelRun: (id) => c().post<Run | undefined>(E.cancelRun(id), {}),
    async listMacros() {
      return itemsOf<Macro>(await c().get(E.macros));
    },
    getMacro: (id) => c().get<Macro>(E.macro(id)),
    createMacro: (m) => c().post<Macro>(E.macros, m),
    updateMacro: (m) => c().put<Macro>(E.macro(m.id), m),
    async deleteMacro(id) {
      await c().del(E.macro(id));
    },
    runMacro: (id, req) => c().post<MacroResult>(E.runMacro(id), req),
    async listSchedules() {
      return itemsOf<Schedule>(await c().get(E.schedules));
    },
    getSchedule: (id) => c().get<Schedule>(E.schedule(id)),
    createSchedule: (s) => c().post<Schedule>(E.schedules, scheduleBody(s)),
    updateSchedule: (s) => c().put<Schedule>(E.schedule(s.id), scheduleBody(s)),
    async deleteSchedule(id) {
      await c().del(E.schedule(id));
    },
    setScheduleEnabled: (id, on) => c().post<Schedule>(on ? E.enableSchedule(id) : E.disableSchedule(id), {}),
    async previewSchedule(s, n = 5) {
      const v = await c().post<unknown>(E.schedulePreview, { schedule: scheduleBody(s), n });
      if (Array.isArray(v)) return v.map(String);
      const t = (v as { times?: unknown } | undefined)?.times;
      return Array.isArray(t) ? t.map(String) : [];
    },
    listDevices: () => c().listDevices(),
    listGroups: () => c().listGroups(),
    async listInterfaces() {
      const v = itemsOf<unknown>(await c().get(E.interfaces));
      return v.map((x) => (typeof x === 'string' ? x : String((x as { name?: unknown }).name ?? ''))).filter(Boolean);
    },
    async listSecrets() {
      return itemsOf<NamedRef>(await c().get(E.secrets)).map((s) => ({ id: String(s.id), name: String(s.name ?? s.id), description: s.description }));
    },
  };
}

/** Default instance bound to the app's shared ApiClient (resolved lazily). */
export const workflowApi: WorkflowApi = createWorkflowApi(() => sharedApi());
