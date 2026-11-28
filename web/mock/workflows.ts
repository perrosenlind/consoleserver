// Dev-only fake backend for the workflow editor: workflows, catalog, schema,
// validate, dry-run, runs (simulated progress), macros and schedules.
//
// Hook-up (vite.config.ts, mock mode):  plugins.push(workflowsMock())
// The plugin uses enforce: 'pre' so its middleware runs before mockBackend()'s
// catch-all 404. Paths it does not own fall through with next().

import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Plugin } from 'vite';
import { previewSchedule } from '../src/features/workflow-editor/cron';
import { topoOrder } from '../src/features/workflow-editor/graph';
import { CATALOG, sampleMacro, sampleSchedule, sampleWorkflow } from '../src/features/workflow-editor/testing/fixtures';
import type { CommandImpact, Definition, Impact, Macro, MacroResult, Run, Schedule, StepState } from '../src/features/workflow-editor/types';
import { validateLocal } from '../src/features/workflow-editor/validate';

export interface MockReply {
  status: number;
  body?: unknown;
}

const MAX_RUNS = 200;
const STEP_MS = 1200;

function err(status: number, code: string, message: string, details?: Record<string, unknown>): MockReply {
  return { status, body: { error: { code, message, details } } };
}

const RISK: { re: RegExp; action: 'approval' | 'block'; id: string; name: string }[] = [
  { re: /factoryreset|erase startup|format flash/i, action: 'block', id: 'r-factory', name: 'factory reset' },
  { re: /\breboot\b|\breload\b|\bshutdown\b/i, action: 'approval', id: 'r-reboot', name: 'reboot' },
];

export class WorkflowMockState {
  workflows = new Map<string, Definition>();
  runs = new Map<string, Run & { _started: number; _cancelled?: number }>();
  macros = new Map<string, Macro>();
  schedules = new Map<string, Schedule>();
  private seq = 0;

  constructor(
    readonly now: () => number = () => Date.now(),
    seed = true,
  ) {
    if (!seed) return;
    const w = sampleWorkflow();
    w.version = 1;
    this.workflows.set(w.id, w);
    const simple: Definition = {
      id: 'ping-sweep',
      name: 'Ping sweep',
      version: 3,
      inputs: [
        { name: 'target', type: 'ip', required: true },
        { name: 'iface', type: 'interface', default: 'eth1' },
      ],
      steps: [
        { id: 'ping', type: 'network_tool', params: { tool: 'ping', target: '${inputs.target}', interface: '${inputs.iface}' } },
        { id: 'notify', type: 'notify', depends_on: ['ping'], params: { message: 'ping ok: ${steps.ping.outputs.success}' } },
      ],
    };
    this.workflows.set(simple.id, simple);
    const m = sampleMacro();
    this.macros.set(m.id, m);
    const s = sampleSchedule();
    this.schedules.set(s.id, this.withNext(s));
  }

  id(prefix: string): string {
    return `${prefix}${(++this.seq).toString(36).padStart(4, '0')}`;
  }

  withNext(s: Schedule): Schedule {
    const [next] = s.enabled ? previewSchedule(s, this.now(), 1) : [];
    return { ...s, next_run: next ?? '0001-01-01T00:00:00Z', run_count: s.run_count ?? 0, missed_count: s.missed_count ?? 0 };
  }

  impact(def: Definition, inputs: Record<string, unknown>): Impact {
    const imp: Impact = { workflow_id: def.id, steps: [], terminals: [], interfaces: [], files: [], commands: [], services: [], destructive: false, warnings: [] };
    const render = (v: unknown): { text: string; unresolved: boolean } => {
      const s = typeof v === 'string' ? v : v === undefined ? '' : JSON.stringify(v);
      let unresolved = false;
      const text = s.replace(/\$\{\s*inputs\.([A-Za-z_][A-Za-z0-9_]*)\s*\}/g, (m, n: string) => {
        const spec = def.inputs?.find((i) => i.name === n);
        const val = inputs[n] ?? spec?.default;
        if (spec?.type === 'secret') return '<secret>';
        if (val === undefined) {
          unresolved = true;
          return m;
        }
        return String(val);
      });
      return { text, unresolved: unresolved || text.includes('${') };
    };
    topoOrder(def).forEach((id, order) => {
      const s = def.steps.find((x) => x.id === id)!;
      const p = s.params ?? {};
      const sp = { id, type: s.type, order, params: p, conditional: !!s.condition, destructive: false };
      const target = p['session_id'] ?? p['device'] ?? p['device_group'];
      if (target !== undefined) {
        const t = render(target);
        imp.terminals.push({ step_id: id, device_id: p['device'] ? t.text : undefined, session_id: p['session_id'] ? t.text : undefined, group: p['device_group'] ? t.text : undefined, unresolved: t.unresolved });
      }
      const cmd = (raw: unknown) => {
        const t = render(raw);
        const c: CommandImpact = { step_id: id, target: render(target).text || '?', text: p['secret'] ? '***' : t.text, unresolved: t.unresolved, secret: !!p['secret'] };
        const risk = RISK.filter((r) => r.re.test(t.text)).map((r) => ({ rule_id: r.id, name: r.name, action: r.action }));
        if (risk.length) {
          c.risk = risk;
          c.destructive = true;
          c.blocked = risk.some((r) => r.action === 'block');
          sp.destructive = true;
          if (c.blocked) imp.warnings.push(`step "${id}": command "${t.text}" would be blocked by risk rule r-factory`);
        }
        imp.commands.push(c);
      };
      switch (s.type) {
        case 'send_expect':
          cmd(p['text']);
          break;
        case 'macro': {
          const m = typeof p['macro_id'] === 'string' ? this.macros.get(p['macro_id']) : undefined;
          for (const st of m?.steps ?? []) if (st.op === 'send') cmd(st.text);
          if (!m) imp.warnings.push(`step "${id}": macro not found`);
          break;
        }
        case 'network_tool':
          imp.services.push({ step_id: id, kind: 'network_tool', name: String(p['tool'] ?? '') });
          if (p['interface']) imp.interfaces.push({ step_id: id, name: render(p['interface']).text, unresolved: render(p['interface']).unresolved });
          break;
        case 'file_transfer':
          imp.services.push({ step_id: id, kind: 'file_transfer', name: String(p['protocol'] ?? '') });
          imp.files.push({ step_id: id, path: render(p['local_path']).text, access: p['direction'] === 'get' ? 'write' : 'read' });
          break;
        case 'config_deploy':
          sp.destructive = true;
          imp.services.push({ step_id: id, kind: 'config', name: 'deploy' });
          imp.files.push({ step_id: id, path: 'configs/ (mandatory pre-change backup)', access: 'write' });
          break;
        case 'config_capture':
          imp.services.push({ step_id: id, kind: 'config', name: 'capture' });
          imp.files.push({ step_id: id, path: 'configs/ (captured configuration)', access: 'write' });
          break;
        case 'script':
          imp.services.push({ step_id: id, kind: 'script', name: String(p['script_id'] ?? '') });
          imp.warnings.push(`step "${id}": effects of script "${String(p['script_id'] ?? '')}" cannot be previewed`);
          break;
        case 'notify':
          imp.services.push({ step_id: id, kind: 'notify', name: String(p['channel'] ?? '') });
          break;
        case 'approval':
          imp.services.push({ step_id: id, kind: 'approval', name: id });
          break;
      }
      if (sp.destructive) imp.destructive = true;
      imp.steps.push(sp);
    });
    return imp;
  }

  /** Simulated progress: steps advance in topological order, one per STEP_MS. */
  progress(r: Run & { _started: number; _cancelled?: number }): Run & { _started: number; _cancelled?: number } {
    const def = r.definition!;
    const now = r._cancelled ?? this.now();
    const order = topoOrder(def);
    const handlers = new Set(def.steps.filter((s) => s.on_failure === 'goto' && s.goto).map((s) => s.goto!));
    const skipped = new Set<string>();
    for (const s of def.steps) {
      if (s.type === 'condition') for (const x of (s.params?.['else'] as string[] | undefined) ?? []) skipped.add(x);
      if (s.type === 'branch') for (const x of (s.params?.['default'] as string[] | undefined) ?? []) skipped.add(x);
    }
    let t = r._started;
    const steps: Record<string, StepState> = {};
    let failed = false;
    for (const id of order) {
      const s = def.steps.find((x) => x.id === id)!;
      if (handlers.has(id) || skipped.has(id)) {
        steps[id] = { status: 'skipped', reason: handlers.has(id) ? 'failure handler not triggered' : 'branch not taken' };
        continue;
      }
      const start = t;
      const end = t + STEP_MS;
      t = end;
      const iso = (x: number) => new Date(x).toISOString();
      const shouldFail = JSON.stringify(s.params ?? {}).includes('mock-fail');
      if (failed) steps[id] = { status: r._cancelled ? 'cancelled' : 'skipped', reason: 'dependency failed' };
      else if (now >= end) {
        steps[id] = shouldFail
          ? { status: 'failed', attempt: 1, started_at: iso(start), finished_at: iso(end), error: 'mock failure', error_code: 'internal' }
          : { status: 'succeeded', attempt: 1, started_at: iso(start), finished_at: iso(end), outputs: { status: 'ok', output: `mock output of ${id}` } };
        if (shouldFail && s.on_failure !== 'continue') failed = true;
      } else if (now >= start) steps[id] = { status: r._cancelled ? 'cancelled' : 'running', attempt: 1, started_at: iso(start) };
      else steps[id] = { status: r._cancelled ? 'cancelled' : 'pending' };
    }
    const all = Object.values(steps);
    const done = all.every((x) => ['succeeded', 'failed', 'skipped', 'cancelled'].includes(x.status));
    const status: Run['status'] = r._cancelled ? 'cancelled' : failed && done ? 'failed' : done ? 'succeeded' : all.some((x) => x.status !== 'pending') ? 'running' : 'queued';
    return { ...r, steps, status, finished_at: done || r._cancelled ? new Date(Math.min(now, t)).toISOString() : undefined, error: status === 'failed' ? 'step failed' : undefined };
  }

  publicRun(r: Run & { _started: number; _cancelled?: number }): Run {
    const { _started: _s, _cancelled: _c, ...pub } = this.progress(r);
    return pub;
  }

  /** Routes one request; returns null when the path is not ours. */
  handle(method: string, path: string, query: URLSearchParams, body: unknown): MockReply | null {
    const seg = path.split('/').filter(Boolean).map(decodeURIComponent);
    const b = (body ?? {}) as Record<string, unknown>;
    const page = <T>(items: T[]) => ({ status: 200, body: { items } });
    switch (seg[0]) {
      case 'workflows':
        return this.workflowRoutes(method, seg, b, page);
      case 'runs': {
        if (seg.length === 1 && method === 'GET') {
          const wf = query.get('workflow_id');
          const lim = Math.min(Number(query.get('limit') ?? 50) || 50, MAX_RUNS);
          return page([...this.runs.values()].filter((r) => !wf || r.workflow_id === wf).reverse().slice(0, lim).map((r) => this.publicRun(r)));
        }
        const r = this.runs.get(seg[1] ?? '');
        if (!r) return err(404, 'not_found', 'run not found');
        if (seg.length === 2 && method === 'GET') return { status: 200, body: this.publicRun(r) };
        if (seg[2] === 'cancel' && method === 'POST') {
          const cur = this.progress(r);
          if (!['succeeded', 'failed', 'cancelled'].includes(cur.status)) r._cancelled = this.now();
          return { status: 200, body: this.publicRun(r) };
        }
        return err(405, 'invalid_argument', 'method not allowed');
      }
      case 'macros':
        return this.crud(this.macros, method, seg, b, page, 'macro', (m) => {
          if (!Array.isArray((m as Macro).steps)) return 'steps must be a list';
          return null;
        }) ?? this.macroRun(method, seg, b);
      case 'schedules':
        return this.scheduleRoutes(method, seg, b, page);
      case 'secrets':
        return seg.length === 1 && method === 'GET' ? page([{ id: 'lab-admin', name: 'Lab admin password' }, { id: 'tftp-key', name: 'TFTP server key' }]) : null;
      case 'network':
        return seg[1] === 'interfaces' && method === 'GET' ? page([{ name: 'eth0' }, { name: 'eth1' }, { name: 'wlan0' }, { name: 'eth1.20' }]) : null;
    }
    return null;
  }

  private workflowRoutes(method: string, seg: string[], b: Record<string, unknown>, page: <T>(i: T[]) => MockReply): MockReply {
    if (seg[1] === 'catalog' && method === 'GET') return { status: 200, body: CATALOG };
    if (seg[1] === 'schema' && method === 'GET') return { status: 200, body: { $schema: 'https://json-schema.org/draft/2020-12/schema', title: 'Workflow definition (mock)' } };
    if (seg[1] === 'validate' && method === 'POST') {
      const problems = validateLocal(b as unknown as Definition, CATALOG);
      return { status: 200, body: { valid: problems.length === 0, problems } };
    }
    if (seg[1] === 'dry-run' && method === 'POST') {
      const def = (b['definition'] ?? b) as Definition;
      const problems = validateLocal(def, CATALOG);
      if (problems.length) return err(400, 'invalid_argument', 'invalid workflow: ' + problems.join('; '), { problems });
      return { status: 200, body: this.impact(def, (b['inputs'] as Record<string, unknown>) ?? {}) };
    }
    if (seg.length === 3 && seg[2] === 'runs') {
      const def = this.workflows.get(seg[1]!);
      if (!def) return err(404, 'not_found', 'workflow not found');
      if (method === 'GET') return page([...this.runs.values()].filter((r) => r.workflow_id === def.id).reverse().map((r) => this.publicRun(r)));
      if (method === 'POST') {
        const inputs = (b['inputs'] as Record<string, unknown>) ?? {};
        const missing = (def.inputs ?? []).filter((i) => i.required && i.default === undefined && (inputs[i.name] === undefined || inputs[i.name] === '')).map((i) => `input "${i.name}" is required`);
        if (missing.length) return err(400, 'invalid_argument', 'invalid workflow: ' + missing.join('; '), { problems: missing });
        const t = this.now();
        const run = { id: this.id('run-'), workflow_id: def.id, workflow_name: def.name, definition: JSON.parse(JSON.stringify(def)) as Definition, inputs, vars: { ...(def.vars ?? {}) }, status: 'queued' as const, trigger: { type: 'manual' }, steps: {}, created_at: new Date(t).toISOString(), started_at: new Date(t).toISOString(), _started: t };
        this.runs.set(run.id, run);
        while (this.runs.size > MAX_RUNS) this.runs.delete(this.runs.keys().next().value!);
        return { status: 201, body: this.publicRun(run) };
      }
    }
    return (
      this.crud(this.workflows, method, seg, b, page, 'workflow', (d) => {
        const p = validateLocal(d as unknown as Definition, CATALOG);
        return p.length ? p : null;
      }, (d, prev) => ({ ...d, version: (prev?.version ?? 0) + 1 })) ?? err(404, 'not_found', 'no such workflow route')
    );
  }

  private crud<T extends { id: string }>(
    map: Map<string, T>,
    method: string,
    seg: string[],
    b: Record<string, unknown>,
    page: <X>(i: X[]) => MockReply,
    what: string,
    check: (v: T) => string | string[] | null,
    stamp: (v: T, prev?: T) => T = (v) => v,
  ): MockReply | null {
    const bad = (p: string | string[]) => {
      const list = Array.isArray(p) ? p : [p];
      return err(400, 'invalid_argument', `invalid ${what}: ${list.join('; ')}`, { problems: list });
    };
    if (seg.length === 1 && method === 'GET') return page([...map.values()]);
    if (seg.length === 1 && method === 'POST') {
      const v = b as unknown as T;
      if (!v.id) return bad('id is required');
      if (map.has(v.id)) return err(409, 'conflict', `${what} ${v.id} exists`);
      const p = check(v);
      if (p) return bad(p);
      const s = stamp(v);
      map.set(v.id, s);
      return { status: 201, body: s };
    }
    if (seg.length !== 2) return null;
    const cur = map.get(seg[1]!);
    if (!cur) return err(404, 'not_found', `${what} not found`);
    if (method === 'GET') return { status: 200, body: cur };
    if (method === 'PUT') {
      const v = { ...(b as unknown as T), id: cur.id };
      const p = check(v);
      if (p) return bad(p);
      const s = stamp(v, cur);
      map.set(cur.id, s);
      return { status: 200, body: s };
    }
    if (method === 'DELETE') {
      map.delete(cur.id);
      return { status: 204 };
    }
    return null;
  }

  private macroRun(method: string, seg: string[], b: Record<string, unknown>): MockReply | null {
    if (seg.length !== 3 || seg[2] !== 'run' || method !== 'POST') return null;
    const m = this.macros.get(seg[1]!);
    if (!m) return err(404, 'not_found', 'macro not found');
    const t = new Date(this.now()).toISOString();
    const vars = { ...(m.vars ?? {}), ...((b['vars'] as Record<string, string>) ?? {}) };
    const tr: MacroResult['transcript'] = [];
    m.steps.forEach((s, i) => {
      if (s.op === 'send') tr.push({ ts: t, kind: 'tx', step: i, text: s.secret ? '***' : (s.text ?? '').replace(/\$\{vars\.(\w+)\}/g, (_x, n: string) => vars[n] ?? '') });
      if (s.op === 'wait_for') tr.push({ ts: t, kind: 'rx', step: i, text: `… ${s.pattern}` });
    });
    const res: MacroResult = { macro_id: m.id, session_id: String(b['session_id'] ?? 's-mock'), status: 'succeeded', failed_step: -1, vars, transcript: tr, started_at: t, finished_at: t };
    return { status: 200, body: res };
  }

  private scheduleRoutes(method: string, seg: string[], b: Record<string, unknown>, page: <T>(i: T[]) => MockReply): MockReply | null {
    if (seg[1] === 'preview' && method === 'POST') {
      const s = (b['schedule'] ?? b) as Schedule;
      return { status: 200, body: { times: previewSchedule(s, this.now(), Math.min(Number(b['n'] ?? 5) || 5, 50)) } };
    }
    if (seg.length === 3 && (seg[2] === 'enable' || seg[2] === 'disable') && method === 'POST') {
      const cur = this.schedules.get(seg[1]!);
      if (!cur) return err(404, 'not_found', 'schedule not found');
      const s = this.withNext({ ...cur, enabled: seg[2] === 'enable', updated_at: new Date(this.now()).toISOString() });
      this.schedules.set(s.id, s);
      return { status: 200, body: s };
    }
    if (seg.length === 1 && method === 'POST' && !b['id']) b = { ...b, id: this.id('sch-') };
    return this.crud(
      this.schedules,
      method,
      seg,
      b,
      page,
      'schedule',
      (s) => {
        const p: string[] = [];
        if (!s.workflow_id) p.push('workflow_id is required');
        if (!['once', 'interval', 'cron'].includes(s.kind)) p.push(`unknown kind "${s.kind}"`);
        return p.length ? p : null;
      },
      (s) => this.withNext(s),
    );
  }
}

async function readJson(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > 1 << 20) break;
    chunks.push(c as Buffer);
  }
  const s = Buffer.concat(chunks).toString('utf8');
  if (!s) return {};
  try {
    return JSON.parse(s);
  } catch {
    return {};
  }
}

export function workflowsMock(state = new WorkflowMockState()): Plugin {
  return {
    name: 'csd-mock-workflows',
    apply: 'serve',
    enforce: 'pre',
    configureServer(server) {
      server.middlewares.use((req: IncomingMessage, res: ServerResponse, next: () => void) => {
        const url = new URL(req.url ?? '/', 'http://mock');
        if (!/^\/api\/v1\/(workflows|runs|macros|schedules|secrets|network\/interfaces)(\/|$)/.test(url.pathname)) return next();
        const method = req.method ?? 'GET';
        void (method === 'GET' ? Promise.resolve({}) : readJson(req)).then((body) => {
          const r = state.handle(method, url.pathname.replace(/^\/api\/v1/, ''), url.searchParams, body);
          if (!r) return next();
          res.statusCode = r.status;
          if (r.body === undefined) return res.end();
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify(r.body));
        });
      });
    },
  };
}
