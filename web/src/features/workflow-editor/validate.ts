// Client-side mirror of the most useful checks of Definition.Validate()
// (internal/app/workflow/definition.go + catalog validators) for instant
// feedback. Problems use the server's wording/format ("step \"id\": ...") so
// local and server problems map onto nodes the same way. The server is
// authoritative (expressions are only fully compiled there).

import { durationError, isTemplate } from './duration';
import { cycleMembers, gateLists, handlerIds, NAME_RE, STEP_ID_RE } from './graph';
import { refProblems } from './template';
import { INPUT_TYPES, type Definition, type NodeSpec, type Step } from './types';

const has = (p: Record<string, unknown> | undefined, ...keys: string[]) => keys.some((k) => p?.[k] !== undefined && p?.[k] !== null && p?.[k] !== '');

function nodeProblems(def: Definition, s: Step): string[] {
  const p = s.params;
  const probs: string[] = [];
  const target = () => {
    const n = ['session_id', 'device', 'device_group'].filter((k) => has(p, k)).length;
    if (n === 0) probs.push('one of session_id, device or device_group is required');
    else if (n > 1) probs.push('only one of session_id, device or device_group may be set');
  };
  const gated = (lists: Record<string, string[]>) => {
    const seen = new Map<string, string>();
    for (const [port, ids] of Object.entries(lists)) {
      const name = port.startsWith('branch:') ? port.slice(7) : port;
      for (const id of ids) {
        const t = def.steps.find((x) => x.id === id);
        if (!t) {
          probs.push(`branch "${name}" lists unknown step "${id}"`);
          continue;
        }
        if (!(t.depends_on ?? []).includes(s.id)) probs.push(`step "${id}" in branch "${name}" must depend on "${s.id}"`);
        if (seen.has(id)) probs.push(`step "${id}" is in branches "${seen.get(id)}" and "${name}"`);
        seen.set(id, name);
      }
    }
  };
  switch (s.type) {
    case 'send_expect':
      target();
      if (!has(p, 'text')) probs.push('text is required');
      break;
    case 'macro':
      target();
      if (has(p, 'macro_id') === has(p, 'macro')) probs.push('exactly one of macro_id or macro is required');
      break;
    case 'config_capture':
    case 'config_deploy':
      if (!has(p, 'device', 'session_id')) probs.push('device or session_id is required');
      if (s.type === 'config_deploy' && !has(p, 'config_path')) probs.push('config_path is required');
      break;
    case 'file_transfer':
      if (!isTemplate(p?.['protocol']) && !['tftp', 'ftp', 'sftp', 'scp'].includes(String(p?.['protocol'] ?? ''))) probs.push('protocol must be tftp, ftp, sftp or scp');
      if (!isTemplate(p?.['direction']) && !['get', 'put'].includes(String(p?.['direction'] ?? ''))) probs.push('direction must be get or put');
      for (const k of ['host', 'remote_path', 'local_path']) if (!has(p, k)) probs.push(`${k} is required`);
      break;
    case 'wait':
    case 'delay': {
      if (!p || !('duration' in p)) probs.push('duration is required');
      else {
        const e = durationError(p['duration']);
        if (e) probs.push(`duration: ${e}`);
      }
      break;
    }
    case 'condition':
      if (!has(p, 'expression')) probs.push('expression is required');
      else gated(gateLists(s));
      break;
    case 'branch': {
      const list = p?.['branches'];
      if (!Array.isArray(list) || !list.length) {
        probs.push('branches is required');
        break;
      }
      const names = new Set(['default']);
      let bad = false;
      list.forEach((b: unknown, i) => {
        const bm = (b ?? {}) as Record<string, unknown>;
        const name = typeof bm['name'] === 'string' ? bm['name'] : '';
        if (!name || names.has(name)) {
          probs.push(`branch ${i}: name missing, duplicate or reserved`);
          bad = true;
        }
        names.add(name);
        if (!bm['when']) {
          probs.push(`branch "${name}": when is required`);
          bad = true;
        }
      });
      if (!bad) gated(gateLists(s));
      break;
    }
    case 'join': {
      const deps = s.depends_on ?? [];
      const mode = (p?.['mode'] as string) || 'all';
      if (!deps.length) probs.push('join needs depends_on');
      else if (mode === 'n_of_m') {
        const n = Number(p?.['n'] ?? 0);
        if (!(n >= 1 && n <= deps.length)) probs.push(`join n must be 1..${deps.length}`);
      } else if (mode !== 'all' && mode !== 'any') probs.push('join mode must be all, any or n_of_m');
      break;
    }
    case 'set_variable': {
      const vars = p?.['vars'];
      const name = typeof p?.['name'] === 'string' ? (p['name'] as string) : '';
      const keys = vars && typeof vars === 'object' ? Object.keys(vars) : [];
      if (!keys.length && !name) probs.push('vars or name is required');
      for (const k of keys) if (!NAME_RE.test(k)) probs.push(`bad variable name "${k}"`);
      if (name && !NAME_RE.test(name)) probs.push(`bad variable name "${name}"`);
      break;
    }
  }
  return probs;
}

function collectStrings(v: unknown, out: string[]) {
  if (typeof v === 'string') out.push(v);
  else if (Array.isArray(v)) v.forEach((x) => collectStrings(x, out));
  else if (v && typeof v === 'object') Object.values(v).forEach((x) => collectStrings(x, out));
}

/** Local validation problems (server format). */
export function validateLocal(def: Definition, catalog: NodeSpec[]): string[] {
  const probs: string[] = [];
  const add = (m: string) => probs.push(m);
  if (def.id && !STEP_ID_RE.test(def.id)) add(`bad workflow id "${def.id}"`);
  if (!def.steps.length) add('no steps');
  if (def.concurrency !== undefined && (def.concurrency < 0 || def.concurrency > 16)) add('concurrency must be 0..16');
  if (def.timeout && durationError(def.timeout)) add('bad timeout');
  const inputs = new Set<string>();
  for (const i of def.inputs ?? []) {
    if (!NAME_RE.test(i.name)) add(`input "${i.name}": bad name`);
    if (inputs.has(i.name)) add(`input "${i.name}": duplicate`);
    inputs.add(i.name);
    if (!(INPUT_TYPES as readonly string[]).includes(i.type)) add(`input "${i.name}": unknown type "${i.type}"`);
    if (i.type === 'secret' && i.default !== undefined && i.default !== null && i.default !== '') add(`input "${i.name}": secrets cannot have defaults`);
    if (i.pattern) {
      try {
        new RegExp(i.pattern);
      } catch (e) {
        add(`input "${i.name}": bad pattern: ${(e as Error).message}`);
      }
    }
    if (i.enum?.length && !['text', 'integer'].includes(i.type)) add(`input "${i.name}": enum is only allowed for text and integer`);
  }
  for (const k of Object.keys(def.vars ?? {})) if (!NAME_RE.test(k)) add(`var "${k}": bad name`);
  const ids = new Map<string, number>();
  def.steps.forEach((s, i) => {
    if (!STEP_ID_RE.test(s.id)) add(`step ${i}: bad id "${s.id}"`);
    if (ids.has(s.id)) add(`step "${s.id}": duplicate id`);
    ids.set(s.id, i);
  });
  const handlers = handlerIds(def);
  const known = new Set(catalog.map((c) => c.type));
  for (const s of def.steps) {
    const p = (m: string) => add(`step "${s.id}": ${m}`);
    if (catalog.length && !known.has(s.type)) p(`unknown type "${s.type}"`);
    const seen = new Set<string>();
    for (const d of s.depends_on ?? []) {
      if (!ids.has(d)) p(`depends on unknown step "${d}"`);
      if (d === s.id) p('depends on itself');
      if (seen.has(d)) p(`duplicate dependency "${d}"`);
      seen.add(d);
    }
    if (handlers.has(s.id) && (s.depends_on ?? []).length) p('failure handler (goto target) must not have depends_on');
    if (s.timeout && durationError(s.timeout)) p('bad timeout');
    if (s.retry) {
      const r = s.retry;
      if (r.max < 0 || r.max > 10 || (r.factor ?? 0) < 0 || (r.backoff && durationError(r.backoff)) || (r.max_backoff && durationError(r.max_backoff)))
        p('retry: max must be 0..10 and durations non-negative');
    }
    switch (s.on_failure ?? '') {
      case '':
      case 'fail':
      case 'continue':
        if (s.goto) p('goto set without on_failure=goto');
        break;
      case 'goto':
        if (!s.goto || !ids.has(s.goto)) p(`goto unknown step "${s.goto ?? ''}"`);
        else if (s.goto === s.id) p('goto itself');
        break;
      default:
        p(`bad on_failure "${s.on_failure}"`);
    }
    for (const [name] of Object.entries(s.outputs ?? {})) if (!NAME_RE.test(name)) p(`output "${name}": bad name`);
    const strs: string[] = [];
    const params = { ...(s.params ?? {}) };
    if (s.type === 'macro') delete params['macro'];
    collectStrings(params, strs);
    const refs = new Set<string>();
    for (const t of strs) for (const r of refProblems(def, t)) refs.add(r);
    if (s.condition) for (const r of refProblems(def, s.condition, { mode: 'expression' })) refs.add(r);
    for (const o of Object.values(s.outputs ?? {})) for (const r of refProblems(def, o, { withResult: true })) refs.add(r);
    for (const r of refs) p(r);
    const nodeProbs = nodeProblems(def, s);
    // schema-required params (the engine would fail them at run time)
    const spec = catalog.find((c) => c.type === s.type);
    for (const k of spec?.params?.required ?? []) {
      const msg = `${k} is required`;
      if (!has(s.params, k) && !(s.params && Array.isArray(s.params[k])) && !nodeProbs.includes(msg)) nodeProbs.push(msg);
    }
    for (const m of nodeProbs) p(m);
  }
  if (!probs.length) {
    const cyc = cycleMembers(def);
    if (cyc.length) add(`dependency cycle among steps [${cyc.join(' ')}]`);
  }
  return probs;
}

/** Groups problems by step id ("" = workflow level). */
export function problemsByStep(def: Definition, problems: string[]): Map<string, string[]> {
  const out = new Map<string, string[]>();
  const push = (k: string, m: string) => out.set(k, [...(out.get(k) ?? []), m]);
  for (const pr of problems) {
    let m = /^step "([^"]+)": (.*)$/s.exec(pr);
    if (m) {
      push(m[1]!, m[2]!);
      continue;
    }
    m = /^step (\d+): (.*)$/s.exec(pr);
    if (m) {
      const s = def.steps[Number(m[1])];
      push(s ? s.id : '', s ? m[2]! : pr);
      continue;
    }
    m = /^dependency cycle among steps \[([^\]]*)\]/.exec(pr);
    if (m) {
      for (const id of m[1]!.split(/\s+/).filter(Boolean)) push(id, 'part of a dependency cycle');
      push('', pr);
      continue;
    }
    push('', pr);
  }
  return out;
}
