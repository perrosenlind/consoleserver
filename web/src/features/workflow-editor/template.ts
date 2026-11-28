// ${...} template autocompletion for step params, conditions and outputs.
// Reference roots accepted by the engine: inputs, vars, steps, run, workflow,
// result (step outputs only). Steps expose outputs.<name>, status, error and
// attempt (buildEnv in internal/app/workflow/engine.go); outputs are the node
// type's raw outputs merged with the step's own `outputs` map.

import { ancestors } from './graph';
import type { Definition, NodeSpec } from './types';

export interface Suggestion {
  label: string;
  /** Text that replaces the partial segment. */
  insert: string;
  detail?: string;
  kind: 'root' | 'input' | 'var' | 'step' | 'field' | 'output' | 'function';
  /** For steps: true when the step is an ancestor (its value exists at run time). */
  ancestor?: boolean;
}

export interface CompletionContext {
  /** Start offset of the partial path in the text. */
  start: number;
  /** The partial path, e.g. "steps.ping.out". */
  path: string;
  /** True when inside ${...} (or a bare expression field). */
  inTemplate: boolean;
  /** True when ${ is still unclosed after the cursor. */
  needsClose: boolean;
}

export const FUNCTIONS = ['contains', 'matches', 'capture', 'lower', 'upper', 'trim', 'split', 'join', 'len', 'default', 'int', 'float', 'string', 'starts_with', 'ends_with', 'replace'];

const KEYWORDS = new Set(['true', 'false', 'null']);

const PATH_TAIL = /[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]*)*\.?$|$/;

/**
 * Finds the completion context at `cursor`. In template mode the cursor must be
 * inside an unclosed ${; in expression mode the whole text is an expression.
 */
export function completionContext(text: string, cursor: number, mode: 'template' | 'expression' = 'template'): CompletionContext | null {
  const before = text.slice(0, cursor);
  let exprStart = 0;
  if (mode === 'template') {
    let open = before.lastIndexOf('${');
    // "$${" is an escaped literal
    while (open > 0 && before[open - 1] === '$') open = open >= 2 ? before.lastIndexOf('${', open - 2) : -1;
    if (open < 0) return null;
    if (before.slice(open + 2).includes('}')) return null;
    exprStart = open + 2;
  }
  const seg = before.slice(exprStart);
  // ignore completion inside string literals
  const quotes = (seg.match(/'/g)?.length ?? 0) + (seg.match(/"/g)?.length ?? 0);
  if (quotes % 2 === 1) return null;
  const m = PATH_TAIL.exec(seg)!;
  const path = m[0];
  const after = text.slice(cursor);
  const closeIdx = after.indexOf('}');
  const nextOpen = after.indexOf('${');
  const needsClose = mode === 'template' && (closeIdx < 0 || (nextOpen >= 0 && nextOpen < closeIdx));
  return { start: exprStart + m.index, path, inTemplate: true, needsClose };
}

export interface Scope {
  def: Definition;
  catalog: NodeSpec[];
  /** The step being edited (excluded from steps.*; ancestors ranked first). */
  stepId?: string;
  /** Whether result.* is visible (step `outputs` fields). */
  withResult?: boolean;
  /** Raw outputs of the current step's node type (for result.*). */
  resultFields?: string[];
}

/** Output names of a step: node-type outputs plus its own outputs map. */
export function stepOutputs(def: Definition, catalog: NodeSpec[], id: string): string[] {
  const s = def.steps.find((x) => x.id === id);
  if (!s) return [];
  const spec = catalog.find((c) => c.type === s.type);
  const out = new Set<string>([...(spec?.outputs ?? []), ...Object.keys(s.outputs ?? {})]);
  if (s.type === 'set_variable') {
    const vars = s.params?.['vars'];
    if (vars && typeof vars === 'object') for (const k of Object.keys(vars)) out.add(k);
    const n = s.params?.['name'];
    if (typeof n === 'string' && n) out.add(n);
  }
  return [...out].sort();
}

/** Variable names: definition vars plus names set by set_variable steps. */
export function varNames(def: Definition): string[] {
  const out = new Set(Object.keys(def.vars ?? {}));
  for (const s of def.steps) {
    if (s.type !== 'set_variable') continue;
    const vars = s.params?.['vars'];
    if (vars && typeof vars === 'object' && !Array.isArray(vars)) for (const k of Object.keys(vars)) out.add(k);
    const n = s.params?.['name'];
    if (typeof n === 'string' && n) out.add(n);
  }
  return [...out].sort();
}

function filterPrefix(items: Suggestion[], prefix: string): Suggestion[] {
  const p = prefix.toLowerCase();
  return items.filter((s) => s.label.toLowerCase().startsWith(p));
}

/** Suggestions for a partial path such as "", "in", "steps.", "steps.ping.outputs.s". */
export function suggest(scope: Scope, path: string): Suggestion[] {
  const parts = path.split('.');
  const last = parts.pop() ?? '';
  const head = parts;
  const { def } = scope;
  if (head.length === 0) {
    const roots: Suggestion[] = [
      { label: 'inputs', insert: 'inputs', kind: 'root', detail: 'typed workflow inputs' },
      { label: 'vars', insert: 'vars', kind: 'root', detail: 'run variables' },
      { label: 'steps', insert: 'steps', kind: 'root', detail: 'step status and outputs' },
      { label: 'run', insert: 'run', kind: 'root', detail: 'run id, workflow_id, trigger' },
      { label: 'workflow', insert: 'workflow', kind: 'root', detail: 'workflow id and name' },
    ];
    if (scope.withResult) roots.push({ label: 'result', insert: 'result', kind: 'root', detail: "this step's raw outputs" });
    const fns = FUNCTIONS.map((f): Suggestion => ({ label: f, insert: f + '(', kind: 'function', detail: 'function' }));
    return filterPrefix([...roots, ...fns], last);
  }
  const root = head[0];
  if (root === 'inputs' && head.length === 1) {
    return filterPrefix((def.inputs ?? []).map((i) => ({ label: i.name, insert: i.name, kind: 'input' as const, detail: i.type + (i.required ? ', required' : '') })), last);
  }
  if (root === 'vars' && head.length === 1) {
    return filterPrefix(varNames(def).map((v) => ({ label: v, insert: v, kind: 'var' as const })), last);
  }
  if (root === 'run' && head.length === 1) {
    return filterPrefix(['id', 'workflow_id', 'trigger'].map((f) => ({ label: f, insert: f, kind: 'field' as const })), last);
  }
  if (root === 'workflow' && head.length === 1) {
    return filterPrefix(['id', 'name'].map((f) => ({ label: f, insert: f, kind: 'field' as const })), last);
  }
  if (root === 'result' && head.length === 1 && scope.withResult) {
    return filterPrefix((scope.resultFields ?? []).map((f) => ({ label: f, insert: f, kind: 'output' as const })), last);
  }
  if (root === 'steps') {
    if (head.length === 1) {
      const anc = scope.stepId ? ancestors(def, scope.stepId) : new Set<string>();
      const items = def.steps
        .filter((s) => s.id !== scope.stepId)
        .map((s): Suggestion => ({ label: s.id, insert: s.id, kind: 'step', detail: s.name || s.type, ancestor: anc.has(s.id) }));
      items.sort((a, b) => Number(!!b.ancestor) - Number(!!a.ancestor) || a.label.localeCompare(b.label));
      return filterPrefix(items, last);
    }
    const id = head[1]!;
    if (!def.steps.some((s) => s.id === id)) return [];
    if (head.length === 2) {
      return filterPrefix(
        [
          { label: 'outputs', insert: 'outputs', kind: 'field', detail: 'step outputs' },
          { label: 'status', insert: 'status', kind: 'field', detail: 'succeeded | failed | skipped …' },
          { label: 'error', insert: 'error', kind: 'field', detail: 'error message' },
          { label: 'attempt', insert: 'attempt', kind: 'field', detail: 'attempt number' },
        ],
        last,
      );
    }
    if (head.length === 3 && head[2] === 'outputs') {
      return filterPrefix(stepOutputs(def, scope.catalog, id).map((o) => ({ label: o, insert: o, kind: 'output' as const })), last);
    }
  }
  return [];
}

/** Applies a suggestion: replaces the last path segment and closes ${ if needed. */
export function applySuggestion(text: string, cursor: number, ctx: CompletionContext, s: Suggestion): { text: string; cursor: number } {
  const segStart = ctx.start + ctx.path.lastIndexOf('.') + 1;
  const isLeaf = s.kind === 'input' || s.kind === 'var' || s.kind === 'output' || s.kind === 'function' || (s.kind === 'field' && s.insert !== 'outputs');
  let ins = s.insert;
  if (!isLeaf && s.kind !== 'function') ins += '.';
  let close = '';
  if (ctx.needsClose && isLeaf && s.kind !== 'function') close = '}';
  const next = text.slice(0, segStart) + ins + close + text.slice(cursor);
  return { text: next, cursor: segStart + ins.length + (close ? 1 : 0) };
}

/** Reference paths used in a template string (best effort, for highlighting). */
export function templateRefs(text: string, mode: 'template' | 'expression' = 'template'): string[] {
  const out = new Set<string>();
  const scan = (inner: string) => {
    const clean = inner.replace(/'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"/g, "''");
    for (const m of clean.matchAll(/(?<![A-Za-z0-9_.-])[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*/g)) {
      const r = m[0];
      const after = clean.slice(m.index + r.length).trimStart();
      if (after.startsWith('(') || KEYWORDS.has(r)) continue; // function call or literal
      out.add(r);
    }
  };
  if (mode === 'expression' && !text.includes('${')) {
    scan(text);
    return [...out];
  }
  const re = /\$\{([^}]*)\}/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    if (m.index > 0 && text[m.index - 1] === '$') continue;
    scan(m[1]!);
  }
  return [...out];
}

/** Checks references against the definition; returns problems (unknown roots/steps/inputs). */
export function refProblems(def: Definition, text: string, opts: { withResult?: boolean; mode?: 'template' | 'expression' } = {}): string[] {
  const probs: string[] = [];
  const steps = new Set(def.steps.map((s) => s.id));
  const inputs = new Set((def.inputs ?? []).map((i) => i.name));
  for (const r of templateRefs(text, opts.mode)) {
    const [root, second] = r.split('.');
    if (root === 'steps' && second && !steps.has(second)) probs.push(`references unknown step "${second}"`);
    else if (root === 'inputs' && second && !inputs.has(second)) probs.push(`references unknown input "${second}"`);
    else if (!['steps', 'inputs', 'vars', 'run', 'workflow', 'result'].includes(root!) && !FUNCTIONS.includes(root!)) probs.push(`unknown reference root "${root}"`);
    else if (root === 'result' && !opts.withResult) probs.push('result.* is only available in step outputs');
  }
  return probs;
}
