// Macro step-list model: validation mirroring macro.Validate()
// (internal/app/macro/macro.go) and small immutable list helpers.

import { parseDuration } from './duration';
import type { Macro, MacroCase, MacroOp, MacroStep } from './types';

const VAR_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

export const OP_LABELS: Record<MacroOp, string> = {
  send: 'Send',
  sleep: 'Sleep',
  wait_for: 'Wait for',
  expect_any: 'Expect any',
  set_var: 'Set variable',
  fail: 'Fail',
  goto: 'Go to label',
};

/** A fresh step for an op with the fields that op needs. */
export function newMacroStep(op: MacroOp): MacroStep {
  switch (op) {
    case 'send':
      return { op, text: '' };
    case 'sleep':
      return { op, duration: '1s' };
    case 'wait_for':
      return { op, pattern: '' };
    case 'expect_any':
      return { op, cases: [{ pattern: '' }] };
    case 'set_var':
      return { op, var: '', value: '' };
    case 'fail':
      return { op, message: '' };
    case 'goto':
      return { op, goto: '' };
  }
}

/** Changes a step's op, keeping label and fields shared by both ops. */
export function changeOp(s: MacroStep, op: MacroOp): MacroStep {
  const n = newMacroStep(op);
  if (s.label) n.label = s.label;
  if (op === 'wait_for' && s.op === 'expect_any' && s.cases?.[0]) {
    n.pattern = s.cases[0].pattern;
    if (s.cases[0].regex) n.regex = true;
  }
  if (op === 'expect_any' && s.op === 'wait_for' && s.pattern) n.cases = [{ pattern: s.pattern, regex: s.regex }];
  if ((op === 'wait_for' || op === 'expect_any') && s.timeout) n.timeout = s.timeout;
  return n;
}

export function moveItem<T>(list: T[], from: number, to: number): T[] {
  if (from < 0 || from >= list.length || to < 0 || to >= list.length || from === to) return list;
  const out = [...list];
  const [x] = out.splice(from, 1);
  out.splice(to, 0, x!);
  return out;
}

export function replaceItem<T>(list: T[], i: number, v: T): T[] {
  return list.map((x, j) => (j === i ? v : x));
}

export function removeItem<T>(list: T[], i: number): T[] {
  return list.filter((_, j) => j !== i);
}

export function insertItem<T>(list: T[], i: number, v: T): T[] {
  const out = [...list];
  out.splice(Math.max(0, Math.min(i, out.length)), 0, v);
  return out;
}

function checkTemplate(s: string | undefined): string | null {
  if (!s) return null;
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '$' && s[i + 1] === '$' && s[i + 2] === '{') {
      i += 2;
      continue;
    }
    if (s[i] === '$' && s[i + 1] === '{') {
      if (depth) return 'nested ${';
      depth = 1;
      i++;
    } else if (s[i] === '}' && depth) depth = 0;
  }
  return depth ? 'unterminated ${' : null;
}

/** Problems in macro.Validate() wording ("step N: ..."). */
export function macroProblems(m: Macro): string[] {
  const probs: string[] = [];
  const add = (i: number, msg: string) => probs.push(`step ${i}: ${msg}`);
  if (!m.steps.length) probs.push('no steps');
  if (m.steps.length > 256) probs.push('more than 256 steps');
  for (const d of [m.default_timeout, m.max_duration]) {
    if (d && (parseDuration(d) ?? -1) < 0) probs.push('negative timeout');
  }
  for (const k of Object.keys(m.vars ?? {})) if (!VAR_RE.test(k)) probs.push(`bad variable name "${k}"`);
  const labels = new Map<string, number>();
  m.steps.forEach((s, i) => {
    if (!s.label) return;
    if (labels.has(s.label)) add(i, `duplicate label "${s.label}"`);
    labels.set(s.label, i);
  });
  const label = (i: number, l: string | undefined) => {
    if (!l || !labels.has(l)) add(i, `unknown label "${l ?? ''}"`);
  };
  const tmpl = (i: number, s: string | undefined) => {
    const e = checkTemplate(s);
    if (e) add(i, `template: ${e}`);
  };
  const pattern = (i: number, p: string | undefined, re?: boolean) => {
    if (!p) {
      add(i, 'empty pattern');
      return;
    }
    tmpl(i, p);
    if (re && !p.includes('${')) {
      try {
        new RegExp(p);
      } catch (e) {
        add(i, `regex: ${(e as Error).message}`);
      }
    }
  };
  const varName = (i: number, v: string | undefined) => {
    if (v && !VAR_RE.test(v)) add(i, `bad variable name "${v}"`);
  };
  const onTimeout = (i: number, v: string | undefined) => {
    if (!v || v === 'fail' || v === 'continue') return;
    if (v.startsWith('goto:')) label(i, v.slice(5));
    else add(i, `bad on_timeout "${v}"`);
  };
  m.steps.forEach((s, i) => {
    for (const d of [s.timeout, s.duration]) if (d && parseDuration(d) === null) add(i, `bad duration "${d}"`);
    switch (s.op) {
      case 'send':
        tmpl(i, s.text);
        break;
      case 'sleep':
        if (!s.duration || (parseDuration(s.duration) ?? 0) <= 0) add(i, 'sleep needs a positive duration');
        break;
      case 'wait_for':
        pattern(i, s.pattern, s.regex);
        varName(i, s.var);
        onTimeout(i, s.on_timeout);
        break;
      case 'expect_any':
        if (!s.cases?.length) add(i, 'expect_any needs cases');
        for (const c of s.cases ?? []) {
          pattern(i, c.pattern, c.regex);
          varName(i, c.var);
          switch (c.action ?? '') {
            case '':
            case 'continue':
            case 'fail':
              break;
            case 'goto':
              label(i, c.goto);
              break;
            case 'send':
              tmpl(i, c.send);
              break;
            default:
              add(i, `unknown case action "${c.action}"`);
          }
        }
        onTimeout(i, s.on_timeout);
        break;
      case 'set_var':
        if (!s.var || !VAR_RE.test(s.var)) add(i, 'set_var needs a valid var');
        tmpl(i, s.value);
        break;
      case 'fail':
        tmpl(i, s.message);
        break;
      case 'goto':
        label(i, s.goto);
        break;
      default:
        add(i, `unknown op "${(s as MacroStep).op}"`);
    }
  });
  return probs;
}

/** Problems grouped by step index (-1 = macro level). */
export function macroProblemsByStep(probs: string[]): Map<number, string[]> {
  const out = new Map<number, string[]>();
  for (const p of probs) {
    const m = /^step (\d+): (.*)$/s.exec(p);
    const k = m ? Number(m[1]) : -1;
    out.set(k, [...(out.get(k) ?? []), m ? m[2]! : p]);
  }
  return out;
}

/** Removes empty optional fields so saved documents stay tidy. */
export function cleanMacro(m: Macro): Macro {
  const strip = <T extends object>(o: T): T => {
    const r: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(o)) {
      if (v === undefined || v === '' || (Array.isArray(v) && v.length === 0 && k !== 'steps') || v === false) continue;
      r[k] = v;
    }
    return r as T;
  };
  const steps = m.steps.map((s) => {
    const o = strip(s);
    o.op = s.op;
    if (s.op === 'send') o.text = s.text ?? '';
    if (s.newline === false) o.newline = false;
    if (s.cases) o.cases = s.cases.map((c) => ({ ...strip(c), pattern: c.pattern ?? '' }) as MacroCase);
    return o;
  });
  const out = strip({ ...m, steps: [] as MacroStep[] });
  out.steps = steps;
  out.id = m.id;
  out.name = m.name;
  if (m.vars && Object.keys(m.vars).length) out.vars = m.vars;
  else delete out.vars;
  return out;
}

/** Labels defined in a macro (for goto pickers). */
export function macroLabels(m: Macro): string[] {
  return m.steps.map((s) => s.label).filter((l): l is string => !!l);
}
