// Definition <-> YAML/JSON source text for the two-way source view.

import { parse, stringify, YamlError } from './yaml';
import type { Definition, Macro } from './types';

export type SourceFormat = 'yaml' | 'json';

const DEF_KEYS = ['id', 'name', 'description', 'version', 'inputs', 'vars', 'steps', 'concurrency', 'timeout', 'ui'];
const STEP_KEYS = ['id', 'name', 'type', 'params', 'depends_on', 'condition', 'timeout', 'retry', 'on_failure', 'goto', 'outputs', 'idempotent', 'ui'];

function ordered(o: Record<string, unknown>, keys: string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of keys) if (o[k] !== undefined) out[k] = o[k];
  for (const k of Object.keys(o)) if (!(k in out) && o[k] !== undefined) out[k] = o[k];
  return out;
}

/** Canonical key order (as the Go struct) so diffs stay small. */
export function canonical(def: Definition): Record<string, unknown> {
  const d = ordered(def as unknown as Record<string, unknown>, DEF_KEYS);
  d['steps'] = (def.steps ?? []).map((s) => ordered(s as unknown as Record<string, unknown>, STEP_KEYS));
  return d;
}

export function toSource(def: Definition, fmt: SourceFormat): string {
  const c = canonical(def);
  return fmt === 'json' ? JSON.stringify(c, null, 2) + '\n' : stringify(c);
}

export class SourceError extends Error {
  constructor(
    message: string,
    readonly line?: number,
  ) {
    super(message);
    this.name = 'SourceError';
  }
}

function parseText(text: string, fmt: SourceFormat): unknown {
  try {
    if (fmt === 'json' || text.trimStart().startsWith('{')) return JSON.parse(text);
    return parse(text);
  } catch (e) {
    if (e instanceof YamlError) throw new SourceError(e.message, e.line);
    const m = /position (\d+)/.exec((e as Error).message);
    const line = m ? text.slice(0, Number(m[1])).split('\n').length : undefined;
    throw new SourceError((e as Error).message, line);
  }
}

/** Parses and shape-checks a definition (deep validation is the server's job). */
export function fromSource(text: string, fmt: SourceFormat): Definition {
  const v = parseText(text, fmt);
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new SourceError('the document must be a mapping');
  const o = v as Record<string, unknown>;
  for (const k of Object.keys(o)) if (!DEF_KEYS.includes(k)) throw new SourceError(`unknown field "${k}"`);
  if (!Array.isArray(o['steps'])) throw new SourceError('steps must be a list');
  for (const [i, s] of (o['steps'] as unknown[]).entries()) {
    if (!s || typeof s !== 'object' || Array.isArray(s)) throw new SourceError(`step ${i}: must be a mapping`);
    const so = s as Record<string, unknown>;
    if (typeof so['id'] !== 'string' || typeof so['type'] !== 'string') throw new SourceError(`step ${i}: id and type are required strings`);
    for (const k of Object.keys(so)) if (!STEP_KEYS.includes(k)) throw new SourceError(`step "${so['id']}": unknown field "${k}"`);
    if (so['depends_on'] !== undefined && !Array.isArray(so['depends_on'])) throw new SourceError(`step "${so['id']}": depends_on must be a list`);
    if (so['params'] !== undefined && (typeof so['params'] !== 'object' || Array.isArray(so['params']))) throw new SourceError(`step "${so['id']}": params must be a mapping`);
  }
  if (o['inputs'] !== undefined && !Array.isArray(o['inputs'])) throw new SourceError('inputs must be a list');
  if (o['id'] !== undefined && typeof o['id'] !== 'string') throw new SourceError('id must be a string');
  if (o['name'] !== undefined && typeof o['name'] !== 'string') throw new SourceError('name must be a string');
  return { ...(o as unknown as Definition), id: (o['id'] as string) ?? '', name: (o['name'] as string) ?? '' };
}

export function macroToSource(m: Macro, fmt: SourceFormat): string {
  return fmt === 'json' ? JSON.stringify(m, null, 2) + '\n' : stringify(m);
}

export function macroFromSource(text: string, fmt: SourceFormat): Macro {
  const v = parseText(text, fmt);
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new SourceError('the document must be a mapping');
  const o = v as Record<string, unknown>;
  if (!Array.isArray(o['steps'])) throw new SourceError('steps must be a list');
  return { ...(o as unknown as Macro), id: String(o['id'] ?? ''), name: String(o['name'] ?? '') };
}
