// Derives inspector form fields from a node type's JSON Schema (Catalog()
// params). Catalog schemas are flat objects whose string-typed members are
// templates; unions like ["boolean","string"] mean "literal or ${...}".

import { durationError, isTemplate } from './duration';
import type { JSONSchema, NodeSpec } from './types';

export type FieldKind =
  | 'text'
  | 'textarea'
  | 'number'
  | 'boolean'
  | 'enum'
  | 'duration'
  | 'secret'
  | 'device'
  | 'device_group'
  | 'interface'
  | 'macro'
  | 'workflow'
  | 'expression'
  | 'stepList'
  | 'list'
  | 'map'
  | 'json'
  | 'branches';

export interface FieldDesc {
  key: string;
  label: string;
  kind: FieldKind;
  required: boolean;
  description?: string;
  options?: string[];
  /** Field accepts ${...} templates (string-typed). */
  template: boolean;
}

/** session_id / device / device_group: exactly one is required (validateTarget). */
export const TARGET_KEYS = ['session_id', 'device', 'device_group'] as const;
export type TargetKey = (typeof TARGET_KEYS)[number];

export interface FormLayout {
  /** Present when the node type takes one of session_id/device/device_group. */
  target: { keys: TargetKey[]; exclusive: boolean } | null;
  fields: FieldDesc[];
}

function types(s: JSONSchema): string[] {
  if (Array.isArray(s.type)) return s.type;
  return s.type ? [s.type] : [];
}

function labelOf(key: string): string {
  const l = key.replace(/_/g, ' ');
  return l.charAt(0).toUpperCase() + l.slice(1);
}

const MULTILINE = new Set(['message', 'text', 'expect']);
const EXPRESSION = new Set(['expression', 'when']);
const STEP_LISTS = new Set(['then', 'else', 'default', 'steps']);

/** Field kind for one schema property. */
export function fieldKind(key: string, s: JSONSchema): FieldKind {
  const t = types(s);
  if (key === 'branches' && t.includes('array')) return 'branches';
  if (Array.isArray(s.enum) && s.enum.length) return 'enum';
  if (t.includes('boolean')) return 'boolean';
  if (key === 'password' || key === 'secret_ref') return 'secret';
  if (key === 'device') return 'device';
  if (key === 'device_group') return 'device_group';
  if (key === 'interface') return 'interface';
  if (key === 'macro_id') return 'macro';
  if (key === 'workflow_id') return 'workflow';
  if (EXPRESSION.has(key)) return 'expression';
  if (t.includes('array')) return STEP_LISTS.has(key) ? 'stepList' : 'list';
  if (key === 'timeout' || key === 'duration' || /duration/i.test(s.description ?? '')) return 'duration';
  if (t.includes('integer') || t.includes('number')) return 'number';
  if (key === 'macro' && t.includes('object')) return 'json';
  if (t.includes('object')) return 'map';
  if (t.length === 0) return 'json';
  return MULTILINE.has(key) ? 'textarea' : 'text';
}

/** Builds the inspector layout for a node type. */
export function formFor(spec: Pick<NodeSpec, 'params'> | undefined): FormLayout {
  const props = spec?.params?.properties ?? {};
  const required = new Set(spec?.params?.required ?? []);
  const keys = Object.keys(props);
  const targetKeys = TARGET_KEYS.filter((k) => keys.includes(k));
  // macro/send_expect need exactly one; config steps need device or session
  const target = targetKeys.length >= 2 ? { keys: [...targetKeys], exclusive: targetKeys.includes("device_group") } : null;
  const fields: FieldDesc[] = [];
  for (const key of keys) {
    if (target && (target.keys as string[]).includes(key)) continue;
    const s = props[key]!;
    const kind = fieldKind(key, s);
    const t = types(s);
    fields.push({
      key,
      label: labelOf(key),
      kind,
      required: required.has(key),
      description: s.description,
      options: Array.isArray(s.enum) ? s.enum.map(String) : undefined,
      template: t.includes('string') || t.length === 0,
    });
  }
  // required first, then schema order (Go marshals map keys sorted)
  fields.sort((a, b) => Number(b.required) - Number(a.required));
  return { target, fields };
}

/** Which target key is set in params (first non-empty), if any. */
export function currentTarget(params: Record<string, unknown> | undefined, keys: readonly TargetKey[]): TargetKey | null {
  for (const k of keys) {
    const v = params?.[k];
    if (v !== undefined && v !== null && v !== '') return k;
  }
  return null;
}

/** Switches the target kind, keeping the value only when it stays meaningful. */
export function setTargetKind(params: Record<string, unknown>, keys: readonly TargetKey[], kind: TargetKey): Record<string, unknown> {
  const out = { ...params };
  const prev = currentTarget(params, keys);
  const val = prev ? out[prev] : '';
  for (const k of keys) delete out[k];
  out[kind] = prev && isTemplate(val) ? val : '';
  return out;
}

/** Parses a raw input string for a field kind (numbers stay numbers, templates stay strings). */
export function coerce(kind: FieldKind, raw: string): unknown {
  if (raw === '') return undefined;
  if (kind === 'number') {
    if (/^-?\d+(\.\d+)?$/.test(raw.trim())) return Number(raw);
    return raw;
  }
  if (kind === 'duration') {
    return raw.trim();
  }
  return raw;
}

/** Per-field client-side checks (the server is authoritative). */
export function fieldError(f: FieldDesc, v: unknown): string | null {
  const empty = v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0);
  if (empty) return f.required ? 'required' : null;
  switch (f.kind) {
    case 'duration':
      return durationError(v);
    case 'number':
      if (typeof v === 'number') return Number.isFinite(v) ? null : 'must be a number';
      return isTemplate(v) || /^-?\d+$/.test(String(v)) ? null : 'must be an integer or ${…}';
    case 'enum':
      return isTemplate(v) || f.options?.includes(String(v)) ? null : `must be one of ${f.options?.join(', ')}`;
    case 'boolean':
      return typeof v === 'boolean' || isTemplate(v) || v === 'true' || v === 'false' ? null : 'must be true, false or ${…}';
    case 'map':
      return typeof v === 'object' && !Array.isArray(v) ? null : 'must be an object';
  }
  return null;
}

/** Errors for a whole params object, keyed by field (and "target"). */
export function formErrors(layout: FormLayout, params: Record<string, unknown> | undefined): Record<string, string> {
  const errs: Record<string, string> = {};
  for (const f of layout.fields) {
    const e = fieldError(f, params?.[f.key]);
    if (e) errs[f.key] = e;
  }
  if (layout.target) {
    const set = layout.target.keys.filter((k) => {
      const v = params?.[k];
      return v !== undefined && v !== null && v !== '';
    });
    if (set.length === 0) errs['target'] = `one of ${layout.target.keys.join(', ')} is required`;
    else if (set.length > 1 && layout.target.exclusive) errs['target'] = `only one of ${layout.target.keys.join(', ')} may be set`;
  }
  return errs;
}

/** Initial params for a new step: required enum fields get their first option. */
export function defaultParams(spec: NodeSpec | undefined): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const layout = formFor(spec);
  for (const f of layout.fields) {
    if (!f.required) continue;
    if (f.kind === 'enum' && f.options?.length) out[f.key] = f.options[0];
    else if (f.kind === 'branches') out[f.key] = [{ name: 'a', when: 'true', steps: [] }];
  }
  if (layout.target && spec?.params?.properties?.['device']) out['device'] = '';
  return out;
}
