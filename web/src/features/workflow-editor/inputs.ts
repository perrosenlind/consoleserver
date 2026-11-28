// Typed workflow inputs (§37): client-side validation and coercion for the
// run dialog, mirroring coerceInput in internal/app/workflow/inputs.go.

import { parseDuration } from './duration';
import type { WorkflowInput } from './types';

export const INPUT_TYPE_LABELS: Record<string, string> = {
  text: 'Text',
  integer: 'Integer',
  boolean: 'Boolean',
  ip: 'IP address',
  subnet: 'Subnet',
  interface: 'Interface',
  file: 'File',
  device: 'Device',
  device_group: 'Device group',
  timeout: 'Timeout',
  secret: 'Secret',
};

const V4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export function isIPv4(s: string): boolean {
  return V4.test(s);
}

export function isIPv6(s: string): boolean {
  if (!s.includes(':') || /[^0-9a-fA-F:.%]/.test(s.split('%')[0]!)) return false;
  let addr = s.split('%')[0]!;
  let groups = 8;
  const lastColon = addr.lastIndexOf(':');
  const tail = addr.slice(lastColon + 1);
  if (tail.includes('.')) {
    if (!isIPv4(tail)) return false;
    addr = addr.slice(0, lastColon + 1) + '0:0';
  }
  const dbl = addr.split('::');
  if (dbl.length > 2) return false;
  const parts = (p: string) => (p === '' ? [] : p.split(':'));
  const head = parts(dbl[0]!);
  const rest = dbl.length === 2 ? parts(dbl[1]!) : [];
  if ([...head, ...rest].some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) return false;
  const n = head.length + rest.length;
  return dbl.length === 2 ? n < groups : n === (groups = 8);
}

export function isIP(s: string): boolean {
  return isIPv4(s) || isIPv6(s);
}

function v4ToInt(s: string): number {
  return s.split('.').reduce((a, o) => a * 256 + Number(o), 0);
}

/** True when an IPv4 prefix has host bits set (the server masks them). */
export function hasHostBits(s: string): boolean {
  const m = /^(.+)\/(\d{1,2})$/.exec(s);
  if (!m || !isIPv4(m[1]!) || Number(m[2]) > 32) return false;
  const len = Number(m[2]);
  return len < 32 && v4ToInt(m[1]!) % 2 ** (32 - len) !== 0;
}

/** Checks CIDR syntax (host bits are allowed; the server masks them). */
export function subnetError(s: string): string | null {
  const m = /^(.+)\/(\d{1,3})$/.exec(s);
  if (!m) return 'use CIDR notation like 192.0.2.0/24';
  const [, ip, lenS] = m;
  const len = Number(lenS);
  if (isIPv4(ip!)) {
    if (len > 32) return 'prefix length must be 0..32';
    return null;
  }
  if (isIPv6(ip!)) return len > 128 ? 'prefix length must be 0..128' : null;
  return 'not a valid IP prefix';
}

/** Validates one raw input value; returns an error or null. */
export function inputError(i: WorkflowInput, v: unknown): string | null {
  const empty = v === undefined || v === null || v === '';
  if (empty) return i.required && (i.default === undefined || i.default === null) ? 'required' : null;
  if (i.enum?.length && !i.enum.map(String).includes(String(v))) return `must be one of ${i.enum.map(String).join(', ')}`;
  switch (i.type) {
    case 'integer': {
      const n = typeof v === 'number' ? v : Number(String(v).trim());
      if (!Number.isInteger(n) || String(v).trim() === '') return 'must be an integer';
      if (i.min !== undefined && n < i.min) return `must be ≥ ${i.min}`;
      if (i.max !== undefined && n > i.max) return `must be ≤ ${i.max}`;
      return null;
    }
    case 'boolean':
      return typeof v === 'boolean' || v === 'true' || v === 'false' ? null : 'must be true or false';
    case 'text': {
      const s = String(v).trim();
      const n = new TextEncoder().encode(s).length; // Go len() counts bytes
      if (i.min !== undefined && n < i.min) return `at least ${i.min} characters`;
      if (i.max !== undefined && n > i.max) return `at most ${i.max} characters`;
      if (i.pattern) {
        try {
          if (!new RegExp(i.pattern).test(s)) return `must match ${i.pattern}`;
        } catch {
          return null; // server decides
        }
      }
      return null;
    }
    case 'ip':
      return isIP(String(v).trim()) ? null : 'not a valid IPv4/IPv6 address';
    case 'subnet':
      return subnetError(String(v).trim());
    case 'timeout': {
      const ms = parseDuration(String(v));
      if (ms === null) return 'use a Go duration like 30s or 5m';
      if (ms < 0) return 'must not be negative';
      if (i.min !== undefined && ms < i.min * 1000) return `must be ≥ ${i.min}s`;
      if (i.max !== undefined && ms > i.max * 1000) return `must be ≤ ${i.max}s`;
      return null;
    }
    case 'interface':
      return /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,31}$/.test(String(v)) ? null : 'not a valid interface name';
    case 'file': {
      const s = String(v).trim();
      if (s.startsWith('/') || s.includes('\0')) return 'must be a relative path in the file store';
      if (s.split('/').includes('..')) return "must not contain '..'";
      return null;
    }
    case 'device':
    case 'device_group':
    case 'secret':
      return /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$/.test(String(v).trim()) ? null : `not a valid ${i.type.replace('_', ' ')} reference`;
  }
  return null;
}

/** Converts form values to the JSON sent to the server (drops empty optionals). */
export function coerceInputs(inputs: WorkflowInput[], raw: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const i of inputs) {
    const v = raw[i.name];
    if (v === undefined || v === null || v === '') continue;
    if (i.type === 'integer') out[i.name] = typeof v === 'number' ? v : Number(String(v).trim());
    else if (i.type === 'boolean') out[i.name] = v === true || v === 'true';
    else out[i.name] = typeof v === 'string' ? v.trim() : v;
  }
  return out;
}

export function inputErrors(inputs: WorkflowInput[], raw: Record<string, unknown>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const i of inputs) {
    const e = inputError(i, raw[i.name]);
    if (e) out[i.name] = e;
  }
  return out;
}

/** Initial form values: defaults (secrets never have defaults). */
export function initialValues(inputs: WorkflowInput[], prev: Record<string, unknown> = {}): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const i of inputs) {
    if (prev[i.name] !== undefined) out[i.name] = prev[i.name];
    else if (i.default !== undefined && i.default !== null) out[i.name] = i.default;
    else if (i.type === 'boolean') out[i.name] = false;
  }
  return out;
}

/** Cleans an input spec for saving: drops fields that do not apply to its type. */
export function normalizeInput(i: WorkflowInput): WorkflowInput {
  const o: WorkflowInput = { name: i.name, type: i.type };
  if (i.label) o.label = i.label;
  if (i.description) o.description = i.description;
  if (i.required) o.required = true;
  if (i.default !== undefined && i.default !== null && i.default !== '' && i.type !== 'secret') o.default = i.default;
  if ((i.type === 'text' || i.type === 'integer') && i.enum?.length) o.enum = i.enum;
  if ((i.type === 'text' || i.type === 'integer' || i.type === 'timeout') && i.min !== undefined) o.min = i.min;
  if ((i.type === 'text' || i.type === 'integer' || i.type === 'timeout') && i.max !== undefined) o.max = i.max;
  if (i.type === 'text' && i.pattern) o.pattern = i.pattern;
  return o;
}
