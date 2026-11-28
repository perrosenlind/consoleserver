// Pure helpers: address validation, durations, formatting and error explanations.

import { ApiError } from '../../api/client';
import { parseGoDuration } from '../../util/format';
import type { NetInterface } from './types';

const V4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export function isIPv4(s: string): boolean {
  return V4.test(s.trim());
}

export function isIPv6(s: string): boolean {
  const t = s.trim();
  if (!t.includes(':') || !/^[0-9a-fA-F:.]+$/.test(t)) return false;
  // The WHATWG URL parser implements the full IPv6 grammar.
  try {
    new URL(`http://[${t}]/`);
    return true;
  } catch {
    return false;
  }
}

export function isIP(s: string): boolean {
  return isIPv4(s) || isIPv6(s);
}

/** Validates "addr/len" (v4 or v6). Returns an error text or null. */
export function cidrError(s: string): string | null {
  const t = s.trim();
  const m = /^([^/]+)\/(\d{1,3})$/.exec(t);
  if (!m) return `${t || '(empty)'}: use address/prefix, e.g. 198.51.100.5/24`;
  const [, a, l] = m;
  const len = Number(l);
  if (isIPv4(a!)) return len <= 32 ? null : `${t}: IPv4 prefix must be 0–32`;
  if (isIPv6(a!)) return len <= 128 ? null : `${t}: IPv6 prefix must be 0–128`;
  return `${t}: not an IP address`;
}

export function ipv4ToInt(s: string): number {
  return s.split('.').reduce((a, o) => a * 256 + Number(o), 0);
}

/** True when the IPv4 address lies within the IPv4 prefix. */
export function inSubnet(ip: string, cidr: string): boolean {
  const [net, l] = cidr.split('/');
  if (!net || l === undefined || !isIPv4(ip) || !isIPv4(net)) return false;
  const len = Number(l);
  if (len === 0) return true;
  const mask = len >= 32 ? 0xffffffff : (0xffffffff << (32 - len)) >>> 0;
  return ((ipv4ToInt(ip) & mask) >>> 0) === ((ipv4ToInt(net) & mask) >>> 0);
}

/** Splits a textarea/comma list into trimmed non-empty entries. */
export function splitList(s: string): string[] {
  return s
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean);
}

/** Go duration in milliseconds, NaN when invalid. */
export function durationMs(s: string): number {
  const t = s.trim();
  if (!/^(\d+(\.\d+)?(ns|us|µs|ms|s|m|h))+$/.test(t)) return NaN;
  return parseGoDuration(t);
}

export function durationError(s: string, minMs = 0, maxMs = Infinity, label = 'Duration'): string | null {
  if (!s.trim()) return null;
  const ms = durationMs(s);
  if (Number.isNaN(ms)) return `${label}: use a Go duration like 30s, 5m, 1h30m`;
  if (ms < minMs || ms > maxMs) return `${label}: must be between ${fmtMs(minMs)} and ${fmtMs(maxMs)}`;
  return null;
}

export function fmtMs(ms: number): string {
  if (ms >= 3600_000 && ms % 3600_000 === 0) return `${ms / 3600_000}h`;
  if (ms >= 60_000 && ms % 60_000 === 0) return `${ms / 60_000}m`;
  if (ms >= 1000) return `${Math.round(ms / 100) / 10}s`;
  return `${ms}ms`;
}

/** "0:42" / "12:05" countdown text. */
export function countdown(ms: number): string {
  const s = Math.max(0, Math.ceil(ms / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}

export function fmtRtt(v: number | undefined): string {
  if (v === undefined || v === null || Number.isNaN(v)) return '—';
  return v < 10 ? `${v.toFixed(2)} ms` : `${v.toFixed(1)} ms`;
}

export function nsToHuman(ns: number | undefined): string {
  if (!ns) return '—';
  return fmtMs(Math.round(ns / 1e6));
}

export const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
export const IFNAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$/;

export function idError(s: string): string | null {
  if (!s.trim()) return 'ID is required';
  return ID_RE.test(s.trim()) ? null : 'ID: letters, digits, _ and -, at most 64';
}

/** Interfaces services may bind to (no loopback). */
export function serviceIfaces(list: NetInterface[]): NetInterface[] {
  return list.filter((i) => i.kind !== 'loopback');
}

export function isMgmt(list: NetInterface[], name: string | undefined): boolean {
  return !!name && list.some((i) => i.name === name && i.management);
}

export const SYSLOG_SEVERITIES = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'] as const;

export function sevClass(sev: number): string {
  if (sev <= 3) return 'sev sev-error';
  if (sev === 4) return 'sev sev-warning';
  if (sev === 5) return 'sev sev-notice';
  if (sev === 7) return 'sev sev-debug';
  return 'sev';
}

/** Explains a refusal from the agent in operator terms. */
export function explainError(e: unknown): { title: string; text: string; hint?: string } {
  if (e instanceof ApiError) {
    switch (e.code) {
      case 'resource_limit':
        return {
          title: 'Resource limit reached',
          text: e.message,
          hint: 'The agent caps concurrent tcpdump processes, per-capture size, ring disk quota, ring file size/count and durations to protect the SD card and memory. Stop or delete another capture/ring, or lower the limits of this one, then retry.',
        };
      case 'conflict': {
        const tx = e.details?.['transaction_id'];
        return {
          title: 'Refused (conflict)',
          text: e.message,
          hint: typeof tx === 'string' ? `Another management change (transaction ${tx}) is pending. Confirm or revert it first.` : undefined,
        };
      }
      case 'invalid_argument':
        return { title: 'Invalid input', text: e.message };
      case 'forbidden':
        return { title: 'Not permitted', text: e.message };
      case 'unavailable':
        return { title: 'Agent unavailable', text: e.message, hint: 'The host agent did not answer. If you just changed the management interface, the change reverts automatically at its deadline.' };
      default:
        return { title: e.code, text: e.message };
    }
  }
  return { title: 'Error', text: e instanceof Error ? e.message : String(e) };
}

export function pct(n: number, d: number): number {
  if (!d || d <= 0) return 0;
  return Math.max(0, Math.min(100, (n / d) * 100));
}

/** "2026-11-28T10:15" (datetime-local) → RFC 3339 in UTC; '' passes through. */
export function localToRfc3339(v: string): string {
  if (!v) return '';
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? '' : d.toISOString();
}
