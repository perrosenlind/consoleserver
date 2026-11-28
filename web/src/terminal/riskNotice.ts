// Pure state for refused terminal input (WS `{t:'error'}` frames, see
// docs/02-interfaces.md §5): a per-pane "blocked line" banner and an inline
// confirm/approval prompt. DOM-free so the reduction is unit-tested directly;
// TermController owns the signal and the side effects (toasts, ^U, REST).

import type { ErrorBody } from '../api/types';
import type { Approval } from '../features/policy/api';

/** Line erase modes (vendor profile `line_erase`, refusal `details.line_erase`); mirrors internal/app/risk. */
export type LineErase = 'del' | 'bs' | 'ctrl-u' | 'del+ctrl-u' | 'bs+ctrl-u';
export const DEFAULT_LINE_ERASE: LineErase = 'del+ctrl-u';
/** Characters erased when the server did not say how long the line is. */
export const FALLBACK_ERASE_LEN = 64;
export const MAX_ERASE_LEN = 4096;
const ERASE_MODES: readonly string[] = ['del', 'bs', 'ctrl-u', 'del+ctrl-u', 'bs+ctrl-u'];

/**
 * Bytes that erase an n-character device input line in `mode` (unknown → the
 * default: one DEL per character, then ^U, which works whether or not the
 * prompt honours ^U — FortiOS, notably its login prompt, ignores ^U). From
 * the holding client any such frame also withdraws a held line.
 */
export function eraseBytes(mode: string | undefined, n: number): Uint8Array {
  const m = mode && ERASE_MODES.includes(mode) ? mode : DEFAULT_LINE_ERASE;
  const killLine = m.endsWith('ctrl-u');
  const count = m === 'ctrl-u' ? 0 : Math.max(0, Math.min(MAX_ERASE_LEN, Math.floor(n) || 0));
  const out = new Uint8Array(count + (killLine ? 1 : 0)).fill(m.startsWith('bs') ? 0x08 : 0x7f);
  if (killLine) out[count] = 0x15;
  return out;
}

/** The erase for a refused line: the server's mode and length, else a generous default. */
export function eraseFor(i: Pick<RiskInfo, 'lineErase' | 'lineLength' | 'command'> | null | undefined): Uint8Array {
  const n = i?.lineLength && i.lineLength > 0 ? i.lineLength : i?.command ? [...i.command].length : FALLBACK_ERASE_LEN;
  return eraseBytes(i?.lineErase, Math.max(1, n));
}

/** Comment recorded when the typing user cancels a held line in-pane. */
export const CANCEL_COMMENT = 'cancelled by user';

export interface RiskInfo {
  ruleId: string;
  ruleName: string;
  /** e.g. "vendor:fortinet", "global" */
  scope: string;
  consequence?: string;
  critical: boolean;
  /** Redacted line as given by the server. */
  command?: string;
  vendor?: string;
  deviceId?: string;
  deviceName?: string;
  /** Rule applied because the device's vendor is not identified yet. */
  vendorUnknown: boolean;
  /** Rule action, when the server reports it. */
  action?: string;
  /** How to erase the line from the device (server: the target's vendor profile). */
  lineErase?: string;
  /** Longest text the device line may hold, in characters. */
  lineLength?: number;
}

export interface RiskBlock extends RiskInfo {
  /** Times this pane was blocked since the banner appeared. */
  count: number;
  /** Last block (ms); a new value re-flashes the banner. */
  at: number;
}

export type PromptMode = 'confirm' | 'approval';

export interface RiskPrompt extends RiskInfo {
  approvalId: string;
  /**
   * Stable identity of the prompt for the typed-phrase input. approvalId can
   * change under a prompt (the broker's id in the WS refusal becomes the
   * app-side mirror's id once the queue delivers it); key never does, so the
   * text typed meanwhile is kept.
   */
  key: string;
  mode: PromptMode;
  /** Required phrase for critical rules (RUN or the device name, per the critical-confirmation setting); none = click only. */
  confirmPhrase?: string;
  /** Last time input was refused while the prompt was open (re-highlight). */
  flash: number;
  /** Rebuilt from a pending_approval_id refusal without the original details. */
  partial: boolean;
}

export interface RiskState {
  block: RiskBlock | null;
  prompt: RiskPrompt | null;
}

export const EMPTY_RISK: RiskState = { block: null, prompt: null };

export interface ToastReq {
  text: string;
  kind: 'info' | 'warning' | 'error';
  /** Rate-limit key (identical keys within the window are dropped). */
  key?: string;
}

const str = (v: unknown): string | undefined => (typeof v === 'string' && v !== '' ? v : undefined);

/** Normalises the details of a risk_blocked / approval_required frame. */
export function riskInfo(d: Record<string, unknown> | undefined): RiskInfo {
  const x = d ?? {};
  const ruleId = str(x['rule_id']) ?? '';
  return {
    ruleId,
    ruleName: str(x['rule_name']) ?? (ruleId || 'risk rule'),
    scope: str(x['scope']) ?? '',
    consequence: str(x['consequence']),
    critical: x['critical'] === true,
    command: str(x['command']),
    vendor: str(x['vendor']),
    deviceId: str(x['device_id']),
    deviceName: str(x['device_name']),
    vendorUnknown: x['vendor_unknown'] === true,
    action: str(x['action']),
    lineErase: str(x['line_erase']),
    lineLength: typeof x['line_length'] === 'number' && x['line_length'] > 0 ? x['line_length'] : undefined,
  };
}

/** Human label for a rule scope: "vendor:fortinet" → "Fortinet", "global" → "global". */
export function scopeText(scope: string, vendor?: string): string {
  if (scope.startsWith('vendor:')) {
    const v = scope.slice('vendor:'.length) || vendor || '';
    return v ? v.charAt(0).toUpperCase() + v.slice(1) : 'vendor';
  }
  if (!scope) return vendor ? vendor.charAt(0).toUpperCase() + vendor.slice(1) : '';
  return scope.replace(':', ' ');
}

/**
 * True when queue entry `a` is approval `id`: either the same id, or the
 * app-side mirror of the broker-held approval `id` (context.broker_approval_id;
 * the WS refusal carries the broker's id).
 */
export function approvalMatches(a: Approval, id: string): boolean {
  return a.id === id || (a.context?.['broker_approval_id'] === id && id !== '');
}

/** Builds a prompt from an approval in the queue (context carries mode/phrase/consequence). */
export function promptFromApproval(a: Approval, base?: Partial<RiskPrompt>): RiskPrompt {
  const c = a.context ?? {};
  const info = riskInfo({ ...c, rule_id: a.rule_id, rule_name: a.rule_name ?? c['rule_name'], command: a.command ?? c['command'], device_id: a.device_id ?? c['device_id'] });
  const mode = c['mode'] === 'confirm' ? 'confirm' : 'approval';
  // The queue's values win over what a (partial) prompt knew; base fills the gaps.
  const known = stripUndef(info);
  if (!str(a.rule_name) && !str(c['rule_name'])) delete known.ruleName;
  return {
    ...info,
    ...stripUndef(base ?? {}),
    ...known,
    approvalId: a.id,
    key: base?.key ?? a.id,
    mode,
    confirmPhrase: str(c['confirm_phrase']) ?? (c['confirm_mode'] === 'click' ? undefined : base?.confirmPhrase),
    critical: info.critical || !!str(c['confirm_phrase']) || !!base?.critical,
    flash: base?.flash ?? 0,
    partial: false,
  };
}

function stripUndef<T extends object>(o: T): Partial<T> {
  const r: Partial<T> = {};
  for (const [k, v] of Object.entries(o)) if (v !== undefined && v !== '' && v !== false) (r as Record<string, unknown>)[k] = v;
  return r;
}

export interface Reduced {
  state: RiskState;
  toast?: ToastReq;
  /** The frame opened a prompt for this approval id (caller subscribes to the queue). */
  opened?: string;
}

/**
 * Applies one WS error frame. `lookup` resolves an approval id from the live
 * queue (used to rebuild a prompt after a reload). Non-risk codes only produce
 * a (rate-limit keyed) toast.
 */
export function reduceRiskError(state: RiskState, err: ErrorBody, now: number, lookup?: (id: string) => Approval | undefined): Reduced {
  const d = err.details;
  if (err.code === 'risk_blocked') {
    const pending = str(d?.['pending_approval_id']);
    if (pending) {
      // Input refused because an earlier line is held: re-highlight that prompt, no new notice.
      // (the id may be the broker's or the app mirror's: either way it is the prompt already open)
      const a = lookup?.(pending);
      if (state.prompt && (state.prompt.approvalId === pending || state.prompt.key === pending || (a && a.id === state.prompt.approvalId)))
        return { state: { ...state, prompt: { ...state.prompt, flash: now } } };
      const prompt: RiskPrompt = a
        ? promptFromApproval(a, { flash: now })
        : { ...riskInfo(d), approvalId: pending, key: pending, mode: str(d?.['mode']) === 'confirm' ? 'confirm' : 'approval', confirmPhrase: str(d?.['confirm_phrase']), flash: now, partial: true };
      return { state: { ...state, prompt }, opened: pending };
    }
    const info = riskInfo(d);
    const prev = state.block;
    const count = prev && prev.ruleId === info.ruleId ? prev.count + 1 : 1;
    const block: RiskBlock = { ...info, count, at: now };
    return {
      state: { ...state, block },
      toast: { text: `Blocked by risk rule “${info.ruleName}”. Nothing was sent.${count > 1 ? ` (×${count})` : ''}`, kind: 'error' },
    };
  }
  if (err.code === 'approval_required') {
    const id = str(d?.['approval_id']);
    if (!id) return { state, toast: { text: err.message || 'Approval required', kind: 'warning', key: 'approval_required:' + err.message } };
    const info = riskInfo(d);
    const prompt: RiskPrompt = {
      ...info,
      approvalId: id,
      key: id,
      mode: str(d?.['mode']) === 'confirm' ? 'confirm' : 'approval',
      confirmPhrase: str(d?.['confirm_phrase']),
      critical: info.critical || !!str(d?.['confirm_phrase']),
      flash: now,
      partial: false,
    };
    // A held line supersedes a stale block banner (the line is no longer stuck).
    return { state: { block: null, prompt }, opened: id };
  }
  const text = err.message || err.code;
  return { state, toast: { text: `Input refused: ${text}`, kind: err.code === 'tx_denied' || err.code === 'locked' ? 'warning' : 'error', key: `${err.code}:${text}` } };
}

/** Comparison form of a confirmation phrase: Unicode NFKC, trimmed, lower-cased (matches the server). */
export function normalizePhrase(s: string): string {
  return s.normalize('NFKC').trim().toLowerCase();
}

/** True when `typed` is the phrase (see normalizePhrase). No phrase = always ok. */
export function phraseMatchesText(phrase: string | undefined, typed: string): boolean {
  return !phrase || normalizePhrase(typed) === normalizePhrase(phrase);
}

/** Phrase check for a prompt: no phrase (click mode, non-critical) = always ok. */
export function phraseOk(p: Pick<RiskPrompt, 'confirmPhrase'>, typed: string): boolean {
  return phraseMatchesText(p.confirmPhrase, typed);
}
/** Note shown when the prompt's approval was decided outside this pane. */
export function decidedNote(a: Approval, now: number): string | null {
  if (a.state === 'approved') return `Approved${a.decided_by ? ` by ${a.decided_by}` : ' elsewhere'} — the held line was sent`;
  if (a.state === 'denied') return `Denied${a.decided_by ? ` by ${a.decided_by}` : ''} — the held line was not sent`;
  if (a.state === 'expired' || Date.parse(a.expires_at) <= now) return 'Approval expired — the held line was not sent';
  return null;
}

/** Bounded "same message at most once per window" limiter for toasts. */
export class RateLimiter {
  private readonly seen = new Map<string, number>();
  constructor(
    readonly windowMs = 2000,
    readonly maxKeys = 64,
  ) {}

  allow(key: string, now: number): boolean {
    for (const [k, t] of this.seen) if (now - t >= this.windowMs) this.seen.delete(k);
    const last = this.seen.get(key);
    if (last !== undefined && now - last < this.windowMs) return false;
    if (this.seen.size >= this.maxKeys) {
      const oldest = this.seen.keys().next().value;
      if (oldest !== undefined) this.seen.delete(oldest);
    }
    this.seen.set(key, now);
    return true;
  }

  get size(): number {
    return this.seen.size;
  }
}

/** Hash route to a risk rule on Policy → Risk rules (highlighted there). */
export function riskRuleHref(ruleId: string): string {
  return ruleId ? `#/policy/risk/${encodeURIComponent(ruleId)}` : '#/policy/risk';
}

export const APPROVALS_HREF = '#/policy/approvals';
