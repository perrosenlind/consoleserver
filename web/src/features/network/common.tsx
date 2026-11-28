// Shared building blocks of the Network section.

import type { ComponentChildren } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import { openDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { confirmPending, interfaces, pendingTx, refreshTx, revertPending, txOutcome } from './state';
import type { NetInterface } from './types';
import { countdown, explainError, pct } from './util';

/** Re-renders every `ms` while mounted; returns Date.now(). */
export function useNow(ms = 1000): number {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(t);
  }, [ms]);
  return now;
}

/** Calls fn now and then every ms while enabled. */
export function usePoll(fn: () => unknown, ms: number, enabled = true): void {
  const ref = useRef(fn);
  ref.current = fn;
  useEffect(() => {
    if (!enabled) return;
    void ref.current();
    const t = setInterval(() => void ref.current(), ms);
    return () => clearInterval(t);
  }, [ms, enabled]);
}

/** Loads data now and every pollMs (0 = once); reload() re-fetches. */
export function useLoad<T>(fn: () => Promise<T>, pollMs = 0): { data: T | undefined; error: unknown; reload: () => Promise<void>; set: (v: T) => void } {
  const [data, setData] = useState<T | undefined>(undefined);
  const [error, setError] = useState<unknown>(null);
  const alive = useRef(true);
  useEffect(
    () => () => {
      alive.current = false;
    },
    [],
  );
  const reload = async () => {
    try {
      const v = await fn();
      if (!alive.current) return;
      setData(v);
      setError(null);
    } catch (e) {
      if (alive.current) setError(e);
    }
  };
  usePoll(reload, pollMs > 0 ? pollMs : 1e9);
  return { data, error, reload, set: setData };
}

export function MgmtBadge({ title }: { title?: string }) {
  return (
    <span class="badge badge-err net-mgmt" title={title ?? 'Management interface: changes need confirmation and revert automatically'}>
      <Icon name="lock" size={11} /> mgmt
    </span>
  );
}

export function ifaceLabel(i: NetInterface): string {
  return `${i.name}${i.management ? ' (management)' : ''} — ${i.kind}`;
}

export function IfaceSelect(p: {
  value: string;
  onChange: (v: string) => void;
  label?: string;
  anyLabel?: string;
  /** Value of the "any" option (default ""). Tools use "auto" (route lookup). */
  anyValue?: string;
  filter?: (i: NetInterface) => boolean;
  required?: boolean;
  id?: string;
}) {
  const list = interfaces.value.filter(p.filter ?? (() => true));
  return (
    <label class="field">
      <span>{p.label ?? 'Interface'}</span>
      <select id={p.id} value={p.value} onChange={(e) => p.onChange(e.currentTarget.value)} aria-label={p.label ?? 'Interface'} required={p.required}>
        {p.anyLabel !== undefined && <option value={p.anyValue ?? ''}>{p.anyLabel}</option>}
        {p.anyLabel === undefined && !p.value && <option value="">Select…</option>}
        {list.map((i) => (
          <option value={i.name}>{ifaceLabel(i)}</option>
        ))}
        {p.value && !list.some((i) => i.name === p.value) && <option value={p.value}>{p.value} (not present)</option>}
      </select>
    </label>
  );
}

export function IfaceChecks(p: { value: string[]; onChange: (v: string[]) => void; label: string; filter?: (i: NetInterface) => boolean; mgmtNote?: string }) {
  const list = interfaces.value.filter(p.filter ?? ((i) => i.kind !== 'loopback'));
  const toggle = (n: string, on: boolean) => p.onChange(on ? [...p.value.filter((x) => x !== n), n] : p.value.filter((x) => x !== n));
  return (
    <fieldset class="net-fieldset">
      <legend>{p.label}</legend>
      {list.length === 0 && <span class="muted small">No interfaces</span>}
      {list.map((i) => (
        <label class="check">
          <input type="checkbox" checked={p.value.includes(i.name)} onChange={(e) => toggle(i.name, e.currentTarget.checked)} aria-label={`${p.label}: ${i.name}`} />
          <span class="mono">{i.name}</span>
          {i.management && <MgmtBadge title={p.mgmtNote} />}
        </label>
      ))}
    </fieldset>
  );
}

export function PersistBadge({ persistent }: { persistent: boolean }) {
  return persistent ? (
    <span class="badge net-persist" title="Persistent: restored after reboot / power loss (§79)">
      persistent
    </span>
  ) : (
    <span class="badge net-temp" title="Temporary: not restored after reboot; leftovers are cleaned up (§79)">
      temporary
    </span>
  );
}

export function PersistToggle({ checked, onChange, disabled, label }: { checked: boolean; onChange: (v: boolean) => void; disabled?: boolean; label?: string }) {
  return (
    <label class="check" title="Persistent services are restored after reboot or power loss. Temporary ones are discarded (§79).">
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.currentTarget.checked)} aria-label={label ?? 'Persistent (restore after reboot)'} />
      <span>{label ?? 'Persistent (restore after reboot)'}</span>
    </label>
  );
}

export function ErrorCallout({ error, onDismiss }: { error: unknown; onDismiss?: () => void }) {
  if (!error) return null;
  const x = explainError(error);
  return (
    <div class="callout callout-err net-error" role="alert">
      <div class="row">
        <Icon name="warn" />
        <strong>{x.title}</strong>
        <span class="spacer" />
        {onDismiss && (
          <button type="button" class="icon-btn" title="Dismiss" aria-label="Dismiss error" onClick={onDismiss}>
            <Icon name="x" />
          </button>
        )}
      </div>
      <div class="mono small net-error-msg">{x.text}</div>
      {x.hint && <div class="small net-error-hint">{x.hint}</div>}
    </div>
  );
}

export function Meter({ value, max, label, text, warnAt = 80 }: { value: number; max: number; label: string; text?: string; warnAt?: number }) {
  const p = pct(value, max);
  return (
    <div class="net-meter" title={text}>
      <div class="net-meter-head small">
        <span>{label}</span>
        <span class="mono muted">{text}</span>
      </div>
      <div class={`net-meter-bar${p >= 100 ? ' full' : p >= warnAt ? ' warn' : ''}`} role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={max} aria-valuenow={value}>
        <span style={{ width: `${p}%` }} />
      </div>
    </div>
  );
}

export function StateDot({ state }: { state: string }) {
  const cls = /^(running|up|armed|synced|completed|open|reachable|confirmed)$/.test(state)
    ? 'st-ok'
    : /^(failed|error|down|reverted|backoff|refused|needs_secret)$/.test(state)
      ? 'st-err'
      : /^(starting|triggered|merging|pending|stale|delay|probe|lowerlayerdown|dormant)$/.test(state)
        ? 'st-warn'
        : 'st-off';
  return <span class={`dot ${cls}`} title={state} />;
}

export const REVERT_CHOICES = ['10s', '30s', '60s', '2m', '5m', '10m'];

/**
 * Strong confirmation before a change touching the management plane. Resolves to
 * the chosen revert_after, or null when cancelled.
 */
export function guardManagement(o: { title: string; iface: string; change: ComponentChildren; reasons?: string[] }): Promise<string | null> {
  return openDialog<string | null>((close) => <MgmtGuard {...o} close={close} />, null);
}

function MgmtGuard(o: { title: string; iface: string; change: ComponentChildren; reasons?: string[]; close: (v: string | null) => void }) {
  const [ack, setAck] = useState(false);
  const [after, setAfter] = useState('60s');
  return (
    <form
      class="net-guard"
      onSubmit={(e) => {
        e.preventDefault();
        if (ack) o.close(after);
      }}
    >
      <h2 class="dlg-title">
        <Icon name="warn" /> {o.title}
      </h2>
      <div class="callout callout-err net-guard-warn" role="alert">
        <strong>
          This changes the management interface <span class="mono">{o.iface}</span>.
        </strong>
        <p>You may lose access to this web UI. The change is applied as a transaction and is reverted automatically by the agent unless you press <b>Confirm (keep)</b> before the deadline.</p>
        {o.reasons && o.reasons.length > 0 && (
          <ul class="small mono">
            {o.reasons.map((r) => (
              <li>{r}</li>
            ))}
          </ul>
        )}
      </div>
      <div class="dlg-body">{o.change}</div>
      <label class="field">
        <span>Automatic revert after</span>
        <select value={after} onChange={(e) => setAfter(e.currentTarget.value)} aria-label="Automatic revert after">
          {REVERT_CHOICES.map((c) => (
            <option value={c}>{c}</option>
          ))}
        </select>
      </label>
      <label class="check">
        <input type="checkbox" checked={ack} onChange={(e) => setAck(e.currentTarget.checked)} aria-label="I understand" />
        <span>I understand I may lose this connection, and that the change reverts unless confirmed.</span>
      </label>
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => o.close(null)}>
          Cancel
        </button>
        <button type="submit" class="btn btn-danger" disabled={!ack}>
          Apply with auto-revert
        </button>
      </div>
    </form>
  );
}

/** Sticky banner for the pending management transaction (and its outcome). */
export function TxBanner() {
  const p = pendingTx.value;
  const out = txOutcome.value;
  const now = useNow(250);
  const left = p ? p.localDeadline - now : 0;
  const expired = !!p && left <= 0;
  // Poll while pending; poll faster once the deadline passed to pick up the revert.
  usePoll(refreshTx, expired ? 1000 : 3000, !!p);
  if (p) {
    return (
      <div class="net-tx" role="alert" aria-live="assertive">
        <Icon name="warn" size={18} />
        <div class="net-tx-text">
          <div>
            <strong>Unconfirmed management change</strong> on <span class="mono">{p.tx.link}</span>: {p.tx.description}
          </div>
          <div class="small">
            {expired ? 'Deadline passed — the agent is reverting this change…' : 'Reverts automatically unless confirmed.'}
            {p.unreachable && ' Connection to the server lost; if it does not come back, the change reverts on its own.'}
            {p.provisional && ' Waiting for the server to report the transaction. If the address changed, open this UI at the new address and confirm there.'}
          </div>
        </div>
        <div class="net-tx-count mono" aria-label="Time left before automatic revert" title={`Deadline ${p.tx.deadline}`}>
          {countdown(left)}
        </div>
        <button class="btn btn-primary net-tx-keep" disabled={expired || p.provisional} onClick={() => void confirmPending()}>
          Confirm (keep)
        </button>
        <button class="btn" disabled={p.provisional} onClick={() => void revertPending()}>
          Revert now
        </button>
      </div>
    );
  }
  if (out) {
    const ok = out.state === 'confirmed';
    return (
      <div class={`callout ${ok ? 'callout-info' : out.revert_error ? 'callout-err' : 'callout-warn'} row`} role="status">
        <Icon name={ok ? 'info' : 'warn'} />
        <span>
          {ok ? 'Kept' : 'Reverted'}: <span class="mono">{out.link}</span> — {out.description}
          {out.revert_error && <span class="mono"> (revert error: {out.revert_error})</span>}
        </span>
        <span class="spacer" />
        <button class="icon-btn" aria-label="Dismiss" title="Dismiss" onClick={() => (txOutcome.value = null)}>
          <Icon name="x" />
        </button>
      </div>
    );
  }
  return null;
}

/** Collapsible card section with a title row. */
export function Card(p: { title: ComponentChildren; actions?: ComponentChildren; children: ComponentChildren; class?: string; id?: string }) {
  return (
    <section class={`card net-card ${p.class ?? ''}`} id={p.id} aria-label={typeof p.title === 'string' ? p.title : undefined}>
      <header class="net-card-head">
        <h2>{p.title}</h2>
        <span class="spacer" />
        {p.actions}
      </header>
      {p.children}
    </section>
  );
}

/** Standard form dialog frame. */
export function FormFrame(p: { title: string; onSubmit: () => void; onCancel: () => void; submitLabel: string; disabled?: boolean; danger?: boolean; error?: unknown; children: ComponentChildren }) {
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (!p.disabled) p.onSubmit();
      }}
    >
      <h2 class="dlg-title">{p.title}</h2>
      <div class="dlg-body">{p.children}</div>
      <ErrorCallout error={p.error} />
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={p.onCancel}>
          Cancel
        </button>
        <button type="submit" class={`btn ${p.danger ? 'btn-danger' : 'btn-primary'}`} disabled={p.disabled}>
          {p.submitLabel}
        </button>
      </div>
    </form>
  );
}

export function Errors({ list }: { list: (string | null | undefined)[] }) {
  const l = list.filter((x): x is string => !!x);
  if (l.length === 0) return null;
  return (
    <div class="field-error" role="alert">
      {l.map((x) => (
        <div>{x}</div>
      ))}
    </div>
  );
}
