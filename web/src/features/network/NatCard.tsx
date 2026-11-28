// NAT / routing: explicit masquerade rules from a service interface or subnet toward
// an upstream interface (§51 — never implicit).

import { useState } from 'preact/hooks';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog, openDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { net } from './api';
import { Card, ErrorCallout, Errors, FormFrame, IfaceSelect, MgmtBadge, PersistBadge, PersistToggle, useLoad } from './common';
import { interfaces } from './state';
import type { NatRule } from './types';
import { cidrError, idError, isMgmt } from './util';

export function validateNat(r: NatRule, existing: NatRule[], ack: boolean): string[] {
  const e: string[] = [];
  const ie = idError(r.id);
  if (ie) e.push(ie);
  else if (existing.some((x) => x.id === r.id)) e.push(`A rule with ID ${r.id} already exists`);
  if (!r.from_interface && !r.from_subnet) e.push('Select a source interface and/or subnet');
  if (r.from_subnet) {
    const ce = cidrError(r.from_subnet);
    if (ce) e.push(`Source subnet: ${ce}`);
  }
  if (!r.to) e.push('Upstream interface is required');
  if (r.to && r.to === r.from_interface) e.push('Source and upstream must differ');
  if (!ack) e.push('Tick the confirmation to enable forwarding explicitly');
  return e;
}

export function NatForm({ existing, close }: { existing: NatRule[]; close: (v: NatRule | null) => void }) {
  const [r, setR] = useState<NatRule>({ id: '', from_interface: '', from_subnet: '', to: '', masquerade: true, persistent: false });
  const [ack, setAck] = useState(false);
  const errs = validateNat(r, existing, ack);
  const fromMgmt = isMgmt(interfaces.value, r.from_interface);
  return (
    <FormFrame
      title="New NAT / routing rule"
      submitLabel="Enable rule"
      danger
      onCancel={() => close(null)}
      disabled={errs.length > 0}
      onSubmit={() => {
        const out: NatRule = { ...r };
        if (!out.from_interface) delete out.from_interface;
        if (!out.from_subnet) delete out.from_subnet;
        close(out);
      }}
    >
      <div class="form-grid">
        <label class="field">
          <span>ID</span>
          <input value={r.id} onInput={(e) => setR({ ...r, id: e.currentTarget.value.trim() })} aria-label="Rule ID" placeholder="lab-to-wifi" />
        </label>
        <span />
        <IfaceSelect label="From (service interface)" value={r.from_interface ?? ''} anyLabel="(any — use subnet)" onChange={(v) => setR({ ...r, from_interface: v, id: r.id || (v && r.to ? `${v}-to-${r.to}` : r.id) })} filter={(i) => i.kind !== 'loopback'} />
        <label class="field">
          <span>From subnet (optional)</span>
          <input value={r.from_subnet ?? ''} onInput={(e) => setR({ ...r, from_subnet: e.currentTarget.value.trim() })} aria-label="From subnet" placeholder="192.168.50.0/24" />
        </label>
        <IfaceSelect label="To (upstream interface)" value={r.to} onChange={(v) => setR({ ...r, to: v, id: r.id || (r.from_interface && v ? `${r.from_interface}-to-${v}` : r.id) })} filter={(i) => i.kind !== 'loopback'} />
        <label class="check">
          <input type="checkbox" checked={r.masquerade} onChange={(e) => setR({ ...r, masquerade: e.currentTarget.checked })} aria-label="Masquerade" /> Masquerade (source NAT to the upstream address)
        </label>
      </div>
      {fromMgmt && (
        <div class="callout callout-warn small">
          <MgmtBadge /> Forwarding <b>from</b> the management interface exposes the upstream network to the management network. Make sure this is intended.
        </div>
      )}
      <PersistToggle checked={r.persistent} onChange={(persistent) => setR({ ...r, persistent })} />
      <label class="check net-ack">
        <input type="checkbox" checked={ack} onChange={(e) => setAck(e.currentTarget.checked)} aria-label="Enable forwarding explicitly" />
        <span>
          Enable IPv4 forwarding and route traffic from <b class="mono">{r.from_interface || r.from_subnet || '…'}</b> to <b class="mono">{r.to || '…'}</b>. ip_forward is set only while a rule exists and restored afterwards.
        </span>
      </label>
      <Errors list={r.id || r.to || r.from_interface ? errs.filter((x) => !x.startsWith('Tick')) : []} />
    </FormFrame>
  );
}

export async function showRuleset(): Promise<void> {
  const text = await attempt(() => net().natRuleset(), 'Ruleset');
  if (text === undefined) return;
  await openDialog<void>(
    (close) => (
      <div>
        <h2 class="dlg-title">Rendered nftables ruleset</h2>
        <pre class="net-pre mono small">{text || '(empty — no rules active)'}</pre>
        <div class="dlg-actions">
          <button class="btn" onClick={() => close()}>
            Close
          </button>
        </div>
      </div>
    ),
    undefined,
    { wide: true },
  );
}

export function NatCard() {
  const { data, error, reload } = useLoad(() => net().nat(), 15_000);
  const rules = data?.rules ?? [];
  const add = async () => {
    const r = await openDialog<NatRule | null>((close) => <NatForm existing={rules} close={close} />, null, { wide: true });
    if (!r) return;
    if (await attempt(() => net().putNat(r), 'Enable NAT')) {
      toast(`NAT ${r.id}: ${r.from_interface || r.from_subnet} → ${r.to}`, 'success');
      await reload();
    }
  };
  const del = async (r: NatRule) => {
    const ok = await confirmDialog({ title: `Remove NAT rule ${r.id}?`, body: 'Forwarding through this rule stops immediately.', confirmLabel: 'Remove', danger: true });
    if (!ok) return;
    if ((await attempt(() => net().deleteNat(r.id).then(() => true), 'Remove NAT')) !== undefined) await reload();
  };
  const setPersist = async (r: NatRule, persistent: boolean) => {
    if (await attempt(() => net().putNat({ ...r, persistent }), 'Persistence')) await reload();
  };
  return (
    <Card
      title="NAT / routing"
      actions={
        <>
          <button class="btn btn-sm" onClick={() => void showRuleset()}>
            Ruleset
          </button>
          <button class="btn btn-sm btn-primary" onClick={() => void add()}>
            <Icon name="plus" /> New rule
          </button>
        </>
      }
    >
      <p class="muted small">
        Explicit forwarding from a service network toward an upstream interface (e.g. equipment on USB Ethernet using the Pi Wi-Fi for Internet). Nothing is forwarded without a rule.
      </p>
      <ErrorCallout error={error} />
      {data && (
        <div class="kv small net-kv">
          <span>
            IPv4 forwarding: <b class={data.ip_forward_managed ? 'warn-text' : ''}>{data.ip_forward_managed ? 'enabled by csd' : 'not managed'}</b>
          </span>
          {data.previous_ip_forward !== undefined && data.previous_ip_forward !== '' && (
            <span>
              previous value: <span class="mono">{data.previous_ip_forward}</span> (restored when the last rule goes)
            </span>
          )}
        </div>
      )}
      <table class="table" aria-label="NAT rules">
        <thead>
          <tr>
            <th>ID</th>
            <th>From</th>
            <th />
            <th>To (upstream)</th>
            <th>Masquerade</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {rules.map((r) => (
            <tr>
              <td class="mono strong">
                {r.id} <PersistBadge persistent={r.persistent} />
              </td>
              <td class="mono">
                {r.from_interface || ''} {r.from_subnet && <span class="muted">{r.from_subnet}</span>} {isMgmt(interfaces.value, r.from_interface) && <MgmtBadge />}
              </td>
              <td class="arrow">→</td>
              <td class="mono">
                {r.to} {isMgmt(interfaces.value, r.to) && <MgmtBadge title="Upstream is a management interface" />}
              </td>
              <td>{r.masquerade ? 'yes' : 'no'}</td>
              <td class="actions">
                <PersistToggle checked={r.persistent} onChange={(v) => void setPersist(r, v)} label="Persistent" />
                <button class="icon-btn" aria-label={`Remove NAT ${r.id}`} title="Remove" onClick={() => void del(r)}>
                  <Icon name="trash" />
                </button>
              </td>
            </tr>
          ))}
          {data && rules.length === 0 && (
            <tr>
              <td colSpan={6} class="muted">
                No NAT rules — nothing is routed.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </Card>
  );
}
