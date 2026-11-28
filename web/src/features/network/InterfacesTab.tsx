// Interfaces: list, static / DHCP-client configuration, VLANs, link up/down.
// Every change that touches the management plane goes through guardManagement()
// and is applied as an auto-reverting transaction (see TxBanner).

import { useState } from 'preact/hooks';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog, openDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { relativeTime } from '../../util/format';
import { net } from './api';
import { Errors, FormFrame, guardManagement, MgmtBadge, PersistToggle, StateDot } from './common';
import { applyChange, interfaces, interfacesError, interfacesLoaded, mgmtOverlaps, refreshInterfaces, upsertInterface } from './state';
import type { NetInterface, StaticRequest } from './types';
import { cidrError, IFNAME_RE, isIPv4, isIPv6, nsToHuman, splitList } from './util';

export type ConfigPlan =
  | { kind: 'static'; req: StaticRequest }
  | { kind: 'dhcp'; takeover: boolean; persistent: boolean }
  | { kind: 'dhcp-stop' };

export function validateStatic(addrsText: string, gw: string, gw6: string): string[] {
  const errs: string[] = [];
  const addrs = splitList(addrsText);
  if (addrs.length === 0) errs.push('At least one address/prefix is required');
  for (const a of addrs) {
    const e = cidrError(a);
    if (e) errs.push(e);
  }
  if (gw.trim() && !isIPv4(gw)) errs.push('IPv4 gateway is not a valid IPv4 address');
  if (gw6.trim() && !isIPv6(gw6)) errs.push('IPv6 gateway is not a valid IPv6 address');
  return errs;
}

function ownedByOther(i: NetInterface): boolean {
  return !!i.owner && i.owner !== 'csd';
}

export function ConfigureForm({ iface, close }: { iface: NetInterface; close: (v: ConfigPlan | null) => void }) {
  const [mode, setMode] = useState<'static' | 'dhcp'>(iface.dhcp?.running ? 'dhcp' : 'static');
  const [addrs, setAddrs] = useState((iface.addrs ?? []).filter((a) => !a.startsWith('fe80:')).join('\n'));
  const [gw, setGw] = useState('');
  const [gw6, setGw6] = useState('');
  const [takeover, setTakeover] = useState(false);
  const [persistent, setPersistent] = useState(false);
  const errs = mode === 'static' ? validateStatic(addrs, gw, gw6) : [];
  const other = ownedByOther(iface);
  const submit = () => {
    if (mode === 'static') {
      const req: StaticRequest = { addrs: splitList(addrs) };
      if (gw.trim()) req.gateway = gw.trim();
      if (gw6.trim()) req.gateway6 = gw6.trim();
      if (takeover) req.takeover = true;
      if (persistent) req.persistent = true;
      close({ kind: 'static', req });
    } else close({ kind: 'dhcp', takeover, persistent });
  };
  return (
    <FormFrame title={`Configure ${iface.name}`} submitLabel={mode === 'static' ? 'Apply static' : 'Start DHCP client'} onSubmit={submit} onCancel={() => close(null)} disabled={errs.length > 0 || (other && !takeover)}>
      {iface.management && (
        <div class="callout callout-err small" role="alert">
          <Icon name="warn" /> <b>{iface.name}</b> is a management interface. You will be asked to confirm, and the change reverts automatically unless kept.
        </div>
      )}
      <div class="seg" role="tablist" aria-label="Addressing mode">
        <button type="button" role="tab" aria-selected={mode === 'static'} class={mode === 'static' ? 'on' : ''} onClick={() => setMode('static')}>
          Static
        </button>
        <button type="button" role="tab" aria-selected={mode === 'dhcp'} class={mode === 'dhcp' ? 'on' : ''} onClick={() => setMode('dhcp')}>
          DHCP client
        </button>
      </div>
      {mode === 'static' ? (
        <>
          <label class="field">
            <span>Addresses (one per line, address/prefix — replaces current addresses)</span>
            <textarea rows={3} value={addrs} onInput={(e) => setAddrs(e.currentTarget.value)} aria-label="Addresses" placeholder="198.51.100.5/24&#10;2001:db8::5/64" />
          </label>
          <div class="form-grid">
            <label class="field">
              <span>IPv4 default gateway (optional)</span>
              <input value={gw} onInput={(e) => setGw(e.currentTarget.value)} aria-label="IPv4 gateway" placeholder="198.51.100.1" />
            </label>
            <label class="field">
              <span>IPv6 default gateway (optional)</span>
              <input value={gw6} onInput={(e) => setGw6(e.currentTarget.value)} aria-label="IPv6 gateway" placeholder="2001:db8::1" />
            </label>
          </div>
        </>
      ) : (
        <p class="muted small">
          The agent runs its own DHCP client on {iface.name}, applies the lease address and router, and renews at T1.
          {iface.dhcp?.running && ' A client is already running; starting again restarts it.'}
        </p>
      )}
      {other && (
        <label class="check">
          <input type="checkbox" checked={takeover} onChange={(e) => setTakeover(e.currentTarget.checked)} aria-label="Take over from owner" />
          <span>
            Take over from <span class="mono">{iface.owner}</span> (runtime only: the interface is set unmanaged until reboot)
          </span>
        </label>
      )}
      <PersistToggle checked={persistent} onChange={setPersistent} label="Persistent (re-apply after reboot)" />
      <Errors list={[...errs, other && !takeover ? `${iface.name} is managed by ${iface.owner}; tick "Take over" to proceed.` : null]} />
    </FormFrame>
  );
}

function describePlan(i: NetInterface, p: ConfigPlan): string {
  if (p.kind === 'static') return `Set ${i.name} static ${p.req.addrs.join(', ')}${p.req.gateway ? ` via ${p.req.gateway}` : ''}`;
  if (p.kind === 'dhcp') return `Start DHCP client on ${i.name}`;
  return `Stop DHCP client on ${i.name} (releases the lease)`;
}

/** Applies a plan, guarding management changes. */
export async function applyPlan(i: NetInterface, plan: ConfigPlan): Promise<void> {
  const overlaps = plan.kind === 'static' ? mgmtOverlaps(plan.req.addrs, interfaces.value, i.name) : [];
  let revert: string | undefined;
  if (i.management || overlaps.length > 0) {
    const r = await guardManagement({ title: 'Change management interface?', iface: i.name, change: <p class="mono small">{describePlan(i, plan)}</p>, reasons: overlaps });
    if (r === null) return;
    revert = r;
  }
  const n = net();
  const o = { revertAfter: revert, link: i.name };
  if (plan.kind === 'static') await applyChange(`Static ${i.name}`, () => n.setStatic(i.name, revert ? { ...plan.req, revert_after: revert } : plan.req), o);
  else if (plan.kind === 'dhcp')
    await applyChange(`DHCP client ${i.name}`, () =>
      n.startDhcp(i.name, { ...(plan.takeover ? { takeover: true } : {}), ...(plan.persistent ? { persistent: true } : {}), ...(revert ? { revert_after: revert } : {}) }),
      o,
    );
  else await applyChange(`Stop DHCP ${i.name}`, () => n.stopDhcp(i.name, revert), o);
}

export async function configureIface(i: NetInterface): Promise<void> {
  const plan = await openDialog<ConfigPlan | null>((close) => <ConfigureForm iface={i} close={close} />, null, { wide: true });
  if (plan) await applyPlan(i, plan);
}

export async function stopDhcp(i: NetInterface): Promise<void> {
  if (!i.management) {
    const ok = await confirmDialog({ title: `Stop DHCP client on ${i.name}?`, body: 'The lease is released and its address removed.', confirmLabel: 'Stop client', danger: true });
    if (!ok) return;
  }
  await applyPlan(i, { kind: 'dhcp-stop' });
}

export async function toggleLink(i: NetInterface): Promise<void> {
  const up = !i.admin_up;
  let revert: string | undefined;
  if (i.management) {
    const r = await guardManagement({ title: `Bring management link ${up ? 'up' : 'down'}?`, iface: i.name, change: <p class="mono small">Set link {i.name} {up ? 'up' : 'down'}</p> });
    if (r === null) return;
    revert = r;
  } else if (!up) {
    const ok = await confirmDialog({ title: `Bring ${i.name} down?`, body: 'Traffic and services bound to this interface stop until it is brought up again.', confirmLabel: 'Link down', danger: true });
    if (!ok) return;
  }
  await applyChange(`Link ${i.name} ${up ? 'up' : 'down'}`, () => net().setLink(i.name, up, revert), { revertAfter: revert, link: i.name });
}

export interface VlanPlan {
  parent: string;
  id: number;
  name?: string;
  persistent: boolean;
}

export function validateVlan(parent: string, id: string, name: string): string[] {
  const e: string[] = [];
  if (!parent) e.push('Parent interface is required');
  const n = Number(id);
  if (!/^\d+$/.test(id) || n < 1 || n > 4094) e.push('VLAN ID must be 1–4094');
  if (name && !IFNAME_RE.test(name)) e.push('Name: up to 15 chars, letters, digits, _ . : -');
  return e;
}

export function VlanForm({ close, parent: p0 }: { close: (v: VlanPlan | null) => void; parent?: string }) {
  const parents = interfaces.value.filter((i) => i.kind === 'ethernet' || i.kind === 'usb-ethernet' || i.kind === 'bridge' || i.kind === 'wifi');
  const [parent, setParent] = useState(p0 ?? parents[0]?.name ?? '');
  const [id, setId] = useState('');
  const [name, setName] = useState('');
  const [persistent, setPersistent] = useState(false);
  const errs = validateVlan(parent, id, name);
  return (
    <FormFrame
      title="Create VLAN interface"
      submitLabel="Create VLAN"
      onCancel={() => close(null)}
      disabled={errs.length > 0}
      onSubmit={() => close({ parent, id: Number(id), name: name.trim() || undefined, persistent })}
    >
      <div class="form-grid">
        <label class="field">
          <span>Parent</span>
          <select value={parent} onChange={(e) => setParent(e.currentTarget.value)} aria-label="Parent">
            {parents.map((i) => (
              <option value={i.name}>
                {i.name}
                {i.management ? ' (management)' : ''}
              </option>
            ))}
          </select>
        </label>
        <label class="field">
          <span>VLAN ID</span>
          <input value={id} inputMode="numeric" onInput={(e) => setId(e.currentTarget.value.trim())} aria-label="VLAN ID" placeholder="100" />
        </label>
        <label class="field">
          <span>Name (optional)</span>
          <input value={name} onInput={(e) => setName(e.currentTarget.value)} aria-label="VLAN name" placeholder={parent && id ? `${parent}.${id}` : 'eth0.100'} />
        </label>
      </div>
      <PersistToggle checked={persistent} onChange={setPersistent} />
      <Errors list={id || name ? errs : []} />
    </FormFrame>
  );
}

export async function createVlan(parent?: string): Promise<void> {
  const v = await openDialog<VlanPlan | null>((close) => <VlanForm close={close} parent={parent} />, null);
  if (!v) return;
  const r = await attempt(() => net().createVlan({ parent: v.parent, id: v.id, ...(v.name ? { name: v.name } : {}), ...(v.persistent ? { persistent: true } : {}) }), 'Create VLAN');
  if (r) {
    upsertInterface(r);
    toast(`VLAN ${r.name} created`, 'success');
  }
}

export async function deleteVlan(i: NetInterface): Promise<void> {
  let revert: string | undefined;
  if (i.management) {
    const r = await guardManagement({ title: `Delete management VLAN ${i.name}?`, iface: i.name, change: <p class="mono small">Delete VLAN {i.name}</p> });
    if (r === null) return;
    revert = r;
  } else {
    const ok = await confirmDialog({ title: `Delete VLAN ${i.name}?`, body: 'Addresses and services on this VLAN go away with it.', confirmLabel: 'Delete', danger: true });
    if (!ok) return;
  }
  const r = await applyChange(`Delete VLAN ${i.name}`, () => net().deleteVlan(i.name, revert), { revertAfter: revert, link: i.name });
  if (r && !r.pending) interfaces.value = interfaces.value.filter((x) => x.name !== i.name);
}

function DhcpCell({ i }: { i: NetInterface }) {
  const d = i.dhcp;
  if (!d) return <span class="muted">—</span>;
  if (!d.running) return <span class="muted small">stopped</span>;
  return (
    <div class="small">
      <span class="badge">DHCP</span>{' '}
      {d.lease ? (
        <span class="mono" title={`router ${d.lease.router ?? '—'} · server ${d.lease.server ?? '—'} · lease ${nsToHuman(d.lease.duration)} · renew ${nsToHuman(d.lease.renew_after)}`}>
          {d.lease.addr} <span class="muted">({relativeTime(d.lease.acquired)})</span>
        </span>
      ) : (
        <span class="warn-text">acquiring… ({d.attempts} tries)</span>
      )}
      {d.last_error && <div class="err mono">{d.last_error}</div>}
    </div>
  );
}

function IfaceRow({ i }: { i: NetInterface }) {
  const up = i.oper_state === 'up';
  return (
    <tr class={i.management ? 'net-mgmt-row' : ''}>
      <td>
        <StateDot state={i.admin_up ? i.oper_state : 'down'} />
      </td>
      <td class="nowrap">
        <span class="mono strong">{i.name}</span> {i.management && <MgmtBadge />}
        {i.owner && i.owner !== 'csd' && (
          <span class="badge" title={`Managed by ${i.owner}; changes need takeover`}>
            {i.owner}
          </span>
        )}
      </td>
      <td class="small">
        {i.kind}
        {i.vlan_id ? (
          <span class="muted mono">
            {' '}
            {i.vlan_id}@{i.parent}
          </span>
        ) : null}
      </td>
      <td class="small nowrap">
        <span class={up ? 'state-active' : 'muted'}>{i.admin_up ? i.oper_state : 'admin down'}</span>
        {i.speed_mbps ? <span class="muted"> · {i.speed_mbps >= 1000 ? `${i.speed_mbps / 1000}G` : `${i.speed_mbps}M`}</span> : null}
      </td>
      <td class="mono small">{(i.addrs ?? []).length ? (i.addrs ?? []).map((a) => <div>{a}</div>) : <span class="muted">—</span>}</td>
      <td>
        <DhcpCell i={i} />
      </td>
      <td class="mono small">
        <div>{i.mac ?? '—'}</div>
        <div class="muted">
          mtu {i.mtu}
          {i.driver ? ` · ${i.driver}` : ''}
        </div>
      </td>
      <td class="mono small">{i.usb_path ? <span title="USB physical path">{i.usb_path}</span> : <span class="muted">—</span>}</td>
      <td class="actions">
        {i.kind !== 'loopback' && (
          <>
            <button class="btn btn-sm" onClick={() => configureIface(i)} aria-label={`Configure ${i.name}`}>
              <Icon name="edit" /> Configure
            </button>
            {i.dhcp?.running && (
              <button class="btn btn-sm" onClick={() => stopDhcp(i)} aria-label={`Stop DHCP client on ${i.name}`}>
                Stop DHCP
              </button>
            )}
            <button class={`btn btn-sm${i.admin_up ? '' : ' btn-primary'}`} onClick={() => toggleLink(i)} aria-label={`Link ${i.admin_up ? 'down' : 'up'} ${i.name}`}>
              {i.admin_up ? 'Link down' : 'Link up'}
            </button>
            {i.kind === 'vlan' && (
              <button class="icon-btn" title={`Delete VLAN ${i.name}`} aria-label={`Delete VLAN ${i.name}`} onClick={() => deleteVlan(i)}>
                <Icon name="trash" />
              </button>
            )}
          </>
        )}
      </td>
    </tr>
  );
}

export function InterfacesTab() {
  const list = [...interfaces.value].sort((a, b) => Number(b.management) - Number(a.management) || a.index - b.index);
  return (
    <div>
      <div class="filters">
        <span class="muted small">
          {list.length} interfaces · {list.filter((i) => i.management).length} management
        </span>
        <span class="spacer" />
        <button class="btn btn-sm" onClick={() => createVlan()}>
          <Icon name="plus" /> VLAN
        </button>
        <button class="btn btn-sm" onClick={() => void refreshInterfaces()}>
          <Icon name="refresh" /> Refresh
        </button>
      </div>
      {interfacesError.value && <div class="callout callout-err">Could not load interfaces: {interfacesError.value}</div>}
      <section class="card flush">
        <table class="table" aria-label="Network interfaces">
          <thead>
            <tr>
              <th />
              <th>Interface</th>
              <th>Kind</th>
              <th>State</th>
              <th>Addresses</th>
              <th>DHCP client</th>
              <th>MAC / MTU</th>
              <th>USB path</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.map((i) => (
              <IfaceRow key={i.name} i={i} />
            ))}
            {list.length === 0 && (
              <tr>
                <td colSpan={9} class="muted">
                  {interfacesLoaded.value ? 'No interfaces reported by the agent.' : 'Loading…'}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </section>
      <p class="muted small">
        Management interfaces carry this UI (configured set, csd-app listener addresses, default route). Changes to them — or that add an address overlapping a management subnet — are applied with an automatic revert and need <b>Confirm (keep)</b>.
      </p>
    </div>
  );
}
