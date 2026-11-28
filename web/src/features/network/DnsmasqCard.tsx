// DHCP server + local DNS (dnsmasq instances, one per interface).

import { Fragment } from 'preact';
import { useState } from 'preact/hooks';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog, openDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatDateTime } from '../../util/format';
import { net } from './api';
import { Card, ErrorCallout, Errors, FormFrame, IfaceSelect, MgmtBadge, PersistBadge, PersistToggle, StateDot, useLoad } from './common';
import { interfaces } from './state';
import type { DhcpLease, DnsLocalRecord, DnsmasqSpec, DnsmasqStatus } from './types';
import { cidrError, durationError, idError, inSubnet, isIP, isIPv4, isMgmt, splitList } from './util';

export function emptyDnsmasq(iface = ''): DnsmasqSpec {
  return {
    id: iface ? `dhcp-${iface.replace(/[^A-Za-z0-9_-]/g, '-')}` : '',
    interface: iface,
    dhcp: { enabled: true, subnet: '', range_start: '', range_end: '', gateway: '', dns_servers: [], lease_time: '12h' },
    dns: { enabled: false, records: [], upstreams: [] },
    persistent: false,
  };
}

/** Client-side checks mirroring the agent's refusals. */
export function validateDnsmasq(s: DnsmasqSpec, existing: DnsmasqStatus[], editing: boolean): string[] {
  const e: string[] = [];
  const idE = idError(s.id);
  if (idE) e.push(idE);
  if (!s.interface) e.push('Interface is required');
  if (!s.dhcp.enabled && !s.dns.enabled) e.push('Enable DHCP, DNS or both');
  const ifc = interfaces.value.find((i) => i.name === s.interface);
  if (s.dhcp.enabled) {
    if (ifc?.management) e.push(`DHCP serving on the management interface ${s.interface} is refused (DNS-only is allowed)`);
    const se = cidrError(s.dhcp.subnet);
    if (se) e.push(`Subnet: ${se}`);
    else if (!isIPv4(s.dhcp.subnet.split('/')[0]!)) e.push('Subnet must be IPv4');
    else {
      for (const [k, v] of [
        ['Pool start', s.dhcp.range_start],
        ['Pool end', s.dhcp.range_end],
        ['Gateway', s.dhcp.gateway],
      ] as const) {
        if (v && !isIPv4(v)) e.push(`${k}: not an IPv4 address`);
        else if (v && !inSubnet(v, s.dhcp.subnet)) e.push(`${k} ${v} is outside ${s.dhcp.subnet}`);
      }
      if (ifc && !(ifc.addrs ?? []).some((a) => inSubnet(a.split('/')[0]!, s.dhcp.subnet))) e.push(`${s.interface} has no address in ${s.dhcp.subnet}; configure one first`);
    }
    for (const d of s.dhcp.dns_servers ?? []) if (!isIP(d)) e.push(`DNS server ${d}: not an IP address`);
    const le = durationError(s.dhcp.lease_time ?? '', 120_000, Infinity, 'Lease time');
    if (le) e.push(le);
  }
  if (s.dns.enabled) {
    for (const r of s.dns.records ?? []) {
      if (!r.name.trim()) e.push('Every DNS record needs a name');
      if (r.addrs.length === 0) e.push(`Record ${r.name || '(unnamed)'} needs an address`);
      for (const a of r.addrs) if (!isIP(a)) e.push(`Record ${r.name}: ${a} is not an IP address`);
    }
  }
  if (!editing) {
    if (existing.some((x) => x.spec.id === s.id)) e.push(`An instance with ID ${s.id} already exists`);
    if (existing.some((x) => x.spec.interface === s.interface)) e.push(`${s.interface} already has a DHCP/DNS instance (one per interface)`);
  }
  return e;
}

export function RecordsEditor({ value, onChange }: { value: DnsLocalRecord[]; onChange: (v: DnsLocalRecord[]) => void }) {
  const set = (i: number, r: Partial<DnsLocalRecord>) => onChange(value.map((x, j) => (j === i ? { ...x, ...r } : x)));
  return (
    <div>
      <table class="table compact" aria-label="Local DNS records">
        <thead>
          <tr>
            <th>Name</th>
            <th>Addresses</th>
            <th title="Also answers every name under this one">Wildcard</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {value.map((r, i) => (
            <tr>
              <td>
                <input value={r.name} onInput={(e) => set(i, { name: e.currentTarget.value.trim() })} aria-label={`Record ${i + 1} name`} placeholder="fortimanager.lab" />
              </td>
              <td>
                <input value={r.addrs.join(', ')} onInput={(e) => set(i, { addrs: splitList(e.currentTarget.value) })} aria-label={`Record ${i + 1} addresses`} placeholder="192.168.50.10" />
              </td>
              <td>
                <input type="checkbox" checked={!!r.wildcard} onChange={(e) => set(i, { wildcard: e.currentTarget.checked })} aria-label={`Record ${i + 1} wildcard`} />
              </td>
              <td class="actions">
                <button type="button" class="icon-btn" aria-label={`Remove record ${i + 1}`} onClick={() => onChange(value.filter((_, j) => j !== i))}>
                  <Icon name="trash" />
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <button type="button" class="btn btn-sm" onClick={() => onChange([...value, { name: '', addrs: [] }])}>
        <Icon name="plus" /> Record
      </button>
    </div>
  );
}

export function DnsmasqForm({ initial, existing, editing, close }: { initial: DnsmasqSpec; existing: DnsmasqStatus[]; editing: boolean; close: (v: DnsmasqSpec | null) => void }) {
  const [s, setS] = useState<DnsmasqSpec>(initial);
  const [dnsList, setDnsList] = useState((initial.dhcp.dns_servers ?? []).join(', '));
  const [ups, setUps] = useState((initial.dns.upstreams ?? []).join(', '));
  const spec: DnsmasqSpec = { ...s, dhcp: { ...s.dhcp, dns_servers: splitList(dnsList) }, dns: { ...s.dns, upstreams: splitList(ups) } };
  const errs = validateDnsmasq(spec, existing, editing);
  const dhcp = (p: Partial<DnsmasqSpec['dhcp']>) => setS({ ...s, dhcp: { ...s.dhcp, ...p } });
  const dns = (p: Partial<DnsmasqSpec['dns']>) => setS({ ...s, dns: { ...s.dns, ...p } });
  const mgmt = isMgmt(interfaces.value, s.interface);
  return (
    <FormFrame title={editing ? `Edit ${s.id}` : 'New DHCP / DNS server'} submitLabel={editing ? 'Apply' : 'Start'} onCancel={() => close(null)} disabled={errs.length > 0} onSubmit={() => close(clean(spec))}>
      <div class="form-grid">
        <label class="field">
          <span>ID</span>
          <input value={s.id} disabled={editing} onInput={(e) => setS({ ...s, id: e.currentTarget.value.trim() })} aria-label="ID" placeholder="lab-dhcp" />
        </label>
        <IfaceSelect value={s.interface} onChange={(v) => setS({ ...s, interface: v, id: s.id || `dhcp-${v}` })} filter={(i) => i.kind !== 'loopback'} />
      </div>
      {mgmt && (
        <div class="callout callout-warn small">
          <MgmtBadge /> {s.interface} is a management interface: DHCP serving is refused here; DNS-only is allowed.
        </div>
      )}
      <fieldset class="net-fieldset">
        <legend>
          <label class="check">
            <input type="checkbox" checked={s.dhcp.enabled} onChange={(e) => dhcp({ enabled: e.currentTarget.checked })} aria-label="DHCP server enabled" /> DHCP server
          </label>
        </legend>
        {s.dhcp.enabled && (
          <div class="form-grid">
            <label class="field">
              <span>Subnet</span>
              <input value={s.dhcp.subnet} onInput={(e) => dhcp({ subnet: e.currentTarget.value.trim() })} aria-label="Subnet" placeholder="192.168.50.0/24" />
            </label>
            <label class="field">
              <span>Gateway (option 3, optional)</span>
              <input value={s.dhcp.gateway ?? ''} onInput={(e) => dhcp({ gateway: e.currentTarget.value.trim() })} aria-label="Gateway" placeholder="192.168.50.1" />
            </label>
            <label class="field">
              <span>Pool start (default .100)</span>
              <input value={s.dhcp.range_start ?? ''} onInput={(e) => dhcp({ range_start: e.currentTarget.value.trim() })} aria-label="Pool start" placeholder="192.168.50.100" />
            </label>
            <label class="field">
              <span>Pool end</span>
              <input value={s.dhcp.range_end ?? ''} onInput={(e) => dhcp({ range_end: e.currentTarget.value.trim() })} aria-label="Pool end" placeholder="192.168.50.199" />
            </label>
            <label class="field">
              <span>DNS servers (option 6)</span>
              <input value={dnsList} onInput={(e) => setDnsList(e.currentTarget.value)} aria-label="DNS servers" placeholder="192.168.50.1" />
            </label>
            <label class="field">
              <span>Lease time</span>
              <input value={s.dhcp.lease_time ?? ''} onInput={(e) => dhcp({ lease_time: e.currentTarget.value.trim() })} aria-label="Lease time" placeholder="12h" />
            </label>
            <label class="field">
              <span>Domain (optional)</span>
              <input value={s.dhcp.domain ?? ''} onInput={(e) => dhcp({ domain: e.currentTarget.value.trim() })} aria-label="Domain" placeholder="lab" />
            </label>
          </div>
        )}
      </fieldset>
      <fieldset class="net-fieldset">
        <legend>
          <label class="check">
            <input type="checkbox" checked={s.dns.enabled} onChange={(e) => dns({ enabled: e.currentTarget.checked })} aria-label="DNS server enabled" /> Local DNS
          </label>
        </legend>
        {s.dns.enabled && (
          <>
            <RecordsEditor value={s.dns.records ?? []} onChange={(records) => dns({ records })} />
            <div class="form-grid">
              <label class="field">
                <span>Upstream resolvers</span>
                <input value={ups} onInput={(e) => setUps(e.currentTarget.value)} aria-label="Upstream resolvers" placeholder="192.0.2.53, 198.51.100.53" />
              </label>
              <label class="check">
                <input type="checkbox" checked={!!s.dns.use_system_resolv} onChange={(e) => dns({ use_system_resolv: e.currentTarget.checked })} aria-label="Use system resolv.conf" /> Also use the system resolvers (/etc/resolv.conf)
              </label>
            </div>
          </>
        )}
      </fieldset>
      <PersistToggle checked={s.persistent} onChange={(persistent) => setS({ ...s, persistent })} />
      <Errors list={errs} />
    </FormFrame>
  );
}

/** Drops empty optional fields so the agent applies its defaults. */
export function clean(s: DnsmasqSpec): DnsmasqSpec {
  const dhcp = { ...s.dhcp };
  for (const k of ['range_start', 'range_end', 'gateway', 'lease_time', 'domain'] as const) if (!dhcp[k]) delete dhcp[k];
  return { ...s, dhcp, dns: { ...s.dns, records: (s.dns.records ?? []).filter((r) => r.name) } };
}

function Leases({ id }: { id: string }) {
  const { data, error, reload } = useLoad<DhcpLease[]>(() => net().leases(id), 10_000);
  return (
    <div class="net-sub">
      <div class="row">
        <strong class="small">Leases</strong>
        <span class="spacer" />
        <button class="btn btn-xs" onClick={() => void reload()}>
          <Icon name="refresh" /> Refresh
        </button>
      </div>
      <ErrorCallout error={error} />
      <table class="table compact" aria-label={`Leases of ${id}`}>
        <thead>
          <tr>
            <th>IP</th>
            <th>MAC</th>
            <th>Hostname</th>
            <th>Expires</th>
          </tr>
        </thead>
        <tbody>
          {(data ?? []).map((l) => (
            <tr>
              <td class="mono">{l.ip}</td>
              <td class="mono">{l.mac ?? l.iaid ?? '—'}</td>
              <td>{l.hostname ?? <span class="muted">—</span>}</td>
              <td class="small">{l.infinite ? 'never' : formatDateTime(l.expires)}</td>
            </tr>
          ))}
          {data && data.length === 0 && (
            <tr>
              <td colSpan={4} class="muted">
                No leases yet.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

export async function editDnsmasq(initial: DnsmasqSpec, existing: DnsmasqStatus[], editing: boolean): Promise<DnsmasqStatus | undefined> {
  const spec = await openDialog<DnsmasqSpec | null>((close) => <DnsmasqForm initial={initial} existing={existing} editing={editing} close={close} />, null, { wide: true });
  if (!spec) return undefined;
  const r = await attempt(() => net().putDnsmasq(spec), editing ? 'Update DHCP/DNS' : 'Start DHCP/DNS');
  if (r) toast(`${spec.id} on ${spec.interface} ${editing ? 'updated' : 'started'}`, 'success');
  return r;
}

export function DnsmasqCard() {
  const { data, error, reload } = useLoad(() => net().dnsmasq(), 15_000);
  const [open, setOpen] = useState<string | null>(null);
  const list = data ?? [];
  const setPersist = async (s: DnsmasqStatus, persistent: boolean) => {
    if (await attempt(() => net().putDnsmasq({ ...s.spec, persistent }), 'Persistence')) await reload();
  };
  const del = async (s: DnsmasqStatus) => {
    const ok = await confirmDialog({ title: `Stop and remove ${s.spec.id}?`, body: `DHCP/DNS on ${s.spec.interface} stops; clients keep their leases until expiry.`, confirmLabel: 'Remove', danger: true });
    if (!ok) return;
    if ((await attempt(() => net().deleteDnsmasq(s.spec.id).then(() => true), 'Remove')) !== undefined) await reload();
  };
  return (
    <Card
      title="DHCP & DNS server"
      actions={
        <button class="btn btn-sm btn-primary" onClick={async () => (await editDnsmasq(emptyDnsmasq(), list, false)) && reload()}>
          <Icon name="plus" /> New
        </button>
      }
    >
      <p class="muted small">Temporary DHCP pool and local DNS records for staging/recovery networks (dnsmasq, one instance per interface). Never on a management interface for DHCP.</p>
      <ErrorCallout error={error} />
      <table class="table" aria-label="DHCP and DNS instances">
        <thead>
          <tr>
            <th />
            <th>ID</th>
            <th>Interface</th>
            <th>DHCP</th>
            <th>DNS</th>
            <th>Restart</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {list.map((s) => (
            <Fragment key={s.spec.id}>
              <tr>
                <td>
                  <StateDot state={s.process.state} />
                </td>
                <td class="mono strong">
                  {s.spec.id} <PersistBadge persistent={s.spec.persistent} />
                </td>
                <td class="mono">
                  {s.spec.interface} {isMgmt(interfaces.value, s.spec.interface) && <MgmtBadge />}
                </td>
                <td class="mono small">
                  {s.spec.dhcp.enabled ? (
                    <>
                      {s.spec.dhcp.subnet} · {s.spec.dhcp.range_start || 'auto'}–{s.spec.dhcp.range_end || 'auto'}
                      <div class="muted">
                        gw {s.spec.dhcp.gateway || '—'} · dns {(s.spec.dhcp.dns_servers ?? []).join(', ') || '—'} · {s.spec.dhcp.lease_time || '12h'}
                      </div>
                    </>
                  ) : (
                    <span class="muted">off</span>
                  )}
                </td>
                <td class="small">
                  {s.spec.dns.enabled ? (
                    <>
                      {(s.spec.dns.records ?? []).length} records
                      <div class="muted mono">→ {(s.spec.dns.upstreams ?? []).join(', ') || (s.spec.dns.use_system_resolv ? 'system' : 'none')}</div>
                    </>
                  ) : (
                    <span class="muted">off</span>
                  )}
                </td>
                <td class="small">
                  {s.process.state}
                  {s.process.restarts > 0 && <span class="muted"> · {s.process.restarts}×</span>}
                  {s.process.last_error && <div class="err mono">{s.process.last_error}</div>}
                </td>
                <td class="actions">
                  <PersistToggle checked={s.spec.persistent} onChange={(v) => void setPersist(s, v)} label="Persistent" />
                  {s.spec.dhcp.enabled && (
                    <button class={`btn btn-xs${open === s.spec.id ? ' on' : ''}`} onClick={() => setOpen(open === s.spec.id ? null : s.spec.id)}>
                      Leases
                    </button>
                  )}
                  <button class="icon-btn" aria-label={`Edit ${s.spec.id}`} title="Edit" onClick={async () => (await editDnsmasq(s.spec, list, true)) && reload()}>
                    <Icon name="edit" />
                  </button>
                  <button class="icon-btn" aria-label={`Remove ${s.spec.id}`} title="Stop and remove" onClick={() => void del(s)}>
                    <Icon name="trash" />
                  </button>
                </td>
              </tr>
              {open === s.spec.id && (
                <tr>
                  <td colSpan={7}>
                    <Leases id={s.spec.id} />
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
          {data && list.length === 0 && (
            <tr>
              <td colSpan={7} class="muted">
                No DHCP/DNS servers running.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </Card>
  );
}
