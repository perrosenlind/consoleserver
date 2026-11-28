// Wi-Fi AP (hostapd) and the one-shot "service AP" wizard (AP + DHCP/DNS + NAT).
// The passphrase is write-only: never prefilled, never shown, cleared after submit.

import { useState } from 'preact/hooks';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog, openDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { net } from './api';
import { Card, ErrorCallout, Errors, FormFrame, IfaceSelect, MgmtBadge, PersistBadge, PersistToggle, StateDot, useLoad } from './common';
import { RecordsEditor } from './DnsmasqCard';
import { interfaces } from './state';
import type { ServiceApRequest, ServiceApStatus, WifiApRequest, WifiApSpec, WifiApStatus, WifiSecurity } from './types';
import { cidrError, durationError, idError, inSubnet, isIPv4, isMgmt, splitList } from './util';

export function passphraseError(p: string): string | null {
  if (p.length < 8 || p.length > 63) return 'Passphrase must be 8–63 characters';
  if (!/^[\x20-\x7e]+$/.test(p)) return 'Passphrase must be printable ASCII';
  return null;
}

export const CHANNELS_24 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
export const CHANNELS_5 = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 149, 153, 157, 161, 165];

export function validateAp(s: WifiApSpec, pass: string, existing: { spec: { id: string } }[] = []): string[] {
  const e: string[] = [];
  const ie = idError(s.id);
  if (ie) e.push(ie);
  else if (existing.some((x) => x.spec.id === s.id)) e.push(`An AP with ID ${s.id} already exists`);
  if (!s.interface) e.push('Wi-Fi interface is required');
  const b = new TextEncoder().encode(s.ssid).length;
  if (b < 1 || b > 32) e.push('SSID must be 1–32 bytes');
  if (!/^[A-Z]{2}$/.test(s.country)) e.push('Country: ISO 3166 alpha-2 code, e.g. SE');
  if (![...CHANNELS_24, ...CHANNELS_5].includes(s.channel)) e.push('Pick a valid channel');
  const pe = passphraseError(pass);
  if (pe) e.push(pe);
  if (isMgmt(interfaces.value, s.interface) && !s.confirm_management) e.push(`${s.interface} is a management interface: tick the management confirmation`);
  return e;
}

export function newApSpec(): WifiApSpec {
  const w = interfaces.value.find((i) => i.kind === 'wifi' && !i.management) ?? interfaces.value.find((i) => i.kind === 'wifi');
  return { id: 'service-ap', interface: w?.name ?? '', ssid: 'csd-service', security: 'wpa2', channel: 6, country: 'SE', hidden: false, persistent: false };
}

/** The radio part shared by the AP form and the wizard. */
export function ApFields({ s, set, pass, setPass }: { s: WifiApSpec; set: (s: WifiApSpec) => void; pass: string; setPass: (v: string) => void }) {
  const mgmt = isMgmt(interfaces.value, s.interface);
  return (
    <>
      <div class="form-grid">
        <label class="field">
          <span>ID</span>
          <input value={s.id} onInput={(e) => set({ ...s, id: e.currentTarget.value.trim() })} aria-label="AP ID" />
        </label>
        <IfaceSelect label="Wi-Fi interface" value={s.interface} onChange={(v) => set({ ...s, interface: v, confirm_management: false })} filter={(i) => i.kind === 'wifi'} />
        <label class="field">
          <span>SSID</span>
          <input value={s.ssid} onInput={(e) => set({ ...s, ssid: e.currentTarget.value })} aria-label="SSID" />
        </label>
        <label class="field">
          <span>Security</span>
          <select value={s.security} onChange={(e) => set({ ...s, security: e.currentTarget.value as WifiSecurity })} aria-label="Security">
            <option value="wpa2">WPA2-PSK</option>
            <option value="wpa2-wpa3">WPA2/WPA3 transition</option>
            <option value="wpa3">WPA3-SAE</option>
          </select>
        </label>
        <label class="field">
          <span>Passphrase (write-only, never stored or shown)</span>
          <input type="password" autoComplete="new-password" value={pass} onInput={(e) => setPass(e.currentTarget.value)} aria-label="Passphrase" />
        </label>
        <label class="field">
          <span>Channel</span>
          <select value={String(s.channel)} onChange={(e) => set({ ...s, channel: Number(e.currentTarget.value) })} aria-label="Channel">
            <optgroup label="2.4 GHz">
              {CHANNELS_24.map((c) => (
                <option value={String(c)}>{c}</option>
              ))}
            </optgroup>
            <optgroup label="5 GHz">
              {CHANNELS_5.map((c) => (
                <option value={String(c)}>{c}</option>
              ))}
            </optgroup>
          </select>
        </label>
        <label class="field">
          <span>Country</span>
          <input value={s.country} maxLength={2} onInput={(e) => set({ ...s, country: e.currentTarget.value.toUpperCase() })} aria-label="Country" />
        </label>
        <label class="check">
          <input type="checkbox" checked={!!s.hidden} onChange={(e) => set({ ...s, hidden: e.currentTarget.checked })} aria-label="Hidden SSID" /> Hidden SSID
        </label>
      </div>
      {mgmt && (
        <div class="callout callout-err small" role="alert">
          <MgmtBadge /> <b>{s.interface}</b> is a management interface. Turning it into an AP will drop its current Wi-Fi client connection and with it possibly this UI.
          <label class="check">
            <input type="checkbox" checked={!!s.confirm_management} onChange={(e) => set({ ...s, confirm_management: e.currentTarget.checked })} aria-label="Confirm management interface" />
            <span>Use the management interface anyway</span>
          </label>
        </div>
      )}
    </>
  );
}

export function ApForm({ existing, close }: { existing: WifiApStatus[]; close: (v: WifiApRequest | null) => void }) {
  const [s, setS] = useState<WifiApSpec>({ ...newApSpec(), id: 'ap1' });
  const [pass, setPass] = useState('');
  const errs = validateAp(s, pass, existing);
  return (
    <FormFrame title="New Wi-Fi access point" submitLabel="Start AP" onCancel={() => close(null)} disabled={errs.length > 0} onSubmit={() => close({ ...s, passphrase: pass })}>
      <ApFields s={s} set={setS} pass={pass} setPass={setPass} />
      <PersistToggle checked={s.persistent} onChange={(persistent) => setS({ ...s, persistent })} />
      {s.persistent && <p class="muted small">A persistent AP is restored without its passphrase; it waits in “needs passphrase” until you supply it again.</p>}
      <Errors list={errs} />
    </FormFrame>
  );
}

export interface WizardState {
  ap: WifiApSpec;
  address: string;
  range_start: string;
  range_end: string;
  lease_time: string;
  dns: boolean;
  records: { name: string; addrs: string[]; wildcard?: boolean }[];
  upstreams: string;
  nat: boolean;
  upstream: string;
  persistent: boolean;
}

export function validateNetwork(w: WizardState): string[] {
  const e: string[] = [];
  const ae = cidrError(w.address);
  if (ae) e.push(`Gateway address: ${ae}`);
  else if (!isIPv4(w.address.split('/')[0]!)) e.push('Gateway address must be IPv4');
  else {
    const [ip, len] = w.address.split('/');
    const subnet = `${ip}/${len}`;
    for (const [k, v] of [
      ['Pool start', w.range_start],
      ['Pool end', w.range_end],
    ] as const) {
      if (v && !isIPv4(v)) e.push(`${k}: not an IPv4 address`);
      else if (v && !inSubnet(v, subnet)) e.push(`${k} ${v} is outside ${subnet}`);
    }
  }
  const le = durationError(w.lease_time, 120_000, Infinity, 'Lease time');
  if (le) e.push(le);
  if (w.nat && !w.upstream) e.push('Pick an upstream interface for NAT, or turn NAT off');
  if (w.nat && w.upstream === w.ap.interface) e.push('Upstream must differ from the AP interface');
  return e;
}

export function wizardRequest(w: WizardState, pass: string): ServiceApRequest {
  const r: ServiceApRequest = { id: w.ap.id, ap: { ...w.ap, persistent: w.persistent }, passphrase: pass, address: w.address, persistent: w.persistent };
  if (w.range_start) r.range_start = w.range_start;
  if (w.range_end) r.range_end = w.range_end;
  if (w.lease_time) r.lease_time = w.lease_time;
  if (w.dns) {
    const recs = w.records.filter((x) => x.name);
    if (recs.length) r.records = recs;
    const ups = splitList(w.upstreams);
    if (ups.length) r.dns_upstreams = ups;
  }
  if (w.nat && w.upstream) r.upstream = w.upstream;
  return r;
}

export function ServiceApWizard({ existing, close }: { existing: ServiceApStatus[]; close: (v: ServiceApRequest | null) => void }) {
  const [step, setStep] = useState(0);
  const [pass, setPass] = useState('');
  const [w, setW] = useState<WizardState>({
    ap: newApSpec(),
    address: '192.168.73.1/24',
    range_start: '192.168.73.100',
    range_end: '192.168.73.199',
    lease_time: '1h',
    dns: true,
    records: [],
    upstreams: '',
    nat: false,
    upstream: '',
    persistent: false,
  });
  const errs = step === 0 ? validateAp(w.ap, pass, existing) : step === 1 ? validateNetwork(w) : [];
  const steps = ['Radio', 'Network', 'Review'];
  const req = wizardRequest(w, pass);
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (errs.length) return;
        if (step < 2) setStep(step + 1);
        else close(req);
      }}
    >
      <h2 class="dlg-title">Service AP wizard</h2>
      <ol class="net-steps" aria-label="Steps">
        {steps.map((s, i) => (
          <li class={i === step ? 'on' : i < step ? 'done' : ''} aria-current={i === step ? 'step' : undefined}>
            {i + 1}. {s}
          </li>
        ))}
      </ol>
      <div class="dlg-body">
        {step === 0 && <ApFields s={w.ap} set={(ap) => setW({ ...w, ap })} pass={pass} setPass={setPass} />}
        {step === 1 && (
          <>
            <fieldset class="net-fieldset">
              <legend>
                <label class="check">
                  <input type="checkbox" checked disabled aria-label="DHCP" /> DHCP (always on for a service AP)
                </label>
              </legend>
              <div class="form-grid">
                <label class="field">
                  <span>AP gateway address</span>
                  <input value={w.address} onInput={(e) => setW({ ...w, address: e.currentTarget.value.trim() })} aria-label="Gateway address" />
                </label>
                <label class="field">
                  <span>Lease time</span>
                  <input value={w.lease_time} onInput={(e) => setW({ ...w, lease_time: e.currentTarget.value.trim() })} aria-label="Lease time" />
                </label>
                <label class="field">
                  <span>Pool start</span>
                  <input value={w.range_start} onInput={(e) => setW({ ...w, range_start: e.currentTarget.value.trim() })} aria-label="Pool start" />
                </label>
                <label class="field">
                  <span>Pool end</span>
                  <input value={w.range_end} onInput={(e) => setW({ ...w, range_end: e.currentTarget.value.trim() })} aria-label="Pool end" />
                </label>
              </div>
            </fieldset>
            <fieldset class="net-fieldset">
              <legend>
                <label class="check">
                  <input type="checkbox" checked={w.dns} onChange={(e) => setW({ ...w, dns: e.currentTarget.checked })} aria-label="Local DNS" /> Local DNS (records + upstream)
                </label>
              </legend>
              {w.dns && (
                <>
                  <RecordsEditor value={w.records} onChange={(records) => setW({ ...w, records })} />
                  <label class="field">
                    <span>Upstream resolvers</span>
                    <input value={w.upstreams} onInput={(e) => setW({ ...w, upstreams: e.currentTarget.value })} aria-label="Upstream resolvers" placeholder="192.0.2.53" />
                  </label>
                </>
              )}
            </fieldset>
            <fieldset class="net-fieldset">
              <legend>
                <label class="check">
                  <input type="checkbox" checked={w.nat} onChange={(e) => setW({ ...w, nat: e.currentTarget.checked })} aria-label="NAT to upstream" /> NAT to an upstream interface
                </label>
              </legend>
              {w.nat && <IfaceSelect label="Upstream" value={w.upstream} onChange={(upstream) => setW({ ...w, upstream })} filter={(i) => i.kind !== 'loopback' && i.name !== w.ap.interface} />}
            </fieldset>
          </>
        )}
        {step === 2 && (
          <>
            <table class="table compact" aria-label="Service AP summary">
              <tbody>
                <tr>
                  <th>AP</th>
                  <td class="mono">
                    {w.ap.ssid} on {w.ap.interface} · {w.ap.security} · ch {w.ap.channel} · {w.ap.country}
                    {w.ap.hidden ? ' · hidden' : ''}
                  </td>
                </tr>
                <tr>
                  <th>Gateway</th>
                  <td class="mono">{w.address}</td>
                </tr>
                <tr>
                  <th>DHCP</th>
                  <td class="mono">
                    {w.range_start || 'auto'}–{w.range_end || 'auto'} · {w.lease_time || 'default'}
                  </td>
                </tr>
                <tr>
                  <th>DNS</th>
                  <td class="mono">{w.dns ? `${w.records.filter((r) => r.name).length} records → ${splitList(w.upstreams).join(', ') || 'no upstream'}` : 'gateway only'}</td>
                </tr>
                <tr>
                  <th>NAT</th>
                  <td class="mono">{w.nat ? `masquerade → ${w.upstream}` : 'off (isolated network)'}</td>
                </tr>
              </tbody>
            </table>
            <PersistToggle checked={w.persistent} onChange={(persistent) => setW({ ...w, persistent })} />
            <p class="muted small">Everything comes up in one step; if any part fails, the earlier parts are undone.</p>
          </>
        )}
      </div>
      <Errors list={errs} />
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close(null)}>
          Cancel
        </button>
        {step > 0 && (
          <button type="button" class="btn" onClick={() => setStep(step - 1)}>
            Back
          </button>
        )}
        <button type="submit" class="btn btn-primary" disabled={errs.length > 0}>
          {step < 2 ? 'Next' : 'Bring up service AP'}
        </button>
      </div>
    </form>
  );
}

/** Asks for a passphrase (write-only). */
export function askPassphrase(title: string, body?: string): Promise<string | null> {
  return openDialog<string | null>((close) => <PassForm title={title} body={body} close={close} />, null);
}

function PassForm({ title, body, close }: { title: string; body?: string; close: (v: string | null) => void }) {
  const [p, setP] = useState('');
  const err = passphraseError(p);
  return (
    <FormFrame title={title} submitLabel="Supply" onCancel={() => close(null)} disabled={!!err} onSubmit={() => close(p)}>
      {body && <p class="muted small">{body}</p>}
      <label class="field">
        <span>Passphrase</span>
        <input type="password" autoComplete="new-password" autoFocus value={p} onInput={(e) => setP(e.currentTarget.value)} aria-label="Passphrase" />
      </label>
      <Errors list={p ? [err] : []} />
    </FormFrame>
  );
}

export function WifiCard() {
  const aps = useLoad(() => net().wifiAps(), 15_000);
  const saps = useLoad(() => net().serviceAps(), 15_000);
  const reload = async () => {
    await Promise.all([aps.reload(), saps.reload()]);
  };
  const sapIds = new Set((saps.data ?? []).map((s) => s.spec.ap.id));
  const plain = (aps.data ?? []).filter((a) => !sapIds.has(a.spec.id));
  const newAp = async () => {
    const r = await openDialog<WifiApRequest | null>((close) => <ApForm existing={aps.data ?? []} close={close} />, null, { wide: true });
    if (!r) return;
    if (await attempt(() => net().createWifiAp(r), 'Start AP')) {
      toast(`AP ${r.ssid} started on ${r.interface}`, 'success');
      await reload();
    }
  };
  const wizard = async () => {
    const r = await openDialog<ServiceApRequest | null>((close) => <ServiceApWizard existing={saps.data ?? []} close={close} />, null, { wide: true });
    if (!r) return;
    if (await attempt(() => net().createServiceAp(r), 'Service AP')) {
      toast(`Service AP ${r.ap.ssid} is up`, 'success');
      await reload();
    }
  };
  const secret = async (kind: 'ap' | 'sap', id: string) => {
    const p = await askPassphrase(`Supply passphrase for ${id}`, 'The passphrase is not persisted; a restored AP needs it again after every restart.');
    if (!p) return;
    const r = await attempt<unknown>(() => (kind === 'ap' ? net().wifiApSecret(id, p) : net().serviceApSecret(id, p)), 'Passphrase');
    if (r) await reload();
  };
  const del = async (kind: 'ap' | 'sap', id: string) => {
    const ok = await confirmDialog({ title: `Stop ${kind === 'sap' ? 'service AP' : 'AP'} ${id}?`, body: kind === 'sap' ? 'The AP, its DHCP/DNS and NAT rule are removed.' : 'Clients are disconnected.', confirmLabel: 'Stop', danger: true });
    if (!ok) return;
    const r = await attempt(() => (kind === 'ap' ? net().deleteWifiAp(id) : net().deleteServiceAp(id)).then(() => true), 'Stop AP');
    if (r) await reload();
  };
  const setPersist = async (s: WifiApStatus, persistent: boolean) => {
    const p = await askPassphrase(`Re-apply ${s.spec.id} as ${persistent ? 'persistent' : 'temporary'}`, 'Changing persistence re-creates the AP, which needs the passphrase.');
    if (!p) return;
    await attempt(() => net().deleteWifiAp(s.spec.id), 'Stop AP');
    if (await attempt(() => net().createWifiAp({ ...s.spec, persistent, passphrase: p }), 'Start AP')) await reload();
  };
  return (
    <Card
      title="Wi-Fi AP"
      actions={
        <>
          <button class="btn btn-sm" onClick={() => void newAp()}>
            <Icon name="plus" /> AP only
          </button>
          <button class="btn btn-sm btn-primary" onClick={() => void wizard()}>
            <Icon name="bolt" /> Service AP wizard
          </button>
        </>
      }
    >
      <ErrorCallout error={aps.error ?? saps.error} />
      <table class="table" aria-label="Wi-Fi access points">
        <thead>
          <tr>
            <th />
            <th>ID</th>
            <th>SSID</th>
            <th>Interface</th>
            <th>Radio</th>
            <th>Services</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {(saps.data ?? []).map((s) => (
            <tr>
              <td>
                <StateDot state={s.state} />
              </td>
              <td class="mono strong">
                {s.spec.id} <span class="badge">service AP</span> <PersistBadge persistent={s.spec.persistent} />
              </td>
              <td>{s.spec.ap.ssid}</td>
              <td class="mono">
                {s.spec.ap.interface} {isMgmt(interfaces.value, s.spec.ap.interface) && <MgmtBadge />}
              </td>
              <td class="small mono">
                {s.spec.ap.security} · ch {s.spec.ap.channel} · {s.spec.ap.country}
              </td>
              <td class="small mono">
                {s.spec.address} · DHCP{s.dnsmasq?.spec.dns.enabled ? ' · DNS' : ''}
                {s.nat ? ` · NAT → ${s.nat.to}` : ''}
              </td>
              <td class="actions">
                {s.state === 'needs_secret' && (
                  <button class="btn btn-xs btn-primary" onClick={() => void secret('sap', s.spec.id)}>
                    Supply passphrase
                  </button>
                )}
                <button class="icon-btn" aria-label={`Stop service AP ${s.spec.id}`} title="Stop" onClick={() => void del('sap', s.spec.id)}>
                  <Icon name="trash" />
                </button>
              </td>
            </tr>
          ))}
          {plain.map((s) => (
            <tr>
              <td>
                <StateDot state={s.state} />
              </td>
              <td class="mono strong">
                {s.spec.id} <PersistBadge persistent={s.spec.persistent} />
              </td>
              <td>
                {s.spec.ssid}
                {s.spec.hidden && <span class="muted small"> (hidden)</span>}
              </td>
              <td class="mono">
                {s.spec.interface} {isMgmt(interfaces.value, s.spec.interface) && <MgmtBadge />}
              </td>
              <td class="small mono">
                {s.spec.security} · ch {s.spec.channel} · {s.spec.country}
              </td>
              <td class="small muted">
                {s.state}
                {s.process?.last_error && <div class="err mono">{s.process.last_error}</div>}
              </td>
              <td class="actions">
                <PersistToggle checked={s.spec.persistent} onChange={(v) => void setPersist(s, v)} label="Persistent" />
                {s.state === 'needs_secret' && (
                  <button class="btn btn-xs btn-primary" onClick={() => void secret('ap', s.spec.id)}>
                    Supply passphrase
                  </button>
                )}
                <button class="icon-btn" aria-label={`Stop AP ${s.spec.id}`} title="Stop" onClick={() => void del('ap', s.spec.id)}>
                  <Icon name="trash" />
                </button>
              </td>
            </tr>
          ))}
          {aps.data && saps.data && plain.length + saps.data.length === 0 && (
            <tr>
              <td colSpan={7} class="muted">
                No access points. The wizard brings up AP + DHCP + DNS (+ NAT) in one step.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </Card>
  );
}
