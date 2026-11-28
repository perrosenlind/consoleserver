// Wireless: roaming between known client networks (highest available wins),
// scan, radios, AP profiles and the fallback access point.
// Passphrases are write-only. Changes that may drop the management connection
// warn and run as apply-with-auto-revert transactions.

import { useState } from 'preact/hooks';
import { effectiveTimeZone } from '../../state/settings';
import { attempt, toast } from '../../state/toasts';
import { currentView } from '../../state/workspace';
import { confirmDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatDateTime, relativeTime } from '../../util/format';
import { useLoad } from '../policy/lib/hooks';
import { act } from '../policy/lib/http';
import { EmptyRow, ErrorCallout, SectionHead, StringList, Toggle } from '../policy/lib/ui';
import { settingsApi, type SecretMeta } from './api';
import { followPending, PendingChangesBanner, txnChange } from './pending';
import { AP_SECURITY, AP_SECURITY_LABEL, apIdFor, durationSeconds, FALLBACK_LIMITS, type FallbackConfig, type RoamingSecret } from './wifiWire';
import {
  EDITABLE_SECURITY,
  SECURITY_LABEL,
  byPriority,
  canDelete,
  exportProfiles,
  isActiveManagement,
  isEnterprise,
  moveItem,
  needsPassphrase,
  parseImport,
  signalBars,
  toInput,
  txnOf,
  orderIds,
  validateAp,
  validateProfile,
  roamingServeUi,
  validateRoaming,
  wifiApi,
  wouldConnect,
  type ApProfile,
  type ApProfileInput,
  type RoamingConfig,
  type ScanResult,
  type WifiInterface,
  type WifiProfile,
  type WifiProfileInput,
  type WifiStatus,
  type WriteResult,
} from './wifi';

export function Bars({ signal }: { signal?: number }) {
  const n = signalBars(signal);
  return (
    <span class="mono" title={signal === undefined ? 'no signal' : `${signal}${signal < 0 ? ' dBm' : '%'}`} aria-label={`signal ${n} of 4`}>
      {'▂▄▆█'
        .split('')
        .map((c, i) => (i < n ? c : '·'))
        .join('')}
    </span>
  );
}

export const DROP_WARNING =
  'This change affects the Wi-Fi network this browser is connected through. The connection may drop. It is applied provisionally and reverts automatically (about 90 s) unless you confirm it — if the page stops responding, wait for the revert.';

/** Run a write; warn first when it may drop management; follow any returned transaction. */
export async function guarded<T>(label: string, mayDrop: boolean, fn: () => Promise<WriteResult<T>>): Promise<boolean> {
  if (mayDrop) {
    const ok = await confirmDialog({
      title: `${label}: this may cut off your connection`,
      body: (
        <div class="pa-warning">
          <h2>Management connection at risk</h2>
          <p>{DROP_WARNING}</p>
        </div>
      ),
      confirmLabel: 'Apply with auto-revert',
      danger: true,
    });
    if (!ok) return false;
  }
  const res = await act(attempt, fn, label);
  if (!res) return false;
  const t = txnOf(res.v);
  if (t) await followPending(txnChange(t, label));
  else toast(`${label}: done`, 'success');
  return true;
}

type PassMode = 'keep' | 'new' | 'ref' | 'none';

export function NetworkEditor({
  initial,
  existing,
  all,
  ifaces,
  secrets,
  onSave,
  onCancel,
}: {
  initial: WifiProfileInput;
  existing?: WifiProfile;
  all: WifiProfile[];
  ifaces: WifiInterface[];
  secrets: SecretMeta[];
  onSave: (p: WifiProfileInput) => Promise<boolean>;
  onCancel: () => void;
}) {
  const [p, setP] = useState<WifiProfileInput>(initial);
  const [mode, setMode] = useState<PassMode>(existing?.has_passphrase ? 'keep' : initial.passphrase_ref ? 'ref' : 'new');
  const [pass, setPass] = useState('');
  const up = (x: Partial<WifiProfileInput>) => setP((c) => ({ ...c, ...x }));
  const ip = (x: Partial<WifiProfileInput['ipv4']>) => setP((c) => ({ ...c, ipv4: { ...c.ipv4, ...x } }));
  const enterprise = isEnterprise(p.security);
  const readOnly = enterprise || existing?.csd_managed === false;
  const body = (): WifiProfileInput => {
    const { passphrase: _p, passphrase_ref: _r, ...rest } = p;
    if (!needsPassphrase(p.security)) return rest;
    if (mode === 'new' && pass) return { ...rest, passphrase: pass };
    if (mode === 'ref' && p.passphrase_ref) return { ...rest, passphrase_ref: p.passphrase_ref };
    return rest;
  };
  const err = readOnly ? null : validateProfile(body(), mode === 'keep' ? existing : existing ? { ...existing, has_passphrase: false } : undefined, all);
  const psk = secrets.filter((s) => s.kind === 'wifi_psk' || s.kind === 'password');
  return (
    <form
      class="card pa-editor"
      aria-label="Network editor"
      autoComplete="off"
      onSubmit={async (e) => {
        e.preventDefault();
        if (err || readOnly) return;
        const b = body();
        setPass(''); // never keep the cleartext around
        await onSave(b);
      }}
    >
      {existing && isActiveManagement(existing) && (
        <div class="pa-warning" role="alert">
          <h2>This is the management network</h2>
          <p>{DROP_WARNING}</p>
        </div>
      )}
      {readOnly && <div class="callout callout-info">{enterprise ? 'Enterprise (802.1X) networks are shown read-only; configure them on the host.' : 'This network is managed outside csd and is read-only here.'}</div>}
      <fieldset disabled={readOnly} class="pa-fieldset">
        <div class="form-grid">
          <label class="field">
            <span>SSID</span>
            <input value={p.ssid} aria-label="SSID" onInput={(e) => up({ ssid: e.currentTarget.value })} />
          </label>
          <label class="field">
            <span>Security</span>
            <select value={p.security} aria-label="Security" onChange={(e) => up({ security: e.currentTarget.value })}>
              {(enterprise ? [p.security] : EDITABLE_SECURITY).map((s) => (
                <option value={s}>{SECURITY_LABEL[s] ?? s}</option>
              ))}
            </select>
          </label>
          <label class="field">
            <span>Interface</span>
            <select value={p.interface} aria-label="Interface" onChange={(e) => up({ interface: e.currentTarget.value })}>
              <option value="">{existing?.any_interface ? 'any Wi-Fi device' : '— choose —'}</option>
              {ifaces
                .filter((i) => i.capabilities?.sta !== false)
                .map((i) => (
                  <option value={i.name}>{i.name}</option>
                ))}
            </select>
          </label>
          <div class="field">
            <span>Options</span>
            <label class="check small">
              <input type="checkbox" checked={p.autoconnect} onChange={(e) => up({ autoconnect: e.currentTarget.checked })} /> Connect automatically when in range
            </label>
            <label class="check small">
              <input type="checkbox" checked={p.hidden} onChange={(e) => up({ hidden: e.currentTarget.checked })} /> Hidden SSID (probe actively)
            </label>
          </div>
        </div>
        {needsPassphrase(p.security) && (
          <div class="field" aria-label="Passphrase">
            <span>Passphrase (write-only — stored in the vault, never shown){existing?.has_passphrase ? ' · a passphrase is stored' : ''}</span>
            <div class="seg small" role="radiogroup" aria-label="Passphrase source">
              {existing?.has_passphrase && (
                <button type="button" role="radio" aria-checked={mode === 'keep'} class={mode === 'keep' ? 'on' : ''} onClick={() => setMode('keep')}>
                  Keep stored
                </button>
              )}
              <button type="button" role="radio" aria-checked={mode === 'new'} class={mode === 'new' ? 'on' : ''} onClick={() => setMode('new')}>
                Enter new
              </button>
              <button type="button" role="radio" aria-checked={mode === 'ref'} class={mode === 'ref' ? 'on' : ''} onClick={() => setMode('ref')}>
                Vault secret
              </button>
            </div>
            {mode === 'new' && <input type="password" autoComplete="new-password" value={pass} aria-label="New passphrase" placeholder="8–63 characters" onInput={(e) => setPass(e.currentTarget.value)} />}
            {mode === 'ref' && (
              <select value={p.passphrase_ref ?? ''} aria-label="Passphrase secret" onChange={(e) => up({ passphrase_ref: e.currentTarget.value || undefined })}>
                <option value="">— choose —</option>
                {psk.map((s) => (
                  <option value={s.id}>
                    {s.name} ({s.kind})
                  </option>
                ))}
              </select>
            )}
          </div>
        )}
        <div class="pa-row">
          <label class="field" style="flex: 0 0 140px">
            <span>IPv4</span>
            <select value={p.ipv4.method} aria-label="IPv4 method" onChange={(e) => ip({ method: e.currentTarget.value as 'auto' | 'manual' })}>
              <option value="auto">Automatic (DHCP)</option>
              <option value="manual">Manual</option>
            </select>
          </label>
          {p.ipv4.method === 'manual' && (
            <>
              <label class="field">
                <span>Address/prefix</span>
                <input class="mono" value={p.ipv4.address ?? ''} placeholder="192.0.2.50/24" aria-label="IPv4 address" onInput={(e) => ip({ address: e.currentTarget.value })} />
              </label>
              <label class="field">
                <span>Gateway</span>
                <input class="mono" value={p.ipv4.gateway ?? ''} placeholder="192.0.2.1" aria-label="Gateway" onInput={(e) => ip({ gateway: e.currentTarget.value || undefined })} />
              </label>
              <div class="field">
                <span>DNS</span>
                <StringList label="DNS servers" values={p.ipv4.dns ?? []} placeholder="192.0.2.53" onChange={(dns) => ip({ dns })} />
              </div>
            </>
          )}
        </div>
      </fieldset>
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={onCancel}>
          {readOnly ? 'Close' : 'Cancel'}
        </button>
        {!readOnly && (
          <button type="submit" class="btn btn-primary" disabled={!!err}>
            {existing ? 'Save network' : 'Save network'}
          </button>
        )}
      </div>
    </form>
  );
}

export function emptyNetwork(iface: string, scan?: ScanResult): WifiProfileInput {
  const sec = scan ? (EDITABLE_SECURITY.includes(scan.security as never) ? scan.security : isEnterprise(scan.security) ? scan.security : 'wpa2-psk') : 'wpa2-psk';
  return { ssid: scan?.ssid ?? '', hidden: false, security: sec, autoconnect: true, interface: scan?.interface ?? iface, ipv4: { method: 'auto' } };
}

function ImportBox({ iface, onDone }: { iface: string; onDone: () => void }) {
  const [text, setText] = useState('');
  const rows = parseImport(text, iface);
  const good = rows.filter((r) => r.input);
  const bad = rows.filter((r) => r.error);
  return (
    <section class="card" aria-label="Import networks">
      <SectionHead title="Import networks" sub="One per line: ssid,security[,passphrase[,hidden]] — or a JSON array. Passphrases go straight to the vault." />
      <textarea class="pa-textarea" rows={5} value={text} aria-label="Import list" placeholder={'ssid,security,passphrase\nSite-A,wpa2-psk,********\nWarehouse,wpa3-sae\nGuest,none'} onInput={(e) => setText(e.currentTarget.value)} />
      <label class="small">
        or upload a file:{' '}
        <input
          type="file"
          accept=".csv,.txt,.json,text/plain,application/json"
          aria-label="Import file"
          onChange={async (e) => {
            const f = e.currentTarget.files?.[0];
            if (f) setText(await f.text());
          }}
        />
      </label>
      <p class="small" role="status">
        {good.length} valid, {bad.length} with errors
      </p>
      {bad.length > 0 && (
        <ul class="field-error">
          {bad.map((r) => (
            <li>
              line {r.line}: {r.error}
            </li>
          ))}
        </ul>
      )}
      <div class="dlg-actions">
        <button class="btn" onClick={onDone}>
          Cancel
        </button>
        <button
          class="btn btn-primary"
          disabled={good.length === 0}
          onClick={async () => {
            const r = await attempt(() => wifiApi.bulk(good.map((g) => g.input!)), 'Import networks');
            setText('');
            if (!r) return;
            const errs = r.errors;
            toast(
              `Imported ${r.created} network(s)${errs.length ? `, ${errs.length} rejected: ${errs.slice(0, 3).map((e) => `${e.name || `#${e.index + 1}`} (${e.error})`).join('; ')}${errs.length > 3 ? '…' : ''}` : ''}`,
              errs.length ? 'warning' : 'success',
            );
            onDone();
          }}
        >
          Import {good.length}
        </button>
      </div>
    </section>
  );
}

export function downloadText(name: string, text: string, type = 'text/csv'): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function WirelessTab() {
  const ifaces = useLoad(() => wifiApi.interfaces(), [] as WifiInterface[]);
  const status = useLoad(() => wifiApi.status().catch(() => ({}) as WifiStatus), {} as WifiStatus);
  const profiles = useLoad(() => wifiApi.profiles(), [] as WifiProfile[]);
  const roaming = useLoad(() => wifiApi.roaming().catch(() => null), null as RoamingConfig | null);
  const aps = useLoad(() => wifiApi.apProfiles().catch(() => [] as ApProfile[]), [] as ApProfile[]);
  const secrets = useLoad(() => settingsApi.listSecrets().catch(() => [] as SecretMeta[]), [] as SecretMeta[]);
  const [scanIface, setScanIface] = useState('');
  const scan = useLoad(() => wifiApi.scan(scanIface || undefined).catch(() => [] as ScanResult[]), [] as ScanResult[], [scanIface]);
  const [editing, setEditing] = useState<{ id?: string; init: WifiProfileInput } | null>(null);
  const [importing, setImporting] = useState(false);
  const [dragFrom, setDragFrom] = useState<number | null>(null);
  const tz = effectiveTimeZone();

  const ordered = byPriority(profiles.data);
  const inRange = new Set(scan.data.map((s) => s.ssid));
  const bestSignal = new Map<string, number>();
  for (const s of scan.data) if (!bestSignal.has(s.ssid) || s.signal > bestSignal.get(s.ssid)!) bestSignal.set(s.ssid, s.signal);
  const winners = wouldConnect(ordered, inRange);
  const mgmtIface = status.data.management_interface ?? profiles.data.find((p) => p.is_management)?.interface;
  const lastSeen = new Map((roaming.data?.candidates ?? []).filter((c) => c.last_seen).map((c) => [c.id, c.last_seen!]));
  const defaultIface = ifaces.data.find((i) => i.capabilities?.sta !== false)?.name ?? '';
  const reloadAll = async () => {
    await Promise.all([profiles.reload(), status.reload(), roaming.reload()]);
  };

  const reorder = async (from: number, to: number) => {
    const next = moveItem(ordered, from, to);
    if (next === ordered) return;
    const before = mgmtIface ? winners.get(mgmtIface) : undefined;
    const after = mgmtIface ? wouldConnect(next, inRange).get(mgmtIface) : undefined;
    const mayDrop = !!mgmtIface && before !== after && profiles.data.some((p) => isActiveManagement(p));
    const ids = orderIds(next);
    profiles.set(next.map((p, i) => ({ ...p, priority: (next.length - i) * 10 })));
    const ok = await guarded('Reorder networks', mayDrop, () => wifiApi.order(ids));
    await profiles.reload();
    if (!ok) return;
  };

  const save = async (b: WifiProfileInput) => {
    const id = editing?.id;
    const ex = id ? profiles.data.find((p) => p.id === id) : undefined;
    // Only edits to the currently active management network are guarded.
    const ok = await guarded(id ? `Save ${b.ssid}` : `Add ${b.ssid}`, !!ex && isActiveManagement(ex), () => (id ? wifiApi.update(id, b) : wifiApi.create(b)));
    if (ok) {
      setEditing(null);
      await reloadAll();
    }
    return ok;
  };

  const remove = async (p: WifiProfile) => {
    if (!isActiveManagement(p)) {
      const ok = await confirmDialog({ title: `Forget “${p.ssid}”?`, body: 'Its stored passphrase is deleted from the vault.', confirmLabel: 'Forget', danger: true });
      if (!ok) return;
    }
    if (await guarded(`Forget ${p.ssid}`, isActiveManagement(p), () => wifiApi.remove(p.id))) await reloadAll();
  };

  const connect = async (p: WifiProfile) => {
    const mayDrop = !!mgmtIface && p.interface === mgmtIface && profiles.data.some((o) => o.id !== p.id && isActiveManagement(o));
    if (await guarded(`Connect ${p.ssid}`, mayDrop, () => wifiApi.connect(p.id))) await reloadAll();
  };
  const disconnect = async (p: WifiProfile) => {
    if (await guarded(`Disconnect ${p.ssid}`, isActiveManagement(p), () => wifiApi.disconnect(p.id))) await reloadAll();
  };
  const adopt = async (p: WifiProfile) => {
    if (await guarded(`Adopt ${p.ssid}`, false, () => wifiApi.adopt(p.id))) {
      toast(`${p.ssid} is now managed by csd`, 'success');
      await reloadAll();
    }
  };
  const toggleAuto = async (p: WifiProfile, v: boolean) => {
    if (await guarded(`${v ? 'Enable' : 'Disable'} autoconnect for ${p.ssid}`, isActiveManagement(p), () => wifiApi.update(p.id, { ...toInput(p), autoconnect: v }))) await profiles.reload();
  };

  return (
    <div>
      <PendingChangesBanner kinds={['network']} />
      <section class="card" aria-label="Known networks">
        <SectionHead title="Known networks" sub="Roaming: when moved to another site the device joins whichever known network is in range. The highest available network in this list wins — drag to reorder.">
          <button class="btn btn-sm" onClick={() => setImporting(true)}>
            Import…
          </button>
          <button class="btn btn-sm" disabled={profiles.data.length === 0} onClick={() => downloadText('wifi-networks.csv', exportProfiles(profiles.data))}>
            <Icon name="download" /> Export CSV
          </button>
          <button
            class="btn btn-sm"
            disabled={profiles.data.every((p) => p.csd_managed === false)}
            title="csd-managed networks as importable JSON (no passphrases)"
            onClick={async () => {
              const ex = await attempt(() => wifiApi.exportProfiles(), 'Export networks');
              if (ex) downloadText('wifi-networks.json', JSON.stringify(ex, null, 2) + '\n', 'application/json');
            }}
          >
            <Icon name="download" /> Export JSON
          </button>
          <button class="btn btn-sm btn-primary" onClick={() => setEditing({ init: emptyNetwork(defaultIface) })}>
            <Icon name="plus" /> Add network
          </button>
        </SectionHead>
        <p class="pa-help">Adding a network that is not in range just saves it for later. Exports never contain passphrases.</p>
        <ErrorCallout error={profiles.error} what="Wi-Fi networks" />
        <table class="table" aria-label="Known networks list">
          <thead>
            <tr>
              <th>#</th>
              <th>SSID</th>
              <th>Security</th>
              <th>Interface</th>
              <th>In range</th>
              <th>Last seen</th>
              <th>Status</th>
              <th>Auto</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {ordered.map((p, i) => {
              const here = inRange.has(p.ssid);
              const seen = lastSeen.get(p.id);
              const wins = winners.get(p.interface) === p.id;
              const ro = p.csd_managed === false || isEnterprise(p.security);
              return (
                <tr
                  key={p.id}
                  draggable={!ro}
                  aria-label={`Network ${p.ssid}`}
                  class={dragFrom === i ? 'conflict' : ''}
                  onDragStart={(e) => {
                    setDragFrom(i);
                    e.dataTransfer?.setData('text/plain', String(i));
                  }}
                  onDragOver={(e) => e.preventDefault()}
                  onDrop={(e) => {
                    e.preventDefault();
                    const from = dragFrom ?? Number(e.dataTransfer?.getData('text/plain'));
                    setDragFrom(null);
                    if (Number.isInteger(from)) void reorder(from, i);
                  }}
                  onDragEnd={() => setDragFrom(null)}
                >
                  <td class="nowrap">
                    <span class="grip" title="Drag to reorder" aria-hidden="true">
                      ⋮⋮
                    </span>{' '}
                    {i + 1}
                    <button class="icon-btn" aria-label={`Move ${p.ssid} up`} disabled={i === 0 || p.csd_managed === false} onClick={() => reorder(i, i - 1)}>
                      ↑
                    </button>
                    <button class="icon-btn" aria-label={`Move ${p.ssid} down`} disabled={i === ordered.length - 1 || p.csd_managed === false} onClick={() => reorder(i, i + 1)}>
                      ↓
                    </button>
                  </td>
                  <td>
                    <b>{p.ssid}</b> {p.hidden && <span class="badge">hidden</span>} {p.is_management && <span class="badge badge-err">MANAGEMENT</span>} {p.csd_managed === false && <span class="badge badge-ro">external</span>}
                    {p.ipv4.method === 'manual' && <div class="mono small muted">{p.ipv4.address}</div>}
                  </td>
                  <td class="small">
                    {SECURITY_LABEL[p.security] ?? p.security}
                    {needsPassphrase(p.security) && <div class="muted">{p.has_passphrase ? 'passphrase stored' : <span class="err">no passphrase</span>}</div>}
                  </td>
                  <td class="mono small" title={p.any_interface ? 'Not bound to a device: any Wi-Fi device may use it' : undefined}>
                    {p.interface || <span class="muted">any</span>}
                    {p.any_interface && p.interface && <span class="muted"> (any)</span>}
                  </td>
                  <td>{here ? <Bars signal={bestSignal.get(p.ssid)} /> : <span class="muted small">no</span>}</td>
                  <td class="small" title={seen ? formatDateTime(seen, tz) : undefined}>
                    {seen ? relativeTime(seen) : '—'}
                  </td>
                  <td class="small">
                    {p.active ? (
                      <span class="state state-active">
                        connected <Bars signal={p.signal} />
                      </span>
                    ) : wins ? (
                      <span class="badge badge-new" title="Highest-priority known network in range: it would be joined now">
                        would connect
                      </span>
                    ) : (
                      <span class="muted">—</span>
                    )}
                  </td>
                  <td>
                    <Toggle checked={p.autoconnect} disabled={ro} label={`Autoconnect ${p.ssid}`} onChange={(v) => toggleAuto(p, v)} />
                  </td>
                  <td class="actions nowrap">
                    {p.csd_managed === false && !profiles.data.some((o) => o.csd_managed && o.ssid === p.ssid) && (
                      <button class="btn btn-xs btn-primary" aria-label={`Adopt ${p.ssid}`} title="Managed outside csd (netplan / NetworkManager): read-only until adopted" onClick={() => adopt(p)}>
                        Adopt
                      </button>
                    )}
                    {p.active ? (
                      <button class="btn btn-xs" onClick={() => disconnect(p)}>
                        Disconnect
                      </button>
                    ) : (
                      <button class="btn btn-xs" onClick={() => connect(p)}>
                        Connect
                      </button>
                    )}
                    <button class="icon-btn" aria-label={`Edit ${p.ssid}`} onClick={() => setEditing({ id: p.id, init: toInput(p) })}>
                      <Icon name="edit" />
                    </button>
                    <button
                      class="icon-btn danger"
                      aria-label={`Delete ${p.ssid}`}
                      disabled={ro || !canDelete(p, profiles.data)}
                      title={!canDelete(p, profiles.data) ? 'This is the last network you can manage the device through — add another one first' : undefined}
                      onClick={() => remove(p)}
                    >
                      <Icon name="trash" />
                    </button>
                  </td>
                </tr>
              );
            })}
            {ordered.length === 0 && <EmptyRow cols={9} text={profiles.loading ? 'Loading…' : 'No saved networks.'} />}
          </tbody>
        </table>
      </section>
      {importing && (
        <ImportBox
          iface={defaultIface}
          onDone={() => {
            setImporting(false);
            void profiles.reload();
          }}
        />
      )}
      {editing && (
        <NetworkEditor
          key={editing.id ?? 'new:' + editing.init.ssid}
          initial={editing.init}
          existing={editing.id ? profiles.data.find((p) => p.id === editing.id) : undefined}
          all={profiles.data}
          ifaces={ifaces.data}
          secrets={secrets.data}
          onSave={save}
          onCancel={() => setEditing(null)}
        />
      )}

      <section class="card" aria-label="Scan">
        <SectionHead title="Networks in range">
          <select value={scanIface} aria-label="Scan interface" onChange={(e) => setScanIface(e.currentTarget.value)}>
            <option value="">all radios</option>
            {ifaces.data.map((i) => (
              <option value={i.name}>{i.name}</option>
            ))}
          </select>
          <button class="btn btn-sm" onClick={() => scan.reload()}>
            <Icon name="refresh" /> Scan
          </button>
        </SectionHead>
        <table class="table" aria-label="Scan results">
          <thead>
            <tr>
              <th>SSID</th>
              <th>Signal</th>
              <th>Channel</th>
              <th>Security</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {[...scan.data]
              .sort((a, b) => b.signal - a.signal)
              .map((s) => {
                const known = profiles.data.some((p) => p.ssid === s.ssid);
                return (
                  <tr>
                    <td>{s.ssid || <span class="muted">(hidden)</span>}</td>
                    <td>
                      <Bars signal={s.signal} /> <span class="muted small">{s.signal}</span>
                    </td>
                    <td class="small">{s.channel ?? ''}</td>
                    <td class="small">{SECURITY_LABEL[s.security] ?? s.security}</td>
                    <td>
                      {known ? (
                        <span class="badge">saved</span>
                      ) : s.ssid && !isEnterprise(s.security) ? (
                        <button class="btn btn-xs" aria-label={`Add ${s.ssid}`} onClick={() => setEditing({ init: emptyNetwork(defaultIface, s) })}>
                          Add network
                        </button>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            {scan.data.length === 0 && <EmptyRow cols={5} text={scan.loading ? 'Scanning…' : 'Nothing found.'} />}
          </tbody>
        </table>
      </section>

      <RadiosCard ifaces={ifaces.data} status={status.data} mgmtIface={mgmtIface} />
      <ApProfilesCard aps={aps.data} ifaces={ifaces.data} secrets={secrets.data} mgmtIface={mgmtIface} reload={aps.reload} />
      {roaming.data && <FallbackCard key={JSON.stringify(roaming.data.config)} cfg={roaming.data} aps={aps.data} ifaces={ifaces.data} secrets={secrets.data} reload={roaming.reload} />}
    </div>
  );
}

export function RadiosCard({ ifaces, status, mgmtIface }: { ifaces: WifiInterface[]; status: WifiStatus; mgmtIface?: string }) {
  return (
    <section class="card" aria-label="Radios">
      <SectionHead title="Radios" />
      <table class="table">
        <thead>
          <tr>
            <th>Interface</th>
            <th>Client</th>
            <th>AP</th>
            <th>AP + client at once</th>
            <th>Bands</th>
            <th>Now</th>
          </tr>
        </thead>
        <tbody>
          {ifaces.map((i) => {
            const st = status.interfaces?.find((s) => s.interface === i.name);
            const c = i.capabilities ?? {};
            return (
              <tr>
                <td class="mono">
                  {i.name} {i.name === mgmtIface && <span class="badge badge-err">MANAGEMENT</span>}
                  {i.driver && <div class="muted small">{i.driver}</div>}
                </td>
                <td>{c.sta === false ? 'no' : 'yes'}</td>
                <td>{c.ap ? 'yes' : 'no'}</td>
                <td>{c.ap_sta_concurrent ? <b>yes</b> : 'no'}</td>
                <td class="small">{(c.bands ?? []).join(', ')}</td>
                <td class="small">
                  {st?.state ?? i.state ?? ''}
                  {st?.ssid && <> · {st.ssid}</>}
                  {st?.ipv4 && <span class="mono"> · {st.ipv4}</span>}
                </td>
              </tr>
            );
          })}
          {ifaces.length === 0 && <EmptyRow cols={6} text="No Wi-Fi radios." />}
        </tbody>
      </table>
    </section>
  );
}

export function emptyAp(iface: string): ApProfileInput {
  return { name: '', interface: iface, ssid: '', security: 'wpa2-psk', channel: 6, hidden: false, country: '' };
}

export function apInput(a: ApProfile): ApProfileInput {
  return { name: a.name, interface: a.interface, ssid: a.ssid, security: a.security, channel: a.channel, hidden: a.hidden, country: a.country ?? '', persistent: a.persistent, passphrase_ref: a.passphrase_ref };
}

function ApEditor({ initial, existing, ifaces, secrets, onSave, onCancel }: { initial: ApProfileInput; existing?: ApProfile; ifaces: WifiInterface[]; secrets: SecretMeta[]; onSave: (p: ApProfileInput) => Promise<boolean>; onCancel: () => void }) {
  const [p, setP] = useState(initial);
  const [pass, setPass] = useState('');
  const up = (x: Partial<ApProfileInput>) => setP((c) => ({ ...c, ...x }));
  const b: ApProfileInput = { ...p, ...(pass ? { passphrase: pass } : {}) };
  const err = validateAp(b, existing);
  return (
    <form
      class="card pa-editor"
      aria-label="AP profile editor"
      onSubmit={async (e) => {
        e.preventDefault();
        if (err) return;
        setPass('');
        await onSave(b);
      }}
    >
      <div class="form-grid">
        <label class="field">
          <span>Profile name{existing ? ' (id)' : ''}</span>
          <input value={p.name} aria-label="AP name" readOnly={!!existing} onInput={(e) => up({ name: e.currentTarget.value })} />
        </label>
        <label class="field">
          <span>Radio</span>
          <select value={p.interface} aria-label="AP radio" onChange={(e) => up({ interface: e.currentTarget.value })}>
            <option value="">— choose —</option>
            {ifaces
              .filter((i) => i.capabilities?.ap)
              .map((i) => (
                <option value={i.name}>{i.name}</option>
              ))}
          </select>
        </label>
        <label class="field">
          <span>SSID</span>
          <input value={p.ssid} aria-label="AP SSID" onInput={(e) => up({ ssid: e.currentTarget.value })} />
        </label>
        <label class="field">
          <span>Security</span>
          <select value={p.security} aria-label="AP security" onChange={(e) => up({ security: e.currentTarget.value })}>
            {AP_SECURITY.map((s) => (
              <option value={s}>{AP_SECURITY_LABEL[s]}</option>
            ))}
          </select>
        </label>
        {needsPassphrase(p.security) && (
          <label class="field">
            <span>Passphrase (write-only){existing ? ' — leave empty to keep the stored one' : ''}</span>
            <input type="password" autoComplete="new-password" value={pass} aria-label="AP passphrase" onInput={(e) => setPass(e.currentTarget.value)} />
          </label>
        )}
        {needsPassphrase(p.security) && (
          <label class="field">
            <span>…or vault secret</span>
            <select value={p.passphrase_ref ?? ''} aria-label="AP passphrase secret" onChange={(e) => up({ passphrase_ref: e.currentTarget.value || undefined })}>
              <option value="">—</option>
              {secrets
                .filter((s) => s.kind === 'wifi_psk')
                .map((s) => (
                  <option value={s.id}>{s.name}</option>
                ))}
            </select>
          </label>
        )}
        <label class="field">
          <span>Channel</span>
          <input type="number" value={p.channel ?? ''} aria-label="AP channel" onInput={(e) => up({ channel: Number(e.currentTarget.value) || undefined })} />
        </label>
        <label class="field">
          <span>Country (regulatory domain)</span>
          <input class="mono" maxLength={2} placeholder="SE" value={p.country ?? ''} aria-label="AP country" onInput={(e) => up({ country: e.currentTarget.value.toUpperCase() })} />
        </label>
      </div>
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={onCancel}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err}>
          Save AP profile
        </button>
      </div>
    </form>
  );
}

export function ApProfilesCard({ aps, ifaces, secrets, mgmtIface, reload }: { aps: ApProfile[]; ifaces: WifiInterface[]; secrets: SecretMeta[]; mgmtIface?: string; reload: () => Promise<void> }) {
  const [editing, setEditing] = useState<{ id?: string; init: ApProfileInput } | null>(null);
  const radio = (n: string) => ifaces.find((i) => i.name === n);
  const activate = async (a: ApProfile) => {
    const other = aps.find((x) => x.active && x.interface === a.interface && x.id !== a.id);
    if (other && !(await confirmDialog({ title: `Switch ${a.interface} to “${a.name}”?`, body: `Only one AP profile can run per radio; “${other.name}” will be deactivated.`, confirmLabel: 'Switch' }))) return;
    const mayDrop = a.interface === mgmtIface && !radio(a.interface)?.capabilities?.ap_sta_concurrent;
    if (await guarded(`Activate AP ${a.name}`, mayDrop, () => wifiApi.activateAp(a.id))) await reload();
  };
  const deactivate = async (a: ApProfile) => {
    if (await guarded(`Deactivate AP ${a.name}`, a.interface === mgmtIface, () => wifiApi.deactivateAp(a.id))) await reload();
  };
  const save = async (p: ApProfileInput) => {
    const id = editing?.id;
    const ex = id ? aps.find((a) => a.id === id) : undefined;
    // No POST: a new profile is a PUT under a fresh id derived from its name (never overwriting an existing one).
    const newId = id ?? apIdFor(p.name, aps.map((a) => a.id));
    const ok = await guarded(`Save AP ${p.name}`, !!ex?.active && ex.interface === mgmtIface, () => (id ? wifiApi.updateAp(id, p) : wifiApi.createAp(newId, p)));
    if (ok) {
      setEditing(null);
      await reload();
    }
    return ok;
  };
  const remove = async (a: ApProfile) => {
    if (!(await confirmDialog({ title: `Delete AP profile “${a.name}”?`, confirmLabel: 'Delete', danger: true }))) return;
    if ((await act(attempt, () => wifiApi.deleteAp(a.id), 'Delete AP profile')) !== undefined) await reload();
  };
  const defaultRadio = ifaces.find((i) => i.capabilities?.ap)?.name ?? '';
  return (
    <section class="card" aria-label="Access point profiles">
      <SectionHead title="Access point profiles" sub="Named AP configurations; one active per radio.">
        <button class="btn btn-sm" onClick={() => (currentView.value = 'network')} title="DHCP/DNS/NAT for the AP live in Network → Wi-Fi AP">
          Network → Wi-Fi AP…
        </button>
        <button class="btn btn-sm btn-primary" onClick={() => setEditing({ init: emptyAp(defaultRadio) })}>
          <Icon name="plus" /> New AP profile
        </button>
      </SectionHead>
      {editing && <ApEditor key={editing.id ?? 'new'} initial={editing.init} existing={editing.id ? aps.find((a) => a.id === editing.id) : undefined} ifaces={ifaces} secrets={secrets} onSave={save} onCancel={() => setEditing(null)} />}
      <table class="table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Radio</th>
            <th>SSID</th>
            <th>Security</th>
            <th>State</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {aps.map((a) => (
            <tr key={a.id}>
              <td>{a.name}</td>
              <td class="mono small">{a.interface}</td>
              <td>{a.ssid}</td>
              <td class="small">
                {AP_SECURITY_LABEL[a.security] ?? SECURITY_LABEL[a.security] ?? a.security}
                {a.has_passphrase !== undefined && <div class="muted">{a.has_passphrase ? 'passphrase stored' : 'no passphrase'}</div>}
              </td>
              <td>{a.active ? <span class="state state-active">active</span> : <span class="muted">off</span>}</td>
              <td class="actions nowrap">
                {a.active ? (
                  <button class="btn btn-xs" onClick={() => deactivate(a)}>
                    Deactivate
                  </button>
                ) : (
                  <button class="btn btn-xs" onClick={() => activate(a)}>
                    Activate
                  </button>
                )}
                <button
                  class="icon-btn"
                  aria-label={`Edit AP ${a.name}`}
                  onClick={() => {
                    setEditing({ id: a.id, init: apInput(a) });
                  }}
                >
                  <Icon name="edit" />
                </button>
                <button class="icon-btn danger" aria-label={`Delete AP ${a.name}`} disabled={a.active} onClick={() => remove(a)}>
                  <Icon name="trash" />
                </button>
              </td>
            </tr>
          ))}
          {aps.length === 0 && <EmptyRow cols={6} text="No AP profiles." />}
        </tbody>
      </table>
    </section>
  );
}

const PHASE_LABEL: Record<string, string> = {
  disabled: 'disabled',
  client: 'client mode',
  ap: 'fallback AP running',
  probe: 'probing known networks',
  suspended: 'suspended (change pending)',
};

/** Seconds input bound to a Go duration field. */
function DurationField({ label, aria, value, def, onChange }: { label: string; aria: string; value?: string; def: number; onChange: (v: string) => void }) {
  const n = durationSeconds(value);
  return (
    <label class="field">
      <span>{label}</span>
      <input type="number" min={1} value={Number.isFinite(n) ? n : def} aria-label={aria} onInput={(e) => onChange(`${Math.round(Number(e.currentTarget.value) || 0)}s`)} />
    </label>
  );
}

export function fallbackDefaults(f: FallbackConfig): FallbackConfig {
  return {
    ...f,
    after: f.after ?? `${FALLBACK_LIMITS.after.def}s`,
    retry_interval: f.retry_interval ?? `${FALLBACK_LIMITS.retry_interval.def}s`,
    client_window: f.client_window ?? `${FALLBACK_LIMITS.client_window.def}s`,
  };
}

export function FallbackCard({ cfg, aps, ifaces, secrets = [], reload }: { cfg: RoamingConfig; aps: ApProfile[]; ifaces: WifiInterface[]; secrets?: SecretMeta[]; reload: () => Promise<void> }) {
  const initial: FallbackConfig = fallbackDefaults({ ...cfg.config.fallback, serve_ui: roamingServeUi(cfg) });
  const [f, setF] = useState(initial);
  const [pass, setPass] = useState('');
  const [ref, setRef] = useState('');
  const up = (x: Partial<FallbackConfig>) => setF((c) => ({ ...c, ...x }));
  const ap = aps.find((a) => a.id === f.ap_profile);
  const radio = f.interface ? ifaces.find((i) => i.name === f.interface) : ap ? ifaces.find((i) => i.name === ap.interface) : undefined;
  const err = validateRoaming(f, aps) ?? (pass && (pass.length < 8 || pass.length > 63) ? 'AP passphrase must be 8–63 characters' : null);
  const dirty = JSON.stringify(f) !== JSON.stringify(initial) || !!pass || !!ref;
  const secretKnown = cfg.has_ap_passphrase === true || ap?.has_passphrase === true || !!pass || !!ref;
  const phase = cfg.phase ? (PHASE_LABEL[cfg.phase] ?? cfg.phase) : undefined;
  const sub = [
    phase && `now: ${phase}`,
    cfg.fallback_active && cfg.fallback_address && `AP at ${cfg.fallback_address}${cfg.fallback_interface ? ` on ${cfg.fallback_interface}` : ''}`,
    cfg.would_win && `next: ${cfg.candidates?.find((c) => c.id === cfg.would_win)?.ssid ?? cfg.would_win}`,
  ]
    .filter(Boolean)
    .join(' · ');
  return (
    <section class="card" aria-label="Fallback access point">
      <SectionHead title="Fallback access point" sub={sub || undefined} />
      {cfg.last_error && <div class="callout callout-warn small">Last error: {cfg.last_error}</div>}
      <label class="check">
        <Toggle checked={f.enabled} label="Enable fallback access point" onChange={(enabled) => up({ enabled })} /> If no known network connects, start an access point so the device stays reachable (off by default)
      </label>
      {f.enabled && (
        <>
          <div class="pa-row">
            <label class="field">
              <span>Client radio</span>
              <select value={f.interface ?? ''} aria-label="Fallback interface" onChange={(e) => up({ interface: e.currentTarget.value || undefined })}>
                <option value="">— choose —</option>
                {ifaces.map((i) => (
                  <option value={i.name}>{i.name}</option>
                ))}
              </select>
            </label>
            <label class="field">
              <span>AP profile (WPA2/WPA3)</span>
              <select value={f.ap_profile ?? ''} aria-label="Fallback AP profile" onChange={(e) => up({ ap_profile: e.currentTarget.value || undefined })}>
                <option value="">— choose —</option>
                {aps.map((a) => (
                  <option value={a.id} disabled={!needsPassphrase(a.security) && a.security !== 'wpa2-wpa3'}>
                    {a.name} ({a.ssid})
                  </option>
                ))}
              </select>
            </label>
            <label class="field">
              <span>AP address (gateway)</span>
              <input class="mono" placeholder="192.0.2.1/24" value={f.address ?? ''} aria-label="Fallback AP address" onInput={(e) => up({ address: e.currentTarget.value.trim() || undefined })} />
            </label>
          </div>
          <div class="pa-row">
            <DurationField label="Start after (s) without a client connection" aria="Fallback timeout" value={f.after} def={FALLBACK_LIMITS.after.def} onChange={(after) => up({ after })} />
            <DurationField label="Retry known networks every (s)" aria="Retry interval" value={f.retry_interval} def={FALLBACK_LIMITS.retry_interval.def} onChange={(retry_interval) => up({ retry_interval })} />
            <DurationField label="Client probe window (s)" aria="Client window" value={f.client_window} def={FALLBACK_LIMITS.client_window.def} onChange={(client_window) => up({ client_window })} />
          </div>
          <div class="pa-row">
            <label class="field">
              <span>AP passphrase (write-only){cfg.has_ap_passphrase ? ' — leave empty to keep the stored one' : ''}</span>
              <input type="password" autoComplete="new-password" value={pass} aria-label="Fallback AP passphrase" onInput={(e) => setPass(e.currentTarget.value)} />
            </label>
            <label class="field">
              <span>…or vault secret</span>
              <select value={ref} aria-label="Fallback AP passphrase secret" onChange={(e) => setRef(e.currentTarget.value)}>
                <option value="">—</option>
                {secrets
                  .filter((s) => s.kind === 'wifi_psk')
                  .map((s) => (
                    <option value={s.id}>{s.name}</option>
                  ))}
              </select>
            </label>
          </div>
          {!secretKnown && <p class="pa-help warn-text">No AP passphrase is known yet. The server uses the AP profile's vault secret if it has one; otherwise enter one here.</p>}
          {radio && (
            <p class="pa-help">
              Radio <span class="mono">{radio.name}</span>:{' '}
              {radio.capabilities?.ap_sta_concurrent
                ? 'supports AP and client at the same time — it keeps scanning for known networks while the fallback AP runs and switches back as soon as one connects.'
                : 'cannot run AP and client at once — every retry interval it stops the fallback AP briefly to look for known networks, then restarts the AP if none connects.'}
            </p>
          )}
          <label class="check">
            <input type="checkbox" checked={f.serve_ui === true} aria-label="Serve the web UI/API on the fallback AP" onChange={(e) => up({ serve_ui: e.currentTarget.checked })} /> Serve the web UI/API on the fallback AP
            <span class="muted small"> (off by default: without it the AP only keeps the device reachable on the network, not the console server)</span>
          </label>
          {f.serve_ui && (
            <div class="pa-warning" role="alert">
              <h2>The web UI will also listen on the fallback AP address</h2>
              <p>There is no login in v1 (§33): anyone who joins the fallback AP can reach the console server. Use a strong passphrase.</p>
            </div>
          )}
        </>
      )}
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button
          class="btn btn-primary"
          disabled={!!err || !dirty}
          onClick={async () => {
            const secret: RoamingSecret = pass ? { ap_passphrase: pass } : ref ? { ap_passphrase_ref: ref } : {};
            const r = await act(attempt, () => wifiApi.putRoaming(f, secret), 'Save fallback AP');
            setPass('');
            if (r !== undefined) {
              toast('Fallback access point saved', 'success');
              await reload();
            }
          }}
        >
          Save fallback
        </button>
      </div>
    </section>
  );
}
