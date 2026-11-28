import { useEffect, useState } from 'preact/hooks';
import type { Adapter } from '../api/types';
import { adapters, devices, devicesById, refreshAdapters, upsertAdapter, sessions } from '../state/data';
import { api } from '../state/services';
import { attempt, toast } from '../state/toasts';
import { openAdapter } from '../state/workspace';
import { ADAPTER_DND } from '../terminal/TerminalPane';
import { detectBaudFlow, saveAdapterSettings } from '../terminal/adapterSettings';
import { SerialSettingsForm, type SerialSettingsResult } from '../terminal/SerialSettingsDialog';
import { confirmDialog, openDialog, promptDialog } from '../ui/dialogs';
import { Icon } from '../ui/Icon';
import { formatSerial, relativeTime, usbId } from '../util/format';

export const UNSTABLE_RECONNECTS = 5;

/** Passive identification of the equipment behind an adapter (GET /adapters/{id}/identified). */
export interface Identified {
  vendor?: string;
  platform?: string;
  hostname?: string;
  model?: string;
  serial?: string;
  confidence?: number;
}

/** "fortinet · fortigate · DC-FW01", or '' when nothing was identified. */
export function identifiedLabel(i: Identified | null | undefined): string {
  if (!i?.vendor) return '';
  return [i.vendor, i.platform, i.hostname].filter(Boolean).join(' · ');
}

const IDENTIFIED_POLL_MS = 15000;

/** Loads (and slowly refreshes) the identification of a present adapter; errors are ignored. */
function useIdentified(a: Adapter): Identified | null {
  const [id, setId] = useState<Identified | null>(null);
  useEffect(() => {
    let alive = true;
    const load = () =>
      api()
        .get<Identified>(`/adapters/${encodeURIComponent(a.id)}/identified`)
        .then((r) => alive && setId(r ?? null))
        .catch(() => undefined);
    void load();
    const t = a.state === 'present' ? setInterval(load, IDENTIFIED_POLL_MS) : undefined;
    return () => {
      alive = false;
      if (t) clearInterval(t);
    };
  }, [a.id, a.state, a.device_id]);
  return id;
}

export function validateAdapterName(v: string, self: string, all: Adapter[]): string | null {
  const n = v.trim();
  if (!n) return 'Name is required';
  if (n.length > 64) return 'At most 64 characters';
  if (!/^[A-Za-z0-9._\- ]+$/.test(n)) return 'Use letters, digits, space, . _ -';
  if (all.some((a) => a.id !== self && a.name.toLowerCase() === n.toLowerCase())) return 'Another adapter already has this name';
  return null;
}

async function patch(a: Adapter, p: Parameters<ReturnType<typeof api>['patchAdapter']>[1], what: string): Promise<Adapter | undefined> {
  const r = await attempt(() => api().patchAdapter(a.id, p), what);
  if (r) upsertAdapter(r);
  return r;
}

export async function renameAdapter(a: Adapter, configure = false): Promise<void> {
  const v = await promptDialog({
    title: configure ? `Configure new adapter` : `Rename ${a.name}`,
    body: configure ? (
      <p class="muted small">
        Give this adapter a permanent name (e.g. <span class="mono">CONSOLE-07</span>). The name stays with the hardware identity, not the /dev node.
      </p>
    ) : undefined,
    label: 'Adapter name',
    initial: configure ? '' : a.name,
    placeholder: 'CONSOLE-07',
    confirmLabel: configure ? 'Configure' : 'Rename',
    validate: (x) => validateAdapterName(x, a.id, adapters.value),
  });
  if (v === null) return;
  await patch(a, configure ? { name: v.trim(), configured: true } : { name: v.trim() }, 'Rename adapter');
}

export async function toggleBackgroundLogging(a: Adapter): Promise<void> {
  if (!a.background_logging) {
    const ok = await confirmDialog({
      title: `Enable background logging on ${a.name}?`,
      body: 'All console output on this port will be logged continuously, even when no terminal is open, and survives restarts. Uses storage according to the retention policy.',
      confirmLabel: 'Enable background logging',
    });
    if (!ok) return;
  }
  const r = await patch(a, { background_logging: !a.background_logging }, 'Background logging');
  if (r) toast(`Background logging ${r.background_logging ? 'enabled' : 'disabled'} on ${r.name}`, 'success');
}

export async function editDefaults(a: Adapter): Promise<void> {
  const r = await openDialog<SerialSettingsResult | null>(
    (close) => <SerialSettingsForm title={`Serial defaults — ${a.name}`} initial={a.settings} canApply applyLabel="Save defaults" close={close} />,
    null,
  );
  if (!r) return;
  await saveAdapterSettings(a, r.settings);
}

export async function identify(a: Adapter): Promise<void> {
  const r = await attempt(() => api().identifyAdapter(a.id, '10s').then(() => true), 'Identify');
  if (r) toast(`Identifying ${a.name} for 10 s (port LED / power blink where supported)`, 'info');
}

function AdapterRow({ a }: { a: Adapter }) {
  const dev = a.device_id ? devicesById.value.get(a.device_id) : undefined;
  const ident = identifiedLabel(useIdentified(a));
  const live = sessions.value.find((x) => x.kind === 'serial' && x.target === a.id && x.state !== 'closed')?.settings;
  const liveDiffers = !!live && formatSerial(live) !== formatSerial(a.settings);
  const unstable = a.reconnect_count > UNSTABLE_RECONNECTS;
  const present = a.state === 'present';
  return (
    <tr class={present ? '' : 'absent'} draggable={present} onDragStart={(e) => e.dataTransfer?.setData(ADAPTER_DND, a.id)}>
      <td>
        <span class={`dot ${present ? 'st-ok' : 'st-off'}`} title={a.state} />
      </td>
      <td>
        <button class="link mono strong" onClick={() => renameAdapter(a, !a.configured)} title={a.configured ? 'Rename' : 'Configure'}>
          {a.name}
        </button>
        {!a.configured && <span class="badge badge-new">new</span>}
      </td>
      <td class="mono small">
        <div>
          {usbId(a.identity.vendor_id, a.identity.product_id)} {a.identity.product && <span class="muted">{a.identity.product}</span>}
        </div>
        <div class="muted" title={a.identity.key}>
          {a.identity.serial_number ? `SN ${a.identity.serial_number}` : 'no serial (path identity)'} · {a.identity.usb_path ?? '—'}
          {a.identity.interface ? ` if${a.identity.interface}` : ''}
        </div>
      </td>
      <td class="mono small">{a.dev_node ?? <span class="muted">—</span>}</td>
      <td>
        <select
          aria-label={`Connected device for ${a.name}`}
          value={a.device_id ?? ''}
          onChange={(e) => patch(a, { device_id: e.currentTarget.value }, 'Assign device')}
        >
          <option value="">(none)</option>
          {devices.value.map((d) => (
            <option value={d.id}>{d.name}</option>
          ))}
        </select>
        {dev?.inventory.model.value && <div class="muted small">{dev.inventory.model.value}</div>}
        {ident && (
          <div class="small mono" title="Identified from the console output">
            {ident}
          </div>
        )}
      </td>
      <td>
        <button class="link mono" onClick={() => editDefaults(a)} title="Edit serial defaults">
          {formatSerial(a.settings)}
        </button>
        {liveDiffers && (
          <div class="small muted" title="The open session runs at a different speed than the saved default">
            live: <span class="mono">{formatSerial(live!)}</span>
          </div>
        )}
      </td>
      <td>
        <label class="switch" title="Background continuous logging (off by default)">
          <input type="checkbox" checked={a.background_logging} onChange={(e) => (e.preventDefault(), void toggleBackgroundLogging(a))} aria-label={`Background logging ${a.name}`} />
          <span />
        </label>
      </td>
      <td class="num">
        <span class={unstable ? 'badge badge-warn' : 'muted'} title={unstable ? 'Repeated reconnects — check cable/hub' : 'Reconnect count'}>
          {a.reconnect_count}
          {unstable && ' unstable'}
        </span>
      </td>
      <td class="small muted" title={a.last_seen}>
        {present ? 'now' : relativeTime(a.last_seen)}
      </td>
      <td class="actions">
        <button class="btn btn-xs" aria-label={`Detect baud ${a.name}`} title="Auto-detect baud (passive; needs an open session)" disabled={!present} onClick={() => detectBaudFlow(a)}>
          Detect baud
        </button>
        <button class="icon-btn" title="Identify (blink port where supported)" disabled={!present} onClick={() => identify(a)}>
          <Icon name="identify" />
        </button>
        <button class="btn btn-sm btn-primary" disabled={!present} onClick={() => attempt(() => openAdapter(a.id), 'Open terminal')}>
          <Icon name="terminal" /> Open
        </button>
      </td>
    </tr>
  );
}

function AdapterTable({ list }: { list: Adapter[] }) {
  return (
    <table class="table">
      <thead>
        <tr>
          <th />
          <th>Adapter</th>
          <th>Identity</th>
          <th>Node</th>
          <th>Connected device</th>
          <th>Serial defaults</th>
          <th title="Background logging">BG log</th>
          <th class="num">Reconn.</th>
          <th>Seen</th>
          <th />
        </tr>
      </thead>
      <tbody>
        {list.map((a) => (
          <AdapterRow key={a.id} a={a} />
        ))}
      </tbody>
    </table>
  );
}

export function AdaptersView() {
  const all = adapters.value;
  const fresh = all.filter((a) => !a.configured);
  const configured = all.filter((a) => a.configured).sort((x, y) => x.name.localeCompare(y.name, undefined, { numeric: true }));
  return (
    <div class="view">
      <header class="view-head">
        <h1>Adapters / Ports</h1>
        <span class="muted small">
          {configured.length} configured · {all.filter((a) => a.state === 'present').length} present
        </span>
        <span class="spacer" />
        <button class="btn btn-sm" onClick={() => attempt(refreshAdapters, 'Refresh')}>
          <Icon name="refresh" /> Refresh
        </button>
      </header>
      {fresh.length > 0 && (
        <section class="card card-attn">
          <h2>
            New / unconfigured <span class="badge badge-new">{fresh.length}</span>
          </h2>
          <p class="muted small">Newly detected adapters. Name them to make them permanent; identity is based on USB serial/VID:PID/physical path — never the /dev node.</p>
          <AdapterTable list={fresh} />
        </section>
      )}
      <section class="card">
        <h2>Configured</h2>
        {configured.length === 0 ? <p class="muted">No configured adapters yet.</p> : <AdapterTable list={configured} />}
        <p class="muted small">Drag a row onto a terminal pane to open it there.</p>
      </section>
    </div>
  );
}
