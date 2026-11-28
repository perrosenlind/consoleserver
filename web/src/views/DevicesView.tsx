import { useState } from 'preact/hooks';
import { INVENTORY_KEYS, type Device, type DeviceInput, type DeviceInventory, type Group, type InventoryField } from '../api/types';
import { adapters, devices, groups, refreshDevices, refreshGroups } from '../state/data';
import { api } from '../state/services';
import { attempt, toast } from '../state/toasts';
import { openAdapter, openMany, targetForAdapter } from '../state/workspace';
import { confirmDialog, openDialog, promptDialog } from '../ui/dialogs';
import { Icon } from '../ui/Icon';

export const INVENTORY_LABELS: Record<keyof DeviceInventory, string> = {
  vendor: 'Vendor',
  platform: 'Platform',
  hostname: 'Hostname',
  model: 'Model',
  serial: 'Serial',
  version: 'Version',
  ha_role: 'HA role',
};

export function emptyInventory(): DeviceInventory {
  return { vendor: {}, platform: {}, hostname: {}, model: {}, serial: {}, version: {}, ha_role: {} };
}

/** "k=v, k2=v2" <-> labels */
export function parseLabels(s: string): Record<string, string> | string {
  const out: Record<string, string> = {};
  for (const part of s.split(/[,\n]/)) {
    const p = part.trim();
    if (!p) continue;
    const i = p.indexOf('=');
    if (i <= 0) return `Invalid label "${p}" (use key=value)`;
    out[p.slice(0, i).trim()] = p.slice(i + 1).trim();
  }
  return out;
}

export function formatLabels(l: Record<string, string> | undefined): string {
  return Object.entries(l ?? {})
    .map(([k, v]) => `${k}=${v}`)
    .join(', ');
}

export function inGroup(d: Device, g: Group): boolean {
  return !!d.groups?.some((x) => x === g.id || x === g.name);
}

function FieldCell({ f }: { f: InventoryField }) {
  if (!f.value) return <span class="muted">—</span>;
  return (
    <span class={`inv ${f.locked ? 'locked' : ''}`} title={`${f.source ?? 'unknown'} source${f.locked ? ' · locked (fingerprinting will not overwrite)' : ''}`}>
      {f.value}
      {f.locked && <Icon name="lock" size={10} />}
      {f.source === 'manual' && !f.locked && <span class="src">M</span>}
    </span>
  );
}

export function DeviceForm({ initial, close }: { initial?: Device; close: (d: DeviceInput | null) => void }) {
  const [name, setName] = useState(initial?.name ?? '');
  const [inv, setInv] = useState<DeviceInventory>({ ...emptyInventory(), ...(initial?.inventory ?? {}) });
  const [grp, setGrp] = useState<string[]>(initial?.groups ?? []);
  const [labels, setLabels] = useState(formatLabels(initial?.labels));
  const parsed = parseLabels(labels);
  const err = !name.trim() ? 'Name is required' : typeof parsed === 'string' ? parsed : null;
  const setField = (k: keyof DeviceInventory, patch: Partial<InventoryField>) => setInv({ ...inv, [k]: { ...inv[k], ...patch } });
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (err) return;
        close({ name: name.trim(), inventory: inv, groups: grp, labels: parsed as Record<string, string> });
      }}
    >
      <h2 class="dlg-title">{initial ? `Edit ${initial.name}` : 'New device'}</h2>
      <label class="field">
        <span>Name</span>
        <input autoFocus value={name} placeholder="FGT-LAB-A" onInput={(e) => setName(e.currentTarget.value)} aria-label="Device name" />
      </label>
      <h3 class="dlg-sub">Inventory</h3>
      <p class="muted small">Values come from fingerprinting unless entered manually. Lock a field to stop fingerprinting from overwriting it.</p>
      <table class="table inv-table">
        <tbody>
          {INVENTORY_KEYS.map((k) => (
            <tr>
              <td class="muted">{INVENTORY_LABELS[k]}</td>
              <td>
                <input
                  aria-label={INVENTORY_LABELS[k]}
                  value={inv[k].value ?? ''}
                  onInput={(e) => setField(k, { value: e.currentTarget.value, source: 'manual' })}
                />
              </td>
              <td class="small muted">{inv[k].source ?? ''}</td>
              <td>
                <label class="check small" title="Locked: fingerprinting must not overwrite">
                  <input type="checkbox" checked={!!inv[k].locked} onChange={(e) => setField(k, { locked: e.currentTarget.checked })} aria-label={`Lock ${INVENTORY_LABELS[k]}`} />
                  lock
                </label>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <h3 class="dlg-sub">Groups</h3>
      <div class="chips">
        {groups.value.length === 0 && <span class="muted small">No groups yet.</span>}
        {groups.value.map((g) => {
          const on = grp.includes(g.id) || grp.includes(g.name);
          return (
            <button
              type="button"
              class={`chip ${on ? 'on' : ''}`}
              onClick={() => setGrp(on ? grp.filter((x) => x !== g.id && x !== g.name) : [...grp, g.id])}
            >
              {g.name}
            </button>
          );
        })}
      </div>
      <label class="field">
        <span>Labels</span>
        <input value={labels} placeholder="site=lab, rack=1" onInput={(e) => setLabels(e.currentTarget.value)} aria-label="Labels" />
      </label>
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close(null)}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err}>
          Save
        </button>
      </div>
    </form>
  );
}

export async function editDevice(d?: Device): Promise<void> {
  const r = await openDialog<DeviceInput | null>((close) => <DeviceForm initial={d} close={close} />, null, { wide: true });
  if (!r) return;
  const ok = await attempt(() => (d ? api().patchDevice(d.id, r) : api().createDevice(r)), d ? 'Save device' : 'Create device');
  if (ok) {
    toast(`${d ? 'Saved' : 'Created'} ${r.name}`, 'success');
    await attempt(refreshDevices);
  }
}

export async function deleteDevice(d: Device): Promise<void> {
  const used = adapters.value.filter((a) => a.device_id === d.id);
  const ok = await confirmDialog({
    title: `Delete device ${d.name}?`,
    body: used.length ? `It is assigned to adapter ${used.map((a) => a.name).join(', ')}; the assignment will be cleared.` : 'This cannot be undone.',
    confirmLabel: 'Delete',
    danger: true,
  });
  if (!ok) return;
  if ((await attempt(() => api().deleteDevice(d.id).then(() => true), 'Delete device')) === true) await attempt(refreshDevices);
}

export async function editGroup(g?: Group): Promise<void> {
  const name = await promptDialog({
    title: g ? `Rename group ${g.name}` : 'New group',
    label: 'Group name',
    initial: g?.name ?? '',
    placeholder: 'HA-Pair-01',
    validate: (v) => (!v.trim() ? 'Name is required' : groups.value.some((x) => x.id !== g?.id && x.name.toLowerCase() === v.trim().toLowerCase()) ? 'Group exists' : null),
  });
  if (name === null) return;
  const ok = await attempt(() => (g ? api().patchGroup(g.id, { name: name.trim() }) : api().createGroup({ name: name.trim() })), 'Save group');
  if (ok) await attempt(refreshGroups);
}

export async function deleteGroup(g: Group): Promise<void> {
  const ok = await confirmDialog({ title: `Delete group ${g.name}?`, body: 'Devices are kept; only the grouping is removed.', confirmLabel: 'Delete', danger: true });
  if (!ok) return;
  if ((await attempt(() => api().deleteGroup(g.id).then(() => true), 'Delete group')) === true) await attempt(refreshGroups);
}

export function DevicesView() {
  const [filter, setFilter] = useState<string | null>(null);
  const g = filter ? groups.value.find((x) => x.id === filter) : undefined;
  const list = devices.value.filter((d) => !g || inGroup(d, g)).sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true }));
  const adapterOf = (d: Device) => adapters.value.find((a) => a.device_id === d.id);
  return (
    <div class="view view-split">
      <aside class="card side-list">
        <header class="row">
          <h2>Groups</h2>
          <span class="spacer" />
          <button class="icon-btn" title="New group" onClick={() => editGroup()}>
            <Icon name="plus" />
          </button>
        </header>
        <button class={`side-item ${filter === null ? 'on' : ''}`} onClick={() => setFilter(null)}>
          All devices <span class="count">{devices.value.length}</span>
        </button>
        {groups.value.map((x) => {
          const n = devices.value.filter((d) => inGroup(d, x)).length;
          return (
            <div class={`side-item ${filter === x.id ? 'on' : ''}`} onClick={() => setFilter(x.id)}>
              <span>{x.name}</span>
              <span class="count">{n}</span>
              <span class="item-tools">
                <button class="icon-btn" title="Open all in grid" onClick={(e) => (e.stopPropagation(), void openGroup(x))}>
                  <Icon name="grid" />
                </button>
                <button class="icon-btn" title="Rename" onClick={(e) => (e.stopPropagation(), void editGroup(x))}>
                  <Icon name="edit" />
                </button>
                <button class="icon-btn" title="Delete" onClick={(e) => (e.stopPropagation(), void deleteGroup(x))}>
                  <Icon name="trash" />
                </button>
              </span>
            </div>
          );
        })}
      </aside>
      <section class="card grow">
        <header class="row">
          <h2>{g ? g.name : 'Devices'}</h2>
          <span class="spacer" />
          <button class="btn btn-sm btn-primary" onClick={() => editDevice()}>
            <Icon name="plus" /> New device
          </button>
        </header>
        <table class="table">
          <thead>
            <tr>
              <th>Name</th>
              {INVENTORY_KEYS.map((k) => (
                <th>{INVENTORY_LABELS[k]}</th>
              ))}
              <th>Adapter</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.map((d) => {
              const a = adapterOf(d);
              return (
                <tr key={d.id}>
                  <td class="strong">{d.name}</td>
                  {INVENTORY_KEYS.map((k) => (
                    <td>
                      <FieldCell f={d.inventory?.[k] ?? {}} />
                    </td>
                  ))}
                  <td class="mono small">{a ? a.name : <span class="muted">unassigned</span>}</td>
                  <td class="actions">
                    {a && a.state === 'present' && (
                      <button class="btn btn-xs" onClick={() => attempt(() => openAdapter(a.id), 'Open terminal')}>
                        Open
                      </button>
                    )}
                    <button class="icon-btn" title="Edit" onClick={() => editDevice(d)}>
                      <Icon name="edit" />
                    </button>
                    <button class="icon-btn" title="Delete" onClick={() => deleteDevice(d)}>
                      <Icon name="trash" />
                    </button>
                  </td>
                </tr>
              );
            })}
            {list.length === 0 && (
              <tr>
                <td colSpan={10} class="muted">
                  No devices{g ? ' in this group' : ''}.
                </td>
              </tr>
            )}
          </tbody>
        </table>
        <p class="muted small">
          <Icon name="lock" size={10} /> locked = fingerprinting will not overwrite · <span class="src">M</span> = manually entered
        </p>
      </section>
    </div>
  );
}

export async function openGroup(g: Group): Promise<void> {
  const targets = devices.value
    .filter((d) => inGroup(d, g))
    .map((d) => adapters.value.find((a) => a.device_id === d.id && a.state === 'present'))
    .filter((a): a is NonNullable<typeof a> => !!a)
    .map((a) => targetForAdapter(a.id));
  if (targets.length === 0) {
    toast(`No present adapters for group ${g.name}`, 'warning');
    return;
  }
  await attempt(() => openMany(targets, { kind: 'grid' }, g.name), 'Open group');
}
