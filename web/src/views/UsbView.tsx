import { useEffect, useState } from 'preact/hooks';
import type { Adapter, USBNode } from '../api/types';
import { adapters, devicesById } from '../state/data';
import { api } from '../state/services';
import { attempt, toast } from '../state/toasts';
import { openAdapter } from '../state/workspace';
import { Icon } from '../ui/Icon';
import { usbId } from '../util/format';

export function countNodes(n: USBNode): { total: number; adapters: number; unstable: number } {
  let total = 1;
  let ad = n.adapter_key ? 1 : 0;
  let un = n.unstable ? 1 : 0;
  for (const c of n.children ?? []) {
    const r = countNodes(c);
    total += r.total;
    ad += r.adapters;
    un += r.unstable;
  }
  return { total, adapters: ad, unstable: un };
}

/** Does this subtree contain an unstable node? (expand those by default) */
export function hasUnstable(n: USBNode): boolean {
  return !!n.unstable || (n.children ?? []).some(hasUnstable);
}

export function nodeLabel(n: USBNode): string {
  switch (n.kind) {
    case 'root':
      return n.product || `USB bus ${n.bus}`;
    case 'hub':
      return n.product || 'USB hub';
    case 'port':
      return `Port ${n.port ?? '?'}`;
    default:
      return n.product || n.manufacturer || 'USB device';
  }
}

function UsbNodeView({ n, byKey, depth }: { n: USBNode; byKey: Map<string, Adapter>; depth: number }) {
  const [open, setOpen] = useState(true);
  const kids = n.children ?? [];
  const a = n.adapter_key ? byKey.get(n.adapter_key) : undefined;
  const dev = a?.device_id ? devicesById.value.get(a.device_id) : undefined;
  const emptyPort = n.kind === 'port' && kids.length === 0;
  return (
    <li class={`usb-node usb-${n.kind}${n.unstable ? ' unstable' : ''}`}>
      <div class="usb-row">
        {kids.length > 0 ? (
          <button class={`twisty${open ? ' open' : ''}`} aria-label={open ? 'Collapse' : 'Expand'} onClick={() => setOpen(!open)}>
            <Icon name="chevron" size={10} />
          </button>
        ) : (
          <span class="twisty" />
        )}
        <Icon name={n.kind === 'hub' || n.kind === 'root' ? 'usb' : n.kind === 'port' ? 'plug' : 'device'} />
        <span class={emptyPort ? 'muted' : ''}>{nodeLabel(n)}</span>
        <span class="mono small muted">{n.path}</span>
        {n.vendor_id && <span class="mono small muted">{usbId(n.vendor_id, n.product_id)}</span>}
        {n.speed && <span class="small muted">{n.speed}</span>}
        {n.serial && <span class="mono small muted">SN {n.serial}</span>}
        {emptyPort && <span class="small muted">(empty)</span>}
        {n.unstable && (
          <span class="badge badge-warn" title="Repeated disconnect/reconnect detected">
            <Icon name="warn" size={10} /> unstable
          </span>
        )}
        {n.adapter_key && (
          <>
            <span class="arrow">→</span>
            <span class="badge badge-adapter mono">{a?.name ?? 'unknown adapter'}</span>
            {a && !a.configured && <span class="badge badge-new">new</span>}
            {dev && (
              <>
                <span class="arrow">→</span>
                <span class="strong">{dev.name}</span>
              </>
            )}
          </>
        )}
        <span class="spacer" />
        {n.identifiable && a && (
          <button
            class="icon-btn"
            title="Identify"
            onClick={() => attempt(() => api().identifyAdapter(a.id).then(() => toast(`Identifying ${a.name}`, 'info')), 'Identify')}
          >
            <Icon name="identify" />
          </button>
        )}
        {a && a.state === 'present' && (
          <button class="btn btn-xs" onClick={() => attempt(() => openAdapter(a.id), 'Open terminal')}>
            Open
          </button>
        )}
      </div>
      {open && kids.length > 0 && (
        <ul>
          {kids.map((c) => (
            <UsbNodeView key={c.path} n={c} byKey={byKey} depth={depth + 1} />
          ))}
        </ul>
      )}
    </li>
  );
}

export function UsbView() {
  const [tree, setTree] = useState<USBNode | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const load = async () => {
    setLoading(true);
    try {
      setTree(await api().usbTopology());
      setErr(null);
    } catch (e) {
      setErr(String((e as Error).message ?? e));
    } finally {
      setLoading(false);
    }
  };
  useEffect(() => {
    void load();
    const t = setInterval(load, 10_000);
    return () => clearInterval(t);
  }, []);
  const byKey = new Map(adapters.value.map((a) => [a.identity.key, a]));
  const stats = tree ? countNodes(tree) : null;
  return (
    <div class="view">
      <header class="view-head">
        <h1>USB Topology</h1>
        {stats && (
          <span class="muted small">
            {stats.adapters} adapter{stats.adapters === 1 ? '' : 's'} · {stats.total} nodes
            {stats.unstable > 0 && <span class="badge badge-warn">{stats.unstable} unstable</span>}
          </span>
        )}
        <span class="spacer" />
        <button class="btn btn-sm" onClick={load} disabled={loading}>
          <Icon name="refresh" /> Refresh
        </button>
      </header>
      {err && <div class="callout callout-err">Could not load topology: {err}</div>}
      {tree && (
        <section class="card">
          <ul class="usb-tree">
            <UsbNodeView n={tree} byKey={byKey} depth={0} />
          </ul>
        </section>
      )}
      {!tree && !err && loading && <p class="muted">Loading…</p>}
    </div>
  );
}
