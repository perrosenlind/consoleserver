import { useEffect, useState } from 'preact/hooks';
import type { Adapter } from '../../api/types';
import { adapters } from '../../state/data';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog } from '../../ui/dialogs';
import { useLoad } from '../policy/lib/hooks';
import { SectionHead, Toggle } from '../policy/lib/ui';
import { isWildcardHost, settingsApi, validatePort, type SerialOverIp } from './api';

export const SOIP_DEFAULT: SerialOverIp = { enabled: false, protocol: 'rfc2217', bind_address: '', port: 0, max_clients: 1 };

export function validateSoip(s: SerialOverIp, others: { id: string; cfg: SerialOverIp }[] = []): string | null {
  if (!s.enabled) return null;
  const b = s.bind_address.trim();
  if (!b) return 'Bind address is required';
  if (isWildcardHost(b)) return 'Binding to all interfaces is refused — choose a management interface address';
  if (!/^([0-9.]+|\[?[0-9A-Fa-f:]+\]?|[A-Za-z0-9.-]+)$/.test(b)) return 'Invalid bind address';
  const pe = validatePort(s.port);
  if (pe) return pe;
  if (!Number.isInteger(s.max_clients) || s.max_clients < 1 || s.max_clients > 16) return 'Max clients must be 1–16';
  const clash = others.find((o) => o.cfg.enabled && o.cfg.port === s.port && o.cfg.bind_address.trim() === b);
  if (clash) return `Port ${s.port} on ${b} is already used by another adapter`;
  return null;
}

function SoipRow({ a, all, onSaved }: { a: Adapter; all: Map<string, SerialOverIp>; onSaved: (id: string, s: SerialOverIp) => void }) {
  const ld = useLoad(async () => ({ ...SOIP_DEFAULT, ...(await settingsApi.getSoip(a.id)) }), SOIP_DEFAULT, [a.id]);
  const [draft, setDraft] = useState<SerialOverIp | null>(null);
  useEffect(() => onSaved(a.id, ld.data), [ld.data]);
  const s = draft ?? ld.data;
  const set = (p: Partial<SerialOverIp>) => setDraft({ ...s, ...p });
  const others = [...all.entries()].filter(([id]) => id !== a.id).map(([id, cfg]) => ({ id, cfg }));
  const err = validateSoip(s, others);
  const save = async () => {
    if (s.enabled && !ld.data.enabled) {
      const ok = await confirmDialog({
        title: `Expose ${a.name} over the network?`,
        body: (
          <p>
            Anyone who can reach <span class="mono">{s.bind_address}:{s.port}</span> can read this console and (per the TX sharing policy) type into it.
            Serial-over-IP (raw TCP / RFC 2217) has no authentication.
          </p>
        ),
        confirmLabel: 'Enable Serial-over-IP',
      });
      if (!ok) return;
    }
    const r = await attempt(() => settingsApi.putSoip(a.id, s).then((x) => x ?? s), `Serial-over-IP ${a.name}`);
    if (!r) return;
    ld.set(r);
    setDraft(null);
    onSaved(a.id, r);
    toast(`Serial-over-IP ${r.enabled ? 'enabled' : 'disabled'} on ${a.name}`, 'success');
  };
  return (
    <tr>
      <td>
        <b>{a.name}</b>
        {ld.error && <div class="field-error">{ld.error}</div>}
      </td>
      <td>
        <Toggle checked={s.enabled} label={`Serial-over-IP ${a.name}`} onChange={(v) => set({ enabled: v })} />
      </td>
      <td>
        <select value={s.protocol} aria-label={`Protocol ${a.name}`} onChange={(e) => set({ protocol: e.currentTarget.value as SerialOverIp['protocol'] })}>
          <option value="rfc2217">RFC 2217</option>
          <option value="raw">raw TCP</option>
        </select>
      </td>
      <td>
        <input class="mono" value={s.bind_address} placeholder="192.0.2.10" aria-label={`Bind address ${a.name}`} onInput={(e) => set({ bind_address: e.currentTarget.value })} />
      </td>
      <td>
        <input type="number" min={1} max={65535} value={s.port || ''} placeholder="7001" aria-label={`Port ${a.name}`} onInput={(e) => set({ port: Number(e.currentTarget.value) })} />
      </td>
      <td>
        <input type="number" min={1} max={16} value={s.max_clients} aria-label={`Max clients ${a.name}`} onInput={(e) => set({ max_clients: Number(e.currentTarget.value) })} />
      </td>
      <td class="actions">
        {err && <div class="field-error">{err}</div>}
        <button class="btn btn-xs btn-primary" disabled={!draft || !!err} onClick={save} aria-label={`Save ${a.name}`}>
          Save
        </button>
      </td>
    </tr>
  );
}

export function SerialOverIpTab() {
  const list = adapters.value.filter((a) => a.configured);
  const [cfgs, setCfgs] = useState<Map<string, SerialOverIp>>(new Map());
  return (
    <section class="card">
      <SectionHead title="Serial-over-IP" sub="Expose serial ports over raw TCP or RFC 2217 (§35)" />
      <ul class="pa-help">
        <li>A TCP/RFC 2217 client does not make the port exclusive: RX stays visible in the Web UI, MCP and logs; TX follows the session's sharing policy.</li>
        <li>RFC 2217 physical-config changes (baud, parity, lines) require the session's configuration lock.</li>
        <li>Bind to a specific management address — wildcard addresses are refused.</li>
      </ul>
      <table class="table">
        <thead>
          <tr>
            <th>Adapter</th>
            <th>Enabled</th>
            <th>Protocol</th>
            <th>Bind address</th>
            <th>Port</th>
            <th>Max clients</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {list.map((a) => (
            <SoipRow key={a.id} a={a} all={cfgs} onSaved={(id, s) => setCfgs((m) => new Map(m).set(id, s))} />
          ))}
          {list.length === 0 && (
            <tr>
              <td colSpan={7} class="muted">
                No configured adapters.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </section>
  );
}

