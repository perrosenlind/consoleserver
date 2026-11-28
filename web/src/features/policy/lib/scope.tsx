// Scope strings: "global" | "vendor:<id>" | "device:<id>" | "profile:<id>".

import { devices, devicesById } from '../../../state/data';

export type ScopeKind = 'global' | 'vendor' | 'device' | 'profile';

export const KNOWN_VENDORS = ['fortinet', 'cisco', 'juniper', 'aruba', 'hpe', 'mikrotik', 'paloalto', 'arista', 'linux'];

export function parseScope(s: string | undefined): { kind: ScopeKind; id: string } {
  const v = (s ?? '').trim();
  if (!v || v.toLowerCase() === 'global') return { kind: 'global', id: '' };
  const i = v.indexOf(':');
  const k = (i < 0 ? v : v.slice(0, i)).toLowerCase();
  const id = i < 0 ? '' : v.slice(i + 1);
  if (k === 'vendor' || k === 'device' || k === 'profile') return { kind: k, id };
  return { kind: 'global', id: '' };
}

export function formatScope(kind: ScopeKind, id: string): string {
  return kind === 'global' ? 'global' : `${kind}:${id.trim()}`;
}

export function validateScope(s: string, allowed: ScopeKind[]): string | null {
  const p = parseScope(s);
  if (!allowed.includes(p.kind)) return `Scope ${p.kind} is not allowed here`;
  if (p.kind !== 'global' && !p.id.trim()) return `Choose a ${p.kind}`;
  return null;
}

export function scopeLabel(s: string | undefined): string {
  const p = parseScope(s);
  if (p.kind === 'global') return 'Global';
  if (p.kind === 'device') return `Device: ${devicesById.value.get(p.id)?.name ?? p.id}`;
  return `${p.kind === 'vendor' ? 'Vendor' : 'Profile'}: ${p.id}`;
}

export function ScopePicker({ value, onChange, kinds = ['global', 'vendor', 'device', 'profile'], label = 'Scope' }: { value: string; onChange: (v: string) => void; kinds?: ScopeKind[]; label?: string }) {
  const p = parseScope(value);
  return (
    <div class="pa-row">
      <label class="field">
        <span>{label}</span>
        <select value={p.kind} aria-label={`${label} kind`} onChange={(e) => onChange(formatScope(e.currentTarget.value as ScopeKind, ''))}>
          {kinds.map((k) => (
            <option value={k}>{k}</option>
          ))}
        </select>
      </label>
      {p.kind === 'device' && (
        <label class="field">
          <span>Device</span>
          <select value={p.id} aria-label={`${label} device`} onChange={(e) => onChange(formatScope('device', e.currentTarget.value))}>
            <option value="">— choose —</option>
            {devices.value.map((d) => (
              <option value={d.id}>{d.name}</option>
            ))}
          </select>
        </label>
      )}
      {(p.kind === 'vendor' || p.kind === 'profile') && (
        <label class="field">
          <span>{p.kind === 'vendor' ? 'Vendor id' : 'Profile id'}</span>
          <input
            value={p.id}
            list={p.kind === 'vendor' ? 'pa-vendors' : undefined}
            aria-label={`${label} ${p.kind} id`}
            placeholder={p.kind === 'vendor' ? 'fortinet' : 'profile id'}
            onInput={(e) => onChange(formatScope(p.kind, e.currentTarget.value))}
          />
          {p.kind === 'vendor' && (
            <datalist id="pa-vendors">
              {KNOWN_VENDORS.map((v) => (
                <option value={v} />
              ))}
            </datalist>
          )}
        </label>
      )}
    </div>
  );
}
