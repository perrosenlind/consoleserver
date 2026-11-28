// Picker for vault secret references. The vault is write-only: only metadata
// (name, kind, fingerprint) is listed; values are never fetched.

import type { SecretMeta } from '../api';

export const REF_PREFIX = 'vault:';

export function refFor(s: SecretMeta): string {
  return REF_PREFIX + s.id;
}

export function SecretRefPicker({ value, onChange, secrets, label, kinds }: { value: string | undefined; onChange: (v: string | undefined) => void; secrets: SecretMeta[]; label: string; kinds?: string[] }) {
  const opts = kinds ? secrets.filter((s) => kinds.includes(s.kind)) : secrets;
  const known = !value || opts.some((s) => refFor(s) === value);
  return (
    <label class="field">
      <span>{label}</span>
      <select value={value ?? ''} aria-label={label} onChange={(e) => onChange(e.currentTarget.value || undefined)}>
        <option value="">— none —</option>
        {!known && <option value={value}>{value} (not in vault)</option>}
        {opts.map((s) => (
          <option value={refFor(s)}>
            {s.name} ({s.kind})
          </option>
        ))}
      </select>
      <span class="muted small">Stored in the Secrets vault (Settings); resolved only at send time.</span>
    </label>
  );
}
