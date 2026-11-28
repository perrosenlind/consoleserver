import { useState } from 'preact/hooks';
import { SCROLLBACK_MAX, SCROLLBACK_MIN, serverTimeZone } from '../../state/settings';
import { attempt, toast } from '../../state/toasts';
import { timeZoneOptions } from '../../util/format';
import { useLoad } from '../policy/lib/hooks';
import { ErrorCallout, SectionHead, Toggle } from '../policy/lib/ui';
import { settingsApi, type CriticalConfirmation, type GeneralSettings, type InventorySettings } from './api';

const DEFAULT: GeneralSettings = { timezone: 'UTC', display_ms: false, scrollback_default: 10000, critical_confirmation: 'phrase_run' };

export const CONFIRMATION_OPTIONS: { value: CriticalConfirmation; label: string }[] = [
  { value: 'phrase_run', label: 'Type RUN (default)' },
  { value: 'phrase_device', label: 'Type the device name' },
  { value: 'click', label: 'Click Run anyway only' },
];

export function validateGeneral(g: GeneralSettings, zones: string[]): string | null {
  if (!g.timezone || (zones.length > 0 && !zones.includes(g.timezone) && g.timezone !== 'UTC')) return 'Unknown time zone';
  if (!Number.isInteger(g.scrollback_default) || g.scrollback_default < SCROLLBACK_MIN || g.scrollback_default > SCROLLBACK_MAX)
    return `Scrollback must be ${SCROLLBACK_MIN}–${SCROLLBACK_MAX} lines`;
  return null;
}

/** Device auto-identification switch (saved immediately). */
export function AutoIdentifySection() {
  const ld = useLoad(async () => ({ ...(await settingsApi.getInventory()) }) as InventorySettings, { auto_create_devices: true });
  const toggle = async (v: boolean) => {
    const r = await attempt(() => settingsApi.putInventory({ auto_create_devices: v }).then((x) => x ?? { auto_create_devices: v }), 'Save identification settings');
    if (r) ld.set(r);
  };
  return (
    <section class="card">
      <SectionHead title="Device identification" sub="Consoles are identified passively from the prompt and boot text they print (vendor, platform, hostname, serial)." />
      <ErrorCallout error={ld.error} what="identification settings" />
      <label class="check">
        <Toggle checked={ld.data.auto_create_devices} label="Create devices automatically" onChange={toggle} /> Create and link a device when an adapter without one is identified
      </label>
    </section>
  );
}

export function GeneralTab() {
  const ld = useLoad(async () => ({ ...DEFAULT, ...(await settingsApi.getGeneral()) }), DEFAULT);
  const [draft, setDraft] = useState<GeneralSettings | null>(null);
  const zones = timeZoneOptions();
  const g = draft ?? ld.data;
  const set = (p: Partial<GeneralSettings>) => setDraft({ ...g, ...p });
  const err = validateGeneral(g, zones);
  const save = async () => {
    const r = await attempt(() => settingsApi.putGeneral(g).then((x) => x ?? g), 'Save general settings');
    if (!r) return;
    ld.set(r);
    setDraft(null);
    serverTimeZone.value = r.timezone;
    toast('General settings saved', 'success');
  };
  return (
    <>
    <section class="card">
      <SectionHead title="General" sub="Server-wide defaults. Storage is always UTC; this sets the display time zone (§53)." />
      <ErrorCallout error={ld.error} what="general settings" />
      <div class="form-grid">
        <label class="field">
          <span>Display time zone</span>
          <select value={g.timezone} aria-label="Time zone" onChange={(e) => set({ timezone: e.currentTarget.value })}>
            {!zones.includes(g.timezone) && <option value={g.timezone}>{g.timezone}</option>}
            {zones.map((z) => (
              <option value={z}>{z}</option>
            ))}
          </select>
        </label>
        <label class="field">
          <span>Default scrollback (lines)</span>
          <input
            type="number"
            min={SCROLLBACK_MIN}
            max={SCROLLBACK_MAX}
            value={g.scrollback_default}
            aria-label="Default scrollback"
            onInput={(e) => set({ scrollback_default: Number(e.currentTarget.value) })}
          />
        </label>
        <label class="field">
          <span>Confirming a critical command</span>
          <select
            value={g.critical_confirmation}
            aria-label="Critical command confirmation"
            onChange={(e) => set({ critical_confirmation: e.currentTarget.value as CriticalConfirmation })}
          >
            {CONFIRMATION_OPTIONS.map((o) => (
              <option value={o.value}>{o.label}</option>
            ))}
          </select>
          <small class="muted">Risk rules marked critical (factory reset, erase ...) hold the line; this is what it takes to run it anyway. The server enforces it.</small>
        </label>
        <label class="check">
          <Toggle checked={g.display_ms} label="Show milliseconds" onChange={(v) => set({ display_ms: v })} /> Show milliseconds in timestamps
        </label>
      </div>
      {err && <div class="field-error">{err}</div>}
      <div class="pa-row">
        {draft && (
          <button class="btn btn-sm" onClick={() => setDraft(null)}>
            Discard
          </button>
        )}
        <button class="btn btn-sm btn-primary" disabled={!draft || !!err} onClick={save}>
          Save
        </button>
      </div>
    </section>
    <AutoIdentifySection />
    </>
  );
}
