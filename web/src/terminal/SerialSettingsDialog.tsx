import type { ComponentChildren } from 'preact';
import { useState } from 'preact/hooks';
import { DEFAULT_SERIAL_SETTINGS, type FlowControl, type Parity, type SerialSettings } from '../api/types';

export const BAUD_RATES = [300, 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600];
export const PARITIES: Parity[] = ['none', 'even', 'odd', 'mark', 'space'];
export const FLOWS: FlowControl[] = ['none', 'rtscts', 'xonxoff', 'dtrdsr'];

export function validateSerial(s: SerialSettings): string | null {
  if (!Number.isInteger(s.baud) || s.baud < 50 || s.baud > 4_000_000) return 'Baud rate must be an integer between 50 and 4000000';
  if (![5, 6, 7, 8].includes(s.data_bits)) return 'Data bits must be 5–8';
  if (![1, 1.5, 2].includes(s.stop_bits)) return 'Stop bits must be 1, 1.5 or 2';
  if (!PARITIES.includes(s.parity)) return 'Invalid parity';
  if (!FLOWS.includes(s.flow)) return 'Invalid flow control';
  return null;
}

export interface SerialSettingsResult {
  settings: SerialSettings;
  saveAsDefault: boolean;
}

export interface SerialFormProps {
  initial?: SerialSettings;
  title: string;
  /** Shown when the config lock is not held. */
  lockHint?: ComponentChildren;
  canApply: boolean;
  showSaveDefault?: boolean;
  applyLabel?: string;
  close: (r: SerialSettingsResult | null) => void;
}

export function SerialSettingsForm(p: SerialFormProps) {
  const [s, setS] = useState<SerialSettings>({ ...DEFAULT_SERIAL_SETTINGS, ...p.initial });
  const [customBaud, setCustomBaud] = useState(!BAUD_RATES.includes(s.baud));
  const [saveDefault, setSaveDefault] = useState(false);
  const err = validateSerial(s);
  const set = <K extends keyof SerialSettings>(k: K, v: SerialSettings[K]) => setS({ ...s, [k]: v });
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (!err && p.canApply) p.close({ settings: s, saveAsDefault: saveDefault });
      }}
    >
      <h2 class="dlg-title">{p.title}</h2>
      {p.lockHint && <div class="dlg-body callout callout-warn">{p.lockHint}</div>}
      <div class="form-grid">
        <label class="field">
          <span>Baud rate</span>
          {customBaud ? (
            <input type="number" min={50} value={s.baud} onInput={(e) => set('baud', Number(e.currentTarget.value))} aria-label="Baud rate" />
          ) : (
            <select
              value={String(s.baud)}
              aria-label="Baud rate"
              onChange={(e) => {
                const v = e.currentTarget.value;
                if (v === 'custom') setCustomBaud(true);
                else set('baud', Number(v));
              }}
            >
              {BAUD_RATES.map((b) => (
                <option value={String(b)}>{b}</option>
              ))}
              <option value="custom">Custom…</option>
            </select>
          )}
        </label>
        <label class="field">
          <span>Data bits</span>
          <select value={String(s.data_bits)} aria-label="Data bits" onChange={(e) => set('data_bits', Number(e.currentTarget.value))}>
            {[8, 7, 6, 5].map((b) => (
              <option value={String(b)}>{b}</option>
            ))}
          </select>
        </label>
        <label class="field">
          <span>Parity</span>
          <select value={s.parity} aria-label="Parity" onChange={(e) => set('parity', e.currentTarget.value as Parity)}>
            {PARITIES.map((x) => (
              <option value={x}>{x}</option>
            ))}
          </select>
        </label>
        <label class="field">
          <span>Stop bits</span>
          <select value={String(s.stop_bits)} aria-label="Stop bits" onChange={(e) => set('stop_bits', Number(e.currentTarget.value))}>
            {[1, 1.5, 2].map((b) => (
              <option value={String(b)}>{b}</option>
            ))}
          </select>
        </label>
        <label class="field">
          <span>Flow control</span>
          <select value={s.flow} aria-label="Flow control" onChange={(e) => set('flow', e.currentTarget.value as FlowControl)}>
            {FLOWS.map((x) => (
              <option value={x}>{x}</option>
            ))}
          </select>
        </label>
      </div>
      {p.showSaveDefault && (
        <label class="check">
          <input type="checkbox" checked={saveDefault} onChange={(e) => setSaveDefault(e.currentTarget.checked)} />
          Also save as this adapter's default
        </label>
      )}
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => p.close(null)}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err || !p.canApply}>
          {p.applyLabel ?? 'Apply'}
        </button>
      </div>
    </form>
  );
}
