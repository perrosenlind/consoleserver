// Saving adapter serial defaults (with live-apply feedback) and baud auto-detect.
// Shared by the Adapters view and the terminal pane menu.

import { useState } from 'preact/hooks';
import type { Adapter, AdapterPatchResult, BaudCandidate, BaudDetectResult, LiveApply, SerialSettings } from '../api/types';
import { upsertAdapter } from '../state/data';
import { api } from '../state/services';
import { attempt, toast } from '../state/toasts';
import { confirmDialog, openDialog } from '../ui/dialogs';
import { formatSerial } from '../util/format';
import * as act from './sessionActions';

export const NO_SESSION_REASON = 'no open session';

/** Toast text + kind for a PATCH `live` outcome. */
export function describeLive(live: LiveApply | undefined, name: string, s: SerialSettings): { text: string; kind: 'success' | 'info' | 'warning'; retry: boolean } {
  const saved = `Saved ${formatSerial(s)} for ${name}`;
  if (!live) return { text: saved, kind: 'success', retry: false };
  if (live.applied) return { text: `${saved} — Applied to the open session`, kind: 'success', retry: false };
  if (!live.session_id) return { text: saved, kind: 'success', retry: false };
  return { text: `${saved} as default; not applied to the open session: ${live.reason ?? 'unknown reason'}`, kind: 'warning', retry: true };
}

/** Apply settings to a session through the pane's lock flow (never forces a foreign lock). */
export async function applyNow(sessionId: string, settings: SerialSettings): Promise<boolean> {
  const s = await attempt(() => api().getSession(sessionId), 'Apply settings');
  if (!s) return false;
  const ls = act.lockState(s);
  if (ls === 'other') {
    toast('The config lock is held by another client; release it from the terminal pane first', 'error');
    return false;
  }
  let took = false;
  if (ls === 'none') {
    if (!(await act.acquireLock(s))) return false;
    took = true;
  }
  const ok = await act.applySettings(s, settings);
  if (took) await act.releaseLock(s);
  if (ok) toast(`Applied ${formatSerial(settings)} to the open session`, 'success');
  return ok;
}

/** PATCH adapter defaults; reports whether the open session picked them up and offers "Apply now". */
export async function saveAdapterSettings(a: Adapter, settings: SerialSettings): Promise<Adapter | undefined> {
  const r = await attempt<AdapterPatchResult>(() => api().patchAdapter(a.id, { settings }), 'Serial defaults');
  if (!r) return undefined;
  const { live, ...ad } = r;
  upsertAdapter(ad);
  const d = describeLive(live, a.name, settings);
  toast(d.text, d.kind, d.retry ? 8000 : undefined);
  if (d.retry && live?.session_id) {
    const sid = live.session_id;
    const ok = await confirmDialog({
      title: 'Saved as default; not applied',
      body: (
        <p>
          {a.name} now defaults to <b class="mono">{formatSerial(settings)}</b>, but the open session is still running at its old speed
          ({live.reason}). Apply to the open session now?
        </p>
      ),
      confirmLabel: 'Apply now',
    });
    if (ok) await applyNow(sid, settings);
  }
  return ad;
}

interface DetectFormProps {
  name: string;
  run: (probe: boolean) => Promise<BaudDetectResult>;
  close: (r: SerialSettings | null) => void;
}

export function BaudDetectForm({ name, run, close }: DetectFormProps) {
  const [probe, setProbe] = useState(false);
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<BaudDetectResult | null>(null);
  const [err, setErr] = useState('');
  const go = async () => {
    setBusy(true);
    setErr('');
    try {
      setRes(await run(probe));
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  const accept = (c: BaudCandidate) => res && close({ ...res.original, baud: c.baud });
  return (
    <div>
      <h2 class="dlg-title">Auto-detect baud — {name}</h2>
      <div class="dlg-body">
        <p class="muted small">
          Listens passively at each common rate and scores the output. Nothing is sent unless you tick the box below. The port is restored afterwards.
        </p>
        <label class="field-inline">
          <input type="checkbox" checked={probe} onChange={(e) => setProbe(e.currentTarget.checked)} aria-label="send one CR" /> Send one CR per rate (probe)
        </label>
        {err && <div class="callout callout-err">{err}</div>}
        {res && (
          <div>
            {res.candidates.length === 0 || !res.recommended ? <p class="muted">No confident match{res.reason ? ` (${res.reason})` : ''}.</p> : null}
            <table class="table">
              <thead>
                <tr>
                  <th>Baud</th>
                  <th>Score</th>
                  <th>Bytes</th>
                  <th>Preview</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {res.candidates.slice(0, 5).map((c, i) => (
                  <tr key={c.baud}>
                    <td class="mono">
                      {c.baud}
                      {res.recommended?.baud === c.baud && <span class="badge badge-new">best</span>}
                    </td>
                    <td>{c.score.toFixed(2)}</td>
                    <td>{c.bytes}</td>
                    <td class="mono small">{c.preview.slice(0, 40)}</td>
                    <td>
                      <button class={`btn btn-xs${i === 0 ? ' btn-primary' : ''}`} onClick={() => accept(c)} aria-label={`Accept ${c.baud}`}>
                        Accept
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close(null)}>
          Close
        </button>
        <button type="button" class="btn btn-primary" disabled={busy} onClick={go}>
          {busy ? 'Detecting…' : res ? 'Detect again' : 'Detect'}
        </button>
      </div>
    </div>
  );
}

/** Open the detect dialog; Accept saves the chosen baud as adapter default and applies it live. */
export async function detectBaudFlow(a: Adapter): Promise<void> {
  const chosen = await openDialog<SerialSettings | null>(
    (close) => <BaudDetectForm name={a.name} run={(probe) => api().detectBaud(a.id, { allow_probe: probe })} close={close} />,
    null,
  );
  if (chosen) await saveAdapterSettings(a, chosen);
}
