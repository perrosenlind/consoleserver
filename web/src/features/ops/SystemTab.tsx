// System: info, csd service status/restart, reboot/shutdown with a reason and
// typed confirmation.

import { useState } from 'preact/hooks';
import { toast } from '../../state/toasts';
import { Icon } from '../../ui/Icon';
import { confirmDialog, openDialog } from '../../ui/dialogs';
import { formatDuration, parseGoDuration, relativeTime } from '../../util/format';
import { ops, type ServiceState } from './api';
import { Empty, LoadError, attemptOk, Status, When, toneFor, useLoad } from './ui';

export const RESTART_NOTE: Record<string, string> = {
  'csd-app': 'The Web UI and API restart; this page reconnects in a few seconds. Consoles are not affected.',
  'csd-broker': 'Sessions are restored from the agent ring and resume; clients reconnect.',
  'csd-agent': 'Serial ports close and reopen. Console output during the restart can be lost.',
  'csd-recovery': 'Restarts the recovery service only.',
};

export function serviceName(s: ServiceState): string {
  return (s.unit ?? s.name).replace(/\.service$/, '');
}

export interface PowerChoice {
  reason: string;
}

export function powerDialog(action: 'reboot' | 'shutdown', host: string): Promise<PowerChoice | null> {
  return openDialog<PowerChoice | null>((close) => <PowerBody action={action} host={host} close={close} />, null);
}

function PowerBody({ action, host, close }: { action: 'reboot' | 'shutdown'; host: string; close: (v: PowerChoice | null) => void }) {
  const [reason, setReason] = useState('');
  const [typed, setTyped] = useState('');
  const word = action.toUpperCase();
  const ok = reason.trim().length >= 3 && typed.trim().toUpperCase() === word;
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (ok) close({ reason: reason.trim() });
      }}
    >
      <h2 class="dlg-title">
        {action === 'reboot' ? 'Reboot' : 'Shut down'} {host}?
      </h2>
      <div class="dlg-body">
        {action === 'reboot' ? (
          <p>All console sessions disconnect while the host restarts (typically 1–2 minutes). Persistent state such as background logging is restored after boot.</p>
        ) : (
          <p class="warn-text">
            <Icon name="warn" /> The host powers off. It can only be started again with physical access (power cycle). All consoles and services stop.
          </p>
        )}
        <label class="field">
          <span>Reason (recorded)</span>
          <input autoFocus aria-label="Reason" value={reason} onInput={(e) => setReason((e.currentTarget as HTMLInputElement).value)} />
        </label>
        <label class="field">
          <span>
            Type <b>{word}</b> to confirm
          </span>
          <input aria-label="confirmation text" value={typed} onInput={(e) => setTyped((e.currentTarget as HTMLInputElement).value)} />
        </label>
      </div>
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={() => close(null)}>
          Cancel
        </button>
        <button type="submit" class="btn btn-danger" disabled={!ok}>
          {action === 'reboot' ? 'Reboot now' : 'Shut down now'}
        </button>
      </div>
    </form>
  );
}

export async function power(action: 'reboot' | 'shutdown', host: string): Promise<boolean> {
  const c = await powerDialog(action, host);
  if (!c) return false;
  if (!(await attemptOk(() => ops.power(action, c.reason), action === 'reboot' ? 'Reboot' : 'Shutdown'))) return false;
  toast(action === 'reboot' ? 'Reboot requested; the UI reconnects when the host is back' : 'Shutdown requested', 'warning', 10000);
  return true;
}

export async function restartService(s: ServiceState): Promise<boolean> {
  const name = serviceName(s);
  const ok = await confirmDialog({ title: `Restart ${name}?`, body: <p>{RESTART_NOTE[name] ?? 'The service restarts.'}</p>, confirmLabel: 'Restart', danger: name === 'csd-agent' });
  if (!ok) return false;
  if (!(await attemptOk(() => ops.restartService(name), `Restart ${name}`))) return false;
  toast(`Restart of ${name} requested`, 'success');
  return true;
}

export function SystemTab() {
  const info = useLoad(() => ops.systemInfo(), 30000);
  const svcs = useLoad(() => ops.services(), 5000);
  const i = info.data;
  const rows: [string, string | undefined][] = i
    ? [
        ['Hostname', i.hostname],
        ['Version', i.version],
        ['Previous version', i.previous_version],
        ['Recovery', i.recovery_version],
        ['Platform', i.platform],
        ['Model', i.model],
        ['OS', i.os],
        ['Kernel', i.kernel],
        ['Architecture', i.arch],
        ['Serial', i.serial],
        ['Database', i.db],
        ['Timezone', i.timezone],
        ['Uptime', formatDuration(parseGoDuration(i.uptime))],
      ]
    : [];
  return (
    <div>
      <section class="card" aria-labelledby="ops-si-h">
        <div class="ops-toolbar">
          <h2 id="ops-si-h">System</h2>
          <span class="spacer" />
          <button class="btn btn-sm btn-danger" onClick={() => void power('reboot', i?.hostname ?? 'host')}>
            <Icon name="refresh" /> Reboot…
          </button>
          <button class="btn btn-sm btn-danger" onClick={() => void power('shutdown', i?.hostname ?? 'host')}>
            Shut down…
          </button>
        </div>
        <LoadError err={info.err} what="system info" />
        <div class="kv">
          {rows
            .filter(([, v]) => v)
            .map(([k, v]) => (
              <div key={k}>
                <span class="muted">{k}</span> <span class="mono">{v}</span>
              </div>
            ))}
          {i?.boot_time && (
            <div>
              <span class="muted">Booted</span> <When v={i.boot_time} />
            </div>
          )}
        </div>
      </section>
      <section class="card flush" aria-labelledby="ops-ss-h">
        <div class="ops-pad ops-toolbar">
          <h2 id="ops-ss-h">csd services</h2>
          <span class="spacer" />
          <button class="btn btn-sm" aria-label="Refresh services" onClick={() => void svcs.reload()}>
            <Icon name="refresh" />
          </button>
        </div>
        <div class="ops-pad">
          <LoadError err={svcs.err} what="services" />
        </div>
        {(svcs.data ?? []).length === 0 && !svcs.err ? (
          <Empty>No services reported.</Empty>
        ) : (
          <table class="table">
            <thead>
              <tr>
                <th>Unit</th>
                <th>State</th>
                <th>Health</th>
                <th>Version</th>
                <th>Since</th>
                <th class="num">Restarts</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {(svcs.data ?? []).map((s) => (
                <tr key={s.name}>
                  <td class="mono">{s.unit ?? s.name}</td>
                  <td>
                    <Status tone={toneFor(s.active_state ?? s.state)}>{[s.active_state ?? s.state, s.sub_state].filter(Boolean).join(' / ') || 'unknown'}</Status>
                  </td>
                  <td>{s.health ? <Status tone={toneFor(s.health)}>{s.health}</Status> : <span class="muted">—</span>}</td>
                  <td class="mono small">{s.version ?? '—'}</td>
                  <td class="small" title={s.since}>
                    {s.since ? relativeTime(s.since) : '—'}
                  </td>
                  <td class="num">{s.restarts ?? 0}</td>
                  <td class="actions">
                    {s.restartable !== false && (
                      <button class="btn btn-xs" onClick={() => void restartService(s).then((ok) => ok && void svcs.reload())}>
                        <Icon name="refresh" /> Restart
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
