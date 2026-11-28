import { refreshSessions, removeSession, sessionLabel, sessions } from '../state/data';
import { popouts } from '../state/popouts';
import { api } from '../state/services';
import { effectiveTimeZone } from '../state/settings';
import { attempt } from '../state/toasts';
import { openTarget } from '../state/workspace';
import * as act from '../terminal/sessionActions';
import { Icon } from '../ui/Icon';
import { formatDateTime, formatSerial, shortId } from '../util/format';

export function SessionsView() {
  const list = [...sessions.value].sort((a, b) => a.title.localeCompare(b.title));
  const me = api().clientId;
  const tz = effectiveTimeZone();
  return (
    <div class="view">
      <header class="view-head">
        <h1>Sessions</h1>
        <span class="muted small">Broker-owned; they keep running (and logging) when no browser is attached.</span>
        <span class="spacer" />
        <button class="btn btn-sm" onClick={() => attempt(refreshSessions, 'Refresh')}>
          <Icon name="refresh" /> Refresh
        </button>
      </header>
      <section class="card flush">
        <table class="table">
          <thead>
            <tr>
              <th>Session</th>
              <th>Kind</th>
              <th>State</th>
              <th>TX mode</th>
              <th>Config lock</th>
              <th>Logging</th>
              <th>Clients</th>
              <th>Created</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.map((s) => {
              const l = sessionLabel(s);
              const lock = act.lockState(s, me);
              return (
                <tr key={s.id}>
                  <td>
                    <span class="strong">{l.title}</span>
                    {l.adapter && <span class="muted mono small"> {l.adapter}</span>}
                    {s.settings && (
                      <span class="muted mono small" title="Live port settings"> {formatSerial(s.settings)}</span>
                    )}
                    {popouts.value.has(s.id) && <span class="badge">popped out</span>}
                  </td>
                  <td class="small">{s.kind}</td>
                  <td>
                    <span class={`state state-${s.state}`}>{s.state}</span>
                  </td>
                  <td class="small">
                    {s.tx_mode}
                    {s.tx_mode === 'exclusive' && <span class="muted"> ({act.txOwnerLabel(s, me)})</span>}
                  </td>
                  <td class="small">{lock === 'none' ? <span class="muted">free</span> : lock === 'mine' ? 'you' : `${s.config_lock?.source} ${shortId(s.config_lock?.holder)}`}</td>
                  <td>{s.logging ? <span class="badge badge-log">LOG</span> : <span class="muted small">off</span>}</td>
                  <td class="small" title={(s.clients ?? []).map((c) => `${c.source} ${c.client_id}`).join('\n')}>
                    {(s.clients ?? []).length}
                    {(s.clients ?? []).some((c) => c.client_id === me) && <span class="muted"> (incl. you)</span>}
                  </td>
                  <td class="small mono">{formatDateTime(s.created_at, tz)}</td>
                  <td class="actions">
                    <button class="btn btn-xs" disabled={s.state === 'closed'} onClick={() => attempt(() => openTarget({ kind: s.kind, target: s.target, title: s.title }), 'Open')}>
                      Show
                    </button>
                    <button
                      class="icon-btn"
                      title="Close session…"
                      onClick={async () => {
                        if (await act.closeSession(s)) removeSession(s.id);
                      }}
                    >
                      <Icon name="x" />
                    </button>
                  </td>
                </tr>
              );
            })}
            {list.length === 0 && (
              <tr>
                <td colSpan={9} class="muted">
                  No sessions. Open one from Adapters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </section>
    </div>
  );
}
