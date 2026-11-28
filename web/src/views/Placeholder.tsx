import { settingsOpen } from '../state/commands';
import { Icon } from '../ui/Icon';
import type { ViewDef } from './registry';

export function Placeholder({ view, notYet = false }: { view: ViewDef; notYet?: boolean }) {
  return (
    <div class="view">
      <header class="view-head">
        <h1>{view.label}</h1>
      </header>
      <section class="card placeholder">
        <Icon name={view.icon} size={28} />
        <h2>{notYet ? 'Not available in this build yet' : `Coming in a later milestone${view.milestone ? ` (${view.milestone})` : ''}`}</h2>
        {view.blurb && <p class="muted">{view.blurb}</p>}
      </section>
    </div>
  );
}

export function SettingsView() {
  return (
    <div class="view">
      <header class="view-head">
        <h1>Settings</h1>
      </header>
      <section class="card">
        <h2>This browser</h2>
        <p class="muted">Theme, timezone display, timestamps, scrollback and keyboard shortcuts.</p>
        <button class="btn btn-primary" onClick={() => (settingsOpen.value = true)}>
          <Icon name="keyboard" /> Preferences &amp; shortcuts…
        </button>
      </section>
      <section class="card placeholder">
        <h2>Server settings — coming in a later milestone</h2>
        <p class="muted">Listeners/HTTPS, retention, risk &amp; redaction rules, backup/restore, updates (§34, §43, §68, §70, §77).</p>
      </section>
    </div>
  );
}
