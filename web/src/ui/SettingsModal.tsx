import { useEffect, useState } from 'preact/hooks';
import {
  ACTION_LABELS,
  DEFAULT_BINDINGS,
  eventToCombo,
  findConflicts,
  formatCombo,
  type Bindings,
  type ShortcutAction,
} from '../shortcuts/shortcuts';
import { settingsOpen } from '../state/commands';
import { clampScrollback, settings, serverTimeZone, updateSettings, type Settings, type Theme } from '../state/settings';
import { formatFrameTs, timeZoneOptions } from '../util/format';
import { Icon } from './Icon';

export function SettingsModal() {
  const [draft, setDraft] = useState<Settings>(settings.value);
  const [recording, setRecording] = useState<ShortcutAction | null>(null);
  const [tab, setTab] = useState<'general' | 'keys'>('general');

  const close = () => (settingsOpen.value = false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (recording) {
        e.preventDefault();
        e.stopPropagation();
        if (e.key === 'Escape') {
          setRecording(null);
          return;
        }
        if (e.key === 'Backspace' || e.key === 'Delete') {
          setDraft((d) => ({ ...d, bindings: { ...d.bindings, [recording]: null } }));
          setRecording(null);
          return;
        }
        const c = eventToCombo(e);
        if (!c || !/(Mod|Ctrl|Alt|Meta)\+/.test(c) && !/^F\d+$/.test(c)) return; // require a modifier (or F-key) so typing reaches devices
        setDraft((d) => ({ ...d, bindings: { ...d.bindings, [recording]: c } }));
        setRecording(null);
      } else if (e.key === 'Escape') {
        e.preventDefault();
        close();
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [recording]);

  const conflicts = findConflicts(draft.bindings);
  const conflictSet = new Set(conflicts.flatMap(([a, b]) => [a, b]));
  const save = () => {
    updateSettings({ ...draft, scrollback: clampScrollback(draft.scrollback) });
    close();
  };
  const sample = Date.now() * 1e6;
  const tzOpts = timeZoneOptions();
  const set = <K extends keyof Settings>(k: K, v: Settings[K]) => setDraft({ ...draft, [k]: v });

  return (
    <div class="dlg-backdrop" onMouseDown={(e) => e.target === e.currentTarget && close()}>
      <div class="dlg dlg-wide" role="dialog" aria-label="Settings">
        <h2 class="dlg-title">Preferences</h2>
        <div class="seg">
          <button class={tab === 'general' ? 'on' : ''} onClick={() => setTab('general')}>
            General
          </button>
          <button class={tab === 'keys' ? 'on' : ''} onClick={() => setTab('keys')}>
            Keyboard shortcuts
          </button>
        </div>
        {tab === 'general' ? (
          <div class="form-grid">
            <label class="field">
              <span>Theme</span>
              <div class="seg small">
                {(['light', 'dark', 'auto'] as Theme[]).map((t) => (
                  <button type="button" class={draft.theme === t ? 'on' : ''} onClick={() => set('theme', t)}>
                    <Icon name={t === 'light' ? 'sun' : t === 'dark' ? 'moon' : 'auto'} /> {t[0]!.toUpperCase() + t.slice(1)}
                  </button>
                ))}
              </div>
            </label>
            <label class="field">
              <span>Display timezone</span>
              <select value={draft.timezone} aria-label="Timezone" onChange={(e) => set('timezone', e.currentTarget.value)}>
                <option value="server">Server ({serverTimeZone.value ?? 'unknown → browser'})</option>
                {tzOpts.map((z) => (
                  <option value={z}>{z === 'browser' ? 'Browser local' : z}</option>
                ))}
              </select>
            </label>
            <label class="check">
              <input type="checkbox" checked={draft.timestampsMs} onChange={(e) => set('timestampsMs', e.currentTarget.checked)} />
              Millisecond precision
              <span class="mono muted small">
                {' '}
                e.g. {formatFrameTs(sample, draft.timezone === 'server' ? serverTimeZone.value : draft.timezone, draft.timestampsMs)}
              </span>
            </label>
            <label class="check">
              <input type="checkbox" checked={draft.showTimestamps} onChange={(e) => set('showTimestamps', e.currentTarget.checked)} />
              Show RX timestamps in new terminals by default
            </label>
            <label class="field">
              <span>Scrollback (lines per terminal)</span>
              <input type="number" min={100} max={200000} step={1000} value={draft.scrollback} onInput={(e) => set('scrollback', Number(e.currentTarget.value))} aria-label="Scrollback" />
            </label>
            <label class="field">
              <span>Terminal font size</span>
              <input type="number" min={8} max={32} value={draft.fontSize} onInput={(e) => set('fontSize', Number(e.currentTarget.value))} aria-label="Font size" />
            </label>
            <label class="field">
              <span>BREAK duration</span>
              <select value={draft.breakDuration} aria-label="BREAK duration" onChange={(e) => set('breakDuration', e.currentTarget.value)}>
                {['100ms', '250ms', '500ms', '1s', '2s'].map((d) => (
                  <option value={d}>{d}</option>
                ))}
              </select>
            </label>
            <label class="check">
              <input type="checkbox" checked={draft.confirmBroadcastPaste} onChange={(e) => set('confirmBroadcastPaste', e.currentTarget.checked)} />
              Confirm multi-line paste while broadcasting
            </label>
            <label class="check" title="When on, Option+key sends Esc+key (Meta) instead of the character your keyboard layout produces, e.g. Option+7 = | on Swedish layouts.">
              <input type="checkbox" checked={draft.optionIsMeta} onChange={(e) => set('optionIsMeta', e.currentTarget.checked)} />
              macOS: use Option as Meta key (off = Option types | @ [ ] etc.)
            </label>
          </div>
        ) : (
          <div>
            <p class="muted small">Click a shortcut, then press the new combination (needs Ctrl/Alt/⌘ or an F-key). Backspace clears, Esc cancels.</p>
            <table class="table compact">
              <tbody>
                {(Object.keys(ACTION_LABELS) as ShortcutAction[]).map((a) => (
                  <tr class={conflictSet.has(a) ? 'conflict' : ''}>
                    <td>{ACTION_LABELS[a]}</td>
                    <td>
                      <button class={`kbd-btn ${recording === a ? 'rec' : ''}`} onClick={() => setRecording(recording === a ? null : a)} aria-label={`Shortcut for ${ACTION_LABELS[a]}`}>
                        {recording === a ? 'press keys…' : formatCombo(draft.bindings[a])}
                      </button>
                    </td>
                    <td>
                      {draft.bindings[a] !== DEFAULT_BINDINGS[a] && (
                        <button class="link small" onClick={() => setDraft({ ...draft, bindings: { ...draft.bindings, [a]: DEFAULT_BINDINGS[a] } as Bindings })}>
                          reset
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {conflicts.length > 0 && <div class="field-error">Conflicting shortcuts: {conflicts.map(([a, b, c]) => `${ACTION_LABELS[a]} / ${ACTION_LABELS[b]} (${formatCombo(c)})`).join('; ')}</div>}
            <button class="btn btn-sm" onClick={() => setDraft({ ...draft, bindings: { ...DEFAULT_BINDINGS } })}>
              Reset all to defaults
            </button>
            <p class="muted small">Copy / paste in terminals: Ctrl+Shift+C / Ctrl+Shift+V or right-click.</p>
          </div>
        )}
        <div class="dlg-actions">
          <button class="btn" onClick={close}>
            Cancel
          </button>
          <button class="btn btn-primary" disabled={conflicts.length > 0} onClick={save}>
            Save
          </button>
        </div>
      </div>
    </div>
  );
}
