// Glue between terminal panes and src/features/terminal-plus. Loaded lazily by
// TerminalPane (dynamic import), so the highlighter, CLI assist/library,
// replay, log search and the extended export live in their own chunk.
//
// Per pane: the session vendor (GET /sessions/{id}/vendor) selects highlight
// rules (GET /vendors/{id}/highlight, generic rules otherwise); RX output goes
// through the streaming highlighter; keystrokes feed the CLI assist line model
// (POST /cli/complete) whose popup is driven by Tab / arrows / Esc /
// Ctrl+Space.

import { effect, signal, type Signal } from '@preact/signals';
import '../features/terminal-plus/terminal-plus.css';
import { TerminalPlusApi, type SessionVendor } from '../features/terminal-plus/api';
import { CliAssistModel } from '../features/terminal-plus/cli/assist';
import { CliAssist, cursorAnchor } from '../features/terminal-plus/cli/CliAssist';
import { CliLibraryPanel } from '../features/terminal-plus/cli/CliLibraryPanel';
import { openExportDialog } from '../features/terminal-plus/export/ExportDialog';
import { createHighlighter, type Highlighter } from '../features/terminal-plus/highlight/highlighter';
import { openReplayDialog } from '../features/terminal-plus/replay/ReplayPlayer';
import { LogSearch } from '../features/terminal-plus/search/LogSearch';
import { loadHighlightRules, loadSessionVendor } from '../features/terminal-plus/vendor';
import type { Session } from '../api/types';
import { api, services } from '../state/services';
import { effectiveTimeZone } from '../state/settings';
import { openDialog } from '../ui/dialogs';
import type { TermController } from './controller';
import { liveVendors } from './identity';

const KEY = 'csd.termplus';

export interface PlusPrefs {
  highlight: boolean;
  assist: boolean;
}

function loadPrefs(): PlusPrefs {
  try {
    const v = JSON.parse(localStorage.getItem(KEY) ?? '{}') as Partial<PlusPrefs>;
    // Command assist is opt-in: its popup takes Tab / arrows / Esc, which
    // otherwise go to the device (Tab completion, history recall).
    return { highlight: v.highlight !== false, assist: v.assist === true };
  } catch {
    return { highlight: true, assist: false };
  }
}

/** Shared across panes (and remembered per browser). */
export const plusPrefs = signal<PlusPrefs>(loadPrefs());

export function setPlusPrefs(p: Partial<PlusPrefs>): void {
  plusPrefs.value = { ...plusPrefs.value, ...p };
  try {
    localStorage.setItem(KEY, JSON.stringify(plusPrefs.value));
  } catch {
    /* storage unavailable */
  }
}

export interface PanePlus {
  readonly api: TerminalPlusApi;
  readonly assist: CliAssistModel;
  readonly highlighter: Highlighter;
  readonly vendor: Signal<SessionVendor | null>;
  setHighlight(on: boolean): void;
  setAssist(on: boolean): void;
  dispose(): void;
}

export interface AttachOptions {
  /** Type into the session like the user (goes through the broadcast router). */
  send(text: string): void;
  sessionKind?: Session['kind'];
  tpApi?: TerminalPlusApi;
}

/** How often a visible pane re-reads the live vendor/hostname of its session. */
export const VENDOR_POLL_MS = 10_000;

/** Wire highlighter + command assist into one pane's controller. */
export function attachPlus(ctl: TermController, o: AttachOptions): PanePlus {
  const tpApi = o.tpApi ?? new TerminalPlusApi(api());
  const prefs = plusPrefs.value;
  const highlighter = createHighlighter(undefined, { enabled: prefs.highlight });
  ctl.setRxWriter((target) => highlighter.attach(target));
  const assist = new CliAssistModel({ api: tpApi, send: o.send, sessionKind: o.sessionKind });
  assist.active.value = prefs.assist;
  const untap = ctl.addInputTap((d) => assist.onInput(d));
  // After a reconnect or a gap the device-side line is unknown: never accept against a stale model.
  let lastGap = ctl.lastGap.value;
  let lastStatus = ctl.status.value;
  const unwatch = effect(() => {
    const st = ctl.status.value;
    const gap = ctl.lastGap.value;
    if ((lastStatus === 'open' && st !== 'open') || gap !== lastGap) assist.tracker.invalidate();
    lastGap = gap;
    lastStatus = st;
  });
  ctl.setKeyHook((e) => assist.handleKey(e));
  const vendor = signal<SessionVendor | null>(null);
  let disposed = false;
  const publish = (v: SessionVendor | null) => {
    const { [ctl.sessionId]: _old, ...rest } = liveVendors.value;
    if (v) rest[ctl.sessionId] = v;
    if (JSON.stringify(rest) !== JSON.stringify(liveVendors.value)) liveVendors.value = rest;
  };
  const apply = async (v: SessionVendor | null, force = false) => {
    const changed = force || vendor.value?.vendor !== v?.vendor || vendor.value?.platform !== v?.platform;
    if (JSON.stringify(vendor.value) !== JSON.stringify(v)) vendor.value = v;
    publish(v);
    if (changed) {
      assist.setVendor(v);
      const rules = await loadHighlightRules(tpApi, v?.vendor);
      if (!disposed) highlighter.setRules(rules);
    }
  };
  void (async () => {
    const v = await loadSessionVendor(tpApi, ctl.sessionId);
    if (disposed) return;
    await apply(v, true);
  })();
  // Identification is perpetual on the server (renames, resets, swapped equipment):
  // refresh while this pane is visible.
  const poll = setInterval(() => {
    if (disposed || document.visibilityState === 'hidden') return;
    void (async () => {
      let v: SessionVendor | null;
      try {
        const r = await tpApi.sessionVendor(ctl.sessionId);
        v = r?.vendor ? r : null;
      } catch {
        return; // keep what we have
      }
      if (!disposed) await apply(v);
    })();
  }, VENDOR_POLL_MS);
  return {
    api: tpApi,
    assist,
    highlighter,
    vendor,
    setHighlight(on) {
      highlighter.setEnabled(on);
      setPlusPrefs({ highlight: on });
    },
    setAssist(on) {
      assist.active.value = on;
      setPlusPrefs({ assist: on });
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      clearInterval(poll);
      publish(null);
      untap();
      unwatch();
      ctl.setKeyHook(null);
      ctl.setRxWriter(null);
      assist.dispose();
    },
  };
}

/** Command-suggestion popup anchored at the terminal cursor. */
export function PlusOverlay({ plus, ctl, host }: { plus: PanePlus; ctl: TermController; host: HTMLElement | null }) {
  // Re-render on line changes; the anchor follows the cursor.
  void plus.assist.tracker.state.value;
  const screen = host?.querySelector<HTMLElement>('.xterm-screen');
  return <CliAssist model={plus.assist} anchor={cursorAnchor(screen, ctl.term)} />;
}

/** CLI library side panel in a wide dialog; Insert/Send type into the pane. */
export function openCliLibrary(plus: PanePlus, o: { send(text: string): void; disabled?: boolean }): Promise<void> {
  const v = plus.vendor.value;
  return openDialog<void>(
    (close) => (
      <CliLibraryPanel
        api={plus.api}
        vendor={v?.vendor}
        platform={v?.platform}
        disabled={o.disabled}
        onInsert={(t) => {
          plus.assist.typeText(t);
          close();
        }}
        onSend={(t) => {
          plus.assist.typeText(t, true);
          close();
        }}
        onClose={() => close()}
      />
    ),
    undefined,
    { wide: true },
  );
}

export function openReplay(s: Session): Promise<void> {
  return openReplayDialog({ sessionId: s.id, title: s.title, tz: effectiveTimeZone(), createTerminal: services().createTerminal });
}

export function openLogSearch(s?: Session): Promise<void> {
  return openDialog<void>(
    (close) => (
      <div aria-label="Search logs">
        <h2 class="dlg-title">Search logs</h2>
        <LogSearch
          tz={effectiveTimeZone()}
          initial={s ? { sessionIds: [s.id] } : undefined}
          onOpenReplay={(sessionId, ts) => {
            close();
            void openReplayDialog({ sessionId, at: ts, tz: effectiveTimeZone(), createTerminal: services().createTerminal });
          }}
        />
        <div class="dlg-actions">
          <button class="btn" onClick={() => close()}>
            Close
          </button>
        </div>
      </div>
    ),
    undefined,
    { wide: true },
  );
}

/** Server log export (text/raw/csl/asciicast; time range or between bookmarks). */
export function openLogExport(s: Session, download?: (url: string) => void): Promise<string | null> {
  return openExportDialog({ sessionId: s.id, title: s.title, tz: effectiveTimeZone() }, download);
}
