// Standalone pop-out window: /popout/session/:id renders only that terminal.

import { useEffect } from 'preact/hooks';
import { matchShortcut } from './shortcuts/shortcuts';
import { refreshAll, sessionLabel, sessionsById } from './state/data';
import { CHANNEL } from './state/popouts';
import { settings } from './state/settings';
import { TerminalPane } from './terminal/TerminalPane';
import { getController } from './terminal/registry';
import * as act from './terminal/sessionActions';
import { DialogHost, dialogs } from './ui/dialogs';
import { ToastHost } from './ui/Toasts';

export const POPOUT_PANE = 'popout';

export function PopoutApp({ sessionId }: { sessionId: string }) {
  useEffect(() => {
    void refreshAll();
    const ch = typeof BroadcastChannel === 'function' ? new BroadcastChannel(CHANNEL) : null;
    const bye = () => ch?.postMessage({ t: 'popout-closed', sessionId });
    window.addEventListener('pagehide', bye);
    const onKey = (e: KeyboardEvent) => {
      if (dialogs.value.length) return;
      const a = matchShortcut(settings.value.bindings, e);
      const s = sessionsById.value.get(sessionId);
      const c = getController(POPOUT_PANE);
      if (!a || !s) return;
      if (a === 'bookmark') void act.addBookmark(s, c);
      else if (a === 'loggingToggle') void act.setLogging(s, !s.logging, c);
      else if (a === 'break') void act.sendBreak(s, c);
      else return;
      e.preventDefault();
    };
    window.addEventListener('keydown', onKey, true);
    return () => {
      window.removeEventListener('pagehide', bye);
      window.removeEventListener('keydown', onKey, true);
      ch?.close();
    };
  }, [sessionId]);
  const s = sessionsById.value.get(sessionId);
  useEffect(() => {
    document.title = `${sessionLabel(s).title} — csd`;
  }, [s?.title]);
  return (
    <div class="app popout">
      <TerminalPane paneId={POPOUT_PANE} sessionId={sessionId} standalone />
      <DialogHost />
      <ToastHost />
    </div>
  );
}
