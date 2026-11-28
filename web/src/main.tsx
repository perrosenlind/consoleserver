import '@xterm/xterm/css/xterm.css';
import './styles/app.css';
import { render } from 'preact';
import { App } from './App';
import { PopoutApp } from './PopoutApp';
import { listenPopoutChannel, loadRestorable, parsePopoutPath } from './state/popouts';
import { bindTheme } from './state/settings';
import { applyThemeToTerminals, disposeAll } from './terminal/registry';
import { flushWorkspace, initWorkspace } from './state/workspace';

bindTheme(document.documentElement, undefined, () => queueMicrotask(applyThemeToTerminals));

const root = document.getElementById('app')!;
const popoutSession = parsePopoutPath(location.pathname);

if (popoutSession) {
  render(<PopoutApp sessionId={popoutSession} />, root);
} else {
  loadRestorable();
  listenPopoutChannel();
  void initWorkspace();
  window.addEventListener('pagehide', () => {
    void flushWorkspace();
    disposeAll();
  });
  render(<App />, root);
}
