// Gates the whole UI on the auth status (ADR-028). Only an authenticated session mounts the
// shell; any other status unmounts it, which clears every poll interval and stream reconnect
// loop in one move. Terminal controllers live in a registry outside the tree, so they are
// disposed explicitly, and open dialogs are dismissed.

import type { ComponentChildren } from 'preact';
import { useEffect } from 'preact/hooks';
import { LoginScreen } from './features/auth/LoginScreen';
import { RestrictedScreen } from './features/auth/RestrictedScreen';
import { authBootError, authStatus, bootAuth, listenAuthChannel } from './state/auth';
import { disposeAll } from './terminal/registry';
import { dialogs } from './ui/dialogs';
import { ToastHost } from './ui/Toasts';

export function dismissAllDialogs(): void {
  for (const d of [...dialogs.value]) d.resolve(d.dismissValue);
}

export function AuthGate({ children, popout = false, onAuthenticated }: { children: ComponentChildren; popout?: boolean; onAuthenticated?: () => void }) {
  useEffect(() => {
    void bootAuth();
    return listenAuthChannel();
  }, []);
  const st = authStatus.value;
  useEffect(() => {
    if (st === 'authenticated') onAuthenticated?.();
    else {
      disposeAll();
      dismissAllDialogs();
    }
  }, [st]);

  if (st === 'authenticated') return <>{children}</>;
  if (st === 'unknown') {
    const err = authBootError.value;
    return (
      <div class="auth-screen">
        <div class="auth-card" role="status">
          <div class="auth-brand">
            <span class="brand-mark">▍</span>
            <span>csd</span>
          </div>
          {err ? (
            <>
              <p class="field-error">Cannot reach the server: {err}</p>
              <button type="button" class="btn" onClick={() => void bootAuth()}>
                Retry
              </button>
            </>
          ) : (
            <p class="muted">Loading…</p>
          )}
        </div>
      </div>
    );
  }
  return (
    <>
      {st === 'restricted' ? <RestrictedScreen /> : <LoginScreen compact={popout} />}
      <ToastHost />
    </>
  );
}
