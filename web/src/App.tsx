import { useEffect } from 'preact/hooks';
import { matchShortcut } from './shortcuts/shortcuts';
import { broadcastOn, broadcastSelection, toggleBroadcast } from './state/broadcast';
import { paletteOpen, runShortcut, settingsOpen } from './state/commands';
import { adapters, backendOnline, loadError, refreshAll, systemInfo } from './state/data';
import { popouts } from './state/popouts';
import { settings, updateSettings } from './state/settings';
import { applyRoute, parseHash, subRoute, syncHash } from './state/route';
import { currentView } from './state/workspace';
import { isAdmin, me, signOut } from './state/auth';
import { AccountView } from './features/auth/AccountView';
import { UsersView } from './features/auth/UsersView';
import { Palette } from './palette/Palette';
import { Workspace } from './terminal/Workspace';
import { DialogHost, dialogs } from './ui/dialogs';
import { Icon } from './ui/Icon';
import { SettingsModal } from './ui/SettingsModal';
import { ToastHost } from './ui/Toasts';
import { AdaptersView } from './views/AdaptersView';
import { DevicesView } from './views/DevicesView';
import { EventsView } from './views/EventsView';
import { HealthView } from './views/HealthView';
import { Placeholder, SettingsView } from './views/Placeholder';
import { resolveViewId, viewById, visibleViews } from './views/registry';
import { featureAvailable, FeatureView, LazySlot } from './views/FeatureView';
import { SessionsView } from './views/SessionsView';
import { UsbView } from './views/UsbView';
import { WorkspacesView } from './views/WorkspacesView';
import { formatCombo } from './shortcuts/shortcuts';

export const REFRESH_MS = 5000;

/** Shell widgets from feature modules (lazy; absent modules render nothing). Paths are relative to views/FeatureView.tsx. */
export const APPROVAL_BADGE = '../features/policy/ApprovalBadge.tsx';
export const PENDING_BANNER = '../features/settings/pending.tsx';

export function openApprovals(): void {
  currentView.value = 'approvals';
}

/** Global shortcut handler (capture phase so it works over inputs too). */
export function onGlobalKey(e: KeyboardEvent): void {
  if (dialogs.value.length > 0 || settingsOpen.value) return;
  const a = matchShortcut(settings.value.bindings, e);
  if (!a) return;
  if (paletteOpen.value && a !== 'palette') return;
  e.preventDefault();
  e.stopPropagation();
  runShortcut(a);
}

/** Sidebar footer: who is signed in, link to the Account page, Sign out. */
export function UserChip() {
  const m = me.value;
  if (!m) return null;
  return (
    <div class="user-chip">
      <button class="user-chip-name" title="Account" onClick={() => (currentView.value = 'account')}>
        <Icon name="info" />
        <span class="user-chip-text">
          <b>{m.display_name || m.username}</b>
          <span class="muted small">{m.role}</span>
        </span>
      </button>
      <button class="icon-btn" title="Sign out" aria-label="Sign out" onClick={() => void signOut()}>
        <Icon name="x" />
      </button>
    </div>
  );
}

function Sidebar() {
  const fresh = adapters.value.filter((a) => !a.configured).length;
  const views = visibleViews(isAdmin.value);
  const sections: [string, string][] = [
    ['console', 'Console'],
    ['inventory', 'Inventory'],
    ['tools', 'Tools & automation'],
    ['system', 'System'],
    ['later', 'Coming later'],
  ];
  return (
    <nav class="sidebar" aria-label="Main">
      <div class="brand">
        <span class="brand-mark">▍</span>
        <span>csd</span>
        <span class="muted small">{systemInfo.value?.hostname ?? ''}</span>
      </div>
      {sections.filter(([sec]) => views.some((v) => v.section === sec)).map(([sec, title]) => (
        <div class="nav-sec">
          <div class="nav-title">{title}</div>
          {views.filter((v) => v.section === sec).map((v) => (
            <button class={`nav-item${resolveViewId(currentView.value) === v.id ? ' on' : ''}${v.milestone || (v.feature && !featureAvailable(v.feature)) ? ' later' : ''}`} onClick={() => (currentView.value = v.id)} aria-current={resolveViewId(currentView.value) === v.id ? 'page' : undefined}>
              <Icon name={v.icon} />
              <span>{v.label}</span>
              {v.id === 'adapters' && fresh > 0 && <span class="badge badge-new">{fresh}</span>}
              {v.id === 'terminals' && popouts.value.size > 0 && <span class="badge">{popouts.value.size}⧉</span>}
              {v.milestone && <span class="ms">{v.milestone}</span>}
            </button>
          ))}
        </div>
      ))}
      <UserChip />
    </nav>
  );
}

function TopBar() {
  const theme = settings.value.theme;
  const next = theme === 'light' ? 'dark' : theme === 'dark' ? 'auto' : 'light';
  const on = broadcastOn.value;
  const n = broadcastSelection.value.size;
  return (
    <header class="topbar">
      <button class="palette-trigger" onClick={() => (paletteOpen.value = true)} aria-label="Open command palette">
        <Icon name="search" />
        <span>Search or type a command…</span>
        <kbd>{formatCombo(settings.value.bindings.palette)}</kbd>
      </button>
      <span class="spacer" />
      <LazySlot path={APPROVAL_BADGE} name="ApprovalBadge" props={{ onOpen: openApprovals }} />
      {backendOnline.value === false && (
        <span class="badge badge-err" title={loadError.value ?? ''}>
          API offline
        </span>
      )}
      <button
        class={`bcast-btn${on ? ' on' : ''}`}
        onClick={() => toggleBroadcast()}
        title={`Toggle broadcast input (${formatCombo(settings.value.bindings.broadcastToggle)})`}
        aria-pressed={on}
      >
        <Icon name="broadcast" />
        {on ? `BROADCAST ON · ${n}` : 'Broadcast'}
      </button>
      <button class="icon-btn" title={`Theme: ${theme} (click for ${next})`} onClick={() => updateSettings({ theme: next })}>
        <Icon name={theme === 'light' ? 'sun' : theme === 'dark' ? 'moon' : 'auto'} />
      </button>
      <button class="icon-btn" title="Preferences & shortcuts" onClick={() => (settingsOpen.value = true)}>
        <Icon name="sliders" />
      </button>
    </header>
  );
}

export function BroadcastBanner() {
  if (!broadcastOn.value) return null;
  const n = broadcastSelection.value.size;
  return (
    <div class="bcast-banner" role="alert">
      <Icon name="broadcast" size={16} />
      <b>BROADCAST INPUT IS ON</b>
      <span>
        Keystrokes typed into any of the <b>{n}</b> selected (red-bordered) pane{n === 1 ? '' : 's'} are sent to all of them.
        {n === 0 && ' No panes selected yet — tick the checkbox in pane headers.'}
      </span>
      <span class="spacer" />
      <button class="btn btn-sm" onClick={() => toggleBroadcast(false)}>
        Turn off
      </button>
    </div>
  );
}

function MainView() {
  const id = currentView.value;
  if (id === 'terminals') return null; // workspace is always mounted to keep terminals alive
  switch (id) {
    case 'adapters':
      return <AdaptersView />;
    case 'devices':
      return <DevicesView />;
    case 'sessions':
      return <SessionsView />;
    case 'workspaces':
      return <WorkspacesView />;
    case 'events':
      return <EventsView />;
    case 'usb':
      return <UsbView />;
    case 'account':
      return <AccountView />;
    case 'users':
      return isAdmin.value ? <UsersView /> : <Placeholder view={{ id, label: 'Users & Access', icon: 'lock', section: 'later', blurb: 'Requires the admin role.' }} />;
    default: {
      const v = viewById(id);
      if (v?.feature) return <FeatureView key={id} view={v} fallback={v.id === 'settings' ? <SettingsView /> : v.id === 'ops' ? <HealthView /> : undefined} />;
      return v ? <Placeholder view={v} /> : <Placeholder view={{ id, label: id, icon: 'info', section: 'later' }} />;
    }
  }
}

export function App() {
  useEffect(() => {
    void refreshAll();
    const t = setInterval(() => void refreshAll(), REFRESH_MS);
    window.addEventListener('keydown', onGlobalKey, true);
    return () => {
      clearInterval(t);
      window.removeEventListener('keydown', onGlobalKey, true);
    };
  }, []);
  // Hash routing: `#/<view>/<sub…>` (survives reload, deep-linkable). Sub-tabs are
  // bound by the pages through state/route.ts `useSubTab`.
  useEffect(() => {
    const fromHash = () => {
      const { view, sub } = parseHash(location.hash);
      if (view && viewById(view)) applyRoute(view, sub);
    };
    fromHash();
    window.addEventListener('hashchange', fromHash);
    return () => window.removeEventListener('hashchange', fromHash);
  }, []);
  useEffect(syncHash, [currentView.value, subRoute.value]);

  const term = currentView.value === 'terminals';
  return (
    <div class={`app${broadcastOn.value ? ' broadcasting' : ''}`}>
      <Sidebar />
      <div class="main">
        <TopBar />
        <BroadcastBanner />
        {/* Pending auto-revert changes (listeners/network): shown on every view, re-checked on navigation. */}
        <LazySlot key={resolveViewId(currentView.value)} path={PENDING_BANNER} name="PendingChangesBanner" />
        <div class="content">
          <div class={`term-area${term ? '' : ' hidden'}`}>
            <Workspace />
          </div>
          {!term && (
            <div class="view-area">
              <MainView />
            </div>
          )}
        </div>
      </div>
      {paletteOpen.value && <Palette />}
      {settingsOpen.value && <SettingsModal />}
      <DialogHost />
      <ToastHost />
    </div>
  );
}
