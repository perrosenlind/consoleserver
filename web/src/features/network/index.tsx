// Network section page: Interfaces · Tools · Services · Captures (§46–56, §79).
// Default export is the page component; the router mounts it for the "network" view.

import { useEffect } from 'preact/hooks';
import { segmentRef } from '../../state/route';
import { Icon } from '../../ui/Icon';
import { CapturesTab } from './CapturesTab';
import { TxBanner, usePoll } from './common';
import { InterfacesTab } from './InterfacesTab';
import { ServicesTab } from './ServicesTab';
import { interfaces, pendingTx, refreshInterfaces, refreshTx } from './state';
import { ToolsTab } from './ToolsTab';
import './network.css';

export const NETWORK_TABS = [
  { id: 'interfaces', label: 'Interfaces', icon: 'network' },
  { id: 'tools', label: 'Tools', icon: 'pulse' },
  { id: 'services', label: 'Services', icon: 'layers' },
  { id: 'captures', label: 'Captures', icon: 'capture' },
] as const;

export type NetworkTabId = (typeof NETWORK_TABS)[number]['id'];

const KEY = 'csd.network.tab';

function loadTab(): NetworkTabId {
  try {
    const v = globalThis.localStorage?.getItem(KEY);
    if (v && NETWORK_TABS.some((t) => t.id === v)) return v as NetworkTabId;
  } catch {
    /* storage unavailable */
  }
  return 'interfaces';
}

/** Selected top tab: `#/network/<tab>`; falls back to the last tab remembered in this browser. */
export const networkTab = segmentRef<NetworkTabId>(NETWORK_TABS.map((t) => t.id), loadTab);

export function setNetworkTab(t: NetworkTabId): void {
  networkTab.value = t;
  try {
    globalThis.localStorage?.setItem(KEY, t);
  } catch {
    /* storage unavailable */
  }
}

export const INTERFACE_POLL_MS = 10_000;

export default function NetworkPage({ tab }: { tab?: NetworkTabId } = {}) {
  useEffect(() => {
    if (tab) setNetworkTab(tab);
    void refreshTx();
  }, []);
  usePoll(refreshInterfaces, INTERFACE_POLL_MS);
  const cur = networkTab.value;
  const mgmt = interfaces.value.filter((i) => i.management).map((i) => i.name);
  return (
    <div class="view net-view">
      <header class="view-head">
        <h1>Network</h1>
        <span class="muted small">
          {interfaces.value.length} interfaces{mgmt.length ? ` · management: ${mgmt.join(', ')}` : ''}
        </span>
        <span class="spacer" />
        {pendingTx.value && (
          <span class="badge badge-err" role="status">
            change pending confirmation
          </span>
        )}
      </header>
      <TxBanner />
      <nav class="net-tabs" role="tablist" aria-label="Network sections">
        {NETWORK_TABS.map((t) => (
          <button role="tab" id={`net-tab-${t.id}`} aria-selected={cur === t.id} aria-controls={`net-panel-${t.id}`} class={`net-tab${cur === t.id ? ' on' : ''}`} onClick={() => setNetworkTab(t.id)}>
            <Icon name={t.icon} /> {t.label}
          </button>
        ))}
      </nav>
      <div role="tabpanel" id={`net-panel-${cur}`} aria-labelledby={`net-tab-${cur}`} class="net-panel">
        {cur === 'interfaces' && <InterfacesTab />}
        {cur === 'tools' && <ToolsTab />}
        {cur === 'services' && <ServicesTab />}
        {cur === 'captures' && <CapturesTab />}
      </div>
    </div>
  );
}

export { NetworkPage };
