// Operations section: Health, Storage & Retention, Backup & Restore,
// Diagnostics, Updates, Plugins, System. Default export for the view router.

import type { ComponentType } from 'preact';
import { segmentRef } from '../../state/route';
import { BackupTab } from './BackupTab';
import { DiagnosticsTab } from './DiagnosticsTab';
import { HealthTab } from './HealthTab';
import { PluginsTab } from './PluginsTab';
import { StorageTab } from './StorageTab';
import { SystemTab } from './SystemTab';
import { UpdatesTab } from './UpdatesTab';
import './ops.css';

export interface OpsTab {
  id: string;
  label: string;
  component: ComponentType;
}

export const OPS_TABS: OpsTab[] = [
  { id: 'health', label: 'Health', component: HealthTab },
  { id: 'storage', label: 'Storage & Retention', component: StorageTab },
  { id: 'backup', label: 'Backup & Restore', component: BackupTab },
  { id: 'diagnostics', label: 'Diagnostics', component: DiagnosticsTab },
  { id: 'updates', label: 'Updates', component: UpdatesTab },
  { id: 'plugins', label: 'Plugins', component: PluginsTab },
  { id: 'system', label: 'System', component: SystemTab },
];

const KEY = 'csd.ops.tab';

function initialTab(): string {
  try {
    const v = globalThis.localStorage?.getItem(KEY);
    if (v && OPS_TABS.some((t) => t.id === v)) return v;
  } catch {
    /* storage blocked */
  }
  return 'health';
}

/** Selected sub-tab: `#/ops/<tab>`; falls back to the last tab remembered in this browser. */
export const opsTab = segmentRef<string>(OPS_TABS.map((t) => t.id), initialTab);

export function selectOpsTab(id: string): void {
  if (!OPS_TABS.some((t) => t.id === id)) return;
  opsTab.value = id;
  try {
    globalThis.localStorage?.setItem(KEY, id);
  } catch {
    /* ignore */
  }
}

export default function Operations({ tab }: { tab?: string } = {}) {
  const cur = OPS_TABS.find((t) => t.id === (tab ?? opsTab.value)) ?? OPS_TABS[0]!;
  const Cur = cur.component;
  const onKey = (e: KeyboardEvent) => {
    if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
    const i = OPS_TABS.indexOf(cur);
    const n = OPS_TABS[(i + (e.key === 'ArrowRight' ? 1 : OPS_TABS.length - 1)) % OPS_TABS.length]!;
    selectOpsTab(n.id);
    e.preventDefault();
    (e.currentTarget as HTMLElement).querySelector<HTMLButtonElement>(`#ops-tab-${n.id}`)?.focus();
  };
  return (
    <div class="view ops">
      <header class="view-head">
        <h1>Operations</h1>
      </header>
      <div class="ops-tabs" role="tablist" aria-label="Operations" onKeyDown={onKey}>
        {OPS_TABS.map((t) => (
          <button
            key={t.id}
            id={`ops-tab-${t.id}`}
            role="tab"
            aria-selected={t.id === cur.id}
            aria-controls="ops-panel"
            tabIndex={t.id === cur.id ? 0 : -1}
            class={t.id === cur.id ? 'on' : ''}
            onClick={() => selectOpsTab(t.id)}
          >
            {t.label}
          </button>
        ))}
      </div>
      <div id="ops-panel" role="tabpanel" aria-labelledby={`ops-tab-${cur.id}`}>
        <Cur key={cur.id} />
      </div>
    </div>
  );
}

export { Operations };
