// "Policy & Automation" page: approvals, risk rules, maintenance windows,
// redaction, triggers, notifications, scripts and the combined timeline.

import { useEffect, useState } from 'preact/hooks';
import { useSubTab } from '../../state/route';
import { ApprovalsTab } from './Approvals';
import { pendingCount, subscribeApprovals } from './approvalsStore';
import { MaintenanceWindowsTab } from './MaintenanceWindows';
import { NotificationsTab } from './Notifications';
import { RedactionTab } from './Redaction';
import { RiskRulesTab } from './RiskRules';
import { ScriptsTab } from './Scripts';
import { TimelineTab } from './Timeline';
import { TriggersTab } from './Triggers';
import { Tabs } from './lib/ui';

export { ApprovalBadge } from './ApprovalBadge';

export type PolicyTab = 'approvals' | 'risk' | 'windows' | 'redaction' | 'triggers' | 'notifications' | 'scripts' | 'timeline';

export const POLICY_TABS: { id: PolicyTab; label: string }[] = [
  { id: 'approvals', label: 'Approvals' },
  { id: 'risk', label: 'Risk rules' },
  { id: 'windows', label: 'Maintenance windows' },
  { id: 'redaction', label: 'Redaction' },
  { id: 'triggers', label: 'Triggers' },
  { id: 'notifications', label: 'Notifications' },
  { id: 'scripts', label: 'Scripts' },
  { id: 'timeline', label: 'Timeline' },
];

const POLICY_TAB_IDS: readonly PolicyTab[] = POLICY_TABS.map((t) => t.id);

export function PolicyPage({ initialTab = 'approvals' }: { initialTab?: PolicyTab }) {
  const [tab, setTab] = useSubTab(POLICY_TAB_IDS, initialTab);
  const [focusWindow, setFocusWindow] = useState<string | undefined>();
  // Keep the pending count live for the tab badge, whichever tab is open.
  useEffect(() => subscribeApprovals(), []);
  const openWindow = (id: string) => {
    setFocusWindow(id);
    setTab('windows');
  };
  return (
    <div class="view">
      <header class="view-head">
        <h1>Policy &amp; Automation</h1>
      </header>
      <Tabs
        label="Policy sections"
        tabs={POLICY_TABS.map((t) => (t.id === 'approvals' ? { ...t, badge: pendingCount.value } : t))}
        active={tab}
        onChange={(id) => {
          setTab(id as PolicyTab);
          if (id !== 'windows') setFocusWindow(undefined);
        }}
      />
      <div role="tabpanel">
        {tab === 'approvals' && <ApprovalsTab />}
        {tab === 'risk' && <RiskRulesTab onOpenWindow={openWindow} />}
        {tab === 'windows' && <MaintenanceWindowsTab focusId={focusWindow} />}
        {tab === 'redaction' && <RedactionTab />}
        {tab === 'triggers' && <TriggersTab />}
        {tab === 'notifications' && <NotificationsTab />}
        {tab === 'scripts' && <ScriptsTab />}
        {tab === 'timeline' && <TimelineTab />}
      </div>
    </div>
  );
}

export default PolicyPage;
