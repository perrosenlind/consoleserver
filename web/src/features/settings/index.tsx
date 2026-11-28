// Settings page: server-side configuration (listeners/HTTPS, Serial-over-IP,
// connection profiles, secrets vault, general) plus a shortcut to the
// per-browser preferences modal.

import { useSubTab } from '../../state/route';
import { settingsOpen } from '../../state/commands';
import { Icon } from '../../ui/Icon';
import { Tabs, type TabDef } from '../policy/lib/ui';
import type { LocationLike } from './api';
import { GeneralTab } from './General';
import { ListenersTab } from './Listeners';
import { ProfilesTab } from './Profiles';
import { SecretsTab } from './Secrets';
import { SerialOverIpTab } from './SerialOverIp';
import { WirelessTab } from './Wireless';

export { PendingChangesBanner } from './pending';

export const SETTINGS_TABS: TabDef[] = [
  { id: 'listeners', label: 'Listeners & HTTPS' },
  { id: 'soip', label: 'Serial-over-IP' },
  { id: 'profiles', label: 'SSH/Telnet profiles' },
  { id: 'wireless', label: 'Wireless' },
  { id: 'secrets', label: 'Secrets vault' },
  { id: 'general', label: 'General' },
];

const SETTINGS_TAB_IDS: readonly string[] = SETTINGS_TABS.map((t) => t.id);

export default function SettingsPage({ initialTab = 'listeners', loc }: { initialTab?: string; loc?: LocationLike }) {
  const [tab, setTab] = useSubTab(SETTINGS_TAB_IDS, SETTINGS_TAB_IDS.includes(initialTab) ? initialTab : 'listeners');
  return (
    <div class="view">
      <header class="view-head">
        <h1>Settings</h1>
        <span class="spacer" />
        <button class="btn btn-sm" onClick={() => (settingsOpen.value = true)}>
          <Icon name="keyboard" /> Browser preferences &amp; shortcuts…
        </button>
      </header>
      <Tabs tabs={SETTINGS_TABS} active={tab} onChange={setTab} label="Settings sections" />
      {tab === 'listeners' && <ListenersTab loc={loc} />}
      {tab === 'soip' && <SerialOverIpTab />}
      {tab === 'profiles' && <ProfilesTab />}
      {tab === 'wireless' && <WirelessTab />}
      {tab === 'secrets' && <SecretsTab />}
      {tab === 'general' && <GeneralTab />}
    </div>
  );
}

export { SettingsPage };
