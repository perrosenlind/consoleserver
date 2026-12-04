// Sidebar navigation. Feature pages are lazy-loaded from
// src/features/<name>/index.tsx (see FeatureView.tsx); until a feature module
// exists its entry renders a placeholder. (src/features/terminal-plus is a
// library mounted into terminal panes, not a page, so it has no entry.)

export const FEATURE_NAMES = ['workflow-editor', 'network', 'files', 'configs', 'ops', 'policy', 'settings'] as const;
export type FeatureName = (typeof FEATURE_NAMES)[number];

export interface ViewDef {
  id: string;
  label: string;
  icon: string;
  section: 'console' | 'inventory' | 'tools' | 'system' | 'later';
  /** Lazy-loaded feature module (src/features/<feature>/index.tsx). */
  feature?: FeatureName;
  /** Milestone in which the area ships, for placeholders. */
  milestone?: string;
  blurb?: string;
  /** Hidden from non-admins (the server enforces the role regardless). */
  adminOnly?: boolean;
}

export const VIEWS: ViewDef[] = [
  { id: 'terminals', label: 'Terminals', icon: 'terminal', section: 'console' },
  { id: 'adapters', label: 'Adapters / Ports', icon: 'plug', section: 'console' },
  { id: 'sessions', label: 'Sessions', icon: 'list', section: 'console' },
  { id: 'workspaces', label: 'Workspaces', icon: 'layers', section: 'console' },
  { id: 'devices', label: 'Devices & Groups', icon: 'device', section: 'inventory' },
  { id: 'usb', label: 'USB Topology', icon: 'usb', section: 'inventory' },
  { id: 'workflows', label: 'Workflows', icon: 'flow', section: 'tools', feature: 'workflow-editor', blurb: 'Multi-step automation with expectations, approvals and rollback (§37).' },
  { id: 'network', label: 'Network', icon: 'network', section: 'tools', feature: 'network', blurb: 'Interfaces, DHCP, DNS, NAT, Wi-Fi AP, NTP, syslog and network tools (§46–54).' },
  { id: 'configs', label: 'Config Management', icon: 'edit', section: 'tools', feature: 'configs', blurb: 'Capture, history, diff and staged deploy of device configurations (§62–66).' },
  { id: 'files', label: 'Files', icon: 'folder', section: 'tools', feature: 'files', blurb: 'Firmware, configs and exports; editor, diff and TFTP/SCP/HTTP services (§57–61).' },
  { id: 'users', label: 'Users & Access', icon: 'lock', section: 'system', adminOnly: true },
  { id: 'account', label: 'Account', icon: 'info', section: 'system' },
  { id: 'events', label: 'Events', icon: 'pulse', section: 'system' },
  { id: 'ops', label: 'Operations & Health', icon: 'bolt', section: 'system', feature: 'ops', blurb: 'Health, storage, backup, diagnostics, updates, plugins and system services.' },
  { id: 'policy', label: 'Policy & Automation', icon: 'lock', section: 'system', feature: 'policy', blurb: 'Approvals, risk rules, maintenance windows, redaction, triggers, notifications, scripts (§21, §43–44).' },
  { id: 'settings', label: 'Settings', icon: 'sliders', section: 'system', feature: 'settings', blurb: 'Listeners/HTTPS, Serial-over-IP, profiles, wireless, secrets.' },
];

/**
 * Alternative view ids → the view that renders them. `approvals` is the id
 * features link to (currentView.value = 'approvals', #/approvals); it renders
 * the Policy page on its Approvals tab (see VIEW_PROPS).
 */
export const VIEW_ALIASES: Record<string, string> = {
  approvals: 'policy',
  // One health page: Operations → Health (dashboard, services, system info).
  health: 'ops',
  // Packet captures live on the Network page.
  captures: 'network',
  macros: 'workflows',
  'workflow-editor': 'workflows',
};

/**
 * Aliases that name a page + sub-tab. Navigating to one (hash or
 * `currentView.value = 'approvals'`) canonicalizes to `<view>/<sub>` (state/route.ts).
 */
export const ALIAS_ROUTES: Record<string, { view: string; sub: string }> = {
  approvals: { view: 'policy', sub: 'approvals' },
  health: { view: 'ops', sub: 'health' },
  captures: { view: 'network', sub: 'captures' },
  macros: { view: 'workflows', sub: 'macros' },
  'workflow-editor': { view: 'workflows', sub: '' },
};

export function resolveViewId(id: string): string {
  return VIEW_ALIASES[id] ?? id;
}

export function viewById(id: string): ViewDef | undefined {
  const r = resolveViewId(id);
  return VIEWS.find((v) => v.id === r);
}

/** Views the current role may see. */
export function visibleViews(admin: boolean): ViewDef[] {
  return VIEWS.filter((v) => !v.adminOnly || admin);
}
