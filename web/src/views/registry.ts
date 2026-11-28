// Sidebar navigation. Feature areas are lazy-loaded from
// src/features/<name>/index.tsx (see FeatureView.tsx); until a feature module
// exists its entry renders a placeholder.

export const FEATURE_NAMES = ['workflow-editor', 'terminal-plus', 'network', 'files', 'ops', 'policy'] as const;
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
}

export const VIEWS: ViewDef[] = [
  { id: 'terminals', label: 'Terminals', icon: 'terminal', section: 'console' },
  { id: 'adapters', label: 'Adapters / Ports', icon: 'plug', section: 'console' },
  { id: 'sessions', label: 'Sessions', icon: 'list', section: 'console' },
  { id: 'workspaces', label: 'Workspaces', icon: 'layers', section: 'console' },
  { id: 'terminal-plus', label: 'Terminal Tools', icon: 'macro', section: 'console', feature: 'terminal-plus', blurb: 'Macros, triggers and terminal power tools (§36).' },
  { id: 'devices', label: 'Devices & Groups', icon: 'device', section: 'inventory' },
  { id: 'usb', label: 'USB Topology', icon: 'usb', section: 'inventory' },
  { id: 'workflow-editor', label: 'Workflows', icon: 'flow', section: 'tools', feature: 'workflow-editor', blurb: 'Multi-step automation with expectations, approvals and rollback (§37).' },
  { id: 'network', label: 'Network', icon: 'network', section: 'tools', feature: 'network', blurb: 'Interfaces, DHCP, DNS, NAT, Wi-Fi AP, NTP, syslog and network tools (§46–54).' },
  { id: 'files', label: 'Files', icon: 'folder', section: 'tools', feature: 'files', blurb: 'Firmware, configs and exports; editor, diff and TFTP/SCP/HTTP services (§57–61).' },
  { id: 'events', label: 'Events', icon: 'pulse', section: 'system' },
  { id: 'health', label: 'Health', icon: 'info', section: 'system' },
  { id: 'ops', label: 'Operations', icon: 'bolt', section: 'system', feature: 'ops', blurb: 'Approvals queue and operational overview (§44).' },
  { id: 'policy', label: 'Policy', icon: 'lock', section: 'system', feature: 'policy', blurb: 'Risk, redaction and access rules (§21, §43).' },
  { id: 'settings', label: 'Settings', icon: 'sliders', section: 'system' },
  { id: 'captures', label: 'Captures', icon: 'capture', section: 'later', milestone: 'M4', blurb: 'Packet capture and console-output-to-PCAP conversion (§55–56).' },
];

/** Old/alternative view ids (bookmarked hashes) → current id. */
export const VIEW_ALIASES: Record<string, string> = {
  macros: 'terminal-plus',
  workflows: 'workflow-editor',
  approvals: 'ops',
};

export function resolveViewId(id: string): string {
  return VIEW_ALIASES[id] ?? id;
}

export function viewById(id: string): ViewDef | undefined {
  const r = resolveViewId(id);
  return VIEWS.find((v) => v.id === r);
}
