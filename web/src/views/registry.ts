// Sidebar navigation. Later-milestone areas render a placeholder.

export interface ViewDef {
  id: string;
  label: string;
  icon: string;
  section: 'console' | 'inventory' | 'system' | 'later';
  /** Milestone in which the area ships, for placeholders. */
  milestone?: string;
  blurb?: string;
}

export const VIEWS: ViewDef[] = [
  { id: 'terminals', label: 'Terminals', icon: 'terminal', section: 'console' },
  { id: 'adapters', label: 'Adapters / Ports', icon: 'plug', section: 'console' },
  { id: 'sessions', label: 'Sessions', icon: 'list', section: 'console' },
  { id: 'workspaces', label: 'Workspaces', icon: 'layers', section: 'console' },
  { id: 'devices', label: 'Devices & Groups', icon: 'device', section: 'inventory' },
  { id: 'usb', label: 'USB Topology', icon: 'usb', section: 'inventory' },
  { id: 'events', label: 'Events', icon: 'pulse', section: 'system' },
  { id: 'health', label: 'Health', icon: 'info', section: 'system' },
  { id: 'macros', label: 'Macros', icon: 'macro', section: 'later', milestone: 'M3', blurb: 'Reusable command sequences per vendor/device, runnable on one or many terminals (§36).' },
  { id: 'workflows', label: 'Workflows', icon: 'flow', section: 'later', milestone: 'M3', blurb: 'Multi-step automation with expectations, approvals and rollback (§37).' },
  { id: 'network', label: 'Network', icon: 'network', section: 'later', milestone: 'M4', blurb: 'Interfaces, DHCP, DNS, NAT, Wi-Fi AP, NTP, syslog and network tools (§46–54).' },
  { id: 'files', label: 'Files', icon: 'folder', section: 'later', milestone: 'M4', blurb: 'Firmware, configs and exports; editor, diff and TFTP/SCP/HTTP services (§57–61).' },
  { id: 'captures', label: 'Captures', icon: 'capture', section: 'later', milestone: 'M4', blurb: 'Packet capture and console-output-to-PCAP conversion (§55–56).' },
  { id: 'settings', label: 'Settings', icon: 'sliders', section: 'system' },
];

export function viewById(id: string): ViewDef | undefined {
  return VIEWS.find((v) => v.id === id);
}
