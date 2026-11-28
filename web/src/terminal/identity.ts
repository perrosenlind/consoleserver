// Who a terminal is: "<adapter> · <device>" (device name from the devices table,
// else the fingerprinted hostname), plus a tooltip with the full picture.

import type { Adapter, Device, Session } from '../api/types';
import { formatSerial } from '../util/format';

export interface VendorInfo {
  vendor?: string;
  platform?: string;
  hostname?: string;
}

export interface Identity {
  primary: string;
  secondary?: string;
  /** "primary · secondary" */
  text: string;
  tooltip: string;
}

export function identityOf(
  s: Pick<Session, 'title' | 'target' | 'settings' | 'kind'> | null | undefined,
  ads: Map<string, Adapter>,
  devs: Map<string, Device>,
  vendor?: VendorInfo | null,
): Identity {
  if (!s) return { primary: 'No session', text: 'No session', tooltip: 'No session' };
  const a = s.kind === 'serial' ? ads.get(s.target) : undefined;
  const d = a?.device_id ? devs.get(a.device_id) : undefined;
  const primary = a?.name || s.title || s.target;
  const secondary = d?.name || vendor?.hostname || (s.title && s.title !== primary ? s.title : undefined);
  const lines = [`Session: ${s.title || s.target}`];
  if (a) lines.push(`Adapter: ${a.name}`);
  if (d) lines.push(`Device: ${d.name}`);
  const vp = [vendor?.vendor, vendor?.platform].filter(Boolean).join(' / ');
  if (vp) lines.push(`Vendor/platform: ${vp}`);
  if (vendor?.hostname && vendor.hostname !== d?.name) lines.push(`Hostname: ${vendor.hostname}`);
  const live = s.settings ?? undefined;
  if (live) lines.push(`Serial (live): ${formatSerial(live)}`);
  else if (a) lines.push(`Serial (default): ${formatSerial(a.settings)}`);
  return { primary, secondary, text: secondary ? `${primary} · ${secondary}` : primary, tooltip: lines.join('\n') };
}

export const DEFAULT_TAB_TITLE = 'Terminal';

/**
 * Tab strip label. A user-renamed tab keeps its name; a default-named tab shows
 * the identity of its first session ("CONSOLE-04 · DC-FW01", "+n" for more).
 * The tooltip lists every session's identity.
 */
export function tabLabel(
  title: string,
  panes: { sessionId: string | null }[],
  sessions: Map<string, Session>,
  ads: Map<string, Adapter>,
  devs: Map<string, Device>,
): { text: string; tooltip: string } {
  const ids = panes.flatMap((p) => {
    const s = p.sessionId ? sessions.get(p.sessionId) : undefined;
    return s ? [identityOf(s, ads, devs)] : [];
  });
  if (ids.length === 0) return { text: title, tooltip: '' };
  const tooltip = ids.map((i) => i.tooltip).join('\n---\n');
  if (title !== DEFAULT_TAB_TITLE) return { text: title, tooltip };
  return { text: ids[0]!.text + (ids.length > 1 ? ` +${ids.length - 1}` : ''), tooltip };
}
