// Shared server data (adapters, devices, groups, sessions, system info).

import { computed, signal } from '@preact/signals';
import type { Adapter, Device, Group, Session, SystemInfo } from '../api/types';
import type { Catalog } from '../palette/intent';
import { api } from './services';
import { serverTimeZone } from './settings';

export const adapters = signal<Adapter[]>([]);
export const devices = signal<Device[]>([]);
export const groups = signal<Group[]>([]);
export const sessions = signal<Session[]>([]);
export const systemInfo = signal<SystemInfo | null>(null);
/** null = unknown yet; false = last refresh failed */
export const backendOnline = signal<boolean | null>(null);
export const loadError = signal<string | null>(null);

export const devicesById = computed(() => new Map(devices.value.map((d) => [d.id, d])));
export const adaptersById = computed(() => new Map(adapters.value.map((a) => [a.id, a])));
export const sessionsById = computed(() => new Map(sessions.value.map((s) => [s.id, s])));
export const groupsById = computed(() => new Map(groups.value.map((g) => [g.id, g])));

export async function refreshAdapters(): Promise<void> {
  adapters.value = await api().listAdapters();
}
export async function refreshDevices(): Promise<void> {
  devices.value = await api().listDevices();
}
export async function refreshGroups(): Promise<void> {
  groups.value = await api().listGroups();
}
export async function refreshSessions(): Promise<void> {
  sessions.value = await api().listSessions();
}

/** Loads everything; tolerant of individual endpoint failures. */
export async function refreshAll(): Promise<void> {
  const results = await Promise.allSettled([
    refreshAdapters(),
    refreshDevices(),
    refreshGroups(),
    refreshSessions(),
    api()
      .systemInfo()
      .then((i) => {
        systemInfo.value = i;
        if (i?.timezone) serverTimeZone.value = i.timezone;
      }),
  ]);
  const failed = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
  backendOnline.value = failed.length < results.length;
  loadError.value = failed.length ? String((failed[0]!.reason as Error)?.message ?? failed[0]!.reason) : null;
}

/** Insert or replace a session in the shared list. */
export function upsertSession(s: Session): void {
  const list = sessions.value;
  const i = list.findIndex((x) => x.id === s.id);
  sessions.value = i < 0 ? [...list, s] : list.map((x) => (x.id === s.id ? s : x));
}

export function removeSession(id: string): void {
  sessions.value = sessions.value.filter((s) => s.id !== id);
}

export function upsertAdapter(a: Adapter): void {
  adapters.value = adapters.value.some((x) => x.id === a.id) ? adapters.value.map((x) => (x.id === a.id ? a : x)) : [...adapters.value, a];
}

/** Human name for a session: device name > adapter name > title. */
export function sessionLabel(s: Session | undefined, ads = adaptersById.value, devs = devicesById.value): { title: string; adapter?: string; device?: string } {
  if (!s) return { title: 'No session' };
  const a = s.kind === 'serial' ? ads.get(s.target) : undefined;
  const d = a?.device_id ? devs.get(a.device_id) : undefined;
  return { title: s.title || d?.name || a?.name || s.target, adapter: a?.name, device: d?.name };
}

export function adapterForDevice(deviceId: string, ads = adapters.value): Adapter | undefined {
  return ads.find((a) => a.device_id === deviceId && a.configured) ?? ads.find((a) => a.device_id === deviceId);
}

/** Entity catalog for the intent parser. */
export function buildCatalog(devs = devices.value, grps = groups.value, ads = adapters.value): Catalog {
  return {
    devices: devs.map((d) => ({
      id: d.id,
      name: d.name,
      groups: d.groups,
      vendor: d.inventory?.vendor?.value,
      platform: d.inventory?.platform?.value,
      hostname: d.inventory?.hostname?.value,
    })),
    groups: grps.map((g) => ({ id: g.id, name: g.name })),
    adapters: ads.map((a) => ({ id: a.id, name: a.name, deviceId: a.device_id })),
  };
}
