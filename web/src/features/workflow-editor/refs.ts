// Lazily loaded lookup data for pickers (devices, groups, interfaces, secrets,
// macros, workflows). Each list loads once; failures leave the list empty and
// pickers fall back to free text.

import { signal, type Signal } from '@preact/signals';
import type { Device, Group } from '../../api/types';
import type { WorkflowApi } from './api';
import type { Definition, Macro, NamedRef } from './types';

export type RefKind = 'devices' | 'groups' | 'interfaces' | 'secrets' | 'macros' | 'workflows';

export class RefData {
  readonly devices = signal<Device[] | null>(null);
  readonly groups = signal<Group[] | null>(null);
  readonly interfaces = signal<string[] | null>(null);
  readonly secrets = signal<NamedRef[] | null>(null);
  readonly macros = signal<Macro[] | null>(null);
  readonly workflows = signal<Definition[] | null>(null);
  readonly failed = signal<Partial<Record<RefKind, string>>>({});
  private pending = new Map<RefKind, Promise<void>>();

  constructor(private readonly api: WorkflowApi) {}

  private sig(kind: RefKind): Signal<unknown[] | null> {
    return this[kind] as Signal<unknown[] | null>;
  }

  /** Loads a list once (concurrent callers share the request). */
  ensure(kind: RefKind): Promise<void> {
    if (this.sig(kind).value !== null) return Promise.resolve();
    const p = this.pending.get(kind);
    if (p) return p;
    const load: Record<RefKind, () => Promise<unknown[]>> = {
      devices: () => this.api.listDevices(),
      groups: () => this.api.listGroups(),
      interfaces: () => this.api.listInterfaces(),
      secrets: () => this.api.listSecrets(),
      macros: () => this.api.listMacros(),
      workflows: () => this.api.listWorkflows(),
    };
    const q = load[kind]()
      .then((v) => {
        this.sig(kind).value = v;
      })
      .catch((e: unknown) => {
        this.sig(kind).value = [];
        this.failed.value = { ...this.failed.value, [kind]: String((e as Error)?.message ?? e) };
      })
      .finally(() => this.pending.delete(kind));
    this.pending.set(kind, q);
    return q;
  }

  /** Forces a reload next time (after creating/deleting items). */
  invalidate(kind: RefKind): void {
    this.sig(kind).value = null;
  }
}
