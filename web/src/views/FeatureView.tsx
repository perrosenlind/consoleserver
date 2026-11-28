// Lazy mount of feature modules (src/features/<name>/index.tsx, default
// export = the view component). import.meta.glob keeps the build working when
// a feature does not exist yet: the glob simply has no entry and the view
// renders a placeholder (or a fallback). Each feature becomes its own chunk.
//
// LazySlot does the same for small named exports used in the app shell
// (ApprovalBadge, PendingChangesBanner); missing modules render nothing.

import type { ComponentChildren, ComponentType } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import { Placeholder } from './Placeholder';
import type { ViewDef } from './registry';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type AnyComponent = ComponentType<any>;
export type FeatureModule = { default?: AnyComponent; [name: string]: unknown };
export type FeatureLoaders = Record<string, () => Promise<FeatureModule>>;

const LOADERS: FeatureLoaders = import.meta.glob<FeatureModule>(['../features/*/index.tsx', '../features/workflow-editor/WorkflowEditorPage.tsx']);

/** Features whose page is not the default export of index.tsx. */
export const FEATURE_ENTRIES: Record<string, { path: string; name: string }> = {
  'workflow-editor': { path: '../features/workflow-editor/WorkflowEditorPage.tsx', name: 'WorkflowEditorPage' },
};

export function featureEntry(name: string): { path: string; name: string } {
  return FEATURE_ENTRIES[name] ?? { path: featurePath(name), name: 'default' };
}

/** Shell widgets, loaded from their own files so the full feature pages stay out of the shell chunk. */
export const SHELL_LOADERS: FeatureLoaders = import.meta.glob<FeatureModule>([
  '../features/policy/ApprovalBadge.tsx',
  '../features/settings/pending.tsx',
]);

export function featurePath(name: string): string {
  return `../features/${name}/index.tsx`;
}

export function featureLoader(name: string, loaders: FeatureLoaders = LOADERS): (() => Promise<FeatureModule>) | undefined {
  return loaders[featureEntry(name).path];
}

export function featureAvailable(name: string | undefined, loaders: FeatureLoaders = LOADERS): boolean {
  return !!name && !!featureLoader(name, loaders);
}

/** Loaded components keyed by "<path>#<export>", so remounts do not re-run the import. */
const loaded = new Map<string, AnyComponent>();

export function clearFeatureCache(): void {
  loaded.clear();
}

type LoadState = { kind: 'loading' } | { kind: 'ready'; C: AnyComponent } | { kind: 'missing' } | { kind: 'error'; message: string };

function initialState(key: string, load: (() => Promise<FeatureModule>) | undefined): LoadState {
  const C = loaded.get(key);
  if (C) return { kind: 'ready', C };
  return load ? { kind: 'loading' } : { kind: 'missing' };
}

/** Load export `name` from `load` (cached by `key`). */
function useLazyComponent(key: string, load: (() => Promise<FeatureModule>) | undefined, name: string): LoadState {
  const [st, setSt] = useState<LoadState>(() => initialState(key, load));
  useEffect(() => {
    const s = initialState(key, load);
    setSt(s);
    if (s.kind !== 'loading' || !load) return;
    let live = true;
    load()
      .then((m) => {
        const C = m?.[name];
        if (typeof C !== 'function') throw new Error(name === 'default' ? 'module has no default export' : `module has no export ${name}`);
        loaded.set(key, C as AnyComponent);
        if (live) setSt({ kind: 'ready', C: C as AnyComponent });
      })
      .catch((e: unknown) => {
        if (live) setSt({ kind: 'error', message: String((e as Error)?.message ?? e) });
      });
    return () => {
      live = false;
    };
  }, [key, load, name]);
  return st;
}

export interface FeatureViewProps {
  view: ViewDef;
  loaders?: FeatureLoaders;
  /** Props passed to the feature page (e.g. a deep-linked initial tab). */
  props?: Record<string, unknown>;
  /** Rendered instead of the placeholder when the feature module does not exist. */
  fallback?: ComponentChildren;
}

export function FeatureView({ view, loaders = LOADERS, props, fallback }: FeatureViewProps) {
  const name = view.feature ?? view.id;
  const entry = featureEntry(name);
  const st = useLazyComponent(`${entry.path}#${entry.name}`, featureLoader(name, loaders), entry.name);
  switch (st.kind) {
    case 'ready':
      return <st.C {...props} />;
    case 'loading':
      return (
        <div class="view">
          <p class="muted">Loading {view.label}…</p>
        </div>
      );
    case 'error':
      return (
        <div class="view">
          <header class="view-head">
            <h1>{view.label}</h1>
          </header>
          <div class="callout callout-err">
            Could not load {view.label}: {st.message}
          </div>
        </div>
      );
    case 'missing':
      return fallback !== undefined ? <>{fallback}</> : <Placeholder view={view} notYet />;
  }
}

export interface LazySlotProps {
  /** Module path as listed in the glob (e.g. '../features/policy/ApprovalBadge.tsx'). */
  path: string;
  /** Named export to render. */
  name: string;
  props?: Record<string, unknown>;
  loaders?: FeatureLoaders;
}

/** Renders a named export of an optional module; nothing while loading, if missing or on error. */
export function LazySlot({ path, name, props, loaders = SHELL_LOADERS }: LazySlotProps) {
  const st = useLazyComponent(`${path}#${name}`, loaders[path], name);
  return st.kind === 'ready' ? <st.C {...props} /> : null;
}
