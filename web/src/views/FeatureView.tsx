// Lazy mount of feature modules (src/features/<name>/index.tsx, default
// export = the view component). import.meta.glob keeps the build working when
// a feature does not exist yet: the glob simply has no entry and the view
// renders a placeholder. Each feature becomes its own chunk.

import type { ComponentType } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import { Placeholder } from './Placeholder';
import type { ViewDef } from './registry';

export type FeatureModule = { default: ComponentType };
export type FeatureLoaders = Record<string, () => Promise<FeatureModule>>;

const LOADERS: FeatureLoaders = import.meta.glob<FeatureModule>('../features/*/index.tsx');

export function featurePath(name: string): string {
  return `../features/${name}/index.tsx`;
}

export function featureLoader(name: string, loaders: FeatureLoaders = LOADERS): (() => Promise<FeatureModule>) | undefined {
  return loaders[featurePath(name)];
}

export function featureAvailable(name: string | undefined, loaders: FeatureLoaders = LOADERS): boolean {
  return !!name && !!featureLoader(name, loaders);
}

/** Loaded components, so switching views does not re-run the import. */
const loaded = new Map<string, ComponentType>();

export function clearFeatureCache(): void {
  loaded.clear();
}

type LoadState = { kind: 'loading' } | { kind: 'ready'; C: ComponentType } | { kind: 'missing' } | { kind: 'error'; message: string };

function initialState(name: string, loaders: FeatureLoaders): LoadState {
  const C = loaded.get(name);
  if (C) return { kind: 'ready', C };
  return featureLoader(name, loaders) ? { kind: 'loading' } : { kind: 'missing' };
}

export function FeatureView({ view, loaders = LOADERS }: { view: ViewDef; loaders?: FeatureLoaders }) {
  const name = view.feature ?? view.id;
  const [st, setSt] = useState<LoadState>(() => initialState(name, loaders));
  useEffect(() => {
    const s = initialState(name, loaders);
    setSt(s);
    const load = featureLoader(name, loaders);
    if (s.kind !== 'loading' || !load) return;
    let live = true;
    load()
      .then((m) => {
        if (typeof m?.default !== 'function') throw new Error('module has no default export');
        loaded.set(name, m.default);
        if (live) setSt({ kind: 'ready', C: m.default });
      })
      .catch((e: unknown) => {
        if (live) setSt({ kind: 'error', message: String((e as Error)?.message ?? e) });
      });
    return () => {
      live = false;
    };
  }, [name, loaders]);

  switch (st.kind) {
    case 'ready':
      return <st.C />;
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
      return <Placeholder view={view} notYet />;
  }
}
