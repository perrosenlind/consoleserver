// Step-type palette built from GET /workflows/catalog, with search. Items can
// be dragged onto the canvas or activated with Enter/click (adds the step
// after the selected one).

import { useState } from 'preact/hooks';
import type { NodeSpec } from '../types';
import { NODE_MIME } from './Canvas';

const CATEGORY_ORDER = ['terminal', 'service', 'flow', 'data', 'human'];
const CATEGORY_LABEL: Record<string, string> = { terminal: 'Terminal', service: 'Services', flow: 'Flow control', data: 'Data', human: 'Human' };

/** Filters and groups catalog entries by category (search over type/title/description). */
export function groupCatalog(catalog: NodeSpec[], q: string): [string, NodeSpec[]][] {
  const needle = q.trim().toLowerCase();
  const hit = (n: NodeSpec) => !needle || n.type.includes(needle) || n.title.toLowerCase().includes(needle) || n.description.toLowerCase().includes(needle);
  const groups = new Map<string, NodeSpec[]>();
  for (const n of catalog) if (hit(n)) groups.set(n.category, [...(groups.get(n.category) ?? []), n]);
  const rank = (c: string) => (CATEGORY_ORDER.includes(c) ? CATEGORY_ORDER.indexOf(c) : 99);
  return [...groups.entries()].sort((a, b) => rank(a[0]) - rank(b[0]) || a[0].localeCompare(b[0])).map(([c, l]) => [c, [...l].sort((a, b) => a.title.localeCompare(b.title))]);
}

export function Palette({ catalog, onAdd, loading, error }: { catalog: NodeSpec[]; onAdd: (type: string) => void; loading?: boolean; error?: string | null }) {
  const [q, setQ] = useState('');
  const groups = groupCatalog(catalog, q);
  return (
    <nav class="wfe-palette" aria-label="Step types">
      <input class="wfe-input" type="search" placeholder="Search steps…" aria-label="Search step types" value={q} onInput={(e) => setQ((e.target as HTMLInputElement).value)} />
      {loading && <p class="muted small">Loading catalog…</p>}
      {error && <p class="wfe-err small">{error}</p>}
      {groups.map(([cat, items]) => (
        <div class="wfe-pal-group">
          <div class="wfe-pal-cat">{CATEGORY_LABEL[cat] ?? cat}</div>
          <ul role="list">
            {items.map((n) => (
              <li>
                <button
                  type="button"
                  class={`wfe-pal-item c-${n.category}`}
                  draggable
                  title={n.description}
                  aria-label={`Add ${n.title} step`}
                  onDragStart={(e) => {
                    e.dataTransfer?.setData(NODE_MIME, n.type);
                    e.dataTransfer?.setData('text/plain', n.type);
                    if (e.dataTransfer) e.dataTransfer.effectAllowed = 'copy';
                  }}
                  onClick={() => onAdd(n.type)}
                >
                  <span class="wfe-pal-dot" aria-hidden="true" />
                  <span class="wfe-pal-title">{n.title}</span>
                  <span class="wfe-pal-type mono">{n.type}</span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      ))}
      {!loading && !groups.length && <p class="muted small">No step types match “{q}”.</p>}
    </nav>
  );
}
