import { Fragment } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import {
  activateTab,
  addTab,
  allPanes,
  applyGrid,
  closeTab,
  moveDivider,
  moveTab,
  panes,
  renameTab,
  resizeSplit,
  type LayoutNode,
  type SplitNode,
} from '../layout/model';
import { broadcastOn, broadcastSelection, selectPanes } from '../state/broadcast';
import { restorablePopouts, restorePopouts, dismissRestorable } from '../state/popouts';
import { adaptersById, devicesById, sessionsById } from '../state/data';
import { updateWorkspace, workspace } from '../state/workspace';
import { openDialog, promptDialog } from '../ui/dialogs';
import { Icon } from '../ui/Icon';
import { liveVendors, tabLabel } from './identity';
import { reconcileControllers } from './registry';
import { TerminalPane } from './TerminalPane';

const TAB_DND = 'application/x-csd-tab';

export function Workspace() {
  const ws = workspace.value;
  // Dispose controllers for panes that disappeared or changed session.
  useEffect(() => {
    reconcileControllers(new Map(allPanes(ws).map((p) => [p.id, p.sessionId])));
  }, [ws]);

  const tab = ws.tabs.find((t) => t.id === ws.activeTab) ?? ws.tabs[0]!;
  const restorable = restorablePopouts.value.filter((id) => sessionsById.value.has(id));
  return (
    <div class="workspace">
      <TabBar />
      {restorable.length > 0 && (
        <div class="callout callout-info strip">
          {restorable.length} terminal{restorable.length === 1 ? ' was' : 's were'} popped out before reload.
          <button class="btn btn-sm" onClick={() => restorePopouts((id) => sessionsById.value.has(id))}>
            Reopen pop-outs
          </button>
          <button class="btn btn-sm" onClick={dismissRestorable}>
            Dismiss
          </button>
        </div>
      )}
      <div class="layout-root">
        <LayoutView node={tab.root} />
      </div>
    </div>
  );
}

function TabBar() {
  const ws = workspace.value;
  const [dragOver, setDragOver] = useState<number | null>(null);
  const tabPanes = panes(ws.tabs.find((t) => t.id === ws.activeTab)?.root ?? ws.tabs[0]!.root);
  const allSel = tabPanes.length > 0 && tabPanes.every((p) => broadcastSelection.value.has(p.id));
  return (
    <div class="tabbar" role="tablist">
      {ws.tabs.map((t, i) => {
        const n = panes(t.root).filter((p) => p.sessionId).length;
        const tab = tabLabel(t.title, panes(t.root).filter((p) => p.sessionId), sessionsById.value, adaptersById.value, devicesById.value, liveVendors.value);
        return (
          <div
            role="tab"
            aria-selected={t.id === ws.activeTab}
            class={`tab${t.id === ws.activeTab ? ' active' : ''}${dragOver === i ? ' drop' : ''}`}
            draggable
            onDragStart={(e) => e.dataTransfer?.setData(TAB_DND, String(i))}
            onDragOver={(e) => {
              if (e.dataTransfer?.types.includes(TAB_DND)) {
                e.preventDefault();
                setDragOver(i);
              }
            }}
            onDragLeave={() => setDragOver(null)}
            onDrop={(e) => {
              setDragOver(null);
              const from = Number(e.dataTransfer?.getData(TAB_DND));
              if (Number.isInteger(from)) updateWorkspace((w) => moveTab(w, from, i));
            }}
            onClick={() => updateWorkspace((w) => activateTab(w, t.id))}
            onDblClick={async () => {
              const v = await promptDialog({ title: 'Rename tab', initial: t.title });
              if (v !== null) updateWorkspace((w) => renameTab(w, t.id, v));
            }}
            onAuxClick={(e) => {
              if (e.button === 1) updateWorkspace((w) => closeTab(w, t.id));
            }}
            title="Double-click to rename · middle-click to close · drag to reorder"
          >
            <span class="tab-title" title={tab.tooltip ? `${tab.tooltip}\n\nDouble-click to rename` : undefined}>
              {tab.text}
            </span>
            {n > 0 && <span class="tab-count">{n}</span>}
            <button
              class="tab-close"
              aria-label={`Close tab ${t.title}`}
              onClick={(e) => {
                e.stopPropagation();
                updateWorkspace((w) => closeTab(w, t.id));
              }}
            >
              <Icon name="x" size={10} />
            </button>
          </div>
        );
      })}
      <button class="icon-btn tab-add" title="New tab" onClick={() => updateWorkspace((w) => addTab(w))}>
        <Icon name="plus" />
      </button>
      <span class="spacer" />
      <div class="tabbar-tools">
        <button class="icon-btn" title="Grid layout…" onClick={() => chooseGrid()}>
          <Icon name="grid" />
          <span class="lbl">Grid</span>
        </button>
        {[
          [1, 2],
          [2, 2],
          [2, 3],
        ].map(([r, c]) => (
          <button class="btn btn-xs" title={`Arrange this tab as a ${r}×${c} grid`} onClick={() => updateWorkspace((w) => applyGrid(w, w.activeTab, r!, c!))}>
            {r}×{c}
          </button>
        ))}
        <button
          class={`btn btn-xs ${allSel ? 'on' : ''}`}
          title="Select / deselect all panes in this tab for broadcast"
          onClick={() => selectPanes(allSel ? [...broadcastSelection.value].filter((id) => !tabPanes.some((p) => p.id === id)) : [...broadcastSelection.value, ...tabPanes.map((p) => p.id)])}
        >
          {allSel ? 'Unselect all' : 'Select all'}
        </button>
        {broadcastOn.value && <span class="badge badge-bcast">BROADCAST</span>}
      </div>
    </div>
  );
}

export async function chooseGrid(): Promise<void> {
  const r = await openDialog<{ rows: number; cols: number } | null>((close) => <GridPicker close={close} />, null);
  if (r) updateWorkspace((w) => applyGrid(w, w.activeTab, r.rows, r.cols));
}

export function GridPicker({ close }: { close: (v: { rows: number; cols: number } | null) => void }) {
  const [hover, setHover] = useState({ rows: 2, cols: 2 });
  return (
    <div>
      <h2 class="dlg-title">Grid layout</h2>
      <p class="muted small">Pick rows × columns for the current tab. Existing terminals keep their order.</p>
      <div class="grid-picker" onMouseLeave={() => setHover({ rows: 2, cols: 2 })}>
        {Array.from({ length: 6 }, (_, r) =>
          Array.from({ length: 6 }, (_, c) => (
            <button
              aria-label={`${r + 1} by ${c + 1}`}
              class={`cell${r < hover.rows && c < hover.cols ? ' on' : ''}`}
              onMouseEnter={() => setHover({ rows: r + 1, cols: c + 1 })}
              onFocus={() => setHover({ rows: r + 1, cols: c + 1 })}
              onClick={() => close({ rows: r + 1, cols: c + 1 })}
            />
          )),
        )}
      </div>
      <div class="dlg-actions">
        <span class="mono">
          {hover.rows} × {hover.cols}
        </span>
        <span class="spacer" />
        <button class="btn" onClick={() => close(null)}>
          Cancel
        </button>
      </div>
    </div>
  );
}

export function LayoutView({ node }: { node: LayoutNode }) {
  if (node.type === 'pane') return <TerminalPane key={node.id} paneId={node.id} sessionId={node.sessionId} />;
  return <SplitView node={node} />;
}

function SplitView({ node }: { node: SplitNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const [sizes, setSizes] = useState<number[] | null>(null); // live while dragging
  const cur = sizes ?? node.sizes;
  const startDrag = (index: number, e: PointerEvent) => {
    e.preventDefault();
    const el = ref.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const total = node.dir === 'row' ? rect.width : rect.height;
    const start = node.dir === 'row' ? e.clientX : e.clientY;
    const base = node.sizes.slice();
    let latest = base;
    const move = (ev: PointerEvent) => {
      const pos = node.dir === 'row' ? ev.clientX : ev.clientY;
      latest = moveDivider(base, index, (pos - start) / Math.max(1, total));
      setSizes(latest);
    };
    const up = () => {
      window.removeEventListener('pointermove', move);
      window.removeEventListener('pointerup', up);
      document.body.classList.remove('resizing');
      setSizes(null);
      updateWorkspace((w) => resizeSplit(w, node.id, latest));
    };
    document.body.classList.add('resizing');
    window.addEventListener('pointermove', move);
    window.addEventListener('pointerup', up);
  };
  return (
    <div ref={ref} class={`split split-${node.dir}`}>
      {node.children.map((c, i) => (
        <Fragment key={c.id}>
          <div class="split-cell" style={{ flexBasis: `${(cur[i] ?? 0) * 100}%` }}>
            <LayoutView node={c} />
          </div>
          {i < node.children.length - 1 && (
            <div
              class={`divider divider-${node.dir}`}
              role="separator"
              aria-orientation={node.dir === 'row' ? 'vertical' : 'horizontal'}
              onPointerDown={(e) => startDrag(i, e as unknown as PointerEvent)}
              onDblClick={() => updateWorkspace((w) => resizeSplit(w, node.id, node.children.map(() => 1 / node.children.length)))}
              title="Drag to resize · double-click to equalize"
            />
          )}
        </Fragment>
      ))}
    </div>
  );
}
