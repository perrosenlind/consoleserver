// Top-level page: Workflows (graph editor) | Macros | Schedules.

import './workflow-editor.css';
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { setSubSegment, subSegment, useSubTab } from '../../state/route';
import { toastError } from '../../state/toasts';
import { confirmDialog } from '../../ui/dialogs';
import { workflowApi as defaultApi, type WorkflowApi } from './api';
import { MacroEditor } from './components/MacroEditor';
import { newSchedule, ScheduleEditor } from './components/ScheduleEditor';
import { WorkflowEditor } from './components/WorkflowEditor';
import { RefData } from './refs';
import { emptyDefinition, type EditorStore } from './store';
import type { Definition, Macro, NodeSpec, Schedule } from './types';

export type PageTab = 'workflows' | 'macros' | 'schedules';
const PAGE_TABS: readonly PageTab[] = ['workflows', 'macros', 'schedules'];

export interface WorkflowEditorPageProps {
  api?: WorkflowApi;
  initialTab?: PageTab;
  /** Opens this item of the initial tab. */
  initialId?: string;
}

type Item = { id: string; name: string; sub?: string; off?: boolean };

function ListPane(p: { items: Item[] | null; selected: string | null; onSelect: (id: string) => void; onNew: () => void; newLabel: string; error?: string | null; label: string }) {
  const [q, setQ] = useState('');
  const needle = q.trim().toLowerCase();
  const items = (p.items ?? []).filter((i) => !needle || i.id.toLowerCase().includes(needle) || i.name.toLowerCase().includes(needle));
  return (
    <div class="wfe-listpane">
      <div class="wfe-row">
        <input class="wfe-input" type="search" placeholder="Filter…" aria-label={`Filter ${p.label}`} value={q} onInput={(e) => setQ((e.target as HTMLInputElement).value)} />
        <button type="button" class="btn btn-sm btn-primary" onClick={p.onNew}>
          {p.newLabel}
        </button>
      </div>
      {p.error && <p class="wfe-err small">{p.error}</p>}
      {p.items === null ? (
        <p class="muted small">Loading…</p>
      ) : (
        <ul class="wfe-items" role="listbox" aria-label={p.label}>
          {items.map((i) => (
            <li role="option" aria-selected={p.selected === i.id}>
              <button type="button" class={`wfe-item${p.selected === i.id ? ' on' : ''}${i.off ? ' off' : ''}`} onClick={() => p.onSelect(i.id)}>
                <span class="wfe-item-name">{i.name || i.id}</span>
                {i.sub && <span class="wfe-item-sub">{i.sub}</span>}
              </button>
            </li>
          ))}
          {!items.length && <li class="muted small">{needle ? 'No matches.' : 'Nothing here yet.'}</li>}
        </ul>
      )}
    </div>
  );
}

export function WorkflowEditorPage({ api = defaultApi, initialTab = 'workflows', initialId }: WorkflowEditorPageProps) {
  const refs = useMemo(() => new RefData(api), [api]);
  // Tab = URL segment 0 (`#/workflows/<tab>`), selected item = segment 1 (`#/workflows/macros/<id>`).
  const [tab, setTabSeg] = useSubTab(PAGE_TABS, initialTab);
  const urlId = subSegment(1) || null;
  const startId = initialId ?? urlId;
  const [catalog, setCatalog] = useState<NodeSpec[]>([]);
  const [catalogError, setCatalogError] = useState<string | null>(null);
  const [workflows, setWorkflows] = useState<Definition[] | null>(null);
  const [macros, setMacros] = useState<Macro[] | null>(null);
  const [schedules, setSchedules] = useState<Schedule[] | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [sel, setSel] = useState<string | null>(initialId ? (initialTab === 'workflows' ? initialId : null) : urlId);
  const [current, setCurrent] = useState<{ kind: 'workflow'; def: Definition; isNew: boolean } | { kind: 'macro'; macro: Macro; isNew: boolean } | { kind: 'schedule'; schedule: Schedule; isNew: boolean } | null>(null);
  const store = useRef<EditorStore | null>(null);
  const pendingInitial = useRef(startId);

  useEffect(() => {
    api.catalog().then(
      (c) => setCatalog(c),
      (e) => setCatalogError(`Node catalog unavailable: ${String((e as Error)?.message ?? e)}`),
    );
  }, [api]);

  const loadList = (t: PageTab) => {
    setListError(null);
    const fail = (e: unknown) => setListError(String((e as Error)?.message ?? e));
    if (t === 'workflows') api.listWorkflows().then(setWorkflows, (e) => (setWorkflows([]), fail(e)));
    if (t === 'macros') api.listMacros().then(setMacros, (e) => (setMacros([]), fail(e)));
    if (t === 'schedules') api.listSchedules().then(setSchedules, (e) => (setSchedules([]), fail(e)));
  };
  useEffect(() => loadList(tab), [tab]);
  useEffect(() => {
    const id = pendingInitial.current;
    if (!id) return;
    pendingInitial.current = null;
    void open(id);
  }, []);

  const guard = async (): Promise<boolean> => {
    if (current?.kind === 'workflow' && store.current?.dirty.value) {
      return confirmDialog({ title: 'Discard unsaved changes?', body: `${store.current.def.value.name || store.current.def.value.id} has unsaved changes.`, confirmLabel: 'Discard', danger: true });
    }
    return true;
  };

  const open = async (id: string, t: PageTab = tab) => {
    if (!(await guard())) return;
    setSel(id);
    setSubSegment(0, t);
    setSubSegment(1, id);
    try {
      if (t === 'workflows') setCurrent({ kind: 'workflow', def: await api.getWorkflow(id), isNew: false });
      else if (t === 'macros') setCurrent({ kind: 'macro', macro: await api.getMacro(id), isNew: false });
      else setCurrent({ kind: 'schedule', schedule: await api.getSchedule(id), isNew: false });
    } catch (e) {
      toastError(e, 'Could not open');
    }
  };

  const create = async () => {
    if (!(await guard())) return;
    setSel(null);
    setTabSeg(tab);
    if (tab === 'workflows') setCurrent({ kind: 'workflow', def: emptyDefinition('new-workflow', 'New workflow'), isNew: true });
    else if (tab === 'macros') setCurrent({ kind: 'macro', macro: { id: 'new-macro', name: 'New macro', steps: [{ op: 'send', text: '' }] }, isNew: true });
    else setCurrent({ kind: 'schedule', schedule: newSchedule(workflows?.[0]?.id ?? ''), isNew: true });
  };

  const switchTab = async (t: PageTab) => {
    if (t === tab || !(await guard())) return;
    setTabSeg(t);
    setSel(null);
    setCurrent(null);
  };

  const items: Item[] | null =
    tab === 'workflows'
      ? workflows && workflows.map((w) => ({ id: w.id, name: w.name, sub: `${w.steps?.length ?? 0} steps${w.version ? ` · v${w.version}` : ''}` }))
      : tab === 'macros'
        ? macros && macros.map((m) => ({ id: m.id, name: m.name, sub: `${m.steps?.length ?? 0} steps${m.vendor ? ` · ${m.vendor}` : ''}` }))
        : schedules && schedules.map((s) => ({ id: s.id, name: s.name, sub: `${s.kind === 'cron' ? s.cron : s.kind === 'interval' ? `every ${s.every}` : 'once'} → ${s.workflow_id}`, off: !s.enabled }));

  const onKey = (e: KeyboardEvent) => {
    if (e.altKey && ['1', '2', '3'].includes(e.key)) {
      e.preventDefault();
      void switchTab((['workflows', 'macros', 'schedules'] as PageTab[])[Number(e.key) - 1]!);
    }
  };

  return (
    <div class="wfe-page" onKeyDown={onKey}>
      <div class="wfe-page-side">
        <div class="wfe-tabs" role="tablist" aria-label="Automation">
          {(['workflows', 'macros', 'schedules'] as PageTab[]).map((t, i) => (
            <button type="button" role="tab" aria-selected={tab === t} class={`wfe-tab${tab === t ? ' on' : ''}`} title={`Alt+${i + 1}`} onClick={() => void switchTab(t)}>
              {t === 'workflows' ? 'Workflows' : t === 'macros' ? 'Macros' : 'Schedules'}
            </button>
          ))}
        </div>
        <ListPane items={items} selected={sel} error={listError} label={tab} onSelect={(id) => void open(id)} onNew={() => void create()} newLabel="New" />
      </div>
      <div class="wfe-page-main">
        {!current && (
          <div class="wfe-placeholder">
            <p class="muted">Select an item on the left, or create a new one.</p>
            <p class="muted small">
              Shortcuts: <kbd>Ctrl</kbd>+<kbd>S</kbd> save · <kbd>Ctrl</kbd>+<kbd>Z</kbd> undo · <kbd>Del</kbd> delete · <kbd>[</kbd>/<kbd>]</kbd> previous/next step · <kbd>Ctrl</kbd>+<kbd>C</kbd>/<kbd>V</kbd> copy/paste · <kbd>L</kbd> layout · <kbd>F</kbd> fit ·{' '}
              <kbd>Ctrl</kbd>+<kbd>Space</kbd> autocomplete · <kbd>Ctrl</kbd>+<kbd>Enter</kbd> run
            </p>
          </div>
        )}
        {current?.kind === 'workflow' && (
          <WorkflowEditor
            key={current.isNew ? '\u0000new' : current.def.id}
            def={current.def}
            isNew={current.isNew}
            catalog={catalog}
            catalogError={catalogError}
            api={api}
            refs={refs}
            storeRef={(s) => (store.current = s)}
            onSaved={(d) => {
              setSel(d.id);
              loadList('workflows');
              if (current.isNew) setCurrent({ kind: 'workflow', def: d, isNew: false });
            }}
            onDeleted={() => {
              store.current = null;
              setCurrent(null);
              setSel(null);
              setTabSeg(tab);
              loadList('workflows');
            }}
          />
        )}
        {current?.kind === 'macro' && (
          <MacroEditor
            key={current.isNew ? '\u0000new' : current.macro.id}
            macro={current.macro}
            isNew={current.isNew}
            api={api}
            refs={refs}
            onSaved={(m) => {
              setSel(m.id);
              loadList('macros');
            }}
            onDeleted={() => {
              setCurrent(null);
              setSel(null);
              setTabSeg(tab);
              loadList('macros');
            }}
          />
        )}
        {current?.kind === 'schedule' && (
          <ScheduleEditor
            key={current.isNew ? '\u0000new' : current.schedule.id}
            schedule={current.schedule}
            isNew={current.isNew}
            api={api}
            refs={refs}
            onSaved={(s) => {
              setSel(s.id);
              loadList('schedules');
            }}
            onDeleted={() => {
              setCurrent(null);
              setSel(null);
              setTabSeg(tab);
              loadList('schedules');
            }}
          />
        )}
      </div>
    </div>
  );
}
