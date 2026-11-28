// One workflow: toolbar, palette | canvas or source | inspector tabs.

import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { toast, toastError } from '../../../state/toasts';
import { confirmDialog } from '../../../ui/dialogs';
import { problemsOf, type WorkflowApi } from '../api';
import { canvasKey, Canvas, isEditableTarget } from './Canvas';
import { DryRunPanel } from './DryRunPanel';
import { Inspector } from './Inspector';
import { Palette } from './Palette';
import { openRunDialog } from './RunDialog';
import { RunsHistory, RunView } from './RunView';
import { SourceView } from './SourceView';
import { WorkflowSettings } from './WorkflowSettings';
import { openView, setPositions } from '../graph';
import { autoLayout } from '../layout';
import type { RefData } from '../refs';
import type { SourceFormat } from '../source';
import { EditorStore } from '../store';
import type { Definition, NodeSpec } from '../types';

export type SideTab = 'step' | 'workflow' | 'dryrun' | 'runs' | 'problems';

export interface WorkflowEditorProps {
  def: Definition;
  isNew: boolean;
  catalog: NodeSpec[];
  catalogError?: string | null;
  api: WorkflowApi;
  refs: RefData;
  onSaved?: (d: Definition) => void;
  onDeleted?: (id: string) => void;
  /** Exposes the store (tests, page-level shortcuts). */
  storeRef?: (s: EditorStore) => void;
}

export function WorkflowEditor(p: WorkflowEditorProps) {
  const store = useMemo(() => {
    // editor-only positions: laid out up front (not an unsaved change)
    const pos = p.def.ui?.positions;
    const d = p.def.steps.length && (!pos || !Object.keys(pos).length) ? setPositions(p.def, autoLayout(p.def)) : p.def;
    return new EditorStore(d, { isNew: p.isNew, catalog: p.catalog });
  }, [p.def.id, p.isNew]);
  useEffect(() => {
    store.catalog.value = p.catalog;
  }, [p.catalog]);
  useEffect(() => p.storeRef?.(store), [store]);
  const [tab, setTab] = useState<SideTab>(p.isNew ? 'workflow' : 'step');
  const [mode, setMode] = useState<'graph' | SourceFormat>('graph');
  const [lastFmt, setLastFmt] = useState<SourceFormat>('yaml');
  const [runId, setRunId] = useState<string | null>(null);
  const [runsKey, setRunsKey] = useState(0);
  const [busy, setBusy] = useState<string | null>(null);
  const canvasHost = useRef<HTMLDivElement>(null);
  const def = store.def.value;
  const problems = store.problems.value;

  // initial view: fit (readable minimum zoom)
  useEffect(() => {
    requestAnimationFrame(() => {
      const r = canvasHost.current?.getBoundingClientRect();
      if (r && r.width) store.view.value = openView(store.def.value, r.width, r.height);
    });
  }, [store]);

  useEffect(() => {
    // selecting a step while the workflow settings are open shows the step; other tabs stay
    if (store.selection.value.length === 1 && tab === 'workflow') setTab('step');
  }, [store.selection.value]);

  const save = async (): Promise<boolean> => {
    const d = store.def.value;
    if (!d.id || !d.name) {
      toast('Set an ID and a name first (Workflow tab).', 'warning');
      setTab('workflow');
      return false;
    }
    setBusy('save');
    try {
      const saved = store.isNew.value ? await p.api.createWorkflow(d) : await p.api.updateWorkflow(d);
      const next = saved && typeof saved === 'object' && Array.isArray(saved.steps) ? saved : d;
      store.markSaved({ ...next, ui: next.ui ?? d.ui });
      p.refs.invalidate('workflows');
      toast(`Saved ${next.name || next.id}${next.version ? ` (v${next.version})` : ''}`, 'success');
      p.onSaved?.(next);
      return true;
    } catch (e) {
      const pr = problemsOf(e);
      if (pr) {
        store.serverProblems.value = pr;
        setTab('problems');
        toast(`Not saved: ${pr.length} problem${pr.length > 1 ? 's' : ''}`, 'error');
      } else toastError(e, 'Save failed');
      return false;
    } finally {
      setBusy(null);
    }
  };

  const validate = async () => {
    setBusy('validate');
    try {
      const r = await p.api.validate(store.def.value);
      store.serverProblems.value = r.problems;
      if (r.valid && !store.localProblems.value.length) toast('Workflow is valid', 'success');
      else setTab('problems');
    } catch (e) {
      toastError(e, 'Validate failed');
    } finally {
      setBusy(null);
    }
  };

  const run = async () => {
    if (store.dirty.value || store.isNew.value) {
      const ok = await confirmDialog({ title: 'Save before running?', body: 'Runs use the saved version of the workflow.', confirmLabel: 'Save and run' });
      if (!ok || !(await save())) return;
    }
    const r = await openRunDialog(store.def.value, p.api, p.refs);
    if (r) {
      setRunId(r.id);
      store.run.value = r;
      setTab('runs');
      setRunsKey((k) => k + 1);
    }
  };

  const remove = async () => {
    const ok = await confirmDialog({ title: `Delete workflow ${def.name || def.id}?`, body: 'Schedules that start it will fail. Run history is kept.', confirmLabel: 'Delete', danger: true, typeToConfirm: def.id });
    if (!ok) return;
    try {
      await p.api.deleteWorkflow(def.id);
      p.refs.invalidate('workflows');
      toast('Workflow deleted', 'success');
      p.onDeleted?.(def.id);
    } catch (e) {
      toastError(e, 'Delete failed');
    }
  };

  const onKey = (e: KeyboardEvent) => {
    const mod = e.ctrlKey || e.metaKey;
    if (mod && e.key.toLowerCase() === 's') {
      e.preventDefault();
      void save();
    } else if (mod && e.key === 'Enter') {
      e.preventDefault();
      void run();
    } else if (mod && e.shiftKey && e.key.toLowerCase() === 'v' && !isEditableTarget(e.target)) {
      // (inside inputs Mod+Shift+V stays "paste as plain text")
      e.preventDefault();
      void validate();
    }
  };

  const showError = (m: string) => toast(m, 'warning');
  const toggleSource = () => setMode(mode === 'graph' ? lastFmt : 'graph');
  const size = () => {
    const r = canvasHost.current?.getBoundingClientRect();
    return { w: r?.width || 800, h: r?.height || 600 };
  };
  const tabs: [SideTab, string][] = [
    ['step', 'Step'],
    ['workflow', 'Workflow'],
    ['dryrun', 'Dry run'],
    ['runs', 'Runs'],
    ['problems', `Problems${problems.length ? ` (${problems.length})` : ''}`],
  ];
  const global = store.problemsByStep.value.get('') ?? [];

  return (
    <div class="wfe-editor" onKeyDown={onKey}>
      <div class="wfe-toolbar" role="toolbar" aria-label="Workflow">
        <div class="wfe-title">
          <span class="strong">{def.name || def.id || 'Untitled workflow'}</span>
          {def.version ? <span class="muted small"> v{def.version}</span> : null}
          {store.dirty.value && <span class="wfe-dirty" title="Unsaved changes" aria-label="Unsaved changes">●</span>}
        </div>
        <div class="wfe-tb-group">
          <button type="button" class="btn btn-sm" disabled={!store.canUndo.value} onClick={() => store.undo()} title="Undo (Ctrl+Z)">
            Undo
          </button>
          <button type="button" class="btn btn-sm" disabled={!store.canRedo.value} onClick={() => store.redo()} title="Redo (Ctrl+Shift+Z)">
            Redo
          </button>
        </div>
        <div class="wfe-tb-group">
          <button type="button" class="btn btn-sm" disabled={mode !== 'graph'} onClick={() => canvasKey(store, { key: 'l', shiftKey: false, ctrlKey: false, metaKey: false, altKey: false }, size)} title="Auto-layout (L)">
            Layout
          </button>
          <button type="button" class={`btn btn-sm${mode !== 'graph' ? ' on' : ''}`} aria-pressed={mode !== 'graph'} onClick={toggleSource} title="Toggle YAML/JSON source">
            {mode === 'graph' ? 'Source' : 'Graph'}
          </button>
        </div>
        <span class="spacer" />
        <div class="wfe-tb-group">
          <button type="button" class="btn btn-sm" onClick={validate} disabled={busy !== null} title="Validate on the server (Ctrl+Shift+V)">
            {busy === 'validate' ? 'Validating…' : 'Validate'}
          </button>
          <button type="button" class="btn btn-sm" onClick={() => setTab('dryrun')}>
            Dry run
          </button>
          <button type="button" class="btn btn-sm btn-primary" onClick={save} disabled={busy !== null || (!store.dirty.value && !store.isNew.value)} title="Save (Ctrl+S)">
            {busy === 'save' ? 'Saving…' : 'Save'}
          </button>
          <button type="button" class="btn btn-sm btn-primary" onClick={run} disabled={busy !== null || !def.steps.length} title="Run (Ctrl+Enter)">
            ▶ Run
          </button>
          {!store.isNew.value && (
            <button type="button" class="btn btn-sm btn-danger" onClick={remove} aria-label="Delete workflow">
              Delete
            </button>
          )}
        </div>
      </div>
      <div class="wfe-body">
        <Palette catalog={store.catalog.value} error={p.catalogError} onAdd={(t) => store.addNode(t)} />
        <div class="wfe-center" ref={canvasHost}>
          {mode === 'graph' ? (
            <Canvas store={store} onError={showError} onOpen={() => setTab('step')} />
          ) : (
            <SourceView
              store={store}
              format={mode}
              onFormat={(f) => {
                setLastFmt(f);
                setMode(f);
              }}
            />
          )}
        </div>
        <aside class="wfe-side">
          <div class="wfe-tabs" role="tablist" aria-label="Inspector">
            {tabs.map(([id, label]) => (
              <button type="button" role="tab" aria-selected={tab === id} class={`wfe-tab${tab === id ? ' on' : ''}${id === 'problems' && problems.length ? ' warn' : ''}`} onClick={() => setTab(id)}>
                {label}
              </button>
            ))}
          </div>
          <div class="wfe-side-body" role="tabpanel">
            {tab === 'step' && <Inspector store={store} refs={p.refs} />}
            {tab === 'workflow' && <WorkflowSettings store={store} />}
            {tab === 'dryrun' && <DryRunPanel store={store} api={p.api} />}
            {tab === 'runs' && (
              <div>
                {runId && (
                  <RunView
                    runId={runId}
                    api={p.api}
                    onRun={(r) => {
                      store.run.value = r;
                    }}
                    onSelectStep={(id) => store.select([id])}
                    onClose={() => {
                      setRunId(null);
                      store.run.value = null;
                      setRunsKey((k) => k + 1);
                    }}
                  />
                )}
                {!store.isNew.value && <RunsHistory workflowId={def.id} api={p.api} refreshKey={runsKey} onOpen={(id) => setRunId(id)} />}
              </div>
            )}
            {tab === 'problems' && (
              <div class="wfe-problem-list">
                {!problems.length && <p class="muted">No problems found. {store.serverProblems.value === null ? 'Use Validate for the full server check.' : 'Server validation passed.'}</p>}
                {global.length > 0 && (
                  <ul class="wfe-problems">
                    {global.map((g) => (
                      <li>{g}</li>
                    ))}
                  </ul>
                )}
                {[...store.problemsByStep.value.entries()]
                  .filter(([k]) => k)
                  .map(([id, list]) => (
                    <div class="wfe-problem-group">
                      <button
                        type="button"
                        class="wfe-link mono"
                        onClick={() => {
                          store.select([id]);
                          setTab('step');
                        }}
                      >
                        {id}
                      </button>
                      <ul class="wfe-problems">
                        {list.map((m) => (
                          <li>{m}</li>
                        ))}
                      </ul>
                    </div>
                  ))}
              </div>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}
