import { useEffect, useState } from 'preact/hooks';
import { allPanes, uid, type Workspace } from '../layout/model';
import type { WorkspaceSummary } from '../layout/store';
import { services } from '../state/services';
import { attempt, toast } from '../state/toasts';
import { currentView, initWorkspaceFrom, workspace } from '../state/workspace';
import { confirmDialog, promptDialog } from '../ui/dialogs';
import { Icon } from '../ui/Icon';
import { formatDateTime } from '../util/format';

export function WorkspacesView() {
  const [list, setList] = useState<WorkspaceSummary[]>([]);
  const [source, setSource] = useState<string>('local');
  const load = async () => {
    const st = services().store;
    const l = await attempt(() => st.list(), 'Load workspaces');
    if (l) setList(l);
    setSource((st as { source?: string }).source ?? 'local');
  };
  useEffect(() => {
    void load();
  }, []);

  const save = async () => {
    const cur = workspace.value;
    const name = await promptDialog({ title: 'Save workspace', label: 'Name', initial: cur.name === 'Default' ? '' : cur.name, placeholder: 'FortiGate HA Lab', validate: (v) => (v.trim() ? null : 'Name is required') });
    if (name === null) return;
    const existing = list.find((w) => w.name.toLowerCase() === name.trim().toLowerCase());
    if (existing) {
      const ok = await confirmDialog({ title: `Overwrite “${existing.name}”?`, confirmLabel: 'Overwrite' });
      if (!ok) return;
    }
    const ws: Workspace = { ...cur, id: existing?.id ?? uid('w'), name: name.trim() };
    const r = await attempt(() => services().store.save(ws), 'Save workspace');
    if (r) {
      toast(`Saved workspace ${r.name}`, 'success');
      await load();
    }
  };

  const open = async (w: WorkspaceSummary) => {
    const ws = await attempt(() => services().store.load(w.id), 'Open workspace');
    if (ws === undefined) return;
    if (!ws) {
      toast('Workspace data is missing or corrupt', 'error');
      return;
    }
    await initWorkspaceFrom(ws);
    currentView.value = 'terminals';
    toast(`Opened workspace ${ws.name}`, 'success');
  };

  const remove = async (w: WorkspaceSummary) => {
    if (!(await confirmDialog({ title: `Delete workspace “${w.name}”?`, confirmLabel: 'Delete', danger: true }))) return;
    await attempt(() => services().store.remove(w.id), 'Delete workspace');
    await load();
  };

  const cur = workspace.value;
  return (
    <div class="view">
      <header class="view-head">
        <h1>Workspaces</h1>
        <span class="muted small">
          {source === 'server' ? 'Saved on the server (cached in this browser).' : 'Saved in this browser (server unavailable; synced when it is back).'}
        </span>
        <span class="spacer" />
        <button class="btn btn-sm btn-primary" onClick={save}>
          <Icon name="plus" /> Save current…
        </button>
      </header>
      <section class="card">
        <h2>Current</h2>
        <p>
          <span class="strong">{cur.name}</span> · {cur.tabs.length} tab{cur.tabs.length === 1 ? '' : 's'} · {allPanes(cur).filter((p) => p.sessionId).length} terminals
        </p>
      </section>
      <section class="card flush">
        <table class="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Saved</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.map((w) => (
              <tr key={w.id}>
                <td class="strong">{w.name}</td>
                <td class="small mono">{formatDateTime(w.updatedAt)}</td>
                <td class="actions">
                  <button class="btn btn-xs btn-primary" onClick={() => open(w)}>
                    Open
                  </button>
                  <button class="icon-btn" title="Delete" onClick={() => remove(w)}>
                    <Icon name="trash" />
                  </button>
                </td>
              </tr>
            ))}
            {list.length === 0 && (
              <tr>
                <td colSpan={3} class="muted">
                  No saved workspaces yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </section>
    </div>
  );
}
