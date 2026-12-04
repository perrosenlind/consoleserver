import { Fragment } from 'preact';
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { formatCombo } from '../shortcuts/shortcuts';
import { broadcastOn, toggleBroadcast } from '../state/broadcast';
import { executeIntent, paletteOpen, runShortcut, settingsOpen } from '../state/commands';
import { adapters, buildCatalog, devices, groups, sessionLabel, sessions, adapterForDevice } from '../state/data';
import { settings, updateSettings } from '../state/settings';
import { attempt } from '../state/toasts';
import { applyLayout, currentView, openAdapter, openMany, targetForAdapter, updateWorkspace, workspace } from '../state/workspace';
import { allPanes, setActive } from '../layout/model';
import { Icon } from '../ui/Icon';
import { fuzzyFilter } from './fuzzy';
import { describeAction, parseIntent, type IntentAction } from './intent';
import { isAdmin } from '../state/auth';
import { visibleViews } from '../views/registry';

export interface PaletteItem {
  id: string;
  label: string;
  group: string;
  hint?: string;
  icon?: string;
  run: () => unknown;
}

export function buildItems(): PaletteItem[] {
  const items: PaletteItem[] = [];
  const b = settings.value.bindings;
  for (const a of adapters.value) {
    if (a.state !== 'present') continue;
    const d = a.device_id ? devices.value.find((x) => x.id === a.device_id) : undefined;
    items.push({
      id: `open-a-${a.id}`,
      group: 'Open terminal',
      label: `Open terminal: ${a.name}${d ? ` → ${d.name}` : ''}`,
      icon: 'terminal',
      run: () => attempt(() => openAdapter(a.id), 'Open'),
    });
  }
  for (const g of groups.value) {
    const members = devices.value.filter((d) => d.groups?.some((x) => x === g.id || x === g.name));
    const targets = members.map((d) => adapterForDevice(d.id)).filter((a): a is NonNullable<typeof a> => !!a);
    if (targets.length === 0) continue;
    items.push({
      id: `open-g-${g.id}`,
      group: 'Open terminal',
      label: `Open group in grid: ${g.name} (${targets.length})`,
      icon: 'layers',
      run: () => attempt(() => openMany(targets.map((a) => targetForAdapter(a.id)), { kind: 'grid' }, g.name), 'Open group'),
    });
  }
  const ws = workspace.value;
  for (const p of allPanes(ws)) {
    if (!p.sessionId) continue;
    const s = sessions.value.find((x) => x.id === p.sessionId);
    items.push({
      id: `focus-${p.id}`,
      group: 'Terminals',
      label: `Switch to: ${sessionLabel(s).title}`,
      icon: 'terminal',
      run: () => {
        currentView.value = 'terminals';
        updateWorkspace((w) => setActive(w, p.id));
      },
    });
  }
  const layout = (id: string, label: string, fn: () => void, hint?: string): PaletteItem => ({ id, group: 'Layout', label, icon: 'grid', run: fn, hint });
  items.push(
    layout('split-row', 'Split side by side', () => runShortcut('splitRow'), formatCombo(b.splitRow)),
    layout('split-col', 'Split stacked', () => runShortcut('splitColumn'), formatCombo(b.splitColumn)),
    layout('new-tab', 'New tab', () => applyLayout({ kind: 'tabs' }), formatCombo(b.newTab)),
    ...[
      [1, 2],
      [2, 2],
      [2, 3],
      [3, 3],
    ].map(([r, c]) => layout(`grid-${r}x${c}`, `Grid ${r}×${c}`, () => applyLayout({ kind: 'grid', rows: r!, cols: c! }))),
  );
  items.push(
    {
      id: 'bcast',
      group: 'Terminal',
      label: broadcastOn.value ? 'Broadcast: turn OFF' : 'Broadcast: turn ON',
      icon: 'broadcast',
      hint: formatCombo(b.broadcastToggle),
      run: () => toggleBroadcast(),
    },
    { id: 'log', group: 'Terminal', label: 'Toggle logging (current terminal)', icon: 'rec', hint: formatCombo(b.loggingToggle), run: () => runShortcut('loggingToggle') },
    { id: 'bm', group: 'Terminal', label: 'Add bookmark (current terminal)…', icon: 'star', hint: formatCombo(b.bookmark), run: () => runShortcut('bookmark') },
    { id: 'brk', group: 'Terminal', label: 'Send BREAK (current terminal)…', icon: 'bolt', hint: formatCombo(b.break), run: () => runShortcut('break') },
    { id: 'next', group: 'Terminal', label: 'Next terminal', icon: 'chevron', hint: formatCombo(b.nextTerminal), run: () => runShortcut('nextTerminal') },
    { id: 'prev', group: 'Terminal', label: 'Previous terminal', icon: 'chevron', hint: formatCombo(b.prevTerminal), run: () => runShortcut('prevTerminal') },
  );
  for (const v of visibleViews(isAdmin.value)) {
    items.push({ id: `view-${v.id}`, group: 'Go to', label: `Go to: ${v.label}`, icon: v.icon, run: () => (currentView.value = v.id) });
  }
  items.push(
    { id: 'theme-light', group: 'Preferences', label: 'Theme: Light', icon: 'sun', run: () => updateSettings({ theme: 'light' }) },
    { id: 'theme-dark', group: 'Preferences', label: 'Theme: Dark', icon: 'moon', run: () => updateSettings({ theme: 'dark' }) },
    { id: 'theme-auto', group: 'Preferences', label: 'Theme: Auto (follow OS)', icon: 'auto', run: () => updateSettings({ theme: 'auto' }) },
    { id: 'settings', group: 'Preferences', label: 'Settings & keyboard shortcuts…', icon: 'keyboard', run: () => (settingsOpen.value = true) },
  );
  return items;
}

export function Palette() {
  const [q, setQ] = useState('');
  const [sel, setSel] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);
  useEffect(() => input.current?.focus(), []);

  const items = useMemo(buildItems, [adapters.value, devices.value, groups.value, sessions.value, workspace.value, broadcastOn.value, settings.value.bindings]);
  const intent = useMemo(() => (q.trim().split(/\s+/).length >= 2 ? parseIntent(q, buildCatalog()) : null), [q, devices.value, groups.value, adapters.value]);
  const matches = useMemo(() => fuzzyFilter(q, items, (i) => `${i.label} ${i.group}`, 60).map((m) => m.item), [q, items]);
  const rows: (PaletteItem & { intent?: IntentAction[] })[] = [];
  if (intent && intent.actions.length > 0) {
    rows.push({
      id: 'intent',
      group: 'Interpret',
      label: intent.actions.map(describeAction).join('  →  '),
      icon: 'chevron',
      intent: intent.actions,
      run: () => executeIntent(intent.actions),
    });
  }
  rows.push(...matches);
  const cur = Math.min(sel, Math.max(0, rows.length - 1));

  const close = () => (paletteOpen.value = false);
  const run = (r: PaletteItem | undefined) => {
    if (!r) return;
    close();
    void r.run();
  };

  useEffect(() => {
    list.current?.querySelector('.pal-item.sel')?.scrollIntoView?.({ block: 'nearest' });
  }, [cur]);

  let lastGroup = '';
  return (
    <div class="dlg-backdrop pal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && close()}>
      <div class="palette" role="dialog" aria-label="Command palette">
        <div class="pal-input">
          <Icon name="search" />
          <input
            ref={input}
            value={q}
            placeholder="Type a command, or e.g. “open both FortiGates in grid and start logging”"
            aria-label="Command"
            onInput={(e) => {
              setQ(e.currentTarget.value);
              setSel(0);
            }}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') {
                e.preventDefault();
                setSel(Math.min(rows.length - 1, cur + 1));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setSel(Math.max(0, cur - 1));
              } else if (e.key === 'Enter') {
                e.preventDefault();
                run(rows[cur]);
              } else if (e.key === 'Escape') {
                e.preventDefault();
                close();
              }
            }}
          />
        </div>
        {intent && intent.warnings.length > 0 && (
          <div class="pal-warn">
            {intent.warnings.map((w) => (
              <div>
                <Icon name="warn" /> {w}
              </div>
            ))}
          </div>
        )}
        <div class="pal-list" ref={list}>
          {rows.length === 0 && <div class="pal-empty muted">No matching commands</div>}
          {rows.map((r, i) => {
            const header = r.group !== lastGroup ? <div class="pal-group">{r.group}</div> : null;
            lastGroup = r.group;
            return (
              <Fragment key={r.id}>
                {header}
                <button class={`pal-item${i === cur ? ' sel' : ''}${r.intent ? ' intent' : ''}`} onMouseEnter={() => setSel(i)} onClick={() => run(r)}>
                  <Icon name={r.icon ?? 'chevron'} />
                  <span class="pal-label">{r.label}</span>
                  {r.hint && r.hint !== '—' && <kbd>{r.hint}</kbd>}
                </button>
              </Fragment>
            );
          })}
        </div>
        <div class="pal-foot muted small">
          ↑↓ navigate · Enter run · Esc close · Natural-language is parsed offline into the actions shown above — nothing leaves this box.
        </div>
      </div>
    </div>
  );
}
