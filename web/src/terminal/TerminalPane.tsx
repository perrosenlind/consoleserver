import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import type { Session, TXMode } from '../api/types';
import { broadcastOn, broadcastSelection, canWrite, setSelected } from '../state/broadcast';
import { adapters, adaptersById, devicesById, sessionLabel, sessions, sessionsById, upsertAdapter } from '../state/data';
import { closePopout, focusPopout, openPopout, popouts } from '../state/popouts';
import { api } from '../state/services';
import { effectiveTimeZone, settings, SCROLLBACK_MAX, SCROLLBACK_MIN } from '../state/settings';
import { attempt, toast } from '../state/toasts';
import { activePaneId, openAdapter, updateWorkspace } from '../state/workspace';
import { removePane, setActive, setPaneSession, splitPane, swapPanes } from '../layout/model';
import { openDialog, promptDialog } from '../ui/dialogs';
import { Icon } from '../ui/Icon';
import { PopoverMenu } from '../ui/Popover';
import { formatSerial, relativeTime, shortId } from '../util/format';
import type { TermController } from './controller';
import { ExportForm, type ExportChoice } from './ExportDialog';
import { currentPlan, disposeController, ensureController, routeInput, tsFormatter } from './registry';
import type { PanePlus } from './plus';
import { textToBytes } from '../util/base64';
import { useWidth } from '../ui/useWidth';
import { detectBaudFlow } from './adapterSettings';
import { hiddenControls, type HeaderControl } from './headerLayout';
import { identityOf } from './identity';
import { RiskStrip } from './RiskPrompt';
import { formatCombo } from '../shortcuts/shortcuts';

/** terminal-plus glue (highlighter, CLI assist/library, replay, log search, export), loaded on first pane. */
type PlusModule = typeof import('./plus');
let plusModule: Promise<PlusModule> | null = null;
export function loadPlus(): Promise<PlusModule> {
  plusModule ??= import('./plus');
  return plusModule;
}
import { SerialSettingsForm, type SerialSettingsResult } from './SerialSettingsDialog';
import * as act from './sessionActions';

export const PANE_DND = 'application/x-csd-pane';
export const ADAPTER_DND = 'application/x-csd-adapter';

export interface PaneProps {
  paneId: string;
  sessionId: string | null;
  /** Standalone pop-out window: no layout controls. */
  standalone?: boolean;
}

export function TerminalPane({ paneId, sessionId, standalone }: PaneProps) {
  const isPopped = !standalone && !!sessionId && popouts.value.has(sessionId);
  if (!sessionId) return <EmptyPane paneId={paneId} />;
  if (isPopped) return <PoppedOutPane paneId={paneId} sessionId={sessionId} />;
  return <LivePane paneId={paneId} sessionId={sessionId} standalone={standalone} />;
}

function usePaneDnD(paneId: string, standalone?: boolean) {
  const [over, setOver] = useState(false);
  if (standalone) return { over: false, handlers: {} };
  return {
    over,
    handlers: {
      onDragOver: (e: DragEvent) => {
        const t = e.dataTransfer?.types ?? [];
        if (t.includes(PANE_DND) || t.includes(ADAPTER_DND)) {
          e.preventDefault();
          setOver(true);
        }
      },
      onDragLeave: () => setOver(false),
      onDrop: (e: DragEvent) => {
        setOver(false);
        const src = e.dataTransfer?.getData(PANE_DND);
        const adapter = e.dataTransfer?.getData(ADAPTER_DND);
        if (src && src !== paneId) {
          e.preventDefault();
          updateWorkspace((ws) => swapPanes(ws, src, paneId));
        } else if (adapter) {
          e.preventDefault();
          void attempt(() => openAdapter(adapter, { paneId }), 'Open terminal');
        }
      },
    },
  };
}

function EmptyPane({ paneId }: { paneId: string }) {
  const dnd = usePaneDnD(paneId);
  const active = activePaneId.value === paneId;
  const present = adapters.value.filter((a) => a.state === 'present');
  const open = sessions.value.filter((s) => s.state !== 'closed');
  return (
    <div class={`pane pane-empty${active ? ' active' : ''}${dnd.over ? ' drop' : ''}`} onMouseDown={() => updateWorkspace((ws) => setActive(ws, paneId))} {...dnd.handlers}>
      <div class="pane-header">
        <span class="pane-title muted">Empty pane</span>
        <span class="spacer" />
        <PaneLayoutButtons paneId={paneId} />
      </div>
      <div class="pane-picker">
        <div class="picker-col">
          <h4>Open adapter</h4>
          {present.length === 0 && <p class="muted small">No adapters present.</p>}
          {present.map((a) => {
            const d = a.device_id ? devicesById.value.get(a.device_id) : undefined;
            return (
              <button class="picker-item" onClick={() => attempt(() => openAdapter(a.id, { paneId }), 'Open terminal')}>
                <Icon name="plug" />
                <span class="mono">{a.name}</span>
                {d && <span class="muted">→ {d.name}</span>}
                {!a.configured && <span class="badge badge-new">new</span>}
              </button>
            );
          })}
        </div>
        {open.length > 0 && (
          <div class="picker-col">
            <h4>Attach session</h4>
            {open.map((s) => (
              <button class="picker-item" onClick={() => updateWorkspace((ws) => setPaneSession(ws, paneId, s.id, { kind: s.kind, target: s.target, title: s.title }))}>
                <Icon name="terminal" />
                <span>{sessionLabel(s).title}</span>
                <span class="muted small">{s.kind}</span>
              </button>
            ))}
          </div>
        )}
      </div>
      <p class="muted small pane-hint">Tip: drag an adapter from the Adapters view onto a pane, or press {''}
        <kbd>Ctrl/⌘ K</kbd> and type “open …”.</p>
    </div>
  );
}

function PoppedOutPane({ paneId, sessionId }: { paneId: string; sessionId: string }) {
  const s = sessionsById.value.get(sessionId);
  // The pop-out window has its own stream; release ours while it is open.
  useEffect(() => disposeController(paneId), [paneId]);
  return (
    <div class={`pane pane-empty${activePaneId.value === paneId ? ' active' : ''}`}>
      <div class="pane-header">
        <span class="pane-title">{sessionLabel(s).title}</span>
        <span class="badge">popped out</span>
        <span class="spacer" />
        <PaneLayoutButtons paneId={paneId} />
      </div>
      <div class="pane-center">
        <p>This terminal is open in a separate window.</p>
        <div class="row gap">
          <button class="btn" onClick={() => focusPopout(sessionId)}>
            Focus window
          </button>
          <button class="btn btn-primary" onClick={() => closePopout(sessionId)}>
            Bring back here
          </button>
        </div>
      </div>
    </div>
  );
}

function PaneLayoutButtons({ paneId }: { paneId: string }) {
  return (
    <span class="pane-tools">
      <button class="icon-btn" title="Split side by side" onClick={() => updateWorkspace((ws) => splitPane(ws, paneId, 'row').ws)}>
        <Icon name="splitRow" />
      </button>
      <button class="icon-btn" title="Split stacked" onClick={() => updateWorkspace((ws) => splitPane(ws, paneId, 'column').ws)}>
        <Icon name="splitCol" />
      </button>
      <button class="icon-btn" title="Close pane" onClick={() => updateWorkspace((ws) => removePane(ws, paneId))}>
        <Icon name="x" />
      </button>
    </span>
  );
}

function statusText(c: TermController, s: Session | null): { cls: string; text: string } {
  if (c.closed.value || s?.state === 'closed') return { cls: 'st-closed', text: 'closed' };
  if (c.status.value === 'reconnecting' || c.status.value === 'connecting') return { cls: 'st-warn', text: c.status.value };
  if (c.status.value !== 'open') return { cls: 'st-off', text: 'disconnected' };
  if (c.degraded.value || s?.state === 'degraded') return { cls: 'st-err', text: 'degraded' };
  return { cls: 'st-ok', text: 'live' };
}

function LivePane({ paneId, sessionId, standalone }: { paneId: string; sessionId: string; standalone?: boolean }) {
  const host = useRef<HTMLDivElement>(null);
  const root = useRef<HTMLDivElement>(null);
  const [ctl, setCtl] = useState<TermController | null>(null);
  const [searchOpen, setSearchOpen] = useState(false);
  const [menu, setMenu] = useState<{ x: number; y: number } | null>(null);
  const [more, setMore] = useState(false);
  const moreBtn = useRef<HTMLButtonElement>(null);
  const head = useRef<HTMLDivElement>(null);
  const [plus, setPlus] = useState<{ m: PlusModule; p: PanePlus } | null>(null);
  const dnd = usePaneDnD(paneId, standalone);
  const headW = useWidth(head, !!ctl);

  // terminal-plus: lazily attach highlighter + command assist to this pane.
  useEffect(() => {
    if (!ctl) return;
    let alive = true;
    let p: PanePlus | null = null;
    void loadPlus()
      .then((m) => {
        if (!alive || ctl.isDisposed) return;
        p = m.attachPlus(ctl, { send: (t) => routeInput(paneId, textToBytes(t)), sessionKind: ctl.session.value?.kind });
        setPlus({ m, p });
      })
      .catch(() => {
        /* optional feature: the pane works without it */
      });
    return () => {
      alive = false;
      p?.dispose();
      setPlus(null);
    };
  }, [ctl]);

  useLayoutEffect(() => {
    setCtl(ensureController(paneId, sessionId));
  }, [paneId, sessionId]);

  useLayoutEffect(() => {
    if (!ctl || !host.current) return;
    ctl.attach(host.current);
    return () => ctl.detach();
  }, [ctl]);

  // Keep display settings in sync (reading the signals here subscribes this component).
  const cfg = settings.value;
  const tz = effectiveTimeZone();
  useEffect(() => {
    if (!ctl) return;
    ctl.setScrollback(cfg.scrollback);
    ctl.setFontSize(cfg.fontSize);
    ctl.setOptionIsMeta(cfg.optionIsMeta);
    ctl.setTimestampDisplay(ctl.showTimestamps.value, tsFormatter());
  }, [ctl, cfg.scrollback, cfg.fontSize, cfg.optionIsMeta, cfg.timestampsMs, tz]);

  const active = activePaneId.value === paneId || !!standalone;
  useEffect(() => {
    if (active && ctl && !standalone) ctl.focus();
  }, [active, ctl]);

  if (!ctl) return <div class="pane" />;

  const s = ctl.session.value ?? sessionsById.value.get(sessionId) ?? null;
  const label = sessionLabel(s ?? undefined, adaptersById.value, devicesById.value);
  const adapter = s?.kind === 'serial' ? adaptersById.value.get(s.target) : undefined;
  const st = statusText(ctl, s);
  const live = ctl.status.value === 'open';
  const lock = act.lockState(s, undefined, undefined, live);
  const selected = broadcastSelection.value.has(paneId);
  const bOn = broadcastOn.value;
  const inBroadcast = bOn && selected;
  const writable = canWrite(s ?? undefined, api().clientId);
  const plan = inBroadcast ? currentPlan(paneId) : null;
  const lines = ctl.lines.value;
  const notice = ctl.notice.value;

  const focusMe = () => {
    if (!standalone) updateWorkspace((ws) => setActive(ws, paneId));
  };

  const openSettings = async () => {
    if (!s) return;
    const res = await openDialog<SerialSettingsResult | null>(
      (close) => (
        <SerialSettingsForm
          title={`Serial settings — ${label.title}`}
          initial={s.settings ?? adapter?.settings}
          canApply={act.lockState(sessionsById.value.get(s.id) ?? s, undefined, undefined, live) === 'mine'}
          showSaveDefault={!!adapter}
          lockHint={
            act.lockState(s, undefined, undefined, live) !== 'mine' ? (
              <>
                Changing physical port settings requires the <b>config lock</b>.{' '}
                <button
                  type="button"
                  class="btn btn-sm"
                  onClick={async () => {
                    const ok = await act.acquireLock(s, ctl);
                    if (ok) {
                      close(null);
                      void openSettings();
                    }
                  }}
                >
                  Acquire lock
                </button>
              </>
            ) : undefined
          }
          close={close}
        />
      ),
      null,
    );
    if (!res) return;
    if (!(await act.applySettings(s, res.settings, ctl))) return;
    toast(`Applied ${formatSerial(res.settings)} to ${label.title}`, 'success');
    if (res.saveAsDefault && adapter) {
      const a = await attempt(() => api().patchAdapter(adapter.id, { settings: res.settings }), 'Save adapter default');
      if (a) upsertAdapter(a);
    }
  };

  const doExport = async () => {
    if (!s) return;
    const choice = await openDialog<ExportChoice | null>(
      (close) => <ExportForm title={`Export — ${label.title}`} loadBookmarks={() => api().listBookmarks(s.id)} tz={effectiveTimeZone()} close={close} />,
      null,
    );
    if (!choice) return;
    if (choice.kind === 'buffer') act.exportBuffer(s, ctl, choice.format);
    else act.downloadLog(s, { from: choice.from, to: choice.to, format: choice.format });
  };

  const setScrollback = async () => {
    const v = await promptDialog({
      title: 'Scrollback length',
      label: `Lines kept in this browser (${SCROLLBACK_MIN}–${SCROLLBACK_MAX}). Applies to all terminals.`,
      initial: String(settings.value.scrollback),
      validate: (x) => (/^\d+$/.test(x) && +x >= SCROLLBACK_MIN && +x <= SCROLLBACK_MAX ? null : 'Enter a number in range'),
    });
    if (v !== null) settings.value = { ...settings.value, scrollback: Number(v) };
  };

  const fullscreen = () => {
    const el = root.current;
    if (!el) return;
    if (document.fullscreenElement) void document.exitFullscreen?.();
    else void el.requestFullscreen?.().catch(() => toast('Fullscreen not available', 'warning'));
  };

  const vendorInfo = plus?.p.vendor.value;
  const ident = identityOf(s, adaptersById.value, devicesById.value, vendorInfo);
  const serial = s?.kind === 'serial';
  const present: HeaderControl[] = ['timestamps', 'search', 'export', 'bookmark', 'fullscreen', 'copy', 'clear'];
  if (plus) present.push('cli');
  if (!standalone) present.push('popout');
  if (serial) present.push('lines', 'break', 'settings');
  const hid = hiddenControls({ width: headW, titleChars: ident.text.length, present, standalone });
  const shown = (c: HeaderControl) => !hid.has(c);
  const ownerLabel = act.txOwnerLabel(s);
  const tsOn = ctl.showTimestamps.value;
  const clearKey = settings.value.bindings.clearTerminal;
  const clearTip = `Clear console view (screen + scrollback in this browser${clearKey ? `, ${formatCombo(clearKey)}` : ''}). Sends nothing to the device and does not delete the server log.`;
  const copyTip = 'Copy content: the selection, or the whole terminal buffer as plain text when nothing is selected (Ctrl/⌘+Shift+C copies a selection)';
  const doCopy = () => void act.copyPaneContent(ctl);

  return (
    <div
      ref={root}
      class={`pane${active ? ' active' : ''}${inBroadcast ? ' bcast' : ''}${selected && !bOn ? ' bcast-armed' : ''}${dnd.over ? ' drop' : ''}`}
      data-pane={paneId}
      onMouseDown={focusMe}
      {...dnd.handlers}
    >
      <div ref={head} class="pane-header" draggable={!standalone} onDragStart={(e) => e.dataTransfer?.setData(PANE_DND, paneId)}>
        {!standalone && (
          <label class="bcast-check" title="Include in broadcast">
            <input type="checkbox" checked={selected} onChange={(e) => setSelected(paneId, e.currentTarget.checked)} aria-label="Include in broadcast" />
          </label>
        )}
        {!standalone && (
          <span class="grip" title="Drag to rearrange">
            <Icon name="grip" />
          </span>
        )}
        <span class={`dot ${st.cls}`} title={st.text} />
        <span class="pane-title" title={ident.tooltip}>
          <span class="mono">{ident.primary}</span>
          {ident.secondary && <span class="pane-device"> · {ident.secondary}</span>}
        </span>
        {(s?.settings || adapter) && (
          <span class="pane-sub mono" title={s?.settings ? 'Live port settings' : 'Adapter default (live settings unknown)'}>
            {formatSerial(s?.settings ?? adapter!.settings)}
          </span>
        )}
        {adapter?.background_logging && (
          <span class="badge badge-log" title="Background logging enabled on this adapter">
            BG LOG
          </span>
        )}
        {ctl.gapTotal.value > 0 && (
          <span class="badge badge-warn" title="Frames lost (gaps) since this pane opened">
            gap {ctl.gapTotal.value}
          </span>
        )}
        {inBroadcast && <span class="badge badge-bcast">BCAST</span>}
        <span class="spacer" />
        <span class="pane-tools">
          <label class="mini-select" title="TX mode">
            <span>TX</span>
            <select
              aria-label="TX mode"
              value={s?.tx_mode ?? 'shared'}
              disabled={!s}
              onChange={(e) => s && act.setTxMode(s, e.currentTarget.value as TXMode, ctl)}
            >
              <option value="shared">shared</option>
              <option value="exclusive">exclusive</option>
              <option value="readonly">read-only</option>
            </select>
          </label>
          {ownerLabel && <span class={`owner ${ownerLabel === 'you' ? 'mine' : ''}`}>{ownerLabel}</span>}
          {!writable && s && <span class="badge badge-ro">RO</span>}
          <LockButton s={s} ctl={ctl} lock={lock} />
          {serial && shown('settings') && (
            <button class="icon-btn" title="Serial settings (requires config lock)" onClick={openSettings}>
              <Icon name="gear" />
            </button>
          )}
          {serial && shown('break') && (
            <button class="icon-btn danger" title="Send BREAK…" onClick={() => s && act.sendBreak(s, ctl)}>
              <Icon name="bolt" />
              <span class="lbl">BRK</span>
            </button>
          )}
          {serial && shown('lines') && (
            <>
              <button
                class={`toggle ${lines?.dtr ? 'on' : ''}`}
                title={lock === 'mine' ? 'Toggle DTR' : 'DTR (requires config lock)'}
                disabled={lock !== 'mine'}
                onClick={() => s && act.setLines(s, { dtr: !(lines?.dtr ?? true), rts: lines?.rts ?? true }, ctl)}
              >
                DTR{lines ? '' : '?'}
              </button>
              <button
                class={`toggle ${lines?.rts ? 'on' : ''}`}
                title={lock === 'mine' ? 'Toggle RTS' : 'RTS (requires config lock)'}
                disabled={lock !== 'mine'}
                onClick={() => s && act.setLines(s, { dtr: lines?.dtr ?? true, rts: !(lines?.rts ?? true) }, ctl)}
              >
                RTS{lines ? '' : '?'}
              </button>
            </>
          )}
          <button class={`toggle rec ${s?.logging ? 'on' : ''}`} title={s?.logging ? 'Stop logging' : 'Start logging'} disabled={!s} onClick={() => s && act.setLogging(s, !s.logging, ctl)}>
            <Icon name="rec" size={10} /> LOG
          </button>
          {shown('copy') && (
            <button class="icon-btn" title={copyTip} aria-label="Copy content" onClick={doCopy}>
              <Icon name="copy" />
            </button>
          )}
          {shown('clear') && (
            <button class="icon-btn" title={clearTip} aria-label="Clear console view" onClick={() => ctl.clear()}>
              <Icon name="eraser" />
            </button>
          )}
          {shown('bookmark') && (
            <button class="icon-btn" title="Bookmark…" disabled={!s} onClick={() => s && act.addBookmark(s, ctl)}>
              <Icon name="star" />
            </button>
          )}
          {shown('search') && (
            <button class={`icon-btn ${searchOpen ? 'on' : ''}`} title="Search" onClick={() => setSearchOpen(!searchOpen)}>
              <Icon name="search" />
            </button>
          )}
          {shown('timestamps') && (
            <button class={`icon-btn ${tsOn ? 'on' : ''}`} title="Timestamps" onClick={() => ctl.setTimestampDisplay(!tsOn, tsFormatter())}>
              <Icon name="clock" />
            </button>
          )}
          {plus && shown('cli') && (
            <button
              class="icon-btn"
              title="CLI library (vendor commands)"
              disabled={!s || !writable}
              onClick={() => plus.m.openCliLibrary(plus.p, { send: (t) => routeInput(paneId, textToBytes(t)), disabled: !writable })}
            >
              <Icon name="list" />
            </button>
          )}
          {shown('export') && (
            <button class="icon-btn" title="Export / download log" disabled={!s} onClick={doExport}>
              <Icon name="download" />
            </button>
          )}
          {shown('fullscreen') && (
            <button class="icon-btn" title="Fullscreen" onClick={fullscreen}>
              <Icon name="expand" />
            </button>
          )}
          {!standalone && shown('popout') && (
            <button
              class="icon-btn"
              title="Pop out into a new window"
              onClick={() => {
                if (!openPopout(sessionId)) toast('Pop-out blocked by the browser — allow pop-ups for this site', 'warning');
              }}
            >
              <Icon name="popout" />
            </button>
          )}
          <span class="menu-wrap">
            <button ref={moreBtn} class={`icon-btn ${more ? 'on' : ''}`} title="More" aria-haspopup="menu" aria-expanded={more} onClick={() => setMore(!more)}>
              <Icon name="more" />
            </button>
            {more && (
              <PopoverMenu anchor={moreBtn.current} label="Pane actions" onClose={() => setMore(false)}>
                {!standalone && (
                  <>
                    <button onClick={() => updateWorkspace((ws) => splitPane(ws, paneId, 'row').ws)}>Split side by side</button>
                    <button onClick={() => updateWorkspace((ws) => splitPane(ws, paneId, 'column').ws)}>Split stacked</button>
                    <hr />
                  </>
                )}
                {hid.size > 0 && (
                  <>
                    {hid.has('settings') && <button onClick={openSettings}>Serial settings…</button>}
                    {hid.has('break') && <button onClick={() => s && act.sendBreak(s, ctl)}>Send BREAK…</button>}
                    {hid.has('lines') && (
                      <>
                        <button disabled={lock !== 'mine'} onClick={() => s && act.setLines(s, { dtr: !(lines?.dtr ?? true), rts: lines?.rts ?? true }, ctl)}>
                          {lines?.dtr ? '✓ ' : ''}DTR{lock !== 'mine' ? ' (needs lock)' : ''}
                        </button>
                        <button disabled={lock !== 'mine'} onClick={() => s && act.setLines(s, { dtr: lines?.dtr ?? true, rts: !(lines?.rts ?? true) }, ctl)}>
                          {lines?.rts ? '✓ ' : ''}RTS{lock !== 'mine' ? ' (needs lock)' : ''}
                        </button>
                      </>
                    )}
                    {hid.has('copy') && (
                      <button title={copyTip} onClick={doCopy}>
                        Copy content
                      </button>
                    )}
                    {hid.has('clear') && (
                      <button title={clearTip} onClick={() => ctl.clear()}>
                        Clear console (local view)
                      </button>
                    )}
                    {hid.has('bookmark') && <button disabled={!s} onClick={() => s && act.addBookmark(s, ctl)}>Bookmark…</button>}
                    {hid.has('search') && <button onClick={() => setSearchOpen(true)}>Search</button>}
                    {hid.has('timestamps') && <button onClick={() => ctl.setTimestampDisplay(!tsOn, tsFormatter())}>{tsOn ? '✓ ' : ''}Timestamps</button>}
                    {hid.has('cli') && plus && (
                      <button disabled={!s || !writable} onClick={() => plus.m.openCliLibrary(plus.p, { send: (t) => routeInput(paneId, textToBytes(t)), disabled: !writable })}>
                        CLI library…
                      </button>
                    )}
                    {hid.has('export') && <button disabled={!s} onClick={doExport}>Export / download log…</button>}
                    {hid.has('fullscreen') && <button onClick={fullscreen}>Fullscreen</button>}
                    {hid.has('popout') && (
                      <button
                        onClick={() => {
                          if (!openPopout(sessionId)) toast('Pop-out blocked by the browser — allow pop-ups for this site', 'warning');
                        }}
                      >
                        Pop out into a new window
                      </button>
                    )}
                    <hr />
                  </>
                )}
                {adapter && serial && <button onClick={() => void detectBaudFlow(adapter)}>Auto-detect baud…</button>}
                <button onClick={setScrollback}>Scrollback: {settings.value.scrollback.toLocaleString()} lines…</button>
                {plus && s && (
                  <>
                    <button onClick={() => void plus.m.openReplay(s)}>Replay session log…</button>
                    <button onClick={() => void plus.m.openLogSearch(s)}>Search logs…</button>
                    <button onClick={() => void plus.m.openLogExport(s)}>Export log (asciicast / between bookmarks)…</button>
                    <button onClick={() => plus.p.setHighlight(!plus.p.highlighter.enabled)}>{plus.p.highlighter.enabled ? '✓ ' : ''}Vendor highlighting{plus.p.vendor.value ? ` (${plus.p.vendor.value.vendor})` : ''}</button>
                    <button onClick={() => plus.p.setAssist(!plus.p.assist.active.value)}>{plus.p.assist.active.value ? '✓ ' : ''}Command assist (Tab, Ctrl+Space)</button>
                    <hr />
                  </>
                )}
                {!hid.has('clear') && (
                  <button title={clearTip} onClick={() => ctl.clear()}>
                    Clear screen (local)
                  </button>
                )}
                <button onClick={() => ctl.reconnect()}>Reconnect stream</button>
                {lock === 'mine' && s && <button onClick={() => act.releaseLock(s, ctl)}>Release config lock</button>}
                {!standalone && (
                  <>
                    <hr />
                    <button onClick={() => updateWorkspace((ws) => removePane(ws, paneId))}>Close pane (keep session)</button>
                  </>
                )}
                {s && (
                  <button
                    class="danger"
                    onClick={async () => {
                      if (await act.closeSession(s)) {
                        if (!standalone) updateWorkspace((ws) => setPaneSession(ws, paneId, null, null));
                      }
                    }}
                  >
                    Close session…
                  </button>
                )}
              </PopoverMenu>
            )}
          </span>
        </span>
      </div>
      {searchOpen && <SearchBar ctl={ctl} onClose={() => setSearchOpen(false)} />}
      <div
        class="pane-body"
        ref={host}
        onContextMenu={(e) => {
          e.preventDefault();
          const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
          setMenu({ x: e.clientX - r.left, y: e.clientY - r.top });
        }}
        onClick={() => setMenu(null)}
      >
        {plus && <plus.m.PlusOverlay plus={plus.p} ctl={ctl} host={host.current} />}
        {menu && (
          <div class="menu ctx" style={{ left: menu.x, top: menu.y }} onMouseLeave={() => setMenu(null)}>
            <button
              onClick={async () => {
                setMenu(null);
                if (!(await ctl.copySelection())) toast('Nothing selected', 'info');
              }}
            >
              Copy <kbd>Ctrl+Shift+C</kbd>
            </button>
            <button
              onClick={() => {
                setMenu(null);
                void ctl.pasteFromClipboard();
              }}
            >
              Paste <kbd>Ctrl+Shift+V</kbd>
            </button>
            <button
              onClick={() => {
                setMenu(null);
                ctl.term.selectAll();
              }}
            >
              Select all
            </button>
            <button
              onClick={() => {
                setMenu(null);
                setSearchOpen(true);
              }}
            >
              Search…
            </button>
          </div>
        )}
      </div>
      <RiskStrip ctl={ctl} paneTitle={label.adapter ?? label.title} standalone={standalone} />
      {/* Overlays */}
      {(ctl.status.value === 'reconnecting' || ctl.status.value === 'closed' || ctl.status.value === 'idle') && !ctl.closed.value && (
        <div class="overlay overlay-warn">
          <Icon name="warn" /> {ctl.status.value === 'reconnecting' ? 'Connection lost — reconnecting, output will resume from the last received frame…' : 'Disconnected'}
          <button class="btn btn-sm" onClick={() => ctl.reconnect()}>
            Reconnect now
          </button>
        </div>
      )}
      {ctl.closed.value && (
        <div class="overlay overlay-err">
          <Icon name="x" /> Session closed.
          {!standalone && (
            <button class="btn btn-sm" onClick={() => updateWorkspace((ws) => setPaneSession(ws, paneId, null, null))}>
              Clear pane
            </button>
          )}
        </div>
      )}
      {!ctl.closed.value && (ctl.degraded.value || s?.state === 'degraded') && (
        <div class="overlay overlay-err">
          <Icon name="plug" /> Adapter disconnected (degraded). The session waits for the adapter to come back; logging continues when it does.
        </div>
      )}
      {notice && (
        <div class={`notice notice-${notice.kind}`} onClick={() => ctl.clearNotice()}>
          {notice.text}
        </div>
      )}
      {inBroadcast && plan && (
        <div class="bcast-strip">
          BROADCAST → {plan.panes.length} session{plan.panes.length === 1 ? '' : 's'}
          {plan.skipped.length > 0 && ` · ${plan.skipped.length} skipped (${[...new Set(plan.skipped.map((x) => x.reason))].join(', ')})`}
        </div>
      )}
    </div>
  );
}

function LockButton({ s, ctl, lock }: { s: Session | null; ctl: TermController; lock: act.LockState }) {
  const [open, setOpen] = useState(false);
  const btn = useRef<HTMLButtonElement>(null);
  if (!s) return null;
  const l = s.config_lock;
  return (
    <span class="menu-wrap">
      <button
        ref={btn}
        aria-haspopup="menu"
        aria-expanded={open}
        class={`toggle lock-${lock}`}
        title={lock === 'none' ? 'Config lock: free' : lock === 'mine' ? 'Config lock held by you' : `Config lock held by ${l?.source} ${shortId(l?.holder)}`}
        onClick={() => setOpen(!open)}
      >
        <Icon name={lock === 'none' ? 'unlock' : 'lock'} />
        <span class="lbl">{lock === 'none' ? 'LOCK' : lock === 'mine' ? 'MINE' : 'HELD'}</span>
      </button>
      {open && (
        <PopoverMenu anchor={btn.current} label="Config lock" onClose={() => setOpen(false)}>
          <div class="menu-info">
            {l ? (
              <>
                Holder: <b>{lock === 'mine' ? 'you' : `${l.source} ${shortId(l.holder)}`}</b>
                <br />
                Acquired {relativeTime(l.acquired_at)} · expires {relativeTime(l.expires_at)} (TTL {l.ttl})
              </>
            ) : (
              'No config lock held. Required for baud/parity/flow and DTR/RTS changes.'
            )}
          </div>
          {lock === 'none' && <button onClick={() => act.acquireLock(s, ctl)}>Acquire lock</button>}
          {lock === 'mine' && <button onClick={() => act.releaseLock(s, ctl)}>Release lock</button>}
          {lock === 'other' && (
            <>
              <button class="danger" onClick={() => act.forceReleaseLock(s, ctl)}>
                Force release…
              </button>
              <button class="danger" onClick={() => act.forceTakeoverLock(s, ctl)}>
                Force takeover…
              </button>
            </>
          )}
        </PopoverMenu>
      )}
    </span>
  );
}

function SearchBar({ ctl, onClose }: { ctl: TermController; onClose: () => void }) {
  const [q, setQ] = useState('');
  const [regex, setRegex] = useState(false);
  const [cs, setCs] = useState(false);
  const [miss, setMiss] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => input.current?.focus(), []);
  const go = (dir: 1 | -1) => {
    const ok = dir === 1 ? ctl.findNext(q, { regex, caseSensitive: cs }) : ctl.findPrevious(q, { regex, caseSensitive: cs });
    setMiss(!!q && !ok);
  };
  let regexErr = false;
  if (regex && q) {
    try {
      new RegExp(q);
    } catch {
      regexErr = true;
    }
  }
  return (
    <div class="searchbar">
      <Icon name="search" />
      <input
        ref={input}
        value={q}
        placeholder={regex ? 'regex, e.g. \\d+\\.\\d+\\.\\d+\\.\\d+' : 'search scrollback'}
        class={miss || regexErr ? 'bad' : ''}
        aria-label="Search terminal"
        onInput={(e) => {
          setQ(e.currentTarget.value);
          setMiss(false);
        }}
        onKeyDown={(e) => {
          if (e.key === 'Enter') {
            e.preventDefault();
            go(e.shiftKey ? -1 : 1);
          } else if (e.key === 'Escape') {
            e.preventDefault();
            ctl.clearSearch();
            onClose();
            ctl.focus();
          }
        }}
      />
      <button class={`toggle ${regex ? 'on' : ''}`} title="Regular expression" onClick={() => setRegex(!regex)}>
        .*
      </button>
      <button class={`toggle ${cs ? 'on' : ''}`} title="Match case" onClick={() => setCs(!cs)}>
        Aa
      </button>
      <button class="icon-btn" title="Previous (Shift+Enter)" onClick={() => go(-1)}>
        ↑
      </button>
      <button class="icon-btn" title="Next (Enter)" onClick={() => go(1)}>
        ↓
      </button>
      {regexErr && <span class="small err">invalid regex</span>}
      {miss && !regexErr && <span class="small muted">no match</span>}
      <span class="spacer" />
      <button
        class="icon-btn"
        title="Close search"
        onClick={() => {
          ctl.clearSearch();
          onClose();
        }}
      >
        <Icon name="x" />
      </button>
    </div>
  );
}
