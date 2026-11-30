// Glue between one xterm.js instance and one session stream. Owns a detached
// DOM element that the pane component re-parents, so terminals survive layout
// changes (split, grid, drag-to-rearrange) without losing scrollback.

import { effect, signal } from '@preact/signals';
import { FitAddon } from '@xterm/addon-fit';
import { SearchAddon } from '@xterm/addon-search';
import { SerializeAddon } from '@xterm/addon-serialize';
import { Unicode11Addon } from '@xterm/addon-unicode11';
import { WebLinksAddon } from '@xterm/addon-web-links';
import { Terminal, type ITerminalOptions, type ITheme } from '@xterm/xterm';
import type { ErrorBody, SerialSettings, Session, SessionEvent } from '../api/types';
import { ApiError, errorText } from '../api/client';
import { approve as approveRequest, deny as denyRequest, type Approval } from '../features/policy/api';
import { approvals, isPending, nowTick, subscribeApprovals, upsertApproval } from '../features/policy/approvalsStore';
import { toast } from '../state/toasts';
import { approvalMatches, CANCEL_COMMENT, decidedNote, eraseFor, EMPTY_RISK, phraseOk, promptFromApproval, RateLimiter, reduceRiskError, type RiskState } from './riskNotice';
import type { GapInfo, StreamHandlers, StreamStatus, TerminalStream } from '../stream/stream';
import { textToBytes } from '../util/base64';
import { LineTimestamps } from './timestamps';

export interface TermLike {
  readonly cols: number;
  readonly rows: number;
  options: ITerminalOptions;
  readonly buffer: { active: { baseY: number; cursorY: number; viewportY: number; length: number; getLine(i: number): { translateToString(trim?: boolean): string } | undefined } };
  open(el: HTMLElement): void;
  write(data: Uint8Array | string, cb?: () => void): void;
  paste(text: string): void;
  focus(): void;
  clear(): void;
  reset(): void;
  dispose(): void;
  hasSelection(): boolean;
  getSelection(): string;
  selectAll(): void;
  scrollToBottom(): void;
  loadAddon(a: unknown): void;
  registerMarker(offset?: number): { line: number; isDisposed: boolean; dispose(): void } | undefined;
  attachCustomKeyEventHandler(fn: (e: KeyboardEvent) => boolean): void;
  onData(fn: (d: string) => void): { dispose(): void };
  onBinary(fn: (d: string) => void): { dispose(): void };
  onResize(fn: (s: { cols: number; rows: number }) => void): { dispose(): void };
  onRender(fn: () => void): { dispose(): void };
  onScroll(fn: () => void): { dispose(): void };
  readonly unicode?: { activeVersion: string };
}

export interface Addons {
  fit?: { fit(): void; proposeDimensions?(): { cols: number; rows: number } | undefined };
  search?: {
    findNext(q: string, o?: { regex?: boolean; caseSensitive?: boolean; incremental?: boolean }): boolean;
    findPrevious(q: string, o?: { regex?: boolean; caseSensitive?: boolean }): boolean;
    clearDecorations(): void;
  };
  serialize?: { serialize(o?: { scrollback?: number }): string };
}

/** RX output transform (shape of terminal-plus' HighlightWriter). */
export interface RxWriter {
  write(data: string | Uint8Array, cb?: () => void): void;
  flush(): void;
  dispose(): void;
}

/** Session refetch interval while a config lock exists (lease renewals move expires_at). */
export const LEASE_REFRESH_MS = 15_000;

export interface ControllerDeps {
  openStream(sessionId: string, h: StreamHandlers): TerminalStream;
  /** Called for every user keystroke/paste; the router decides where it goes (broadcast). */
  onInput(paneId: string, data: Uint8Array): void;
  /** Return false to keep a key event from reaching the device (app shortcuts). */
  keyFilter?(e: KeyboardEvent): boolean;
  onSession?(s: Session): void;
  refetchSession?(id: string): Promise<Session>;
  createTerminal?(opts: ITerminalOptions): { term: TermLike; addons: Addons };
  copy?(text: string): Promise<void> | void;
  paste?(): Promise<string | null>;
  theme?(): ITheme;
}

export interface PaneNotice {
  kind: 'info' | 'warning' | 'error';
  text: string;
  at: number;
}

export function defaultCreateTerminal(opts: ITerminalOptions): { term: TermLike; addons: Addons } {
  const term = new Terminal({ allowProposedApi: true, ...opts });
  const fit = new FitAddon();
  const search = new SearchAddon();
  const serialize = new SerializeAddon();
  term.loadAddon(fit);
  term.loadAddon(search);
  term.loadAddon(serialize);
  term.loadAddon(new WebLinksAddon());
  term.loadAddon(new Unicode11Addon());
  term.unicode.activeVersion = '11';
  return { term: term as unknown as TermLike, addons: { fit, search, serialize } };
}

/** Bounded per-pane event log for the info popover. */
export const MAX_PANE_EVENTS = 50;

const ANSI_RE = /\x1b\[[0-?]*[ -\/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()*+][0-~]|\x1b[@-~]/g;

/** Removes ANSI/VT escape sequences (CSI, OSC, 2-char ESC) from text. */
export function stripAnsi(s: string): string {
  return s.replace(ANSI_RE, '');
}

export class TermController {
  readonly el: HTMLDivElement;
  readonly termHost: HTMLDivElement;
  readonly gutter: HTMLDivElement;
  readonly term: TermLike;
  readonly addons: Addons;
  readonly stream: TerminalStream;
  readonly timestamps = new LineTimestamps();

  readonly status = signal<StreamStatus>('idle');
  readonly session = signal<Session | null>(null);
  readonly gapTotal = signal(0);
  readonly lastGap = signal<GapInfo | null>(null);
  readonly degraded = signal(false);
  readonly closed = signal(false);
  readonly notice = signal<PaneNotice | null>(null);
  readonly lines = signal<{ dtr: boolean; rts: boolean } | null>(null);
  readonly events = signal<{ seq: number; ts: number; ev: SessionEvent }[]>([]);
  readonly showTimestamps = signal(false);
  /** Refused input: blocked-line banner and held-line confirm/approval prompt. */
  readonly risk = signal<RiskState>(EMPTY_RISK);

  private opened = false;
  private disposed = false;
  private ro: ResizeObserver | null = null;
  /** Optional RX output transform (terminal-plus highlighter). */
  private rxWriter: RxWriter | null = null;
  /** Observers of user keystrokes/pastes (terminal-plus line tracking). */
  private readonly inputTaps = new Set<(data: string) => void>();
  /** Extra key filter (terminal-plus command assist); false = consumed. */
  private keyHook: ((e: KeyboardEvent) => boolean) | null = null;
  private refetchTimer: ReturnType<typeof setTimeout> | null = null;
  private leaseTimer: ReturnType<typeof setTimeout> | null = null;
  private noticeTimer: ReturnType<typeof setTimeout> | null = null;
  private fitRaf = 0;
  private readonly errLimiter = new RateLimiter(2000);
  /** Live approvals-queue subscription while a prompt is open. */
  private riskWatch: { id: string; unsub: () => void; stop: () => void } | null = null;
  /** Approval id this pane is deciding itself (suppresses the "decided elsewhere" note). */
  private deciding: string | null = null;
  /**
   * Text typed into the held-line prompt's phrase field. Held here (not only in
   * the component) so a re-render or remount of the pane chrome, a vendor/device
   * identity refresh or an approvals-queue update never wipes it; cleared when
   * the prompt closes or a different prompt (key) opens.
   */
  riskTyped = '';
  private tz: string | undefined;
  private tsMs = true;
  private tsFormat: (ns: number) => string = (ns) => new Date(ns / 1e6).toISOString().slice(11, 23);

  constructor(
    readonly paneId: string,
    readonly sessionId: string,
    private readonly deps: ControllerDeps,
    opts: ITerminalOptions = {},
  ) {
    this.el = document.createElement('div');
    this.el.className = 'term-root';
    this.gutter = document.createElement('div');
    this.gutter.className = 'term-gutter';
    this.gutter.setAttribute('aria-hidden', 'true');
    this.termHost = document.createElement('div');
    this.termHost.className = 'term-host';
    this.el.append(this.gutter, this.termHost);

    const created = (deps.createTerminal ?? defaultCreateTerminal)({
      cursorBlink: true,
      scrollback: 10_000,
      fontFamily: 'ui-monospace, "JetBrains Mono", "SF Mono", Menlo, Consolas, "DejaVu Sans Mono", monospace',
      fontSize: 13,
      convertEol: false,
      // Off by default: on macOS, Option produces layout characters (| @ [ ] { } \\ $
      // on Swedish/Nordic/German keyboards). Opt-in via settings.optionIsMeta.
      macOptionIsMeta: false,
      rightClickSelectsWord: false,
      theme: deps.theme?.(),
      ...opts,
    });
    this.term = created.term;
    this.addons = created.addons;

    this.term.attachCustomKeyEventHandler((e) => this.onKey(e));
    this.term.onData((d) => {
      for (const tap of this.inputTaps) tap(d);
      this.deps.onInput(this.paneId, textToBytes(d));
    });
    this.term.onBinary((d) => {
      const b = new Uint8Array(d.length);
      for (let i = 0; i < d.length; i++) b[i] = d.charCodeAt(i) & 0xff;
      this.deps.onInput(this.paneId, b);
    });
    this.term.onResize(({ cols, rows }) => this.stream.resize(cols, rows));
    this.term.onRender(() => this.renderGutter());
    this.term.onScroll(() => this.renderGutter());

    this.stream = deps.openStream(sessionId, {
      onHello: (s) => {
        this.setSession(s);
        this.stream.resize(this.term.cols, this.term.rows);
      },
      onData: (f) => {
        if (f.dir !== 'rx') return; // TX is echoed by the device; rendering it would double-echo
        this.writeRx(f.data, f.ts);
      },
      onEvent: (ev, seq, ts) => this.onEvent(ev, seq, ts),
      onGap: (g) => this.onGap(g),
      onError: (e) => this.onWsError(e),
      onStatus: (s) => {
        // Back online after a drop: the lock/TX state may have moved meanwhile.
        if (s === 'open' && this.status.value === 'reconnecting') this.scheduleRefetch();
        this.status.value = s;
      },
    });
    this.stream.start();
  }

  // ---- DOM lifecycle ----

  attach(host: HTMLElement): void {
    if (this.disposed) return;
    if (this.el.parentElement !== host) host.appendChild(this.el);
    if (!this.opened) {
      this.term.open(this.termHost);
      this.opened = true;
    }
    if (typeof ResizeObserver === 'function' && !this.ro) {
      this.ro = new ResizeObserver(() => this.scheduleFit());
      this.ro.observe(this.el);
    }
    this.scheduleFit();
  }

  detach(): void {
    this.ro?.disconnect();
    this.ro = null;
    this.el.remove();
  }

  scheduleFit(): void {
    if (this.fitRaf || typeof requestAnimationFrame !== 'function') {
      if (typeof requestAnimationFrame !== 'function') this.fit();
      return;
    }
    this.fitRaf = requestAnimationFrame(() => {
      this.fitRaf = 0;
      this.fit();
    });
  }

  fit(): void {
    if (this.disposed || !this.el.isConnected) return;
    try {
      this.addons.fit?.fit();
    } catch {
      /* not visible yet */
    }
    this.renderGutter();
  }

  focus(): void {
    this.term.focus();
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    if (this.refetchTimer) clearTimeout(this.refetchTimer);
    if (this.leaseTimer) clearTimeout(this.leaseTimer);
    if (this.noticeTimer) clearTimeout(this.noticeTimer);
    this.unwatchApproval();
    if (this.fitRaf && typeof cancelAnimationFrame === 'function') cancelAnimationFrame(this.fitRaf);
    this.stream.stop();
    this.detach();
    this.rxWriter?.dispose();
    this.rxWriter = null;
    this.inputTaps.clear();
    this.keyHook = null;
    this.timestamps.clear();
    this.term.dispose();
  }

  get isDisposed(): boolean {
    return this.disposed;
  }

  // ---- input/output ----

  /** Send bytes to this pane's session (used by the input router). */
  sendRaw(data: Uint8Array, bid?: string): boolean {
    return this.stream.send(data, bid);
  }

  /**
   * Route RX output through a transform (e.g. the vendor highlighter). The
   * factory gets the raw terminal as its write target; null restores direct
   * writes. The previous writer is flushed and disposed.
   */
  setRxWriter(make: ((target: { write(data: string | Uint8Array, cb?: () => void): void; readonly cols: number }) => RxWriter) | null): void {
    this.rxWriter?.flush();
    this.rxWriter?.dispose();
    const term = this.term;
    this.rxWriter = make && !this.disposed ? make({ write: (d, cb) => term.write(d, cb), get cols() { return term.cols; } }) : null;
  }

  /** Observe user input (before routing). Returns an unsubscribe function. */
  addInputTap(fn: (data: string) => void): () => void {
    this.inputTaps.add(fn);
    return () => this.inputTaps.delete(fn);
  }

  /** Install a key hook consulted before the app key filter; return false to consume. */
  setKeyHook(fn: ((e: KeyboardEvent) => boolean) | null): void {
    this.keyHook = fn;
  }

  private writeRx(data: Uint8Array, ts: number): void {
    const buf = this.term.buffer.active;
    const from = buf.baseY + buf.cursorY;
    (this.rxWriter ?? this.term).write(data, () => {
      if (this.disposed) return;
      const b = this.term.buffer.active;
      const cur = b.baseY + b.cursorY;
      this.timestamps.record(from, cur, ts, (abs) => this.term.registerMarker(abs - cur));
    });
  }

  private onKey(e: KeyboardEvent): boolean {
    if (e.type !== 'keydown') return true;
    const k = e.key.toLowerCase();
    if ((e.ctrlKey || e.metaKey) && e.shiftKey && !e.altKey && k === 'c') {
      if (this.term.hasSelection()) void this.deps.copy?.(this.term.getSelection());
      e.preventDefault();
      return false;
    }
    if (e.ctrlKey && e.shiftKey && !e.altKey && k === 'v') {
      e.preventDefault();
      void this.pasteFromClipboard();
      return false;
    }
    if (this.keyHook && !this.keyHook(e)) return false;
    if (this.deps.keyFilter && !this.deps.keyFilter(e)) return false;
    return true;
  }

  async copySelection(): Promise<boolean> {
    if (!this.term.hasSelection()) return false;
    await this.deps.copy?.(this.term.getSelection());
    return true;
  }

  async pasteFromClipboard(): Promise<void> {
    const text = await this.deps.paste?.();
    if (text) this.term.paste(text);
  }

  // ---- session/events ----

  private setSession(s: Session): void {
    this.session.value = s;
    this.scheduleLeaseRefresh(s);
    if (s.lines && typeof s.lines.dtr === 'boolean' && typeof s.lines.rts === 'boolean') this.lines.value = { dtr: s.lines.dtr, rts: s.lines.rts };
    this.degraded.value = s.state === 'degraded';
    this.closed.value = s.state === 'closed';
    this.deps.onSession?.(s);
  }

  private onGap(g: GapInfo): void {
    if (g.reason !== 'reset') {
      // Defensive: never show an empty or inverted gap.
      if (!(g.lost > 0)) return;
      if (g.fromSeq !== undefined && (g.toSeq === undefined || g.fromSeq > g.toSeq)) return;
    }
    this.gapTotal.value += g.lost;
    this.lastGap.value = g;
    const range = g.fromSeq !== undefined && g.toSeq !== undefined ? (g.fromSeq === g.toSeq ? ` (seq ${g.fromSeq})` : ` (seq ${g.fromSeq}–${g.toSeq})`) : '';
    this.flash(
      g.reason === 'reset'
        ? { kind: 'warning', text: 'Session sequence restarted — output history may be incomplete' }
        : { kind: 'warning', text: `Gap: ${g.lost} frame${g.lost === 1 ? '' : 's'} lost${range}` },
      8000,
    );
  }

  private onEvent(ev: SessionEvent, seq: number, ts: number): void {
    const list = [...this.events.value, { seq, ts, ev }];
    this.events.value = list.length > MAX_PANE_EVENTS ? list.slice(-MAX_PANE_EVENTS) : list;
    switch (ev.type) {
      case 'device_gone':
        this.degraded.value = true;
        this.flash({ kind: 'error', text: 'Adapter disconnected — waiting for it to come back' }, 0);
        break;
      case 'device_back':
        this.degraded.value = false;
        this.flash({ kind: 'info', text: 'Adapter reconnected' });
        break;
      case 'closed':
        this.closed.value = true;
        this.flash({ kind: 'error', text: ev.message || 'Session closed' }, 0);
        break;
      case 'settings_changed': {
        // Show the new live speed immediately; the refetch below confirms it.
        const st = (ev.data as { settings?: SerialSettings } | undefined)?.settings;
        const cur = this.session.value;
        if (cur && st && typeof st.baud === 'number') this.session.value = { ...cur, settings: st };
        break;
      }
      case 'lines_changed': {
        const d = ev.data ?? {};
        if (typeof d.dtr === 'boolean' && typeof d.rts === 'boolean') this.lines.value = { dtr: d.dtr, rts: d.rts };
        break;
      }
      case 'break':
        this.flash({ kind: 'warning', text: ev.message || 'BREAK sent' });
        break;
      case 'log_overflow':
        this.flash({ kind: 'warning', text: ev.message || 'Log overflow: some output was not logged' }, 8000);
        break;
      case 'gap':
        break; // handled via onGap
      default:
        break;
    }
    if (['tx_mode_changed', 'lock_changed', 'settings_changed', 'attach', 'detach', 'device_gone', 'device_back'].includes(ev.type)) this.scheduleRefetch();
  }

  /**
   * While a config lock exists the server renews (ours) or ages (theirs) its
   * lease; refetch the session periodically so expires_at / holder stay current.
   */
  private scheduleLeaseRefresh(s: Session): void {
    if (this.leaseTimer) clearTimeout(this.leaseTimer);
    this.leaseTimer = null;
    if (!s.config_lock || this.disposed || !this.deps.refetchSession) return;
    this.leaseTimer = setTimeout(() => {
      this.leaseTimer = null;
      this.scheduleRefetch(0);
    }, LEASE_REFRESH_MS);
  }

  scheduleRefetch(delay = 150): void {
    if (!this.deps.refetchSession || this.disposed) return;
    if (this.refetchTimer) clearTimeout(this.refetchTimer);
    this.refetchTimer = setTimeout(() => {
      this.refetchTimer = null;
      this.deps
        .refetchSession!(this.sessionId)
        .then((s) => !this.disposed && this.setSession(s))
        .catch(() => {});
    }, delay);
  }

  /** Apply a locally-known session update (e.g. after a REST call). */
  updateSession(s: Session): void {
    this.setSession(s);
  }

  flash(n: Omit<PaneNotice, 'at'>, ttl = 4000): void {
    this.notice.value = { ...n, at: Date.now() };
    if (this.noticeTimer) clearTimeout(this.noticeTimer);
    this.noticeTimer = null;
    if (ttl > 0) this.noticeTimer = setTimeout(() => (this.notice.value = null), ttl);
  }

  clearNotice(): void {
    this.notice.value = null;
  }

  // ---- refused input (risk rules) ----

  /** WS `{t:'error'}`: risk banner/prompt, or a rate-limited toast for other codes. */
  onWsError(err: ErrorBody): void {
    if (this.disposed) return;
    const now = Date.now();
    const before = this.risk.peek().prompt;
    const r = reduceRiskError(this.risk.peek(), err, now, (id) => approvals.peek().find((a) => approvalMatches(a, id)));
    if (r.state.prompt?.key !== before?.key) this.riskTyped = '';
    this.risk.value = r.state;
    if (r.toast && (!r.toast.key || this.errLimiter.allow(r.toast.key, now))) toast(r.toast.text, r.toast.kind);
    if (r.opened) this.watchApproval(r.opened);
  }

  /** Close the prompt (keeps the block banner). */
  private closePrompt(): void {
    this.unwatchApproval();
    this.riskTyped = '';
    if (this.risk.peek().prompt) this.risk.value = { ...this.risk.peek(), prompt: null };
  }

  private watchApproval(id: string): void {
    if (this.riskWatch?.id === id) return;
    this.unwatchApproval();
    const w = { id, unsub: subscribeApprovals(), stop: () => {} };
    this.riskWatch = w;
    w.stop = effect(() => {
      const now = nowTick.value;
      const a = approvals.value.find((x) => approvalMatches(x, id));
      if (a) this.onApprovalUpdate(a, now);
    });
    // Closed during the first run (already decided): drop the effect too.
    if (this.riskWatch !== w) w.stop();
  }

  private unwatchApproval(): void {
    const w = this.riskWatch;
    this.riskWatch = null;
    w?.stop();
    w?.unsub();
  }

  /** Visible for tests: the prompt's approval changed in the queue. */
  onApprovalUpdate(a: Approval, now = Date.now()): void {
    const p = this.risk.peek().prompt;
    if (this.disposed || !p || !approvalMatches(a, p.approvalId)) return;
    if (isPending(a, now)) {
      if (p.partial) this.risk.value = { ...this.risk.peek(), prompt: promptFromApproval(a, p) };
      return;
    }
    this.closePrompt();
    if (this.deciding === p.approvalId) return; // our own Approve/Cancel; no "elsewhere" note
    const note = decidedNote(a, now);
    if (note) this.flash({ kind: a.state === 'approved' ? 'info' : 'warning', text: note }, 8000);
  }

  /**
   * Run anyway / Approve the held line. The broker sends it once on success.
   * Returns an inline error message for the prompt, or null on success.
   */
  async riskApprove(typed = ''): Promise<string | null> {
    const p = this.risk.peek().prompt;
    if (!p) return null;
    if (!phraseOk(p, typed)) return `Type ${p.confirmPhrase} to confirm`;
    this.deciding = p.approvalId;
    try {
      const res = await approveRequest(p.approvalId, '', p.confirmPhrase ? typed.trim() : undefined);
      if (this.risk.peek().prompt?.approvalId === p.approvalId) this.closePrompt();
      if (res && typeof res === 'object' && 'id' in res) upsertApproval(res);
      else {
        // No body: only update an entry the queue already has (never insert a partial approval).
        const cur = approvals.peek().find((x) => approvalMatches(x, p.approvalId));
        if (cur) upsertApproval({ ...cur, state: 'approved' });
      }
      return null;
    } catch (e) {
      const err = e instanceof ApiError ? e : null;
      if (err && err.details?.['field'] === 'confirm') {
        // The server's mode/phrase win (setting changed, device renamed): show exactly what it wants.
        const phrase = typeof err.details['confirm_phrase'] === 'string' ? err.details['confirm_phrase'] : p.confirmPhrase;
        if (phrase && phrase !== p.confirmPhrase) this.risk.value = { ...this.risk.peek(), prompt: { ...p, confirmPhrase: phrase, critical: true } };
        return phrase ? `Type ${phrase} to confirm` : err.message || 'Confirmation phrase required';
      }
      if (err && (err.code === 'not_found' || err.code === 'conflict')) {
        // Already decided/expired elsewhere: the held line is gone.
        this.closePrompt();
        this.flash({ kind: 'warning', text: `Could not run: ${err.message || err.code}` }, 8000);
        return null;
      }
      return errorText(e);
    } finally {
      if (this.deciding === p.approvalId) this.deciding = null;
    }
  }

  /**
   * Cancel the held line: erase it from the device's input line (the
   * vendor's erase: DEL per character and/or ^U — ^U alone is ignored by
   * e.g. FortiOS), which from this client also withdraws the held line at the
   * broker, then deny the approval ("cancelled by user") so the queue and the
   * Approvals badge update. The broker keeps checking the old text on the
   * next Enter until the device's echo shows the line is empty.
   */
  riskCancel(): boolean {
    const p = this.risk.peek().prompt;
    if (!this.sendRaw(eraseFor(p))) {
      toast('Not connected — could not cancel the held line', 'warning');
      return false;
    }
    this.deciding = p?.approvalId ?? null;
    this.closePrompt();
    if (p?.approvalId) this.withdrawApproval(p.approvalId);
    return true;
  }

  /** Marks the queue entry denied now and records the cancel on the server (best effort: the broker already withdrew it). */
  private withdrawApproval(id: string): void {
    for (const a of approvals.peek()) {
      if (approvalMatches(a, id) && a.state === 'pending') upsertApproval({ ...a, state: 'denied', context: { ...a.context, comment: CANCEL_COMMENT } });
    }
    denyRequest(id, CANCEL_COMMENT).then(
      (res) => {
        if (res && typeof res === 'object' && 'id' in res) upsertApproval(res);
      },
      () => {}, // not_found / conflict: already withdrawn or decided
    );
  }

  /** Clear line (block banner): erases the typed text left on the device's input line. */
  riskClearLine(): boolean {
    if (!this.sendRaw(eraseFor(this.risk.peek().block))) {
      toast('Not connected — could not clear the line', 'warning');
      return false;
    }
    this.dismissRiskBlock();
    return true;
  }

  dismissRiskBlock(): void {
    if (this.risk.peek().block) this.risk.value = { ...this.risk.peek(), block: null };
  }

  // ---- features ----

  setTimestampDisplay(on: boolean, format: (ns: number) => string): void {
    this.showTimestamps.value = on;
    this.tsFormat = format;
    this.el.classList.toggle('with-gutter', on);
    this.scheduleFit();
  }

  /** Visible for tests. */
  renderGutter(): void {
    if (!this.showTimestamps.value) {
      if (this.gutter.childElementCount) this.gutter.replaceChildren();
      return;
    }
    const b = this.term.buffer.active;
    const rows = this.term.rows;
    const vis = this.timestamps.visible(b.viewportY, rows);
    const screen = this.termHost.querySelector<HTMLElement>('.xterm-screen');
    if (screen && rows > 0 && screen.clientHeight > 0) this.gutter.style.setProperty('--row-h', `${screen.clientHeight / rows}px`);
    const frag = document.createDocumentFragment();
    for (let i = 0; i < rows; i++) {
      const d = document.createElement('div');
      const ts = vis[i];
      d.textContent = ts === undefined ? '' : this.tsFormat(ts);
      frag.appendChild(d);
    }
    this.gutter.replaceChildren(frag);
  }

  setScrollback(n: number): void {
    this.term.options.scrollback = n;
  }

  /** macOS: Option as Meta (ESC+key) instead of producing layout characters. */
  setOptionIsMeta(on: boolean): void {
    this.term.options.macOptionIsMeta = on;
  }

  setFontSize(n: number): void {
    this.term.options.fontSize = n;
    this.scheduleFit();
  }

  setTheme(t: ITheme): void {
    this.term.options.theme = t;
  }

  findNext(q: string, o: { regex?: boolean; caseSensitive?: boolean } = {}): boolean {
    if (!q) return false;
    try {
      return this.addons.search?.findNext(q, { ...o, incremental: false }) ?? false;
    } catch {
      return false; // invalid regex
    }
  }

  findPrevious(q: string, o: { regex?: boolean; caseSensitive?: boolean } = {}): boolean {
    if (!q) return false;
    try {
      return this.addons.search?.findPrevious(q, o) ?? false;
    } catch {
      return false;
    }
  }

  clearSearch(): void {
    this.addons.search?.clearDecorations();
  }

  /** Visible + scrollback buffer, either with ANSI attributes or as plain text. */
  bufferContents(kind: 'ansi' | 'text'): string {
    if (kind === 'ansi' && this.addons.serialize) return this.addons.serialize.serialize();
    const b = this.term.buffer.active;
    const out: string[] = [];
    for (let i = 0; i < b.length; i++) out.push(b.getLine(i)?.translateToString(true) ?? '');
    while (out.length && out[out.length - 1] === '') out.pop();
    return out.join('\n') + '\n';
  }

  /**
   * Text for the pane's Copy button: the selection if there is one,
   * otherwise the whole buffer (scrollback + screen) as plain text with
   * trailing whitespace trimmed. null when there is nothing to copy.
   */
  copyContent(): { text: string; lines: number; selection: boolean } | null {
    const selection = this.term.hasSelection();
    const raw = selection ? this.term.getSelection() : this.bufferContents('text');
    const text = stripAnsi(raw)
      .split('\n')
      .map((l) => l.replace(/[ \t\r]+$/, ''))
      .join('\n')
      .replace(/\n+$/, '');
    if (!text.trim()) return null;
    return { text, lines: text.split('\n').length, selection };
  }

  clear(): void {
    this.term.clear();
    this.timestamps.clear();
    this.renderGutter();
  }

  reconnect(): void {
    this.stream.reconnectNow();
  }
}
