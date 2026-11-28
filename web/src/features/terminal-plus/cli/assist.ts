// Autocomplete model behind <CliAssist/> (§25): line tracking + debounced
// /cli/complete lookups + popup navigation. DOM-free so it can be unit tested
// and driven from xterm's onData / custom key handler.

import { computed, signal } from '@preact/signals';
import type { SessionKind } from '../../../api/types';
import type { CliCompletion, SessionVendor, TerminalPlusApi } from '../api';
import { insertionFor, LineTracker } from './lineTracker';

export interface CliAssistOptions {
  api: Pick<TerminalPlusApi, 'cliComplete'>;
  /** Send bytes to the device (must NOT loop back through term.onData). */
  send(data: string): void;
  sessionKind?: SessionKind;
  vendor?: SessionVendor | null;
  debounceMs?: number;
  /** Minimum non-space characters before suggestions are requested. */
  minChars?: number;
  setTimeout?: (fn: () => void, ms: number) => unknown;
  clearTimeout?: (h: unknown) => void;
}

export class CliAssistModel {
  readonly tracker = new LineTracker();
  readonly items = signal<CliCompletion[]>([]);
  readonly selected = signal(0);
  readonly vendor = signal<SessionVendor | null>(null);
  /** User toggle (toolbar). */
  readonly active = signal(true);
  readonly loading = signal(false);
  readonly error = signal<string | null>(null);
  private readonly dismissedFor = signal<string | null>(null);
  private readonly forced = signal(false);

  readonly enabled = computed(() => {
    if (!this.active.value) return false;
    const v = this.vendor.value?.vendor;
    // Local shells only get vendor CLI suggestions when a vendor was set explicitly.
    if (this.opts.sessionKind === 'shell') return !!v;
    return true;
  });

  readonly open = computed(() => {
    const st = this.tracker.state.value;
    return this.enabled.value && st.known && this.items.value.length > 0 && this.dismissedFor.value !== st.line;
  });

  private timer: unknown = null;
  private ctl: AbortController | null = null;
  private reqSeq = 0;
  private lastLine = '';
  private disposed = false;

  constructor(private readonly opts: CliAssistOptions) {
    this.vendor.value = opts.vendor ?? null;
  }

  setVendor(v: SessionVendor | null): void {
    this.vendor.value = v;
    this.items.value = [];
  }

  /** Feed every user keystroke/paste (xterm onData) here. */
  onInput(data: string): void {
    this.tracker.feed(data);
    this.afterLineChange();
  }

  private afterLineChange(): void {
    const st = this.tracker.value;
    if (st.line === this.lastLine && !this.forced.value) return;
    this.lastLine = st.line;
    this.selected.value = 0;
    if (!st.known || !this.enabled.value || st.line.trim().length < (this.opts.minChars ?? 1)) {
      this.cancel();
      this.items.value = [];
      return;
    }
    this.schedule();
  }

  private schedule(): void {
    const setT = this.opts.setTimeout ?? ((fn: () => void, ms: number) => setTimeout(fn, ms));
    const clrT = this.opts.clearTimeout ?? ((h: unknown) => clearTimeout(h as ReturnType<typeof setTimeout>));
    if (this.timer !== null) clrT(this.timer);
    this.timer = setT(() => {
      this.timer = null;
      void this.fetch();
    }, this.opts.debounceMs ?? 120);
  }

  private cancel(): void {
    const clrT = this.opts.clearTimeout ?? ((h: unknown) => clearTimeout(h as ReturnType<typeof setTimeout>));
    if (this.timer !== null) clrT(this.timer);
    this.timer = null;
    this.ctl?.abort();
    this.ctl = null;
    this.reqSeq++;
    this.loading.value = false;
  }

  /** Request suggestions for the current line now. */
  async fetch(): Promise<void> {
    if (this.disposed) return;
    const st = this.tracker.value;
    const line = st.line.slice(0, st.cursor);
    this.ctl?.abort();
    const ctl = typeof AbortController === 'function' ? new AbortController() : null;
    this.ctl = ctl;
    const seq = ++this.reqSeq;
    this.loading.value = true;
    try {
      const v = this.vendor.value;
      const res = await this.opts.api.cliComplete({ vendor: v?.vendor || undefined, platform: v?.platform || undefined, line }, ctl?.signal);
      if (seq !== this.reqSeq || this.disposed) return;
      this.items.value = res.slice(0, 50);
      this.selected.value = 0;
      this.error.value = null;
    } catch (e) {
      if (seq !== this.reqSeq || (e as { name?: string })?.name === 'AbortError') return;
      this.items.value = [];
      this.error.value = (e as Error)?.message ?? String(e);
    } finally {
      if (seq === this.reqSeq) this.loading.value = false;
      this.forced.value = false;
    }
  }

  move(delta: number): void {
    const n = this.items.value.length;
    if (!n) return;
    this.selected.value = (((this.selected.value + delta) % n) + n) % n;
  }

  dismiss(): void {
    this.dismissedFor.value = this.tracker.value.line;
  }

  /** Insert item `i` (default: the selected one). Returns the bytes sent ('' for none). */
  accept(i = this.selected.value): string {
    const item = this.items.value[i];
    if (!item) return '';
    if (item.param) {
      // Placeholders (<ip>, <name>) are hints; the user types the value.
      this.dismiss();
      return '';
    }
    const st = this.tracker.value;
    const text = item.text + (item.complete && !item.text.endsWith(' ') ? ' ' : '');
    const bytes = insertionFor(st, item.start, text);
    this.items.value = [];
    if (bytes) this.typeText(bytes);
    return bytes;
  }

  /** Type text into the device as if the user had, keeping the line model in sync. */
  typeText(text: string, submit = false): void {
    const data = submit ? text + '\r' : text;
    this.opts.send(data);
    this.onInput(data);
  }

  /**
   * Key filter for xterm's attachCustomKeyEventHandler / ControllerDeps.keyFilter.
   * Returns false when the key was consumed by the popup.
   */
  handleKey(e: KeyboardEvent): boolean {
    if (e.type !== 'keydown') return true;
    if (e.ctrlKey && !e.altKey && !e.metaKey && (e.key === ' ' || e.code === 'Space')) {
      if (!this.enabled.value) return true;
      e.preventDefault();
      this.dismissedFor.value = null;
      this.forced.value = true;
      void this.fetch();
      return false;
    }
    if (!this.open.value || e.ctrlKey || e.altKey || e.metaKey) return true;
    switch (e.key) {
      case 'ArrowDown':
        this.move(1);
        break;
      case 'ArrowUp':
        this.move(-1);
        break;
      case 'Tab':
        this.accept();
        break;
      case 'Escape':
        this.dismiss();
        break;
      default:
        return true;
    }
    e.preventDefault();
    return false;
  }

  dispose(): void {
    this.cancel();
    this.disposed = true;
  }
}
