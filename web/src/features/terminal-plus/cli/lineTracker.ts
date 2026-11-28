// Local model of the command line the user is typing (§25).
//
// The device owns the real line (it echoes, completes on Tab, recalls history
// on Up), so the browser can only *estimate* it from the keystrokes it sends.
// We track printable input, cursor movement and the common line-editing keys;
// anything we cannot model (history recall, device-side Tab completion,
// unknown escape sequences) marks the line as unknown until the next Enter.

import { signal, type ReadonlySignal } from '@preact/signals';

export interface LineState {
  line: string;
  cursor: number;
  /** False when the local model may differ from what the device shows. */
  known: boolean;
}

const EMPTY: LineState = { line: '', cursor: 0, known: true };

export class LineTracker {
  private readonly st = signal<LineState>(EMPTY);
  /** Lines committed with Enter (most recent last), bounded. */
  readonly history: string[] = [];
  private escBuf = '';

  get state(): ReadonlySignal<LineState> {
    return this.st;
  }

  get value(): LineState {
    return this.st.value;
  }

  reset(): void {
    this.escBuf = '';
    this.st.value = EMPTY;
  }

  /** Mark the model as unreliable (e.g. after a session reconnect). */
  invalidate(): void {
    this.st.value = { ...this.st.value, known: false };
  }

  /** Feed one xterm onData() payload (keystrokes or a paste). */
  feed(data: string): void {
    let { line, cursor, known } = this.st.value;
    const commit = (l: string, c: number, k: boolean) => {
      line = l;
      cursor = c;
      known = k;
    };
    for (let i = 0; i < data.length; i++) {
      const ch = data[i]!;
      const code = ch.charCodeAt(0);
      if (this.escBuf) {
        this.escBuf += ch;
        const done = this.escBuf.length > 2 && code >= 0x40 && code <= 0x7e;
        const ss3 = this.escBuf.length === 3 && this.escBuf[1] === 'O';
        const lone = this.escBuf.length === 2 && ch !== '[' && ch !== 'O';
        if (!done && !ss3 && !lone) {
          if (this.escBuf.length > 16) this.escBuf = '';
          continue;
        }
        const seq = this.escBuf;
        this.escBuf = '';
        const key = seq.slice(-1);
        const plainArrow = seq.length === 3;
        if (plainArrow && key === 'D') commit(line, Math.max(0, cursor - 1), known);
        else if (plainArrow && key === 'C') commit(line, Math.min(line.length, cursor + 1), known);
        else if (plainArrow && key === 'H') commit(line, 0, known);
        else if (plainArrow && key === 'F') commit(line, line.length, known);
        else if (seq === '\x1b[3~') commit(line.slice(0, cursor) + line.slice(cursor + 1), cursor, known);
        else commit(line, cursor, false); // Up/Down history, Alt-x, function keys ...
        continue;
      }
      switch (code) {
        case 0x1b:
          this.escBuf = ch;
          break;
        case 0x0d:
        case 0x0a:
          if (code === 0x0a && i > 0 && data[i - 1] === '\r') break;
          if (known && line.trim()) {
            this.history.push(line);
            if (this.history.length > 200) this.history.shift();
          }
          commit('', 0, true);
          break;
        case 0x7f:
        case 0x08:
          if (cursor > 0) commit(line.slice(0, cursor - 1) + line.slice(cursor), cursor - 1, known);
          break;
        case 0x15: // Ctrl-U: kill to start of line
          commit(line.slice(cursor), 0, known);
          break;
        case 0x0b: // Ctrl-K: kill to end
          commit(line.slice(0, cursor), cursor, known);
          break;
        case 0x17: {
          // Ctrl-W: delete previous word
          let j = cursor;
          while (j > 0 && line[j - 1] === ' ') j--;
          while (j > 0 && line[j - 1] !== ' ') j--;
          commit(line.slice(0, j) + line.slice(cursor), j, known);
          break;
        }
        case 0x01: // Ctrl-A
          commit(line, 0, known);
          break;
        case 0x05: // Ctrl-E
          commit(line, line.length, known);
          break;
        case 0x02: // Ctrl-B
          commit(line, Math.max(0, cursor - 1), known);
          break;
        case 0x06: // Ctrl-F
          commit(line, Math.min(line.length, cursor + 1), known);
          break;
        case 0x03: // Ctrl-C
        case 0x1a: // Ctrl-Z (Cisco: end config mode, line discarded)
          commit('', 0, true);
          break;
        case 0x09: // Tab: device-side completion changes the line
          commit(line, cursor, false);
          break;
        case 0x3f: // '?' on network OSes shows context help and redraws the line unchanged
          break;
        default:
          if (code >= 0x20) commit(line.slice(0, cursor) + ch + line.slice(cursor), cursor + 1, known);
          else commit(line, cursor, false); // other control keys: unknown effect
      }
    }
    const prev = this.st.value;
    if (prev.line !== line || prev.cursor !== cursor || prev.known !== known) this.st.value = { line, cursor, known };
  }
}

/** Bytes to send so that line[start..cursor] becomes `text` (cursor assumed at the replaced token's end). */
export function insertionFor(state: LineState, start: number, text: string, opts: { erase?: string } = {}): string {
  const s = Math.max(0, Math.min(start, state.cursor));
  const typed = state.line.slice(s, state.cursor);
  if (text.startsWith(typed)) return text.slice(typed.length);
  return (opts.erase ?? '\x7f').repeat(typed.length) + text;
}
