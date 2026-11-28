// RX line timestamps for the optional gutter (§11 "selectable timestamp
// display"). Each buffer line that received RX data gets the frame ts of its
// first byte. Lines are tracked with xterm markers so they follow scrolling and
// scrollback trimming. Bounded.

export interface MarkerLike {
  readonly line: number;
  readonly isDisposed: boolean;
  dispose(): void;
}

export interface TsEntry {
  marker: MarkerLike;
  ts: number;
}

export const MAX_TS_MARKERS = 20_000;

export class LineTimestamps {
  private entries: TsEntry[] = [];
  /** absolute line of the newest marked line, to avoid double-marking */
  private lastLine = -1;

  constructor(private readonly max = MAX_TS_MARKERS) {}

  get size(): number {
    return this.entries.length;
  }

  /**
   * Record that RX data with timestamp `ts` touched absolute lines
   * [fromLine..toLine]. `mark(line)` must create a marker at that absolute line.
   */
  record(fromLine: number, toLine: number, ts: number, mark: (absLine: number) => MarkerLike | undefined): void {
    this.compact();
    const last = this.entries[this.entries.length - 1];
    this.lastLine = last && !last.marker.isDisposed ? last.marker.line : -1;
    for (let l = Math.max(fromLine, this.lastLine + 1); l <= toLine; l++) {
      const m = mark(l);
      if (!m) continue;
      this.entries.push({ marker: m, ts });
      this.lastLine = l;
    }
    while (this.entries.length > this.max) this.entries.shift()!.marker.dispose();
  }

  private compact(): void {
    if (this.entries.length && this.entries[0]!.marker.isDisposed) {
      this.entries = this.entries.filter((e) => !e.marker.isDisposed && e.marker.line >= 0);
    }
  }

  /** Timestamps for lines [top, top+rows), index = row offset (undefined = none). */
  visible(top: number, rows: number): (number | undefined)[] {
    const out: (number | undefined)[] = new Array(rows).fill(undefined);
    const e = this.entries;
    // binary search first entry with line >= top
    let lo = 0;
    let hi = e.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      const ln = e[mid]!.marker.line;
      if (ln < top) lo = mid + 1;
      else hi = mid;
    }
    for (let i = lo; i < e.length; i++) {
      const ent = e[i]!;
      if (ent.marker.isDisposed) continue;
      const r = ent.marker.line - top;
      if (r >= rows) break;
      if (r >= 0) out[r] = ent.ts;
    }
    return out;
  }

  clear(): void {
    for (const e of this.entries) e.marker.dispose();
    this.entries = [];
    this.lastLine = -1;
  }
}
