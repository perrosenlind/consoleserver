// Bounded undo/redo history of immutable snapshots.

export class History<T> {
  private past: T[] = [];
  private future: T[] = [];
  private lastKey: string | null = null;
  private lastAt = 0;

  constructor(
    readonly limit = 100,
    private readonly now: () => number = () => Date.now(),
    /** Consecutive pushes with the same key within this window coalesce. */
    readonly coalesceMs = 1000,
  ) {
    if (limit < 1) throw new Error('history limit must be >= 1');
  }

  /** Records `before` (the state prior to a change). */
  push(before: T, key?: string): void {
    const t = this.now();
    if (key && key === this.lastKey && t - this.lastAt <= this.coalesceMs && this.past.length > 0) {
      this.lastAt = t;
      this.future = [];
      return;
    }
    this.past.push(before);
    if (this.past.length > this.limit) this.past.splice(0, this.past.length - this.limit);
    this.future = [];
    this.lastKey = key ?? null;
    this.lastAt = t;
  }

  undo(current: T): T | undefined {
    const prev = this.past.pop();
    if (prev === undefined) return undefined;
    this.future.push(current);
    this.lastKey = null;
    return prev;
  }

  redo(current: T): T | undefined {
    const next = this.future.pop();
    if (next === undefined) return undefined;
    this.past.push(current);
    if (this.past.length > this.limit) this.past.shift();
    this.lastKey = null;
    return next;
  }

  /** Breaks coalescing so the next push starts a new entry. */
  seal(): void {
    this.lastKey = null;
  }

  clear(): void {
    this.past = [];
    this.future = [];
    this.lastKey = null;
  }

  get canUndo(): boolean {
    return this.past.length > 0;
  }
  get canRedo(): boolean {
    return this.future.length > 0;
  }
  get size(): { past: number; future: number } {
    return { past: this.past.length, future: this.future.length };
  }
}
