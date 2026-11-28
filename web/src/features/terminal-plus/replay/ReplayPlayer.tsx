// Session replay player (§19): xterm playback with play/pause, seek slider
// with bookmark markers, 1x/2x/10x/max, idle-gap compression, timestamp
// readout in the configured timezone and jump-to-bookmark.

import type { ITerminalOptions } from '@xterm/xterm';
import { useEffect, useRef, useState } from 'preact/hooks';
import { effectiveTimeZone } from '../../../state/settings';
import { api as defaultApi } from '../../../state/services';
import { defaultCreateTerminal, type Addons, type TermLike } from '../../../terminal/controller';
import { cssTermTheme } from '../../../terminal/registry';
import { openDialog } from '../../../ui/dialogs';
import { formatDateTime, formatDuration, type TimeZoneSetting } from '../../../util/format';
import { TerminalPlusApi, type HighlightRule, type ReplayBookmark, type ReplayMeta } from '../api';
import { createHighlighter } from '../highlight/highlighter';
import { apiFrameSource, REPLAY_SPEEDS, ReplayEngine, type Clock, type FrameSource, type ReplaySpeed } from './engine';

export interface ReplayPlayerProps {
  sessionId: string;
  api?: TerminalPlusApi;
  /** Start position as an absolute time (e.g. from a log search hit)... */
  at?: string;
  /** ...or as a session-relative offset. */
  atMs?: number;
  tz?: TimeZoneSetting;
  title?: string;
  /** Apply vendor highlighting to the replayed output. */
  highlightRules?: HighlightRule[];
  autoplay?: boolean;
  createTerminal?: (opts: ITerminalOptions) => { term: TermLike; addons: Addons };
  /** Test seams. */
  source?: FrameSource;
  clock?: Clock;
  onClose?: () => void;
}

export interface ResolvedBookmark {
  id: string;
  t: number;
  label: string;
}

/** Session-relative offsets for replay/meta bookmarks (accepts {t_ms} or {ts}). */
export function resolveBookmarks(meta: Pick<ReplayMeta, 'start' | 'duration_ms' | 'bookmarks'>): ResolvedBookmark[] {
  const start = Date.parse(meta.start);
  const out: ResolvedBookmark[] = [];
  (meta.bookmarks ?? []).forEach((b: ReplayBookmark, i) => {
    const t = typeof b.t_ms === 'number' ? b.t_ms : b.ts ? Date.parse(b.ts) - start : NaN;
    if (!Number.isFinite(t)) return;
    out.push({ id: b.id ?? `bm${i}`, t: Math.max(0, Math.min(t, meta.duration_ms)), label: b.comment || 'Bookmark' });
  });
  return out.sort((a, b) => a.t - b.t);
}

/** Offset into the session for an absolute time (clamped), or 0. */
export function offsetFor(meta: Pick<ReplayMeta, 'start' | 'duration_ms'>, at?: string, atMs?: number): number {
  const v = typeof atMs === 'number' ? atMs : at ? Date.parse(at) - Date.parse(meta.start) : 0;
  return Number.isFinite(v) ? Math.max(0, Math.min(v, meta.duration_ms)) : 0;
}

export function ReplayPlayer(p: ReplayPlayerProps) {
  const host = useRef<HTMLDivElement>(null);
  const [meta, setMeta] = useState<ReplayMeta | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [engine, setEngine] = useState<ReplayEngine | null>(null);
  const [pos, setPos] = useState(0);
  const [scrub, setScrub] = useState<number | null>(null);
  const tz = p.tz ?? effectiveTimeZone();
  const tpApi = p.api ?? new TerminalPlusApi(defaultApi());

  useEffect(() => {
    let alive = true;
    tpApi
      .replayMeta(p.sessionId)
      .then((m) => alive && setMeta(m))
      .catch((e: unknown) => alive && setErr((e as Error)?.message ?? String(e)));
    return () => {
      alive = false;
    };
  }, [p.sessionId]);

  useEffect(() => {
    if (!meta || !host.current) return;
    const { term, addons } = (p.createTerminal ?? defaultCreateTerminal)({
      cursorBlink: false,
      disableStdin: true,
      scrollback: 20_000,
      fontSize: 13,
      fontFamily: 'ui-monospace, "JetBrains Mono", "SF Mono", Menlo, Consolas, monospace',
      theme: typeof getComputedStyle === 'function' ? cssTermTheme() : undefined,
    });
    term.open(host.current);
    try {
      addons.fit?.fit();
    } catch {
      /* not laid out */
    }
    const hl = p.highlightRules ? createHighlighter(p.highlightRules) : null;
    const writer = hl?.attach(term);
    const eng = new ReplayEngine({
      source: p.source ?? apiFrameSource(tpApi, p.sessionId),
      durationMs: meta.duration_ms,
      clock: p.clock,
      sink: {
        write: (d) => (writer ? writer.write(d) : term.write(d)),
        reset: () => {
          hl?.reset();
          term.reset();
        },
      },
    });
    setEngine(eng);
    const start = offsetFor(meta, p.at, p.atMs);
    void eng.seek(start).then(() => {
      if (p.autoplay) eng.play();
    });
    return () => {
      eng.dispose();
      writer?.dispose();
      term.dispose();
      setEngine(null);
    };
  }, [meta]);

  const st = engine?.state.value;
  useEffect(() => {
    if (!engine) return;
    setPos(engine.currentPosition());
    if (!st?.playing) return;
    const t = setInterval(() => setPos(engine.currentPosition()), 200);
    return () => clearInterval(t);
  }, [engine, st?.playing, st?.position]);

  if (err) {
    return (
      <div class="tp-replay">
        <div class="field-error">Replay unavailable: {err}</div>
        {p.onClose && (
          <div class="dlg-actions">
            <button class="btn" onClick={p.onClose}>
              Close
            </button>
          </div>
        )}
      </div>
    );
  }

  const dur = meta?.duration_ms ?? 0;
  const bms = meta ? resolveBookmarks(meta) : [];
  const shown = scrub ?? (st?.playing ? pos : (st?.position ?? pos));
  const absTs = meta ? new Date(Date.parse(meta.start) + shown) : null;
  const pct = (t: number) => (dur > 0 ? `${(t / dur) * 100}%` : '0%');

  const onKey = (e: KeyboardEvent) => {
    if (!engine || (e.target as HTMLElement)?.tagName === 'SELECT') return;
    if (e.key === ' ') {
      e.preventDefault();
      engine.toggle();
    } else if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      e.preventDefault();
      void engine.seek(engine.currentPosition() + (e.key === 'ArrowRight' ? 5000 : -5000));
    }
  };

  return (
    <div class="tp-replay" onKeyDown={onKey} tabIndex={-1}>
      <header class="tp-replay-head">
        <strong>Replay</strong>
        <span class="muted small">{p.title ?? p.sessionId}</span>
        {p.onClose && (
          <button type="button" class="icon-btn tp-close" aria-label="Close" title="Close" onClick={p.onClose}>
            ×
          </button>
        )}
      </header>
      <div class="tp-replay-term" ref={host} />
      <div class="tp-replay-bar">
        <button type="button" class="btn btn-sm" disabled={!engine} aria-label={st?.playing ? 'Pause' : 'Play'} onClick={() => engine?.toggle()}>
          {st?.playing ? '❚❚ Pause' : '▶ Play'}
        </button>
        <div class="tp-replay-track">
          <input
            type="range"
            aria-label="Seek"
            min={0}
            max={dur}
            step={1}
            value={Math.round(shown)}
            disabled={!engine}
            onInput={(e) => setScrub(Number(e.currentTarget.value))}
            onChange={(e) => {
              const v = Number(e.currentTarget.value);
              setScrub(null);
              setPos(v);
              void engine?.seek(v);
            }}
          />
          {bms.map((b) => (
            <button
              type="button"
              key={b.id}
              class="tp-replay-mark"
              style={{ left: pct(b.t) }}
              title={`${b.label} — ${formatDuration(b.t)}`}
              aria-label={`Bookmark ${b.label}`}
              onClick={() => {
                setPos(b.t);
                void engine?.seek(b.t);
              }}
            />
          ))}
        </div>
        <span class="tp-replay-time" aria-label="Timestamp">
          {absTs ? formatDateTime(absTs, tz, true) : '—'}
        </span>
        <span class="muted small tp-replay-elapsed">
          {formatDuration(shown)} / {formatDuration(dur)}
        </span>
      </div>
      <div class="tp-replay-bar">
        <div class="seg small" role="group" aria-label="Speed">
          {REPLAY_SPEEDS.map((s: ReplaySpeed) => (
            <button type="button" key={String(s)} class={st?.speed === s ? 'on' : ''} disabled={!engine} onClick={() => engine?.setSpeed(s)}>
              {s === 'max' ? 'max' : `${s}x`}
            </button>
          ))}
        </div>
        <label class="field inline small">
          <input type="checkbox" checked={!!st?.compressIdle} disabled={!engine} onChange={(e) => engine?.setCompressIdle(e.currentTarget.checked)} />
          <span>Compress idle gaps</span>
        </label>
        {bms.length > 0 && (
          <select
            aria-label="Jump to bookmark"
            value=""
            onChange={(e) => {
              const b = bms.find((x) => x.id === e.currentTarget.value);
              if (b) {
                setPos(b.t);
                void engine?.seek(b.t);
              }
            }}
          >
            <option value="">Jump to bookmark…</option>
            {bms.map((b) => (
              <option key={b.id} value={b.id}>
                {meta ? formatDateTime(new Date(Date.parse(meta.start) + b.t), tz) : ''} {b.label}
              </option>
            ))}
          </select>
        )}
        {st?.loading && <span class="muted small">Loading…</span>}
        {st?.ended && <span class="muted small">End of recording</span>}
        {st?.error && <span class="field-error">{st.error}</span>}
      </div>
    </div>
  );
}

/** Open the player in a wide in-app modal. */
export function openReplayDialog(props: Omit<ReplayPlayerProps, 'onClose'>): Promise<void> {
  return openDialog<void>((close) => <ReplayPlayer {...props} onClose={() => close()} />, undefined, { wide: true });
}
