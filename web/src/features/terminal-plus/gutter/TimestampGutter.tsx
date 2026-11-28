// Timestamp gutter control (§11, §16): Off / seconds / milliseconds in one
// toolbar control. The gutter itself is rendered by TermController; this
// drives it and the global ms-precision preference together.

import { updateSettings } from '../../../state/settings';
import { formatFrameTs, type TimeZoneSetting } from '../../../util/format';

export type GutterMode = 'off' | 's' | 'ms';

export interface GutterTarget {
  setTimestampDisplay(on: boolean, format: (ns: number) => string): void;
}

export function gutterFormatter(tz: TimeZoneSetting | undefined, ms: boolean): (ns: number) => string {
  return (ns) => formatFrameTs(ns, tz, ms);
}

export function gutterMode(on: boolean, ms: boolean): GutterMode {
  return !on ? 'off' : ms ? 'ms' : 's';
}

/** Apply a mode to a pane; `persist` also stores the ms preference. */
export function applyGutterMode(target: GutterTarget, mode: GutterMode, tz: TimeZoneSetting | undefined, persist = true): void {
  if (persist && mode !== 'off') updateSettings({ timestampsMs: mode === 'ms' });
  target.setTimestampDisplay(mode !== 'off', gutterFormatter(tz, mode === 'ms'));
}

export interface TimestampGutterProps {
  mode: GutterMode;
  onChange(mode: GutterMode): void;
}

export function TimestampGutter({ mode, onChange }: TimestampGutterProps) {
  const opts: [GutterMode, string, string][] = [
    ['off', 'Off', 'Hide RX timestamps'],
    ['s', 's', 'Timestamps, second precision'],
    ['ms', 'ms', 'Timestamps, millisecond precision'],
  ];
  return (
    <div class="seg small tp-gutter-ctl" role="group" aria-label="Timestamps">
      {opts.map(([m, label, title]) => (
        <button type="button" key={m} class={mode === m ? 'on' : ''} aria-pressed={mode === m} title={title} onClick={() => onChange(m)}>
          {label}
        </button>
      ))}
    </div>
  );
}
