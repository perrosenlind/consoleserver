// Change state machine stepper (§63–66):
//   previewed → backing_up → deploying → verifying → succeeded
//   any active → failed → rolling_back → rolled_back | rollback_failed

import type { Change, ChangeState } from './types';

export type StepStatus = 'done' | 'active' | 'pending' | 'failed' | 'skipped' | 'warn';

export interface Step {
  id: ChangeState;
  label: string;
  status: StepStatus;
  note?: string;
}

const MAIN: { id: ChangeState; label: string }[] = [
  { id: 'backing_up', label: 'Backup' },
  { id: 'deploying', label: 'Deploy' },
  { id: 'verifying', label: 'Verify' },
  { id: 'succeeded', label: 'Succeeded' },
];

const FAIL_STATES: ChangeState[] = ['failed', 'rolling_back', 'rolled_back', 'rollback_failed'];

/** The main-path step at which a failed change stopped. */
export function failedAt(c: Change): ChangeState {
  // Prefer the audit trail: the last event recorded in a main-path state.
  for (let i = c.events.length - 1; i >= 0; i--) {
    const s = c.events[i]!.state;
    if (s === 'backing_up' || s === 'deploying' || s === 'verifying') return s;
  }
  if (c.verify) return 'verifying';
  if (c.deploy) return 'deploying';
  return 'backing_up';
}

export function stepperModel(c: Change, jobDone = false): Step[] {
  const s = c.state;
  if (!FAIL_STATES.includes(s)) {
    const idx = MAIN.findIndex((m) => m.id === s);
    return MAIN.map((m, i) => {
      let status: StepStatus = s === 'previewed' ? 'pending' : i < idx ? 'done' : i === idx ? (m.id === 'succeeded' ? 'done' : 'active') : 'pending';
      let note: string | undefined;
      if (m.id === 'backing_up' && c.backup.skipped && status === 'done') {
        status = 'warn';
        note = 'skipped (acknowledged)';
      }
      return { ...m, status, note };
    });
  }
  const at = failedAt(c);
  const atIdx = MAIN.findIndex((m) => m.id === at);
  const steps: Step[] = MAIN.slice(0, 3).map((m, i) => ({
    ...m,
    status: i < atIdx ? (m.id === 'backing_up' && c.backup.skipped ? 'warn' : 'done') : i === atIdx ? 'failed' : 'skipped',
  }));
  const nothingSent = !c.deploy || (c.deploy.lines_sent === 0 && !c.deploy.committed);
  steps.push({ id: 'failed', label: 'Failed', status: 'failed', note: c.error });
  if (s === 'failed') {
    if (jobDone || nothingSent) steps.push({ id: 'rolling_back', label: 'Rollback', status: 'skipped', note: nothingSent ? 'nothing reached the device' : 'not attempted' });
    else steps.push({ id: 'rolling_back', label: 'Rollback', status: 'pending' });
    return steps;
  }
  steps.push({ id: 'rolling_back', label: 'Rollback', status: s === 'rolling_back' ? 'active' : 'done' });
  if (s === 'rolled_back') steps.push({ id: 'rolled_back', label: 'Rolled back', status: 'done' });
  if (s === 'rollback_failed') steps.push({ id: 'rollback_failed', label: 'Rollback failed', status: 'failed' });
  if (s === 'rolling_back') steps.push({ id: 'rolled_back', label: 'Rolled back', status: 'pending' });
  return steps;
}

const GLYPH: Record<StepStatus, string> = { done: '✓', active: '●', pending: '○', failed: '✕', skipped: '–', warn: '!' };

export function Stepper({ change, jobDone }: { change: Change; jobDone?: boolean }) {
  const steps = stepperModel(change, jobDone);
  return (
    <ol class="cx-stepper" aria-label="Change progress">
      {steps.map((st) => (
        <li class={`cx-step cx-${st.status}`} data-state={st.id} data-status={st.status} key={st.id}>
          <span class="cx-glyph" aria-hidden="true">
            {GLYPH[st.status]}
          </span>
          <span class="cx-step-label">{st.label}</span>
          {st.note && <span class="cx-step-note small">{st.note}</span>}
        </li>
      ))}
    </ol>
  );
}
