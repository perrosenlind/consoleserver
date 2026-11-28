// Top-bar badge with the pending approval count. Mount anywhere; it shares the
// live subscription (SSE /approvals/stream, polling fallback) with the queue tab.

import { useEffect } from 'preact/hooks';
import { currentView } from '../../state/workspace';
import { Icon } from '../../ui/Icon';
import { pendingCount, subscribeApprovals } from './approvalsStore';
import './policy.css';

export interface ApprovalBadgeProps {
  /** Called on click; default switches to the "policy" view. */
  onOpen?: () => void;
  /** Hide entirely when nothing is pending (default false: shows a muted 0). */
  hideWhenEmpty?: boolean;
}

export function ApprovalBadge({ onOpen, hideWhenEmpty = false }: ApprovalBadgeProps) {
  useEffect(() => subscribeApprovals(), []);
  const n = pendingCount.value;
  if (n === 0 && hideWhenEmpty) return null;
  const label = `${n} pending approval${n === 1 ? '' : 's'}`;
  return (
    <button
      type="button"
      class={`pa-badge-btn ${n > 0 ? 'has' : ''}`}
      title={label}
      aria-label={label}
      onClick={() => (onOpen ? onOpen() : (currentView.value = 'policy'))}
    >
      <Icon name="lock" />
      <span class="small">Approvals</span>
      {n > 0 ? <span class="pa-count-badge">{n}</span> : <span class="muted small">0</span>}
    </button>
  );
}
