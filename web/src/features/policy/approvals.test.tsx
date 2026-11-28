import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { currentView } from '../../state/workspace';
import { toasts } from '../../state/toasts';
import { answer, resetAll, tick, type FakeBackend } from '../../test/fakes';
import { DialogHost } from '../../ui/dialogs';
import type { Approval } from './api';
import { ApprovalBadge } from './ApprovalBadge';
import { ApprovalsTab, contextEntries, decide } from './Approvals';
import { approvals, approvalsLive, isPending, pendingCount, refreshApprovals, resetApprovalsStore, setEventSource, sortApprovals, subscribeApprovals, upsertApproval, type EventSourceLike } from './approvalsStore';

let be: FakeBackend;

const future = (ms: number) => new Date(Date.now() + ms).toISOString();

export function ap(p: Partial<Approval> & { id: string }): Approval {
  return {
    created_at: future(-1000),
    expires_at: future(5 * 60_000),
    state: 'pending',
    source: 'MCP',
    action: 'send',
    command: 'execute factoryreset',
    rule_id: 'rr-1',
    ...p,
  };
}

class FakeES implements EventSourceLike {
  static last: FakeES | null = null;
  onmessage: ((e: MessageEvent) => void) | null = null;
  onerror: ((e: Event) => void) | null = null;
  listeners = new Map<string, (e: MessageEvent) => void>();
  closed = false;
  constructor(public url: string) {
    FakeES.last = this;
  }
  addEventListener(t: string, fn: (e: MessageEvent) => void) {
    this.listeners.set(t, fn);
  }
  close() {
    this.closed = true;
  }
  emit(data: unknown, type?: string) {
    const e = { data: typeof data === 'string' ? data : JSON.stringify(data) } as MessageEvent;
    if (type) this.listeners.get(type)?.(e);
    else this.onmessage?.(e);
  }
}

beforeEach(() => {
  be = resetAll();
  resetApprovalsStore();
  setEventSource(null);
  be.on('GET', '/risk-rules', () => ({ items: [{ id: 'rr-1', name: 'factory reset', pattern: 'x', scope: 'global', action: 'approval', enabled: true }] }));
});
afterEach(() => {
  cleanup();
  resetApprovalsStore();
  vi.useRealTimers();
});

describe('approvals store', () => {
  it('sorts pending first by expiry and counts only live pending', () => {
    const now = Date.now();
    const list = [
      ap({ id: 'old', state: 'approved', created_at: future(-60_000) }),
      ap({ id: 'p2', expires_at: future(120_000) }),
      ap({ id: 'p1', expires_at: future(30_000) }),
      // Well in the past: `future()` reads the clock again after `now` was
      // captured, so a -1 ms expiry raced with `now` and flaked under load.
      ap({ id: 'gone', expires_at: future(-60_000) }),
      ap({ id: 'newer', state: 'denied', created_at: future(-10) }),
    ];
    expect(sortApprovals(list, now).map((a) => a.id)).toEqual(['p1', 'p2', 'newer', 'gone', 'old']);
    expect(isPending(list[3]!, now)).toBe(false);
    approvals.value = list;
    expect(pendingCount.value).toBe(2);
    upsertApproval({ ...list[1]!, state: 'approved' });
    expect(pendingCount.value).toBe(1);
    upsertApproval(ap({ id: 'new' }));
    expect(approvals.value[0]!.id).toBe('new');
  });

  it('records load errors', async () => {
    be.on('GET', '/approvals', () => ({ status: 503, body: { error: { code: 'unavailable', message: 'down' } } }));
    await refreshApprovals();
    const { approvalsError } = await import('./approvalsStore');
    expect(approvalsError.value).toMatch(/down/);
  });

  it('uses SSE frames when available and falls back to polling on error', async () => {
    setEventSource(FakeES as never);
    be.on('GET', '/approvals', () => ({ items: [] }));
    const unsub = subscribeApprovals();
    const unsub2 = subscribeApprovals();
    expect(approvalsLive.value).toBe('sse');
    expect(FakeES.last!.url).toBe('/api/v1/approvals/stream');
    FakeES.last!.emit(ap({ id: 'a1' }));
    FakeES.last!.emit({ approval: ap({ id: 'a2' }) }, 'approval');
    FakeES.last!.emit('not json');
    expect(approvals.value.map((a) => a.id).sort()).toEqual(['a1', 'a2']);
    const es = FakeES.last!;
    es.onerror?.(new Event('error'));
    expect(es.closed).toBe(true);
    expect(approvalsLive.value).toBe('poll');
    unsub();
    expect(approvalsLive.value).toBe('poll');
    unsub2();
    unsub2();
    expect(approvalsLive.value).toBe('off');
  });

  it('polls without EventSource', async () => {
    vi.useFakeTimers();
    let n = 0;
    be.on('GET', '/approvals', () => {
      n++;
      return { items: [ap({ id: 'x' + n })] };
    });
    const unsub = subscribeApprovals();
    expect(approvalsLive.value).toBe('poll');
    await vi.advanceTimersByTimeAsync(5100);
    expect(n).toBeGreaterThanOrEqual(2);
    unsub();
  });

  it('falls back to polling when the EventSource constructor throws', () => {
    setEventSource(
      class {
        constructor() {
          throw new Error('nope');
        }
      } as never,
    );
    be.on('GET', '/approvals', () => ({ items: [] }));
    const unsub = subscribeApprovals();
    expect(approvalsLive.value).toBe('poll');
    unsub();
  });
});

describe('approvals UI', () => {
  it('shows source, device, command, rule, context and countdown; approves and denies', async () => {
    let list = [
      ap({ id: 'a1', device_id: 'd1', session_id: 's1', context: { client: 'mcp-1', n: 2 } }),
      ap({ id: 'a2', expires_at: future(20_000), source: 'WORKFLOW', action: 'config.apply', command: undefined, rule_name: 'cfg apply' }),
      ap({ id: 'a3', state: 'denied', decided_by: 'WEB:me', comment: 'no' }),
    ];
    be.on('GET', '/approvals', () => ({ items: list }));
    be.on('POST', '/approvals/a1/approve', (b) => {
      list = list.map((x) => (x.id === 'a1' ? { ...x, state: 'approved', comment: (b as { comment: string }).comment } : x));
      return list[0];
    });
    be.on('POST', '/approvals/a2/deny', () => ({ status: 204 }));
    render(
      <>
        <ApprovalsTab />
        <DialogHost />
      </>,
    );
    await screen.findAllByText('execute factoryreset');
    expect(screen.getAllByText('MCP').length).toBeGreaterThan(0);
    expect(screen.getByText('FGT-LAB-A')).toBeTruthy();
    expect(screen.getAllByText('factory reset').length).toBeGreaterThan(0);
    expect(screen.getByText('cfg apply')).toBeTruthy();
    expect(screen.getByText('mcp-1')).toBeTruthy();
    expect(screen.getByText('2 pending')).toBeTruthy();
    // pending first: a2 expires sooner
    const cards = screen.getAllByLabelText(/^Approval /);
    expect(cards[0]!.getAttribute('aria-label')).toBe('Approval a2');
    expect(cards[0]!.querySelector('.pa-countdown.soon')).toBeTruthy();
    expect(screen.getByText('denied')).toBeTruthy();

    fireEvent.click(screen.getAllByText('Approve')[1]!);
    await screen.findByText(/Approving lets this exact request through once/);
    fireEvent.input(screen.getByLabelText('Decision comment'), { target: { value: 'go' } });
    fireEvent.click(screen.getAllByRole('button', { name: 'Approve' }).at(-1)!);
    await waitFor(() => expect(approvals.value.find((a) => a.id === 'a1')!.state).toBe('approved'));
    expect(be.calls.find((c) => c.path === '/approvals/a1/approve')!.body).toEqual({ comment: 'go' });

    fireEvent.click(screen.getAllByText('Deny')[0]!);
    await answer('');
    await waitFor(() => expect(approvals.value.find((a) => a.id === 'a2')!.state).toBe('denied'));
    expect(toasts.value.some((t) => t.text === 'Denied')).toBe(true);

    fireEvent.click(screen.getByLabelText('Show decided'));
    expect(screen.queryByText('Recently decided / expired')).toBeNull();
    fireEvent.click(screen.getByText('Refresh'));
  });

  it('cancelling the decision dialog does nothing; failures toast', async () => {
    const a = ap({ id: 'z' });
    be.on('POST', '/approvals/z/approve', () => ({ status: 409, body: { error: { code: 'conflict', message: 'already decided' } } }));
    let p = decide(a, 'approve');
    await answer(null);
    await p;
    expect(be.calls.some((c) => c.method === 'POST')).toBe(false);
    p = decide(a, 'approve');
    await answer('');
    await p;
    expect(toasts.value.some((t) => /already decided/.test(t.text))).toBe(true);
  });

  it('renders an empty queue and context helper', async () => {
    be.on('GET', '/approvals', () => ({ items: [] }));
    render(<ApprovalsTab />);
    await screen.findByText(/No pending approvals/);
    expect(contextEntries(undefined)).toEqual([]);
    expect(contextEntries({ a: 'x', b: { c: 1 } })).toEqual([
      ['a', 'x'],
      ['b', '{"c":1}'],
    ]);
  });
});

describe('ApprovalBadge', () => {
  it('shows the live pending count and opens the queue', async () => {
    be.on('GET', '/approvals', () => ({ items: [ap({ id: 'b1' }), ap({ id: 'b2' }), ap({ id: 'b3', state: 'approved' })] }));
    const onOpen = vi.fn();
    const { unmount } = render(<ApprovalBadge onOpen={onOpen} />);
    await screen.findByLabelText('2 pending approvals');
    fireEvent.click(screen.getByLabelText('2 pending approvals'));
    expect(onOpen).toHaveBeenCalled();
    unmount();
    approvals.value = [];
    render(<ApprovalBadge />);
    await tick();
    approvals.value = [];
    fireEvent.click(await screen.findByLabelText('0 pending approvals'));
    expect(currentView.value).toBe('policy');
  });

  it('can hide when empty', async () => {
    be.on('GET', '/approvals', () => ({ items: [] }));
    const { container } = render(<ApprovalBadge hideWhenEmpty />);
    await tick();
    expect(container.innerHTML).toBe('');
  });
});
