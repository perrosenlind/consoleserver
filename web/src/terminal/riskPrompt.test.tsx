// Refused terminal input end to end: WS error frame → controller risk state →
// in-pane banner / confirm prompt → ^U / POST approve.

import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ErrorBody } from '../api/types';
import type { Approval } from '../features/policy/api';
import { approvals, resetApprovalsStore, setEventSource, upsertApproval } from '../features/policy/approvalsStore';
import { allPanes, setPaneSession } from '../layout/model';
import { sessions } from '../state/data';
import { toasts } from '../state/toasts';
import { workspace } from '../state/workspace';
import { fakeCreateTerminal, FakeStream, resetAll, session, sessionRoutes, streams, tick, type FakeBackend } from '../test/fakes';
import { TermController, type ControllerDeps } from './controller';
import { policyLinkProps } from './RiskPrompt';
import { TerminalPane } from './TerminalPane';

let be: FakeBackend;
const S1 = session({ id: 's1', target: 'a1', title: 'CONSOLE-02' });

const BLOCK: ErrorBody = {
  code: 'risk_blocked',
  message: 'blocked by risk rule',
  details: { rule_id: 'fortinet.factoryreset', rule_name: 'Factory reset', scope: 'vendor:fortinet', consequence: 'Wipes the configuration and resets the device to factory defaults.', command: 'execute factoryreset full', vendor: 'fortinet', device_id: 'd1', device_name: 'FGT-LAB-A', action: 'block' },
};
const held = (p: Record<string, unknown> = {}): ErrorBody => ({
  code: 'approval_required',
  message: 'held for confirmation',
  details: { ...BLOCK.details, approval_id: 'ap1', mode: 'confirm', action: undefined, ...p },
});
const busy = (id = 'ap1'): ErrorBody => ({ code: 'risk_blocked', message: 'held', details: { ...BLOCK.details, pending_approval_id: id } });

const ap = (p: Partial<Approval> & { id: string }): Approval => ({
  created_at: new Date(Date.now() - 1000).toISOString(),
  expires_at: new Date(Date.now() + 300_000).toISOString(),
  state: 'pending',
  source: 'WEB',
  action: 'send',
  rule_id: 'fortinet.factoryreset',
  ...p,
});

const sent = (s: FakeStream) => s.sent.map((b) => [...b]);
/** Default erase (DEL per character, then ^U) of the 25-char fixture command / of an unknown-length line. */
const E25 = [...Array<number>(25).fill(0x7f), 0x15];
const E64 = [...Array<number>(64).fill(0x7f), 0x15];

beforeEach(() => {
  be = resetAll();
  resetApprovalsStore();
  setEventSource(null);
  be.on('GET', '/approvals', () => ({ items: approvals.peek() })); // server mirrors the queue
  sessionRoutes(be, S1);
  sessions.value = [S1];
});
afterEach(() => {
  cleanup();
  resetApprovalsStore();
  vi.useRealTimers();
});

function makeCtl() {
  let stream!: FakeStream;
  const deps: ControllerDeps = {
    openStream: (sid, h) => (stream = new FakeStream(sid, h)) as never,
    onInput: () => {},
    createTerminal: fakeCreateTerminal,
  };
  const c = new TermController('p1', 's1', deps);
  return { c, stream };
}

async function renderPane() {
  const pid = allPanes(workspace.value)[0]!.id;
  workspace.value = { ...setPaneSession(workspace.value, pid, 's1', { kind: 'serial', target: 'a1' }), activePane: pid };
  render(<TerminalPane paneId={pid} sessionId="s1" />);
  await waitFor(() => expect(streams[0]).toBeTruthy());
  const st = streams[0]!;
  act(() => st.h.onHello!(S1, 0, false));
  await tick();
  return { st, err: (e: ErrorBody) => act(() => st.h.onError!(e)) };
}

describe('controller risk state', () => {
  it('wires onError into the stream handlers and toasts non-risk errors at most once per 2 s', () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(10_000);
    const { c, stream } = makeCtl();
    stream.h.onError!({ code: 'tx_denied', message: 'session is read-only' });
    stream.h.onError!({ code: 'tx_denied', message: 'session is read-only' });
    stream.h.onError!({ code: 'unavailable', message: 'adapter gone' });
    expect(toasts.value.map((t) => t.text)).toEqual(['Input refused: session is read-only', 'Input refused: adapter gone']);
    vi.setSystemTime(12_001);
    stream.h.onError!({ code: 'tx_denied', message: 'session is read-only' });
    expect(toasts.value).toHaveLength(3);
    expect(c.risk.value).toEqual({ block: null, prompt: null });
    c.dispose();
    stream.h.onError!(BLOCK); // ignored after dispose
    expect(c.risk.value.block).toBeNull();
  });

  it('clear line / cancel send ^U on this pane only and fail softly when offline', () => {
    const { c, stream } = makeCtl();
    c.onWsError(BLOCK);
    stream.connected = false;
    expect(c.riskClearLine()).toBe(false);
    expect(c.risk.value.block).not.toBeNull();
    expect(toasts.value.at(-1)!.text).toMatch(/could not clear the line/);
    stream.connected = true;
    expect(c.riskClearLine()).toBe(true);
    expect(sent(stream)).toEqual([E25]);
    expect(c.risk.value.block).toBeNull();

    c.onWsError(held());
    stream.connected = false;
    expect(c.riskCancel()).toBe(false);
    expect(c.risk.value.prompt).not.toBeNull();
    stream.connected = true;
    expect(c.riskCancel()).toBe(true);
    expect(c.risk.value.prompt).toBeNull();
    expect(sent(stream)).toEqual([E25, E25]);
    c.dismissRiskBlock(); // no-op without a banner
    c.dispose();
  });

  it('Cancel erases with the vendor mode/length (FortiOS: DEL only) and withdraws the approval so the badge clears', async () => {
    const { c, stream } = makeCtl();
    // The app-side mirror of the broker-held approval ap1 is in the queue.
    upsertApproval(ap({ id: 'm1', context: { broker_approval_id: 'ap1' } }));
    upsertApproval(ap({ id: 'other' }));
    let denyBody: unknown;
    be.on('POST', '/approvals/ap1/deny', (body) => {
      denyBody = body;
      return ap({ id: 'm1', state: 'denied', decided_by: 'anonymous@WEB', context: { broker_approval_id: 'ap1', comment: 'cancelled by user' } });
    });
    c.onWsError(held({ line_erase: 'del', line_length: 20 }));
    expect(c.risk.value.prompt?.lineErase).toBe('del');
    await tick(); // the prompt's queue refresh settles first
    expect(c.riskCancel()).toBe(true);
    expect(sent(stream)).toEqual([Array<number>(20).fill(0x7f)]); // no ^U: FortiOS ignores it
    expect(c.risk.value.prompt).toBeNull();
    // Optimistic: the mirror is no longer pending right away.
    expect(approvals.value.find((a) => a.id === 'm1')?.state).toBe('denied');
    expect(approvals.value.find((a) => a.id === 'other')?.state).toBe('pending');
    await waitFor(() => expect(denyBody).toEqual({ comment: 'cancelled by user' }));
    await waitFor(() => expect(approvals.value.find((a) => a.id === 'm1')?.decided_by).toBe('anonymous@WEB'));

    // Already withdrawn at the broker / unknown to the app: the failure is swallowed.
    be.on('POST', '/approvals/ap2/deny', () => ({ status: 404, body: { error: { code: 'not_found', message: 'gone' } } }));
    c.onWsError(held({ approval_id: 'ap2', line_erase: 'ctrl-u' }));
    expect(c.riskCancel()).toBe(true);
    expect(sent(stream).at(-1)).toEqual([0x15]);
    await waitFor(() => expect(be.calls.some((x) => x.path === '/approvals/ap2/deny')).toBe(true));
    await tick();
    expect(c.risk.value.prompt).toBeNull();

    // Clear line (block banner) uses the block's erase too.
    c.onWsError({ ...BLOCK, details: { ...BLOCK.details, line_erase: 'bs', line_length: 3 } });
    expect(c.riskClearLine()).toBe(true);
    expect(sent(stream).at(-1)).toEqual([0x08, 0x08, 0x08]);
    c.dispose();
  });

  it('riskApprove: wrong phrase stays open; server phrase error; already decided closes; other errors returned', async () => {
    const { c } = makeCtl();
    expect(await c.riskApprove()).toBeNull(); // no prompt
    c.onWsError(held({ critical: true, confirm_phrase: 'CONSOLE-02' }));
    expect(await c.riskApprove('nope')).toBe('Type CONSOLE-02 to confirm');
    expect(be.calls.some((x) => x.path === '/approvals/ap1/approve')).toBe(false);

    be.on('POST', '/approvals/ap1/approve', () => ({ status: 400, body: { error: { code: 'invalid', message: 'confirm phrase mismatch', details: { field: 'confirm', confirm_phrase: 'FGT-LAB-A' } } } }));
    expect(await c.riskApprove('console-02')).toBe('Type FGT-LAB-A to confirm');
    expect(c.risk.value.prompt!.confirmPhrase).toBe('FGT-LAB-A');
    expect(be.calls.at(-1)!.body).toEqual({ comment: '', confirm: 'console-02' });

    be.on('POST', '/approvals/ap1/approve', () => ({ status: 400, body: { error: { code: 'invalid', message: 'confirm required', details: { field: 'confirm' } } } }));
    expect(await c.riskApprove('fgt-lab-a')).toBe('Type FGT-LAB-A to confirm');

    be.on('POST', '/approvals/ap1/approve', () => ({ status: 500, body: { error: { code: 'internal', message: 'boom' } } }));
    expect(await c.riskApprove('FGT-LAB-A')).toMatch(/boom/);
    expect(c.risk.value.prompt).not.toBeNull();

    be.on('POST', '/approvals/ap1/approve', () => ({ status: 409, body: { error: { code: 'conflict', message: 'already decided' } } }));
    expect(await c.riskApprove('FGT-LAB-A')).toBeNull();
    expect(c.risk.value.prompt).toBeNull();
    expect(c.notice.value!.text).toMatch(/already decided/);
    c.dispose();
  });

  it('phrase error without any phrase falls back to the server message', async () => {
    const { c } = makeCtl();
    c.onWsError(held());
    be.on('POST', '/approvals/ap1/approve', () => ({ status: 400, body: { error: { code: 'invalid', message: 'confirm required', details: { field: 'confirm' } } } }));
    expect(await c.riskApprove('')).toBe('confirm required');
    c.dispose();
  });

  it('approval decided elsewhere closes the prompt with a note; own approval does not', async () => {
    const { c } = makeCtl();
    c.onWsError(held());
    upsertApproval(ap({ id: 'other' }));
    expect(c.risk.value.prompt).not.toBeNull();
    upsertApproval(ap({ id: 'ap1' })); // still pending
    expect(c.risk.value.prompt).not.toBeNull();
    upsertApproval(ap({ id: 'ap1', state: 'denied', decided_by: 'alice' }));
    expect(c.risk.value.prompt).toBeNull();
    expect(c.notice.value).toMatchObject({ kind: 'warning', text: 'Denied by alice — the held line was not sent' });

    // expiry via the queue
    c.clearNotice();
    c.onWsError(held({ approval_id: 'ap2' }));
    upsertApproval(ap({ id: 'ap2', expires_at: new Date(Date.now() - 60_000).toISOString() })); // well past: a -1 ms expiry raced the clock
    expect(c.risk.value.prompt).toBeNull();
    expect(c.notice.value!.text).toMatch(/expired/);

    // own approval: SSE arrives before the HTTP answer -> no "elsewhere" note
    c.clearNotice();
    c.onWsError(held({ approval_id: 'ap3' }));
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    be.on('POST', '/approvals/ap3/approve', () => ({ ...ap({ id: 'ap3', state: 'approved' }) }));
    const p = c.riskApprove('');
    upsertApproval(ap({ id: 'ap3', state: 'approved' }));
    release();
    await gate;
    expect(await p).toBeNull();
    expect(c.risk.value.prompt).toBeNull();
    expect(c.notice.value).toBeNull();
    c.dispose();
  });

  it('a prompt for an approval that is already decided closes at once; partial prompts fill from the queue', () => {
    const { c } = makeCtl();
    upsertApproval(ap({ id: 'gone', state: 'approved' }));
    c.onWsError(held({ approval_id: 'gone' }));
    expect(c.risk.value.prompt).toBeNull();
    expect(c.notice.value!.text).toMatch(/^Approved elsewhere/);

    c.onWsError({ code: 'risk_blocked', message: '', details: { pending_approval_id: 'late' } });
    expect(c.risk.value.prompt).toMatchObject({ approvalId: 'late', partial: true, mode: 'approval' });
    upsertApproval(ap({ id: 'late', rule_name: 'Factory reset', context: { mode: 'confirm', confirm_phrase: 'RUN' } }));
    expect(c.risk.value.prompt).toMatchObject({ approvalId: 'late', partial: false, mode: 'confirm', confirmPhrase: 'RUN', ruleName: 'Factory reset' });
    // a different approval id replaces the watched one
    c.onWsError(held({ approval_id: 'next' }));
    upsertApproval(ap({ id: 'late', state: 'denied' }));
    expect(c.risk.value.prompt!.approvalId).toBe('next');
    c.onApprovalUpdate(ap({ id: 'zzz', state: 'denied' })); // unrelated: ignored
    expect(c.risk.value.prompt!.approvalId).toBe('next');
    c.dispose();
  });
});

describe('pane UI', () => {
  it('blocked line: red banner + toast naming the rule; Clear line sends ^U and dismisses; repeats re-flash and count', async () => {
    const { st, err } = await renderPane();
    err(BLOCK);
    const banner = await screen.findByRole('alert', { name: 'Blocked by risk rule' });
    expect(banner.textContent).toMatch(/Blocked by risk rule ‘Factory reset’\. Nothing was sent\. The text is still on the device's input line — use Clear line/);
    expect(banner.textContent).toMatch(/execute factoryreset full/);
    expect(banner.textContent).toMatch(/\(Fortinet\)/);
    expect(banner.textContent).toMatch(/FGT-LAB-A/);
    expect(banner.textContent).toMatch(/Wipes the configuration/);
    const link = within(banner).getByRole('link', { name: 'Policy → Risk rules' }) as HTMLAnchorElement;
    expect(link.getAttribute('href')).toBe('#/policy/risk/fortinet.factoryreset');
    expect(toasts.value.filter((t) => /Blocked by risk rule “Factory reset”/.test(t.text))).toHaveLength(1);
    const pulse1 = banner.querySelector('.risk-pulse');

    err(BLOCK);
    await waitFor(() => expect(within(screen.getByRole('alert', { name: 'Blocked by risk rule' })).getByText('×2')).toBeTruthy());
    expect(screen.getAllByRole('alert', { name: 'Blocked by risk rule' })).toHaveLength(1); // one banner per pane
    expect(screen.getByRole('alert', { name: 'Blocked by risk rule' }).querySelector('.risk-pulse')).not.toBe(pulse1); // re-flashed
    expect(toasts.value.filter((t) => /Blocked by risk rule/.test(t.text))).toHaveLength(2);

    fireEvent.click(screen.getByRole('button', { name: 'Clear line' }));
    expect(sent(st)).toEqual([E25]);
    await waitFor(() => expect(screen.queryByRole('alert', { name: 'Blocked by risk rule' })).toBeNull());

    err({ ...BLOCK, details: { ...BLOCK.details, vendor_unknown: true, action: 'approval' } });
    const b2 = await screen.findByRole('alert', { name: 'Blocked by risk rule' });
    expect(b2.textContent).toMatch(/Vendor not identified yet — rules of all vendors apply/);
    expect(within(b2).queryByRole('link')).toBeNull(); // explanation only for block rules
    fireEvent.click(within(b2).getByRole('button', { name: 'Dismiss' }));
    await waitFor(() => expect(screen.queryByRole('alert', { name: 'Blocked by risk rule' })).toBeNull());
    expect(sent(st)).toEqual([E25]);
  });

  it('confirm prompt: no autofocus, Enter does not approve, explicit click POSTs approve', async () => {
    const { st, err } = await renderPane();
    be.on('POST', '/approvals/ap1/approve', () => ap({ id: 'ap1', state: 'approved' }));
    err(held());
    const prompt = await screen.findByRole('alertdialog', { name: 'Confirm risky command' });
    expect(prompt.textContent).toMatch(/execute factoryreset full matches risk rule ‘Factory reset’ \(Fortinet\) on CONSOLE-07 · FGT-LAB-A\./);
    expect(prompt.textContent).toMatch(/Wipes the configuration and resets the device to factory defaults\./);
    expect(prompt.contains(document.activeElement)).toBe(false); // nothing focus-stealing
    expect(toasts.value.some((t) => /Blocked/.test(t.text))).toBe(false);
    const run = within(prompt).getByRole('button', { name: 'Run anyway' }) as HTMLButtonElement;
    expect(run.disabled).toBe(false);
    const enter = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
    run.dispatchEvent(enter);
    expect(enter.defaultPrevented).toBe(true);
    const space = new KeyboardEvent('keyup', { key: ' ', bubbles: true, cancelable: true });
    run.dispatchEvent(space);
    expect(space.defaultPrevented).toBe(true);
    expect(be.calls.some((c) => c.path === '/approvals/ap1/approve')).toBe(false);

    // typing in the terminal while held: refused with pending_approval_id -> same prompt re-highlighted, no banner
    const pulse = prompt.querySelector('.risk-pulse');
    err(busy());
    await waitFor(() => expect(screen.getByRole('alertdialog').querySelector('.risk-pulse')).not.toBe(pulse));
    expect(screen.getAllByRole('alertdialog')).toHaveLength(1);
    expect(screen.queryByRole('alert', { name: 'Blocked by risk rule' })).toBeNull();
    expect(toasts.value).toHaveLength(0);

    fireEvent.click(run);
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(be.calls.find((c) => c.path === '/approvals/ap1/approve')!.body).toEqual({ comment: '' });
    expect(sent(st)).toEqual([]); // the broker re-sends the held line; nothing from us
  });

  it('critical prompt: Run anyway disabled until the phrase is typed (case-insensitive); Enter in the input runs only once it matches', async () => {
    await renderPane();
    be.on('POST', '/approvals/ap1/approve', () => ap({ id: 'ap1', state: 'approved' }));
    act(() => streams[0]!.h.onError!(held({ critical: true, confirm_phrase: 'CONSOLE-02' })));
    const prompt = await screen.findByRole('alertdialog');
    const run = within(prompt).getByRole('button', { name: 'Run anyway' }) as HTMLButtonElement;
    const input = within(prompt).getByLabelText('Type CONSOLE-02 to confirm') as HTMLInputElement;
    expect(run.disabled).toBe(true);
    fireEvent.click(run);
    fireEvent.input(input, { target: { value: 'console-0' } });
    expect(run.disabled).toBe(true);
    const early = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
    input.dispatchEvent(early);
    expect(early.defaultPrevented).toBe(true);
    fireEvent.input(input, { target: { value: 'console-02' } });
    expect(run.disabled).toBe(false);
    expect(be.calls.some((c) => c.path === '/approvals/ap1/approve')).toBe(false); // Enter on a partial phrase never ran it
    fireEvent.click(run);
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(be.calls.find((c) => c.path === '/approvals/ap1/approve')!.body).toEqual({ comment: '', confirm: 'console-02' });
  });

  it('wrong phrase from the server shows an inline error and keeps the prompt', async () => {
    await renderPane();
    be.on('POST', '/approvals/ap1/approve', () => ({ status: 400, body: { error: { code: 'invalid', message: 'bad', details: { field: 'confirm', confirm_phrase: 'RUN' } } } }));
    act(() => streams[0]!.h.onError!(held({ critical: true, confirm_phrase: 'CONSOLE-02' })));
    const prompt = await screen.findByRole('alertdialog');
    fireEvent.input(within(prompt).getByLabelText('Type CONSOLE-02 to confirm'), { target: { value: 'CONSOLE-02' } });
    fireEvent.click(within(prompt).getByRole('button', { name: 'Run anyway' }));
    await screen.findByText('Type RUN to confirm', { selector: '.field-error' });
    expect(screen.getByRole('alertdialog')).toBeTruthy();
    expect(screen.getByLabelText('Type RUN to confirm')).toBeTruthy();
  });

  it('Cancel and Escape send ^U and close; approval mode mentions the Approvals queue', async () => {
    const { st, err } = await renderPane();
    err(held({ mode: 'approval' }));
    const prompt = await screen.findByRole('alertdialog', { name: 'Command requires approval' });
    expect(prompt.textContent).toMatch(/requires approval by risk rule ‘Factory reset’/);
    expect(within(prompt).getByRole('link', { name: 'Policy → Approvals' }).getAttribute('href')).toBe('#/policy/approvals');
    expect(within(prompt).getByRole('button', { name: 'Approve & run' })).toBeTruthy();
    fireEvent.click(within(prompt).getByRole('button', { name: 'Cancel' }));
    expect(sent(st)).toEqual([E25]);
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());

    err(held({ approval_id: 'ap2', vendor_unknown: true, command: undefined }));
    const p2 = await screen.findByRole('alertdialog');
    expect(p2.textContent).toMatch(/This line matches risk rule/);
    expect(p2.textContent).toMatch(/Vendor not identified yet/);
    fireEvent.keyDown(within(p2).getByRole('button', { name: 'Cancel' }), { key: 'a' }); // other keys ignored
    expect(sent(st)).toEqual([E25]);
    fireEvent.keyDown(within(p2).getByRole('button', { name: 'Cancel' }), { key: 'Escape' });
    expect(sent(st)).toEqual([E25, E64]);
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
  });

  it('decided elsewhere closes the in-pane prompt with a short note', async () => {
    const { err } = await renderPane();
    err(held());
    await screen.findByRole('alertdialog');
    act(() => upsertApproval(ap({ id: 'ap1', state: 'approved', decided_by: 'admin' })));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(screen.getByText('Approved by admin — the held line was sent')).toBeTruthy();
  });

  it('a pending refusal after reload rebuilds a partial prompt that says details are loading', async () => {
    const { err } = await renderPane();
    err({ code: 'risk_blocked', message: '', details: { pending_approval_id: 'old' } });
    const p = await screen.findByRole('alertdialog');
    expect(p.textContent).toMatch(/Details are loading/);
    expect(p.textContent).toMatch(/risk rule ‘risk rule’|This line requires approval/);
  });

  it('popout panes open Policy links in the main app (new tab)', async () => {
    expect(policyLinkProps('#/policy/risk/x')).toEqual({ href: '#/policy/risk/x' });
    expect(policyLinkProps('#/policy/risk/x', true)).toEqual({ href: '/#/policy/risk/x', target: '_blank', rel: 'noopener' });
    render(<TerminalPane paneId="pop" sessionId="s1" standalone />);
    await waitFor(() => expect(streams[0]).toBeTruthy());
    act(() => streams[0]!.h.onHello!(S1, 0, false));
    act(() => streams[0]!.h.onError!(BLOCK));
    const link = (await screen.findByRole('link', { name: 'Policy → Risk rules' })) as HTMLAnchorElement;
    expect(link.getAttribute('href')).toBe('/#/policy/risk/fortinet.factoryreset');
    expect(link.target).toBe('_blank');
  });
});

describe('approve without a response body', () => {
  it('updates an existing queue entry but never inserts a partial approval', async () => {
    const { c } = makeCtl();
    be.on('POST', '/approvals/ap1/approve', () => ({ status: 204 }));
    be.on('POST', '/approvals/ap2/approve', () => ({ status: 204 }));
    c.onWsError(held());
    expect(await c.riskApprove('')).toBeNull();
    expect(c.risk.value.prompt).toBeNull();
    expect(approvals.value.some((a) => a.id === 'ap1')).toBe(false);
    await tick(); // let the queue's initial refresh settle
    upsertApproval(ap({ id: 'ap2' }));
    c.onWsError(held({ approval_id: 'ap2' }));
    await tick();
    expect(await c.riskApprove('')).toBeNull();
    expect(approvals.value.find((a) => a.id === 'ap2')!.state).toBe('approved');
    c.dispose();
  });

  describe('critical confirmation modes, focus, Enter and a stable phrase field', () => {
    const phraseHeld = (phrase: string | undefined, id = 'ap1') => held({ critical: true, approval_id: id, ...(phrase ? { confirm_phrase: phrase } : {}) });
    const posts = () => be.calls.filter((c) => c.path.endsWith('/approve'));

    it('click mode: critical prompt has no phrase field and Run anyway is enabled', async () => {
      await renderPane();
      be.on('POST', '/approvals/ap1/approve', () => ap({ id: 'ap1', state: 'approved' }));
      act(() => streams[0]!.h.onError!(phraseHeld(undefined)));
      const prompt = await screen.findByRole('alertdialog');
      expect(prompt.className).toMatch(/critical/);
      expect(within(prompt).queryByLabelText(/to confirm/)).toBeNull();
      const run = within(prompt).getByRole('button', { name: 'Run anyway' }) as HTMLButtonElement;
      expect(run.disabled).toBe(false);
      fireEvent.click(run);
      await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
      expect(posts()).toHaveLength(1);
      expect(posts()[0]!.body).toEqual({ comment: '' });
    });

    it('RUN mode: shows the exact phrase, focuses the field, Enter in the field runs once', async () => {
      await renderPane();
      be.on('POST', '/approvals/ap1/approve', () => ap({ id: 'ap1', state: 'approved' }));
      act(() => streams[0]!.h.onError!(phraseHeld('RUN')));
      const prompt = await screen.findByRole('alertdialog');
      expect(prompt.textContent).toMatch(/Type RUN to confirm/);
      const input = within(prompt).getByLabelText('Type RUN to confirm') as HTMLInputElement;
      await waitFor(() => expect(document.activeElement).toBe(input));
      fireEvent.input(input, { target: { value: ' run ' } });
      fireEvent.keyDown(input, { key: 'Enter' });
      await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
      expect(posts()).toHaveLength(1);
      expect(posts()[0]!.body).toEqual({ comment: '', confirm: 'run' });
      // no second prompt appears for the same line afterwards
      await tick();
      expect(screen.queryByRole('alertdialog')).toBeNull();
    });

    it('device mode: Unicode-normalized, case-insensitive match', async () => {
      await renderPane();
      act(() => streams[0]!.h.onError!(phraseHeld('FGT-LAB-A')));
      const prompt = await screen.findByRole('alertdialog');
      const run = within(prompt).getByRole('button', { name: 'Run anyway' }) as HTMLButtonElement;
      fireEvent.input(within(prompt).getByLabelText('Type FGT-LAB-A to confirm'), { target: { value: 'ＦＧＴ-lab-a' } });
      expect(run.disabled).toBe(false);
    });

    it('typed phrase survives the broker-id -> mirror-id swap, vendor/device identity refreshes and queue re-deliveries', async () => {
      await renderPane();
      be.on('POST', '/approvals/app1/approve', () => ap({ id: 'app1', state: 'approved' }));
      // The WS refusal only knows the broker's id; the queue entry (mirror) arrives later with another id.
      act(() => streams[0]!.h.onError!(busy('brk1')));
      const first = await screen.findByRole('alertdialog');
      const mirror = ap({ id: 'app1', context: { broker_approval_id: 'brk1', mode: 'confirm', critical: true, confirm_phrase: 'FGT-LAB-A', device_name: 'FGT-LAB-A' } });
      act(() => upsertApproval(mirror));
      const input = (await screen.findByLabelText('Type FGT-LAB-A to confirm')) as HTMLInputElement;
      fireEvent.input(input, { target: { value: 'fgt-la' } });
      // identity refreshes (device list every 5 s, vendor poll every 10 s) and a queue re-delivery
      act(() => {
        sessions.value = [{ ...S1 }];
        upsertApproval({ ...mirror });
        upsertApproval({ ...mirror, context: { ...mirror.context, device_name: 'FGT-RENAMED' } });
      });
      act(() => streams[0]!.h.onError!(busy('brk1')));
      await tick();
      expect((screen.getByLabelText('Type FGT-LAB-A to confirm') as HTMLInputElement).value).toBe('fgt-la');
      expect(first.isConnected || screen.getAllByRole('alertdialog').length === 1).toBe(true);
      expect(screen.getAllByRole('alertdialog')).toHaveLength(1);
      fireEvent.input(screen.getByLabelText('Type FGT-LAB-A to confirm'), { target: { value: 'fgt-lab-a' } });
      fireEvent.click(screen.getByRole('button', { name: 'Run anyway' }));
      await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
      expect(posts()).toHaveLength(1); // a single submit is enough
    });

    it('a different held line starts with an empty phrase field', async () => {
      await renderPane();
      act(() => streams[0]!.h.onError!(phraseHeld('RUN', 'ap1')));
      fireEvent.input(await screen.findByLabelText('Type RUN to confirm'), { target: { value: 'ru' } });
      act(() => streams[0]!.h.onError!(phraseHeld('RUN', 'ap2')));
      await tick();
      expect((screen.getByLabelText('Type RUN to confirm') as HTMLInputElement).value).toBe('');
    });

    it('server says the mode changed to RUN: prompt switches to the new phrase', async () => {
      await renderPane();
      be.on('POST', '/approvals/ap1/approve', () => ({ status: 400, body: { error: { code: 'invalid', message: 'bad', details: { field: 'confirm', confirm_phrase: 'RUN', confirm_mode: 'phrase_run' } } } }));
      act(() => streams[0]!.h.onError!(phraseHeld('FGT-LAB-A')));
      const input = await screen.findByLabelText('Type FGT-LAB-A to confirm');
      fireEvent.input(input, { target: { value: 'FGT-LAB-A' } });
      fireEvent.keyDown(input, { key: 'Enter' });
      await screen.findByText('Type RUN to confirm', { selector: '.field-error' });
      expect(posts()).toHaveLength(1);
    });
  });
});
