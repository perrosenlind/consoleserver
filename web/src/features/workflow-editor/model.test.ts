import { describe, expect, it, vi } from 'vitest';
import { stepById } from './graph';
import { coerceInputs, hasHostBits, inputError, inputErrors, initialValues, isIP, isIPv4, isIPv6, normalizeInput, subnetError } from './inputs';
import { changeOp, cleanMacro, insertItem, macroLabels, macroProblems, macroProblemsByStep, moveItem, newMacroStep, removeItem, replaceItem } from './macroModel';
import { RefData } from './refs';
import { elapsed, parseTime, RunPoller, runProgress, runSteps, statusClass } from './runs';
import { EditorStore, emptyDefinition, getClipboard, setClipboard } from './store';
import { CATALOG, sampleMacro, sampleWorkflow } from './testing/fixtures';
import { MACRO_OPS, type Macro, type Run, type WorkflowInput } from './types';
import type { WorkflowApi } from './api';

describe('EditorStore', () => {
  const mk = () => new EditorStore(sampleWorkflow(), { catalog: CATALOG });

  it('tracks dirty state, undo/redo and selection pruning', () => {
    const s = mk();
    expect(s.dirty.value).toBe(false);
    expect(s.localProblems.value).toEqual([]);
    s.select(['ping']);
    expect(s.selectedStep.value!.id).toBe('ping');
    expect(s.deleteSelection()).toBe(true);
    expect(s.dirty.value).toBe(true);
    expect(s.selection.value).toEqual([]);
    expect(s.canUndo.value).toBe(true);
    expect(s.undo()).toBe(true);
    expect(stepById(s.def.value, 'ping')).toBeTruthy();
    expect(s.dirty.value).toBe(false);
    expect(s.redo()).toBe(true);
    expect(stepById(s.def.value, 'ping')).toBeUndefined();
    expect(s.redo()).toBe(false);
    s.load(sampleWorkflow());
    expect(s.undo()).toBe(false);
    s.markSaved();
    expect(s.isNew.value).toBe(false);
  });

  it('coalesces keyed edits and records graph errors', () => {
    let t = 0;
    const s = new EditorStore(sampleWorkflow(), { catalog: CATALOG, now: () => t });
    s.apply((d) => ({ ...d, name: 'a' }), 'name');
    t = 100;
    s.apply((d) => ({ ...d, name: 'ab' }), 'name');
    s.undo();
    expect(s.def.value.name).toBe('FortiGate recover and verify');
    expect(s.connect('ping', 'out', 'reboot')).toBe(false);
    expect(s.lastError.value).toMatch(/cycle/);
    expect(s.apply((d) => d)).toBe(false);
    expect(() => s.apply(() => {
      throw new Error('other');
    })).toThrow('other');
    s.seal();
  });

  it('adds nodes after the selection with default params, connects and lays out', () => {
    const s = mk();
    s.select(['notify_ok']);
    const id = s.addNode('file_transfer')!;
    expect(stepById(s.def.value, id)).toMatchObject({ depends_on: ['notify_ok'], params: { protocol: 'tftp', direction: 'get' } });
    expect(s.selection.value).toEqual([id]);
    const id2 = s.addNode('wait', { x: 0, y: 0 })!;
    expect(stepById(s.def.value, id2)!.depends_on).toBeUndefined();
    expect(s.layout()).toBe(true);
    s.fit(800, 600);
    expect(s.view.value.k).toBeGreaterThan(0);
    expect(s.move([], 1, 1)).toBe(false);
    expect(s.move([id2], 0, 0)).toBe(false);
    expect(s.move([id2], 16, 0)).toBe(true);
  });

  it('copy/cut/paste/duplicate and select modes', () => {
    setClipboard(null);
    const s = mk();
    expect(s.copy()).toBe(0);
    expect(s.paste()).toEqual([]);
    expect(s.duplicate()).toEqual([]);
    s.select(['ping', 'check']);
    s.select(['ping'], 'toggle');
    expect(s.selection.value).toEqual(['check']);
    s.select(['ping'], 'toggle');
    s.select(['reboot'], 'add');
    expect(s.selection.value).toEqual(['check', 'ping', 'reboot']);
    expect(s.copy()).toBe(3);
    expect(getClipboard()!.steps).toHaveLength(3);
    const ids = s.paste();
    expect(ids).toHaveLength(3);
    expect(s.selection.value).toEqual(ids);
    expect(s.duplicate()).toHaveLength(3);
    const n = s.def.value.steps.length;
    s.select(['reboot']);
    expect(s.cut()).toBe(1);
    expect(s.def.value.steps).toHaveLength(n - 1);
    s.selectAll();
    expect(s.selection.value).toHaveLength(n - 1);
    s.clearSelection();
    expect(s.deleteSelection()).toBe(false);
  });

  it('selects and deletes edges', () => {
    const s = mk();
    const e = s.edges.value.find((x) => x.kind === 'goto')!;
    s.selectEdge(e.id);
    expect(s.selection.value).toEqual([]);
    expect(s.deleteSelection()).toBe(true);
    expect(stepById(s.def.value, 'confirm')!.goto).toBeUndefined();
    expect(s.selectedEdge.value).toBeNull();
    s.selectEdge('dep:nope->x');
    expect(s.deleteSelection()).toBe(false);
  });

  it('merges server problems and maps them to steps', () => {
    const s = mk();
    s.serverProblems.value = ['step "ping": server says no', 'global issue'];
    expect(s.problems.value).toEqual(['step "ping": server says no', 'global issue']);
    expect(s.problemsByStep.value.get('ping')).toEqual(['server says no']);
    s.apply((d) => ({ ...d, name: 'x' }));
    expect(s.serverProblems.value).toBeNull();
    expect(emptyDefinition('a', 'b')).toEqual({ id: 'a', name: 'b', steps: [], ui: { positions: {} } });
    expect(new EditorStore().def.value.steps).toEqual([]);
    expect(s.specOf('wait')!.type).toBe('wait');
  });
});

describe('typed inputs', () => {
  const inp = (i: Partial<WorkflowInput>): WorkflowInput => ({ name: 'x', type: 'text', ...i });

  it('validates IP addresses and subnets', () => {
    expect(isIPv4('192.0.2.1')).toBe(true);
    expect(isIPv4('256.0.0.1')).toBe(false);
    for (const v6 of ['::1', '2001:db8::1', 'fe80::1%eth0', '::ffff:192.0.2.1', '2001:db8:0:0:0:0:0:1']) expect(isIPv6(v6), v6).toBe(true);
    for (const bad of ['1::2::3', '2001:db8::g', '1:2:3:4:5:6:7:8:9', '192.0.2.1', '::ffff:999.0.0.1', '1:2:3']) expect(isIPv6(bad), bad).toBe(false);
    expect(isIP('198.51.100.7')).toBe(true);
    expect(subnetError('192.0.2.0/24')).toBeNull();
    expect(subnetError('192.0.2.5/24')).toBeNull();
    expect(hasHostBits('192.0.2.5/24')).toBe(true);
    expect(hasHostBits('192.0.2.0/24')).toBe(false);
    expect(hasHostBits('2001:db8::/32')).toBe(false);
    expect(subnetError('192.0.2.0/33')).toMatch(/0..32/);
    expect(subnetError('2001:db8::/129')).toMatch(/0..128/);
    expect(subnetError('2001:db8::/32')).toBeNull();
    expect(subnetError('nope/8')).toMatch(/valid/);
    expect(subnetError('192.0.2.0')).toMatch(/CIDR/);
  });

  it('validates every input type', () => {
    expect(inputError(inp({ required: true }), '')).toBe('required');
    expect(inputError(inp({ required: true, default: 'd' }), '')).toBeNull();
    expect(inputError(inp({ enum: ['a', 'b'] }), 'c')).toMatch(/one of a, b/);
    expect(inputError(inp({ type: 'integer', min: 1, max: 5 }), '3')).toBeNull();
    expect(inputError(inp({ type: 'integer', min: 1 }), 0)).toMatch(/≥ 1/);
    expect(inputError(inp({ type: 'integer', max: 1 }), 2)).toMatch(/≤ 1/);
    expect(inputError(inp({ type: 'integer' }), '1.5')).toMatch(/integer/);
    expect(inputError(inp({ type: 'integer' }), ' ')).toMatch(/integer/);
    expect(inputError(inp({ type: 'boolean' }), 'yes')).toMatch(/true or false/);
    expect(inputError(inp({ type: 'boolean' }), true)).toBeNull();
    expect(inputError(inp({ min: 2 }), 'a')).toMatch(/at least 2/);
    expect(inputError(inp({ max: 1 }), 'éé')).toMatch(/at most 1/); // bytes
    expect(inputError(inp({ pattern: '^a+$' }), 'b')).toMatch(/must match/);
    expect(inputError(inp({ pattern: '(' }), 'b')).toBeNull();
    expect(inputError(inp({ type: 'ip' }), '999.1.1.1')).toMatch(/IPv4\/IPv6/);
    expect(inputError(inp({ type: 'subnet' }), '192.0.2.0/24')).toBeNull();
    expect(inputError(inp({ type: 'timeout' }), '5m')).toBeNull();
    expect(inputError(inp({ type: 'timeout' }), 'soon')).toMatch(/Go duration/);
    expect(inputError(inp({ type: 'timeout' }), '-1s')).toMatch(/negative/);
    expect(inputError(inp({ type: 'timeout', min: 60 }), '30s')).toMatch(/≥ 60s/);
    expect(inputError(inp({ type: 'timeout', max: 60 }), '2m')).toMatch(/≤ 60s/);
    expect(inputError(inp({ type: 'interface' }), 'eth0.20')).toBeNull();
    expect(inputError(inp({ type: 'interface' }), '-bad')).toMatch(/interface/);
    expect(inputError(inp({ type: 'file' }), 'configs/a.conf')).toBeNull();
    expect(inputError(inp({ type: 'file' }), '/etc/passwd')).toMatch(/relative/);
    expect(inputError(inp({ type: 'file' }), 'a/../b')).toMatch(/\.\./);
    expect(inputError(inp({ type: 'device' }), 'd-1')).toBeNull();
    expect(inputError(inp({ type: 'device_group' }), ' g-1')).toBeNull(); // trimmed
    expect(inputError(inp({ type: 'secret' }), '!x')).toMatch(/secret reference/);
  });

  it('coerces, defaults and normalizes', () => {
    const ins: WorkflowInput[] = [
      { name: 'n', type: 'integer', default: 3 },
      { name: 'b', type: 'boolean' },
      { name: 't', type: 'text' },
      { name: 's', type: 'secret', required: true },
    ];
    expect(initialValues(ins)).toEqual({ n: 3, b: false });
    expect(initialValues(ins, { t: 'prev' })).toEqual({ n: 3, b: false, t: 'prev' });
    expect(coerceInputs(ins, { n: '4', b: 'true', t: ' x ', s: '' })).toEqual({ n: 4, b: true, t: 'x' });
    expect(coerceInputs(ins, { n: 5, b: false })).toEqual({ n: 5, b: false });
    expect(inputErrors(ins, {})).toEqual({ s: 'required' });
    expect(normalizeInput({ name: 'a', type: 'boolean', enum: [1], min: 1, max: 2, pattern: 'x', default: '', label: 'L', description: 'D', required: true })).toEqual({ name: 'a', type: 'boolean', label: 'L', description: 'D', required: true });
    expect(normalizeInput({ name: 'a', type: 'text', enum: ['x'], min: 1, max: 2, pattern: 'x', default: 'x' })).toEqual({ name: 'a', type: 'text', enum: ['x'], min: 1, max: 2, pattern: 'x', default: 'x' });
    expect(normalizeInput({ name: 'a', type: 'secret', default: 'p' })).toEqual({ name: 'a', type: 'secret' });
  });
});

describe('macro model', () => {
  it('creates steps for every op and changes ops', () => {
    for (const op of MACRO_OPS) expect(newMacroStep(op).op).toBe(op);
    expect(changeOp({ op: 'wait_for', label: 'l', pattern: 'p', regex: true, timeout: '5s' }, 'expect_any')).toEqual({ op: 'expect_any', label: 'l', cases: [{ pattern: 'p', regex: true }], timeout: '5s' });
    expect(changeOp({ op: 'expect_any', cases: [{ pattern: 'q', regex: true }] }, 'wait_for')).toEqual({ op: 'wait_for', pattern: 'q', regex: true });
    expect(changeOp({ op: 'send', text: 'x' }, 'sleep')).toEqual({ op: 'sleep', duration: '1s' });
  });

  it('list helpers', () => {
    expect(moveItem([1, 2, 3], 0, 2)).toEqual([2, 3, 1]);
    const l = [1, 2];
    expect(moveItem(l, 0, 5)).toBe(l);
    expect(replaceItem([1, 2], 1, 9)).toEqual([1, 9]);
    expect(removeItem([1, 2], 0)).toEqual([2]);
    expect(insertItem([1, 3], 1, 2)).toEqual([1, 2, 3]);
    expect(insertItem([1], 99, 2)).toEqual([1, 2]);
  });

  it('validates like macro.Validate', () => {
    expect(macroProblems(sampleMacro())).toEqual([]);
    const m: Macro = {
      id: 'm',
      name: 'm',
      default_timeout: 'x',
      vars: { '1': 'a' },
      steps: [
        { op: 'send', text: '${vars.a', label: 'a' },
        { op: 'sleep', duration: '0s', label: 'a' },
        { op: 'wait_for', pattern: '', var: '9', on_timeout: 'goto:nope' },
        { op: 'wait_for', pattern: '(', regex: true, on_timeout: 'later', timeout: 'zz' },
        { op: 'expect_any', cases: [] },
        { op: 'expect_any', cases: [{ pattern: 'x', action: 'goto', goto: 'nope' }, { pattern: 'y', action: 'send', send: '${' }, { pattern: 'z', action: 'bogus' as never }, { pattern: '${a ${b}' }] },
        { op: 'set_var', var: '' },
        { op: 'fail', message: '${' },
        { op: 'goto', goto: 'a' },
        { op: 'weird' as never },
      ],
    };
    expect(macroProblems(m)).toEqual([
      'negative timeout',
      'bad variable name "1"',
      'step 1: duplicate label "a"',
      'step 0: template: unterminated ${',
      'step 1: sleep needs a positive duration',
      'step 2: empty pattern',
      'step 2: bad variable name "9"',
      'step 2: unknown label "nope"',
      'step 3: bad duration "zz"',
      expect.stringMatching(/^step 3: regex:/),
      'step 3: bad on_timeout "later"',
      'step 4: expect_any needs cases',
      'step 5: unknown label "nope"',
      'step 5: template: unterminated ${',
      'step 5: unknown case action "bogus"',
      'step 5: template: nested ${',
      'step 6: set_var needs a valid var',
      'step 7: template: unterminated ${',
      'step 9: unknown op "weird"',
    ]);
    expect(macroProblems({ id: 'x', name: 'x', steps: [] })).toEqual(['no steps']);
    expect(macroProblems({ id: 'x', name: 'x', steps: [{ op: 'send', text: '$${lit}' }] })).toEqual([]);
    const by = macroProblemsByStep(['no steps', 'step 2: a', 'step 2: b']);
    expect(by.get(-1)).toEqual(['no steps']);
    expect(by.get(2)).toEqual(['a', 'b']);
  });

  it('cleans empty fields and lists labels', () => {
    const m: Macro = { id: 'm', name: 'n', description: '', vars: {}, steps: [{ op: 'send', text: undefined, secret: false, newline: false, label: '' }, { op: 'expect_any', cases: [{ pattern: 'a', regex: false, action: '' }] }, { op: 'wait_for', pattern: 'x', label: 'L' }] };
    expect(cleanMacro(m)).toEqual({ id: 'm', name: 'n', steps: [{ op: 'send', text: '', newline: false }, { op: 'expect_any', cases: [{ pattern: 'a' }] }, { op: 'wait_for', pattern: 'x', label: 'L' }] });
    expect(cleanMacro({ ...m, vars: { a: 'b' } }).vars).toEqual({ a: 'b' });
    expect(macroLabels(m)).toEqual(['L']);
  });
});

describe('runs', () => {
  const run = (status: Run['status'], steps: Run['steps'] = {}): Run => ({ id: 'r', workflow_id: 'w', workflow_name: 'w', inputs: {}, vars: {}, status, trigger: { type: 'manual' }, steps, created_at: '2026-01-01T00:00:00Z', definition: { id: 'w', name: 'w', steps: [{ id: 'a', type: 'wait' }, { id: 'b', type: 'fail' }] } });

  it('polls until finished, backing off when unchanged and on errors', async () => {
    const timers: (() => void)[] = [];
    const delays: number[] = [];
    const seq: (Run | Error)[] = [run('running'), run('running'), new Error('net'), run('succeeded')];
    const getRun = vi.fn(async () => {
      const x = seq.shift()!;
      if (x instanceof Error) throw x;
      return x;
    });
    const seen: string[] = [];
    const errs: unknown[] = [];
    const p = new RunPoller({ getRun, setTimeout: (fn, ms) => (timers.push(fn), delays.push(ms), timers.length), clearTimeout: () => {} }, 'r', (r) => seen.push(r.status), (e) => errs.push(e), 1000, 4000);
    p.start();
    await vi.waitFor(() => expect(timers).toHaveLength(1));
    timers.shift()!();
    await vi.waitFor(() => expect(timers).toHaveLength(1));
    timers.shift()!();
    await vi.waitFor(() => expect(timers).toHaveLength(1));
    timers.shift()!();
    await vi.waitFor(() => expect(p.active).toBe(false));
    expect(seen).toEqual(['running', 'succeeded']);
    expect(errs).toHaveLength(1);
    expect(delays).toEqual([1000, 1500, 3000]);
  });

  it('stops after too many errors and on stop()', async () => {
    const getRun = vi.fn(async () => {
      throw new Error('down');
    });
    const timers: (() => void)[] = [];
    const p = new RunPoller({ getRun, setTimeout: (fn) => (timers.push(fn), 1), clearTimeout: () => {} }, 'r', () => {}, undefined, 10, 50, 2);
    p.start();
    await vi.waitFor(() => expect(timers).toHaveLength(1));
    timers.shift()!();
    await vi.waitFor(() => expect(p.active).toBe(false));
    const p2 = new RunPoller({ getRun: async () => run('running') }, 'r', () => {});
    p2.start();
    p2.stop();
    await p2.tick();
    expect(p2.active).toBe(false);
  });

  it('presentation helpers', () => {
    expect(statusClass('succeeded')).toBe('ok');
    expect(statusClass('interrupted')).toBe('err');
    expect(statusClass('retry_wait')).toBe('run');
    expect(statusClass('cancelled')).toBe('skip');
    expect(statusClass(undefined)).toBe('idle');
    expect(parseTime('0001-01-01T00:00:00Z')).toBeNull();
    expect(parseTime('bad')).toBeNull();
    expect(elapsed('2026-01-01T00:00:00Z', '2026-01-01T00:00:00.500Z')).toBe('500ms');
    expect(elapsed('2026-01-01T00:00:00Z', '2026-01-01T00:00:12.34Z')).toBe('12.3s');
    expect(elapsed('2026-01-01T00:00:00Z', '2026-01-01T00:02:05Z')).toBe('2m5s');
    expect(elapsed(undefined, undefined)).toBe('');
    expect(elapsed('2026-01-01T00:00:00Z', undefined, Date.parse('2026-01-01T00:00:01Z'))).toBe('1s');
    const r = run('running', { a: { status: 'succeeded' }, b: { status: 'running' }, x: { status: 'failed' } });
    expect(runSteps(r).map((s) => [s.id, s.state.status])).toEqual([
      ['a', 'succeeded'],
      ['b', 'running'],
      ['x', 'failed'],
    ]);
    expect(runSteps({ ...r, steps: {} })[1]!.state.status).toBe('pending');
    expect(runProgress(r)).toEqual({ done: 2, total: 3, failed: 1, running: 1 });
    expect(runProgress(run('cancelled', { a: { status: 'cancelled' }, b: { status: 'skipped' } }))).toEqual({ done: 2, total: 2, failed: 0, running: 0 });
  });
});

describe('RefData', () => {
  it('loads lists once, records failures and invalidates', async () => {
    const listDevices = vi.fn(async () => [{ id: 'd1', name: 'D' }]);
    const api = {
      listDevices,
      listGroups: async () => [],
      listInterfaces: async () => {
        throw new Error('no network api');
      },
      listSecrets: async () => [],
      listMacros: async () => [],
      listWorkflows: async () => [],
    } as unknown as WorkflowApi;
    const r = new RefData(api);
    await Promise.all([r.ensure('devices'), r.ensure('devices')]);
    await r.ensure('devices');
    expect(listDevices).toHaveBeenCalledTimes(1);
    expect(r.devices.value).toHaveLength(1);
    await r.ensure('interfaces');
    expect(r.interfaces.value).toEqual([]);
    expect(r.failed.value.interfaces).toMatch(/no network/);
    for (const k of ['groups', 'secrets', 'macros', 'workflows'] as const) await r.ensure(k);
    r.invalidate('devices');
    expect(r.devices.value).toBeNull();
    await r.ensure('devices');
    expect(listDevices).toHaveBeenCalledTimes(2);
  });
});
