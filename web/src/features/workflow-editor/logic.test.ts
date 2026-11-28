import { describe, expect, it } from 'vitest';
import { cronError, cronNext, fromWall, parseCron, previewSchedule, wallClock } from './cron';
import { durationError, formatDuration, isTemplate, normalizeDuration, parseDuration, strictDurationError } from './duration';
import { addStep, connect, setPositions } from './graph';
import { History } from './history';
import { assignLayers, autoLayout, crossings, orderLayers } from './layout';
import { coerce, currentTarget, defaultParams, fieldError, fieldKind, formErrors, formFor, setTargetKind } from './schemaForm';
import { canonical, fromSource, macroFromSource, macroToSource, SourceError, toSource } from './source';
import { applySuggestion, completionContext, refProblems, stepOutputs, suggest, templateRefs, varNames } from './template';
import { CATALOG, sampleMacro, sampleWorkflow } from './testing/fixtures';
import type { Definition, NodeSpec } from './types';
import { isZeroTime, runFinished } from './types';
import { problemsByStep, validateLocal } from './validate';

const spec = (t: string) => CATALOG.find((c) => c.type === t)!;

describe('duration', () => {
  it('parses and formats Go durations', () => {
    expect(parseDuration('1h30m')).toBe(5_400_000);
    expect(parseDuration('1h0m0s')).toBe(3_600_000);
    expect(parseDuration('1.5s')).toBe(1500);
    expect(parseDuration('250ms')).toBe(250);
    expect(parseDuration('10us')).toBeCloseTo(0.01);
    expect(parseDuration('-2s')).toBe(-2000);
    expect(parseDuration('0')).toBe(0);
    expect(parseDuration('5')).toBeNull();
    expect(parseDuration('abc')).toBeNull();
    expect(formatDuration(5_400_000)).toBe('1h30m');
    expect(formatDuration(1500)).toBe('1.5s');
    expect(formatDuration(250)).toBe('250ms');
    expect(formatDuration(0)).toBe('0s');
    expect(formatDuration(-60_000)).toBe('-1m');
    expect(formatDuration(NaN)).toBe('');
    expect(normalizeDuration('1h0m0s')).toBe('1h');
    expect(normalizeDuration('x')).toBe('x');
  });

  it('strict durations for contracts.Duration fields', () => {
    expect(strictDurationError(undefined)).toBeNull();
    expect(strictDurationError('')).toBeNull();
    expect(strictDurationError('1h0m0s')).toBeNull();
    expect(strictDurationError('30')).toMatch(/add a unit/);
    expect(strictDurationError('${inputs.t}')).toMatch(/templates are not allowed/);
    expect(strictDurationError('soon')).toMatch(/Go duration/);
    expect(strictDurationError('-1s')).toMatch(/negative/);
    expect(strictDurationError(30)).toMatch(/string/);
  });

  it('validates duration params', () => {
    expect(durationError('')).toBeNull();
    expect(durationError(30)).toBeNull();
    expect(durationError(-1)).toMatch(/negative/);
    expect(durationError('30')).toBeNull();
    expect(durationError('${inputs.t}')).toBeNull();
    expect(durationError('soon')).toMatch(/Go duration/);
    expect(durationError('-1s')).toMatch(/negative/);
    expect(durationError({})).toMatch(/duration/);
    expect(isTemplate('a ${b}')).toBe(true);
    expect(isTemplate(3)).toBe(false);
  });
});

describe('history', () => {
  it('undo/redo with bounded size', () => {
    const h = new History<number>(3);
    let cur = 0;
    for (let i = 1; i <= 5; i++) {
      h.push(cur);
      cur = i;
    }
    expect(h.size).toEqual({ past: 3, future: 0 });
    cur = h.undo(cur)!;
    expect(cur).toBe(4);
    expect(h.canRedo).toBe(true);
    cur = h.redo(cur)!;
    expect(cur).toBe(5);
    expect(h.redo(cur)).toBeUndefined();
    cur = h.undo(cur)!;
    cur = h.undo(cur)!;
    cur = h.undo(cur)!;
    expect(cur).toBe(2);
    expect(h.undo(cur)).toBeUndefined();
    expect(h.canUndo).toBe(false);
    h.push(cur);
    expect(h.canRedo).toBe(false); // new edits drop the redo stack
    h.clear();
    expect(h.size).toEqual({ past: 0, future: 0 });
    expect(() => new History(0)).toThrow();
  });

  it('coalesces same-key pushes within the window', () => {
    let t = 0;
    const h = new History<string>(10, () => t, 500);
    h.push('a', 'name');
    t = 100;
    h.push('ab', 'name');
    t = 200;
    h.push('abc', 'name');
    expect(h.size.past).toBe(1);
    t = 1000;
    h.push('abcd', 'name');
    expect(h.size.past).toBe(2);
    h.seal();
    h.push('x', 'name');
    expect(h.size.past).toBe(3);
    h.push('y', 'other');
    expect(h.size.past).toBe(4);
    // redo re-pushes and trims at the limit
    const h2 = new History<number>(1);
    h2.push(1);
    const u = h2.undo(2)!;
    expect(h2.redo(u)).toBe(2);
    expect(h2.size.past).toBe(1);
  });
});

describe('layout', () => {
  it('layers by longest path, handlers after their source', () => {
    const d = sampleWorkflow();
    const l = assignLayers(d);
    expect(l.get('reboot')).toBe(0);
    expect(l.get('confirm')).toBe(1);
    expect(l.get('check')).toBe(3);
    expect(l.get('ping')).toBe(4);
    expect(l.get('notify_ok')).toBe(5);
    expect(l.get('notify_fail')).toBe(2); // goto target follows confirm
    const pos = autoLayout(d);
    expect(Object.keys(pos)).toHaveLength(d.steps.length);
    expect(pos['reboot']!.x).toBeLessThan(pos['confirm']!.x);
    expect(pos['ping']!.x).toBe(pos['skip_note']!.x);
    expect(pos['ping']!.y).not.toBe(pos['skip_note']!.y);
    for (const p of Object.values(pos)) expect(p.x % 16).toBe(0);
  });

  it('barycenter ordering removes avoidable crossings', () => {
    const d: Definition = {
      id: 'x',
      name: 'x',
      steps: [
        { id: 'a', type: 'fail' },
        { id: 'b', type: 'fail' },
        { id: 'c', type: 'fail', depends_on: ['b'] },
        { id: 'd', type: 'fail', depends_on: ['a'] },
      ],
    };
    const naive = [['a', 'b'], ['c', 'd']];
    expect(crossings(d, naive)).toBe(1);
    const layers = orderLayers(d, assignLayers(d));
    expect(crossings(d, layers)).toBe(0);
    expect(autoLayout({ id: '', name: '', steps: [] })).toEqual({});
  });
});

describe('template completion', () => {
  const def = sampleWorkflow();
  const scope = { def, catalog: CATALOG, stepId: 'notify_ok' };

  it('finds the context inside ${', () => {
    expect(completionContext('hello ${inp', 11)).toEqual({ start: 8, path: 'inp', inTemplate: true, needsClose: true });
    expect(completionContext('x ${steps.ping.} y', 15)).toMatchObject({ path: 'steps.ping.', needsClose: false });
    expect(completionContext('done ${a} b', 11)).toBeNull();
    expect(completionContext('no template', 5)).toBeNull();
    expect(completionContext('$${lit', 6)).toBeNull();
    expect(completionContext("${contains('ste", 15)).toBeNull();
    expect(completionContext('${a} ${', 7)).toMatchObject({ path: '', start: 7 });
    expect(completionContext('steps.re', 8, 'expression')).toMatchObject({ start: 0, path: 'steps.re', needsClose: false });
    expect(completionContext('a == ${x', 8)!.needsClose).toBe(true);
    expect(completionContext('${a ${b}', 4)!.needsClose).toBe(true);
  });

  it('suggests roots, inputs, vars, steps, fields and outputs', () => {
    expect(suggest(scope, '').map((s) => s.label)).toEqual(expect.arrayContaining(['inputs', 'vars', 'steps', 'run', 'workflow', 'contains']));
    expect(suggest(scope, '').some((s) => s.label === 'result')).toBe(false);
    expect(suggest({ ...scope, withResult: true, resultFields: ['output'] }, 'res').map((s) => s.label)).toEqual(['result']);
    expect(suggest({ ...scope, withResult: true, resultFields: ['output', 'match'] }, 'result.o').map((s) => s.label)).toEqual(['output']);
    expect(suggest(scope, 'inputs.').map((s) => s.label)).toEqual(['device', 'admin_pass', 'mgmt_iface', 'boot_timeout', 'verify_ping']);
    expect(suggest(scope, 'inputs.b')[0]).toMatchObject({ label: 'boot_timeout', detail: 'timeout' });
    expect(suggest(scope, 'vars.').map((s) => s.label)).toEqual(['attempts', 'skipped_ping']);
    const steps = suggest(scope, 'steps.');
    expect(steps.some((s) => s.label === 'notify_ok')).toBe(false);
    expect(steps[0]!.ancestor).toBe(true);
    expect(steps.find((s) => s.label === 'notify_fail')!.ancestor).toBe(false);
    expect(suggest(scope, 'steps.ping.').map((s) => s.label)).toEqual(['outputs', 'status', 'error', 'attempt']);
    expect(suggest(scope, 'steps.read_ip.outputs.').map((s) => s.label)).toEqual(['device', 'match', 'mgmt_ip', 'output', 'results', 'session_id', 'status']);
    expect(suggest(scope, 'steps.nope.')).toEqual([]);
    expect(suggest(scope, 'run.').map((s) => s.label)).toEqual(['id', 'workflow_id', 'trigger']);
    expect(suggest(scope, 'workflow.n').map((s) => s.label)).toEqual(['name']);
    expect(suggest(scope, 'foo.')).toEqual([]);
    expect(suggest(scope, 'steps.ping.outputs.x.')).toEqual([]);
  });

  it('applies suggestions and closes the template', () => {
    const text = 'at ${steps.re';
    const ctx = completionContext(text, text.length)!;
    const r1 = applySuggestion(text, text.length, ctx, { label: 'read_ip', insert: 'read_ip', kind: 'step' });
    expect(r1).toEqual({ text: 'at ${steps.read_ip.', cursor: 19 });
    const c2 = completionContext(r1.text, r1.cursor)!;
    const r2 = applySuggestion(r1.text, r1.cursor, c2, { label: 'outputs', insert: 'outputs', kind: 'field' });
    expect(r2.text).toBe('at ${steps.read_ip.outputs.');
    const c3 = completionContext(r2.text, r2.cursor)!;
    const r3 = applySuggestion(r2.text, r2.cursor, c3, { label: 'mgmt_ip', insert: 'mgmt_ip', kind: 'output' });
    expect(r3).toEqual({ text: 'at ${steps.read_ip.outputs.mgmt_ip}', cursor: 35 });
    const t4 = '${inputs.d} tail';
    const c4 = completionContext(t4, 10)!;
    expect(applySuggestion(t4, 10, c4, { label: 'device', insert: 'device', kind: 'input' }).text).toBe('${inputs.device} tail');
    const c5 = completionContext('${le', 4)!;
    expect(applySuggestion('${le', 4, c5, { label: 'len', insert: 'len(', kind: 'function' })).toEqual({ text: '${len(', cursor: 6 });
    const c6 = completionContext('${steps.a.st', 12)!;
    expect(applySuggestion('${steps.a.st', 12, c6, { label: 'status', insert: 'status', kind: 'field' }).text).toBe('${steps.a.status}');
  });

  it('collects refs and reports unknown ones', () => {
    expect(templateRefs("x ${steps.a.outputs.b + inputs.c} $${vars.no} ${lower('vars.q')}")).toEqual(['steps.a.outputs.b', 'inputs.c']);
    expect(templateRefs("steps.a.status == 'x.y'", 'expression')).toEqual(['steps.a.status']);
    expect(refProblems(def, '${steps.zz.outputs.a} ${inputs.nope} ${foo.bar} ${result.x} ${vars.ok}')).toEqual([
      'references unknown step "zz"',
      'references unknown input "nope"',
      'unknown reference root "foo"',
      'result.* is only available in step outputs',
    ]);
    expect(refProblems(def, '${result.output}', { withResult: true })).toEqual([]);
    expect(stepOutputs(def, CATALOG, 'skip_note')).toEqual(['skipped_ping']);
    expect(stepOutputs(def, CATALOG, 'nope')).toEqual([]);
    expect(varNames({ ...def, steps: [{ id: 's', type: 'set_variable', params: { vars: { a: 1 } } }] })).toEqual(['a', 'attempts']);
  });
});

describe('schema form generation', () => {
  it('maps schema properties to field kinds', () => {
    expect(fieldKind('regex', { type: ['boolean', 'string'] })).toBe('boolean');
    expect(fieldKind('protocol', { type: 'string', enum: ['tftp'] })).toBe('enum');
    expect(fieldKind('password', { type: 'string' })).toBe('secret');
    expect(fieldKind('device', { type: 'string' })).toBe('device');
    expect(fieldKind('device_group', { type: 'string' })).toBe('device_group');
    expect(fieldKind('interface', { type: 'string' })).toBe('interface');
    expect(fieldKind('macro_id', { type: 'string' })).toBe('macro');
    expect(fieldKind('workflow_id', { type: 'string' })).toBe('workflow');
    expect(fieldKind('expression', { type: 'string' })).toBe('expression');
    expect(fieldKind('then', { type: 'array' })).toBe('stepList');
    expect(fieldKind('verify', { type: 'array' })).toBe('list');
    expect(fieldKind('branches', { type: 'array' })).toBe('branches');
    expect(fieldKind('timeout', { type: ['string', 'number'] })).toBe('duration');
    expect(fieldKind('port', { type: ['integer', 'string'] })).toBe('number');
    expect(fieldKind('macro', { type: 'object' })).toBe('json');
    expect(fieldKind('args', { type: 'object' })).toBe('map');
    expect(fieldKind('value', {})).toBe('json');
    expect(fieldKind('message', { type: 'string' })).toBe('textarea');
    expect(fieldKind('host', { type: 'string' })).toBe('text');
  });

  it('builds layouts with a target selector and required-first ordering', () => {
    const se = formFor(spec('send_expect'));
    expect(se.target).toEqual({ keys: ['session_id', 'device', 'device_group'], exclusive: true });
    expect(se.fields[0]).toMatchObject({ key: 'text', required: true, kind: 'textarea', template: true });
    expect(se.fields.map((f) => f.key)).not.toContain('device');
    const cc = formFor(spec('config_capture'));
    expect(cc.target).toEqual({ keys: ['session_id', 'device'], exclusive: false });
    const ft = formFor(spec('file_transfer'));
    expect(ft.target).toBeNull();
    expect(ft.fields.find((f) => f.key === 'protocol')).toMatchObject({ kind: 'enum', options: ['tftp', 'ftp', 'sftp', 'scp'] });
    expect(formFor(undefined)).toEqual({ target: null, fields: [] });
    expect(formFor(spec('parallel')).fields).toEqual([]);
  });

  it('validates fields and targets', () => {
    const se = formFor(spec('send_expect'));
    expect(formErrors(se, {})).toEqual({ text: 'required', target: 'one of session_id, device, device_group is required' });
    expect(formErrors(se, { text: 'x', device: 'a', session_id: 'b' })).toEqual({ target: 'only one of session_id, device, device_group may be set' });
    expect(formErrors(se, { text: 'x', device: 'a', timeout: 'soon', regex: 'maybe' })).toEqual({ timeout: expect.stringMatching(/Go duration/), regex: expect.stringMatching(/true, false/) });
    expect(formErrors(formFor(spec('config_capture')), { device: 'a', session_id: 'b' })).toEqual({});
    const f = (kind: Parameters<typeof fieldError>[0]['kind'], options?: string[]) => ({ key: 'k', label: 'K', kind, required: false, template: true, options });
    expect(fieldError(f('number'), 3)).toBeNull();
    expect(fieldError(f('number'), Infinity)).toMatch(/number/);
    expect(fieldError(f('number'), '12')).toBeNull();
    expect(fieldError(f('number'), 'x')).toMatch(/integer/);
    expect(fieldError(f('enum', ['a']), 'b')).toMatch(/one of a/);
    expect(fieldError(f('enum', ['a']), '${x}')).toBeNull();
    expect(fieldError(f('boolean'), true)).toBeNull();
    expect(fieldError(f('map'), [])).toBeNull(); // empty list counts as empty
    expect(fieldError(f('map'), 'x')).toMatch(/object/);
    expect(fieldError(f('text'), 'x')).toBeNull();
  });

  it('coerces raw input and switches targets', () => {
    expect(coerce('number', '42')).toBe(42);
    expect(coerce('number', '${x}')).toBe('${x}');
    expect(coerce('duration', ' 5s ')).toBe('5s');
    expect(coerce('text', '')).toBeUndefined();
    expect(coerce('text', 'a')).toBe('a');
    const keys = ['session_id', 'device', 'device_group'] as const;
    expect(currentTarget({ device: 'd1' }, keys)).toBe('device');
    expect(currentTarget({}, keys)).toBeNull();
    expect(setTargetKind({ device: 'd1', text: 't' }, keys, 'device_group')).toEqual({ device_group: '', text: 't' });
    expect(setTargetKind({ device: '${inputs.device}' }, keys, 'session_id')).toEqual({ session_id: '${inputs.device}' });
  });

  it('default params for new steps', () => {
    expect(defaultParams(spec('file_transfer'))).toEqual({ protocol: 'tftp', direction: 'get' });
    expect(defaultParams(spec('branch'))).toEqual({ branches: [{ name: 'a', when: 'true', steps: [] }] });
    expect(defaultParams(spec('send_expect'))).toEqual({ device: '' });
    expect(defaultParams(undefined)).toEqual({});
  });
});

describe('local validation', () => {
  const bad = (d: Definition) => validateLocal(d, CATALOG);
  const one = (steps: Definition['steps'], extra: Partial<Definition> = {}) => bad({ id: 'w', name: 'w', steps, ...extra });

  it('mirrors the Go structural checks', () => {
    expect(one([])).toContain('no steps');
    expect(one([{ id: 'a', type: 'fail' }], { id: '1bad', concurrency: 99, timeout: 'x', vars: { '9': 1 } })).toEqual(['bad workflow id "1bad"', 'concurrency must be 0..16', 'bad timeout', 'var "9": bad name']);
    expect(
      one([{ id: 'a', type: 'fail' }], {
        inputs: [
          { name: 'x', type: 'text' },
          { name: 'x', type: 'text', enum: ['a'] },
          { name: '1', type: 'bogus' as never },
          { name: 's', type: 'secret', default: 'p' },
          { name: 'r', type: 'text', pattern: '(' },
          { name: 'e', type: 'boolean', enum: [true] },
        ],
      }),
    ).toEqual([
      'input "x": duplicate',
      'input "1": bad name',
      'input "1": unknown type "bogus"',
      'input "s": secrets cannot have defaults',
      expect.stringMatching(/^input "r": bad pattern/),
      'input "e": enum is only allowed for text and integer',
    ]);
    expect(one([{ id: '9', type: 'fail' }, { id: 'a', type: 'x' }, { id: 'a', type: 'fail' }])).toEqual(['step 0: bad id "9"', 'step "a": duplicate id', 'step "a": unknown type "x"']);
    expect(
      one([
        { id: 'a', type: 'fail', depends_on: ['a', 'zz', 'b', 'b'], timeout: 'x', retry: { max: 11 }, on_failure: 'goto', goto: 'a' },
        { id: 'b', type: 'fail', goto: 'a', outputs: { '1x': 'v' } },
        { id: 'c', type: 'fail', on_failure: 'goto', goto: 'nope' },
        { id: 'd', type: 'fail', on_failure: 'weird' as never },
      ]),
    ).toEqual([
      'step "a": depends on itself',
      'step "a": depends on unknown step "zz"',
      'step "a": duplicate dependency "b"',
      'step "a": failure handler (goto target) must not have depends_on',
      'step "a": bad timeout',
      'step "a": retry: max must be 0..10 and durations non-negative',
      'step "a": goto itself',
      'step "b": goto set without on_failure=goto',
      'step "b": output "1x": bad name',
      'step "c": goto unknown step "nope"',
      'step "d": bad on_failure "weird"',
    ]);
    expect(one([{ id: 'a', type: 'fail', depends_on: ['b'] }, { id: 'b', type: 'fail', depends_on: ['a'] }])).toEqual(['dependency cycle among steps [a b]']);
  });

  it('runs the node validators and reference checks', () => {
    expect(one([{ id: 'a', type: 'send_expect', params: {} }])).toEqual(['step "a": one of session_id, device or device_group is required', 'step "a": text is required']);
    expect(one([{ id: 'a', type: 'macro', params: { device: 'x', session_id: 'y' } }])).toEqual(['step "a": only one of session_id, device or device_group may be set', 'step "a": exactly one of macro_id or macro is required']);
    expect(one([{ id: 'a', type: 'config_deploy', params: {} }])).toEqual(['step "a": device or session_id is required', 'step "a": config_path is required']);
    expect(one([{ id: 'a', type: 'file_transfer', params: { protocol: 'http', direction: 'up' } }])).toHaveLength(5);
    expect(one([{ id: 'a', type: 'file_transfer', params: { protocol: '${x}', direction: '${y}', host: 'h', remote_path: 'r', local_path: 'l' } }])).toEqual(['step "a": unknown reference root "x"', 'step "a": unknown reference root "y"']);
    expect(one([{ id: 'a', type: 'wait' }])).toEqual(['step "a": duration is required']);
    expect(one([{ id: 'a', type: 'wait', params: { duration: 'soon' } }])).toEqual([expect.stringMatching(/duration: use a Go duration/)]);
    expect(one([{ id: 'a', type: 'condition', params: {} }])).toEqual(['step "a": expression is required']);
    expect(one([{ id: 'a', type: 'condition', params: { expression: 'true', then: ['b', 'zz'], else: ['b'] } }, { id: 'b', type: 'fail' }])).toEqual([
      'step "a": step "b" in branch "then" must depend on "a"',
      'step "a": branch "then" lists unknown step "zz"',
      'step "a": step "b" in branch "else" must depend on "a"',
      'step "a": step "b" is in branches "then" and "else"',
    ]);
    expect(one([{ id: 'a', type: 'branch', params: {} }])).toEqual(['step "a": branches is required']);
    expect(one([{ id: 'a', type: 'branch', params: { branches: [{ name: 'default' }, {}] } }])).toEqual([
      'step "a": branch 0: name missing, duplicate or reserved',
      'step "a": branch "default": when is required',
      'step "a": branch 1: name missing, duplicate or reserved',
      'step "a": branch "": when is required',
    ]);
    expect(one([{ id: 'a', type: 'branch', params: { branches: [{ name: 'x', when: 'true', steps: ['b'] }] } }, { id: 'b', type: 'fail', depends_on: ['a'] }])).toEqual([]);
    expect(one([{ id: 'a', type: 'join' }])).toEqual(['step "a": join needs depends_on']);
    expect(one([{ id: 'b', type: 'fail' }, { id: 'a', type: 'join', depends_on: ['b'], params: { mode: 'n_of_m', n: 2 } }])).toEqual(['step "a": join n must be 1..1']);
    expect(one([{ id: 'b', type: 'fail' }, { id: 'a', type: 'join', depends_on: ['b'], params: { mode: 'most' } }])).toEqual(['step "a": join mode must be all, any or n_of_m']);
    expect(one([{ id: 'a', type: 'set_variable', params: {} }])).toEqual(['step "a": vars or name is required']);
    expect(one([{ id: 'a', type: 'set_variable', params: { vars: { '1': 2 }, name: '-' } }])).toEqual(['step "a": bad variable name "1"', 'step "a": bad variable name "-"']);
    expect(one([{ id: 'a', type: 'fail', condition: 'steps.q.status', outputs: { o: '${result.x} ${steps.r.x}' } }])).toEqual(['step "a": references unknown step "q"', 'step "a": references unknown step "r"']);
    expect(one([{ id: 'a', type: 'macro', params: { device: 'd', macro: { steps: [{ op: 'send', text: '${vars.u}' }] } } }])).toEqual([]);
    // contracts.Duration fields reject templates and bare numbers
    expect(one([{ id: 'a', type: 'fail', timeout: '${inputs.t}', retry: { max: 1, backoff: '30' } }])).toEqual(['step "a": bad timeout', 'step "a": retry: max must be 0..10 and durations non-negative']);
    // schema-required params (no Go validator for network_tool/script/notify…)
    expect(one([{ id: 'a', type: 'network_tool', params: {} }])).toEqual(['step "a": tool is required']);
    expect(one([{ id: 'a', type: 'branch', params: { branches: [{ name: 'x', when: 'true' }] } }])).toEqual([]);
    // empty catalog: unknown types are not flagged
    expect(validateLocal({ id: 'w', name: 'w', steps: [{ id: 'a', type: 'zz' }] }, [])).toEqual([]);
  });

  it('groups problems by step', () => {
    const d: Definition = { id: 'w', name: 'w', steps: [{ id: 'a', type: 'fail' }, { id: 'b', type: 'fail' }] };
    const m = problemsByStep(d, ['step "a": x', 'step 1: bad id', 'step 9: gone', 'dependency cycle among steps [a b]', 'no steps']);
    expect(m.get('a')).toEqual(['x', 'part of a dependency cycle']);
    expect(m.get('b')).toEqual(['bad id', 'part of a dependency cycle']);
    expect(m.get('')).toEqual(['step 9: gone', 'dependency cycle among steps [a b]', 'no steps']);
  });
});

describe('source view', () => {
  it('round-trips YAML and JSON with canonical key order', () => {
    let d = sampleWorkflow();
    d = setPositions(d, { reboot: { x: 48, y: 48 } });
    for (const fmt of ['yaml', 'json'] as const) {
      const text = toSource(d, fmt);
      expect(fromSource(text, fmt)).toEqual(canonical(d));
    }
    const y = toSource({ steps: [{ type: 'fail', id: 'a' }], name: 'nm', id: 'i' } as Definition, 'yaml');
    expect(y.startsWith('id: i\nname: nm\nsteps:\n  - id: a\n    type: fail')).toBe(true);
  });

  it('accepts JSON in YAML mode and reports errors with lines', () => {
    expect(fromSource('{"id":"a","name":"b","steps":[]}', 'yaml').id).toBe('a');
    const errs: [string, RegExp][] = [
      ['- a', /mapping/],
      ['id: a\nbogus: 1\nsteps: []', /unknown field "bogus"/],
      ['id: a', /steps must be a list/],
      ['steps: [1]', /step 0: must be a mapping/],
      ['steps:\n  - id: a', /id and type/],
      ['steps:\n  - {id: a, type: b, with: {}}', /unknown field "with"/],
      ['steps:\n  - {id: a, type: b, depends_on: x}', /depends_on must be a list/],
      ['steps:\n  - {id: a, type: b, params: []}', /params must be a mapping/],
      ['steps: []\ninputs: {}', /inputs must be a list/],
      ['steps: []\nid: 3', /id must be a string/],
      ['steps: []\nname: [x]', /name must be a string/],
    ];
    for (const [src, re] of errs) expect(() => fromSource(src, 'yaml'), src).toThrow(re);
    try {
      fromSource('id: a\nsteps: [\n', 'yaml');
    } catch (e) {
      expect(e).toBeInstanceOf(SourceError);
    }
    try {
      fromSource('{\n"a": }', 'json');
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(SourceError);
    }
    expect(fromSource('steps: []', 'yaml')).toEqual({ steps: [], id: '', name: '' });
  });

  it('macro source round-trip', () => {
    const m = sampleMacro();
    expect(macroFromSource(macroToSource(m, 'yaml'), 'yaml')).toEqual(m);
    expect(macroFromSource(macroToSource(m, 'json'), 'json')).toEqual(m);
    expect(() => macroFromSource('[]', 'yaml')).toThrow(/mapping/);
    expect(() => macroFromSource('id: x', 'yaml')).toThrow(/steps/);
    expect(macroFromSource('steps: []', 'yaml')).toEqual({ steps: [], id: '', name: '' });
  });
});

describe('cron and schedule preview', () => {
  it('parses cron fields, names, steps and macros', () => {
    const c = parseCron('*/15 9-17 * JAN-MAR mon-fri');
    expect([...c.minute]).toEqual([0, 15, 30, 45]);
    expect(c.hour.size).toBe(9);
    expect([...c.month]).toEqual([1, 2, 3]);
    expect([...c.dow]).toEqual([1, 2, 3, 4, 5]);
    expect(c.domStar).toBe(true);
    expect([...parseCron('0 0 * * 7').dow]).toEqual([0]);
    expect([...parseCron('@hourly').minute]).toEqual([0]);
    expect([...parseCron('5/20 * * * *').minute]).toEqual([5, 25, 45]);
    for (const bad of ['* * * *', '60 * * * *', '* * * * MOO', '*/0 * * * *', '5-1 * * * *', '1/2/3 * * * *']) expect(cronError(bad), bad).not.toBeNull();
    expect(cronError('0 3 * * *')).toBeNull();
  });

  it('computes next activations (UTC and time zones, Vixie OR semantics)', () => {
    const from = Date.parse('2026-11-28T10:07:00Z');
    expect(new Date(cronNext(parseCron('30 2 * * 1-5'), from)!).toISOString()).toBe('2026-11-30T02:30:00.000Z');
    // dom 1 OR monday
    const t = cronNext(parseCron('0 0 1 * 1'), from)!;
    expect(new Date(t).toISOString()).toBe('2026-11-30T00:00:00.000Z');
    expect(cronNext(parseCron('0 0 31 2 *'), from)).toBeNull();
    const sto = cronNext(parseCron('0 3 * * *'), from, 'Europe/Stockholm')!;
    expect(new Date(sto).toISOString()).toBe('2026-11-29T02:00:00.000Z');
    expect(wallClock(sto, 'Europe/Stockholm')).toEqual({ y: 2026, mo: 11, d: 29, h: 3, mi: 0 });
    // DST gap: 02:30 does not exist on 2026-03-29 in Stockholm -> next valid instant
    const gap = fromWall({ y: 2026, mo: 3, d: 29, h: 2, mi: 30 }, 'Europe/Stockholm');
    expect(wallClock(gap, 'Europe/Stockholm').h).toBe(3);
    // fall back: first occurrence of 02:30
    const back = fromWall({ y: 2026, mo: 10, d: 25, h: 2, mi: 30 }, 'Europe/Stockholm');
    expect(new Date(back).toISOString()).toBe('2026-10-25T00:30:00.000Z');
  });

  it('previews once / interval / cron schedules', () => {
    const from = Date.parse('2026-11-28T10:00:00Z');
    const base = { id: 's', name: 's', workflow_id: 'w', enabled: true };
    expect(previewSchedule({ ...base, kind: 'once', at: '2026-12-01T00:00:00Z' }, from)).toEqual(['2026-12-01T00:00:00.000Z']);
    expect(previewSchedule({ ...base, kind: 'once', at: '2026-01-01T00:00:00Z' }, from)).toEqual([]);
    expect(previewSchedule({ ...base, kind: 'interval', every: '1h', start_at: '2026-11-28T09:30:00Z' }, from, 3)).toEqual(['2026-11-28T10:30:00.000Z', '2026-11-28T11:30:00.000Z', '2026-11-28T12:30:00.000Z']);
    expect(previewSchedule({ ...base, kind: 'interval', every: '1h', start_at: '2026-12-01T00:00:00Z' }, from, 1)).toEqual(['2026-12-01T00:00:00.000Z']);
    expect(previewSchedule({ ...base, kind: 'interval', every: '1h', start_at: '0001-01-01T00:00:00Z' }, from, 1)).toEqual(['2026-11-28T11:00:00.000Z']);
    expect(previewSchedule({ ...base, kind: 'interval', every: '10ms' }, from)).toEqual([]);
    expect(previewSchedule({ ...base, kind: 'interval', every: '1h', end_at: '2026-11-28T12:30:00Z' }, from, 5)).toHaveLength(2);
    expect(previewSchedule({ ...base, kind: 'cron', cron: '0 12 * * *' }, from, 2)).toEqual(['2026-11-28T12:00:00.000Z', '2026-11-29T12:00:00.000Z']);
    expect(previewSchedule({ ...base, kind: 'cron', cron: 'bad' }, from)).toEqual([]);
  });
});

describe('types helpers', () => {
  it('zero times and finished runs', () => {
    expect(isZeroTime('0001-01-01T00:00:00Z')).toBe(true);
    expect(isZeroTime(undefined)).toBe(true);
    expect(isZeroTime('2026-01-01T00:00:00Z')).toBe(false);
    expect(runFinished('cancelled')).toBe(true);
    expect(runFinished('running')).toBe(false);
  });
});

describe('graph + validation integration', () => {
  it('connect keeps the definition valid', () => {
    const cat: NodeSpec[] = CATALOG;
    let d = addStep(sampleWorkflow(), 'join', undefined, { id: 'j' }).def;
    d = connect(d, 'ping', 'out', 'j');
    d = connect(d, 'skip_note', 'out', 'j');
    expect(validateLocal(d, cat)).toEqual([]);
  });
});
