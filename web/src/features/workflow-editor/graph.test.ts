import { describe, expect, it } from 'vitest';
import {
  addStep,
  ancestors,
  bounds,
  canConnect,
  connect,
  copySteps,
  cycleMembers,
  disconnect,
  edgePath,
  edgePort,
  edgesOf,
  fitView,
  gateLists,
  GraphError,
  handlerIds,
  inPortPos,
  moveNodes,
  nodesInRect,
  normRect,
  outPortPos,
  pasteSteps,
  portsOf,
  positionOf,
  removeSteps,
  renameRefs,
  renameStep,
  screenToWorld,
  setFailure,
  setPositions,
  snap,
  stepById,
  topoOrder,
  uniqueStepId,
  updateStep,
  worldToScreen,
  zoomAt,
} from './graph';
import { sampleWorkflow, CATALOG } from './testing/fixtures';
import type { Definition } from './types';
import { validateLocal } from './validate';

const wf = (): Definition => sampleWorkflow();
const ok = (d: Definition) => expect(validateLocal(d, CATALOG)).toEqual([]);

describe('graph model', () => {
  it('the sample is valid', () => ok(wf()));

  it('derives edges with branch labels and goto edges', () => {
    const e = edgesOf(wf());
    expect(e.find((x) => x.from === 'check' && x.to === 'ping')).toMatchObject({ kind: 'dep', port: 'then', label: 'true' });
    expect(e.find((x) => x.from === 'check' && x.to === 'skip_note')).toMatchObject({ port: 'else', label: 'false' });
    expect(e.find((x) => x.kind === 'goto')).toMatchObject({ from: 'confirm', to: 'notify_fail', port: 'fail' });
    expect(e.find((x) => x.from === 'reboot')!.port).toBe('out');
    expect(handlerIds(wf())).toEqual(new Set(['notify_fail']));
  });

  it('ports per type', () => {
    const d = wf();
    expect(portsOf(stepById(d, 'check')!).map((p) => p.id)).toEqual(['then', 'else', 'fail']);
    expect(portsOf(stepById(d, 'ping')!).map((p) => p.id)).toEqual(['out', 'fail']);
    const br = { id: 'b', type: 'branch', params: { branches: [{ name: 'x', when: 'true', steps: ['c'] }], default: [] } };
    expect(portsOf(br).map((p) => p.label)).toEqual(['x', 'default', 'on failure']);
    expect(gateLists(br)).toEqual({ 'branch:x': ['c'], default: [] });
    expect(edgePort(br, 'c')).toEqual({ port: 'branch:x', label: 'x' });
    expect(edgePort(br, 'zz')).toEqual({ port: 'ungated' });
  });

  it('connect adds depends_on and gate list membership', () => {
    let d = addStep(wf(), 'wait', { x: 0, y: 0 }, { params: { duration: '1s' } }).def;
    d = connect(d, 'check', 'else', 'wait_1');
    expect(stepById(d, 'wait_1')!.depends_on).toEqual(['check']);
    expect(stepById(d, 'check')!.params!['else']).toEqual(['skip_note', 'wait_1']);
    // moving to the other gate removes it from the first
    d = connect(d, 'check', 'then', 'wait_1');
    expect(stepById(d, 'check')!.params!['else']).toEqual(['skip_note']);
    expect(stepById(d, 'check')!.params!['then']).toEqual(['ping', 'wait_1']);
    expect(stepById(d, 'wait_1')!.depends_on).toEqual(['check']);
    ok(d);
    d = disconnect(d, { kind: 'dep', from: 'check', to: 'wait_1' });
    expect(stepById(d, 'wait_1')!.depends_on).toBeUndefined();
    expect(stepById(d, 'check')!.params!['then']).toEqual(['ping']);
    ok(d);
  });

  it('connect through a branch port', () => {
    let d: Definition = { id: 'w', name: 'w', steps: [{ id: 'b', type: 'branch', params: { branches: [{ name: 'x', when: 'true' }] } }, { id: 'c', type: 'fail' }] };
    d = connect(d, 'b', 'branch:x', 'c');
    expect((stepById(d, 'b')!.params!['branches'] as { steps: string[] }[])[0]!.steps).toEqual(['c']);
    d = connect(d, 'b', 'default', 'c');
    expect(stepById(d, 'b')!.params!['default']).toEqual(['c']);
    expect((stepById(d, 'b')!.params!['branches'] as { steps: string[] }[])[0]!.steps).toEqual([]);
    ok(d);
    // a plain 'out' connection from a gate step just adds the dependency (ungated)
    const d2 = connect({ ...d, steps: [...d.steps, { id: 'e', type: 'fail' }] }, 'b', 'out', 'e');
    expect(stepById(d2, 'e')!.depends_on).toEqual(['b']);
  });

  it('refuses cycles, self edges, handler deps and unknown ports', () => {
    const d = wf();
    expect(canConnect(d, 'ping', 'out', 'reboot')).toMatch(/cycle/);
    expect(canConnect(d, 'ping', 'out', 'ping')).toMatch(/itself/);
    expect(canConnect(d, 'ping', 'out', 'notify_fail')).toMatch(/failure handler/);
    expect(canConnect(d, 'ping', 'fail', 'confirm')).toMatch(/must not have depends_on/);
    expect(canConnect(d, 'check', 'nope', 'notify_ok')).toMatch(/unknown port/);
    expect(canConnect(d, 'zz', 'out', 'ping')).toMatch(/unknown/);
    expect(() => connect(d, 'ping', 'out', 'reboot')).toThrow(GraphError);
  });

  it('goto edges via the fail port and setFailure', () => {
    let d = connect(wf(), 'ping', 'fail', 'notify_fail');
    expect(stepById(d, 'ping')).toMatchObject({ on_failure: 'goto', goto: 'notify_fail' });
    ok(d);
    d = disconnect(d, { kind: 'goto', from: 'ping', to: 'notify_fail' });
    expect(stepById(d, 'ping')!.on_failure).toBeUndefined();
    expect(stepById(d, 'ping')!.goto).toBeUndefined();
    d = setFailure(d, 'ping', 'continue');
    expect(stepById(d, 'ping')!.on_failure).toBe('continue');
    d = setFailure(d, 'ping', 'goto', 'notify_fail');
    expect(stepById(d, 'ping')!.goto).toBe('notify_fail');
    d = setFailure(d, 'ping', '');
    expect(stepById(d, 'ping')!.on_failure).toBeUndefined();
    d = setFailure(d, 'ping', 'goto');
    expect(stepById(d, 'ping')).toMatchObject({ on_failure: 'goto' });
    expect(stepById(d, 'ping')!.goto).toBeUndefined();
    expect(() => setFailure(d, 'ping', 'goto', 'confirm')).toThrow(/depends_on/);
    // disconnect with unknown steps is a no-op
    expect(disconnect(d, { kind: 'dep', from: 'x', to: 'y' })).toBe(d);
  });

  it('removing steps scrubs every reference', () => {
    let d = removeSteps(wf(), ['ping', 'notify_fail']);
    expect(stepById(d, 'notify_ok')!.depends_on).toEqual(['skip_note']);
    expect(stepById(d, 'check')!.params!['then']).toEqual([]);
    expect(stepById(d, 'confirm')!.goto).toBeUndefined();
    expect(stepById(d, 'confirm')!.on_failure).toBeUndefined();
    d = moveNodes(d, ['reboot'], 10, 10);
    d = removeSteps(d, ['reboot']);
    expect(d.ui!.positions!['reboot']).toBeUndefined();
    expect(stepById(d, 'confirm')!.depends_on).toBeUndefined();
    expect(removeSteps(d, [])).toBe(d);
    // branch lists too
    const b: Definition = { id: 'w', name: 'w', steps: [{ id: 'b', type: 'branch', params: { branches: [{ name: 'x', when: 'true', steps: ['c'] }], default: ['c'] } }, { id: 'c', type: 'fail', depends_on: ['b'] }] };
    const r = removeSteps(b, ['c']);
    expect(stepById(r, 'b')!.params).toEqual({ branches: [{ name: 'x', when: 'true', steps: [] }], default: [] });
  });

  it('renaming updates deps, goto, gates, positions and templates', () => {
    let d = moveNodes(wf(), ['read_ip'], 0, 0);
    d = renameStep(d, 'read_ip', 'get-ip');
    expect(stepById(d, 'check')!.depends_on).toEqual(['get-ip']);
    expect(stepById(d, 'ping')!.params!['target']).toBe('${steps.get-ip.outputs.mgmt_ip}');
    expect(stepById(d, 'notify_ok')!.params!['message']).toBe('recovered at ${steps.get-ip.outputs.mgmt_ip}');
    expect(d.ui!.positions!['get-ip']).toBeDefined();
    d = renameStep(d, 'ping', 'ping2');
    expect(stepById(d, 'check')!.params!['then']).toEqual(['ping2']);
    expect(stepById(d, 'notify_ok')!.condition).toBe("steps.ping2.status != 'failed'");
    d = renameStep(d, 'notify_fail', 'nf');
    expect(stepById(d, 'confirm')!.goto).toBe('nf');
    ok(d);
    expect(renameStep(d, 'nf', 'nf')).toBe(d);
    expect(() => renameStep(d, 'nf', '9bad')).toThrow(/bad step id/);
    expect(() => renameStep(d, 'nf', 'confirm')).toThrow(/already exists/);
    expect(() => renameStep(d, 'zz', 'yy')).toThrow(/unknown/);
  });

  it('renameRefs respects identifier boundaries', () => {
    expect(renameRefs('${steps.a.outputs.x} ${steps.ab.outputs.x} ${steps.a-b.x} ${xsteps.a.x}', 'a', 'z')).toBe('${steps.z.outputs.x} ${steps.ab.outputs.x} ${steps.a-b.x} ${xsteps.a.x}');
    expect(renameRefs(`steps["a"].x steps['a'].y`, 'a', 'b')).toBe(`steps["b"].x steps['b'].y`);
  });

  it('updateStep replaces and renames', () => {
    const d = wf();
    const next = { ...stepById(d, 'ping')!, id: 'pong', name: 'Pong' };
    const u = updateStep(d, 'ping', next);
    expect(stepById(u, 'pong')!.name).toBe('Pong');
    expect(stepById(u, 'check')!.params!['then']).toEqual(['pong']);
    expect(() => updateStep(d, 'nope', { id: 'nope', type: 'wait' })).toThrow();
  });

  it('adds steps with unique ids, optional auto-connect and snapping', () => {
    const d = wf();
    const a = addStep(d, 'wait', { x: 13, y: 29 });
    expect(a.id).toBe('wait_1');
    expect(positionOf(a.def, a.id)).toEqual({ x: 16, y: 32 });
    const b = addStep(a.def, 'wait', undefined, { after: 'ping', id: 'w2' });
    expect(b.id).toBe('w2');
    expect(stepById(b.def, 'w2')!.depends_on).toEqual(['ping']);
    expect(uniqueStepId(d, '9-bad name')).toBe('bad_name_1');
    expect(uniqueStepId(d, '___')).toBe('step_1');
    const c = addStep(d, 'wait', undefined, { id: 'ping' });
    expect(c.id).toBe('wait_1');
  });

  it('copy/paste remaps ids and keeps internal edges only', () => {
    const d = wf();
    const clip = copySteps(d, ['read_ip', 'check', 'ping', 'confirm', 'notify_fail']);
    const { def: p, ids } = pasteSteps(d, clip);
    expect(ids).toHaveLength(5);
    expect(p.steps).toHaveLength(d.steps.length + 5);
    const pasted = p.steps.filter((s) => ids.includes(s.id));
    const ping = pasted.find((s) => s.type === 'network_tool')!;
    const read = pasted.find((s) => s.id.startsWith('read_ip'))!;
    expect(ping.params!['target']).toBe(`\${steps.${read.id}.outputs.mgmt_ip}`);
    const check = pasted.find((s) => s.type === 'condition')!;
    expect(check.params!['then']).toEqual([ping.id]);
    expect(check.params!['else']).toEqual([]); // skip_note was not copied
    const conf = pasted.find((s) => s.id.startsWith('confirm'))!;
    expect(conf.depends_on).toBeUndefined(); // reboot was not copied
    expect(conf.goto).toMatch(/^notify_fail_/);
    ok(p);
    // goto pointing outside is dropped
    const p2 = pasteSteps(d, copySteps(d, ['confirm'])).def;
    const c2 = p2.steps[p2.steps.length - 1]!;
    expect(c2.goto).toBeUndefined();
    expect(c2.on_failure).toBeUndefined();
    // originals are untouched
    expect(stepById(p2, 'confirm')!.goto).toBe('notify_fail');
  });

  it('pasting a handler with deps drops them', () => {
    const d: Definition = { id: 'w', name: 'w', steps: [{ id: 'a', type: 'fail', on_failure: 'goto', goto: 'h' }, { id: 'x', type: 'fail' }, { id: 'h', type: 'fail' }] };
    const clip = copySteps(d, ['a', 'h']);
    clip.steps[1]!.depends_on = ['x'];
    const p = pasteSteps(d, clip).def;
    const h = p.steps[p.steps.length - 1]!;
    expect(h.depends_on).toBeUndefined();
  });

  it('ancestors, cycles and topo order', () => {
    const d = wf();
    expect(ancestors(d, 'notify_ok')).toEqual(new Set(['ping', 'skip_note', 'check', 'read_ip', 'confirm', 'reboot']));
    expect(cycleMembers(d)).toEqual([]);
    expect(topoOrder(d).slice(0, 3)).toEqual(['reboot', 'confirm', 'read_ip']);
    const cyc: Definition = { id: 'c', name: 'c', steps: [{ id: 'a', type: 'fail', depends_on: ['b'] }, { id: 'b', type: 'fail', depends_on: ['a'] }, { id: 'c', type: 'fail', depends_on: ['zz'] }] };
    expect(cycleMembers(cyc).sort()).toEqual(['a', 'b']);
    expect(topoOrder(cyc)).toEqual(['c', 'a', 'b']);
  });

  it('positions, move with snap, setPositions', () => {
    const d = wf();
    expect(positionOf(d, 'confirm')).toEqual({ x: 40 + 244, y: 40 });
    const m = moveNodes(d, ['reboot', 'zz'], 7, 9, 16);
    expect(positionOf(m, 'reboot')).toEqual({ x: 48, y: 48 });
    const n = moveNodes(m, ['reboot'], 1, 1);
    expect(positionOf(n, 'reboot')).toEqual({ x: 49, y: 49 });
    const s = setPositions(n, { ping: { x: 1, y: 2 }, ghost: { x: 0, y: 0 } });
    expect(s.ui!.positions).toEqual({ reboot: { x: 49, y: 49 }, ping: { x: 1, y: 2 } });
    expect(snap(23)).toBe(16);
    expect(snap(25, 10)).toBe(30);
  });

  it('view math: screen<->world, zoom around point, fit, marquee', () => {
    const v = { x: 100, y: 50, k: 2 };
    expect(screenToWorld(v, { x: 300, y: 250 })).toEqual({ x: 100, y: 100 });
    expect(worldToScreen(v, { x: 100, y: 100 })).toEqual({ x: 300, y: 250 });
    const z = zoomAt(v, 1.5, { x: 300, y: 250 });
    expect(worldToScreen(z, { x: 100, y: 100 })).toEqual({ x: 300, y: 250 });
    expect(zoomAt(v, 100, { x: 0, y: 0 }).k).toBe(2.5);
    expect(zoomAt(v, 0.001, { x: 0, y: 0 }).k).toBe(0.25);
    const d = setPositions(wf(), Object.fromEntries(wf().steps.map((s, i) => [s.id, { x: i * 300, y: 0 }])));
    expect(bounds(d)).toEqual({ x: 0, y: 0, w: 7 * 300 + 196, h: 64 });
    expect(bounds({ id: '', name: '', steps: [] })).toEqual({ x: 0, y: 0, w: 0, h: 0 });
    const f = fitView(d, 1000, 600);
    expect(f.k).toBeGreaterThan(0.25);
    expect(fitView(d, 0, 0)).toEqual({ x: 40, y: 40, k: 1 });
    expect(nodesInRect(d, normRect({ x: 650, y: 70 }, { x: -10, y: 10 }))).toEqual(['reboot', 'confirm', 'read_ip']);
  });

  it('port anchors and edge paths', () => {
    const d = setPositions(wf(), { check: { x: 0, y: 0 } });
    const c = stepById(d, 'check')!;
    expect(inPortPos(d, 'check')).toEqual({ x: 0, y: 32 });
    expect(outPortPos(d, c, 'then').y).toBeLessThan(outPortPos(d, c, 'else').y);
    expect(outPortPos(d, c, 'fail')).toEqual({ x: 98, y: 64 });
    expect(edgePath({ x: 0, y: 0 }, { x: 100, y: 0 })).toBe('M0,0 C50,0 50,0 100,0');
    expect(edgePath({ x: 0, y: 0 }, { x: 100, y: 0 }, 'goto')).toMatch(/^M0,0 C0,40/);
  });
});
