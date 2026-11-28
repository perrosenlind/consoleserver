// @vitest-environment node
import { describe, expect, it } from 'vitest';
import { MockState, type StreamFrame } from './state.ts';

const text = (f: StreamFrame) => Buffer.from(f.d ?? '', 'base64').toString();

describe('mock backend state', () => {
  it('uses only documentation-safe fixtures', () => {
    const st = new MockState();
    const json = JSON.stringify({ a: st.adapters, d: st.devices, t: st.topology() });
    expect(json).not.toMatch(/\b(10|172|192\.168)\.\d+\.\d+/);
    expect(st.adapters.filter((a) => !a.configured)).toHaveLength(2);
    expect(st.adapters.every((a) => !a.identity.serial_number || /^FT\d{6}$/.test(a.identity.serial_number))).toBe(true);
  });

  it('opens one session per port and greets', () => {
    const st = new MockState();
    const s = st.openSession('a-07', undefined, 'c');
    expect(st.openSession('a-07', 'x', 'c')).toBe(s);
    expect(s.title).toBe('FGT-LAB-A');
    expect(text(s.ring[0]!)).toContain('login: admin');
    expect(st.openSession('a-10', 'T', 'c').state).toBe('degraded');
    expect(st.openSession('zz', undefined, 'c').title).toBe('zz');
  });

  it('line discipline: echo, backspace, ^C and commands', () => {
    const st = new MockState();
    const s = st.openSession('a-07', undefined, 'c');
    const seen: StreamFrame[] = [];
    s.listeners.add((f) => seen.push(f));
    st.input(s, Buffer.from('getx\x7f system status\r'), 'c');
    expect(seen[0]!.t).toBe('tx');
    const out = text(seen[1]!);
    expect(out).toContain('\b \b');
    expect(out).toContain('Serial-Number: FT000001');
    st.input(s, Buffer.from('\x7f\x03'), 'c');
    expect(text(seen.at(-1)!)).toContain('^C');
    for (const cmd of ['show int', 'colors', 'flood', 'bogus', '']) {
      st.input(s, Buffer.from(cmd + '\r'), 'c');
    }
    expect(seen.map(text).join('')).toContain('192.0.2.1/24');
    expect(seen.map(text).join('')).toContain('Command fail');
    st.input(s, Buffer.from('\x01'), 'c'); // non-printable: no echo frame
    expect(seen.at(-1)!.t).toBe('tx');
  });

  it('ring and event log are bounded; seq is monotonic', () => {
    const st = new MockState();
    const s = st.openSession('a-07', undefined, 'c');
    for (let i = 0; i < 2100; i++) st.push(s, 'rx', 'x');
    expect(s.ring).toHaveLength(2000);
    expect(s.ring[1]!.seq).toBe(s.ring[0]!.seq + 1);
    st.push(s, 'ev', undefined, { type: 'break' });
    expect(s.ring.at(-1)!.ev).toEqual({ type: 'break' });
    for (let i = 0; i < 600; i++) st.event('info', 'syslog', 't', 'm');
    expect(st.events).toHaveLength(500);
  });

  it('topology marks unstable ports and maps present adapters', () => {
    const st = new MockState();
    const t = st.topology();
    const flat: { unstable?: boolean; adapter_key?: string }[] = [];
    const walk = (n: typeof t) => {
      flat.push(n);
      (n.children ?? []).forEach(walk);
    };
    walk(t);
    expect(flat.some((n) => n.unstable)).toBe(true);
    expect(flat.filter((n) => n.adapter_key)).toHaveLength(5);
    expect(st.lockFor('c').holder).toBe('c');
  });
});
