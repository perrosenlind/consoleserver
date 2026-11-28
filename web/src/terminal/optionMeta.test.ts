// macOS Option key: by default it must produce layout characters (Option+7 = |
// on Swedish keyboards), not Meta/ESC sequences. Regression for a real-device
// report ("I can't type | in the terminal").
import { describe, expect, it } from 'vitest';
import { DEFAULT_SETTINGS, parseSettings } from '../state/settings';
import { fakeCreateTerminal, FakeStream } from '../test/fakes';
import { TermController, type ControllerDeps } from './controller';

function ctlWith(opts?: Record<string, unknown>) {
  let created: Record<string, unknown> = {};
  const deps: ControllerDeps = {
    openStream: (sid, h) => new FakeStream(sid, h) as never,
    onInput: () => {},
    createTerminal: (o: Record<string, unknown>) => {
      created = o;
      const r = fakeCreateTerminal();
      (r.term as unknown as { options: Record<string, unknown> }).options = { ...o };
      return r;
    },
  } as ControllerDeps;
  const c = new TermController('p1', 's1', deps, opts as never);
  return { c, created: () => created, opts: () => (c as unknown as { term: { options: Record<string, unknown> } }).term.options };
}

describe('macOS Option key', () => {
  it('defaults to typing characters (macOptionIsMeta off)', () => {
    expect(DEFAULT_SETTINGS.optionIsMeta).toBe(false);
    expect(parseSettings({}).optionIsMeta).toBe(false);
    const { created } = ctlWith();
    expect(created().macOptionIsMeta).toBe(false);
  });

  it('honours the opt-in setting at creation and when toggled live', () => {
    expect(parseSettings({ optionIsMeta: true }).optionIsMeta).toBe(true);
    expect(parseSettings({ optionIsMeta: 'yes' }).optionIsMeta).toBe(false);
    const { c, created, opts } = ctlWith({ macOptionIsMeta: true });
    expect(created().macOptionIsMeta).toBe(true);
    c.setOptionIsMeta(false);
    expect(opts().macOptionIsMeta).toBe(false);
    c.setOptionIsMeta(true);
    expect(opts().macOptionIsMeta).toBe(true);
  });
});
