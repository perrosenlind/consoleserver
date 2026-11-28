import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/preact';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Bookmark } from '../../api/types';
import { sessions } from '../../state/data';
import { DEFAULT_SETTINGS, settings } from '../../state/settings';
import { fakeCreateTerminal, lastTerm, resetAll, session, type FakeBackend } from '../../test/fakes';
import { DialogHost, dialogs } from '../../ui/dialogs';
import { isHighRisk, riskRank, TerminalPlusApi } from './api';
import { buildExportQuery, ExportDialog, openExportDialog, triggerDownload } from './export/ExportDialog';
import { applyGutterMode, gutterFormatter, gutterMode, TimestampGutter } from './gutter/TimestampGutter';
import { GENERIC_RULES } from './highlight/highlighter';
import type { FrameSource, ReplayFrame } from './replay/engine';
import { offsetFor, openReplayDialog, ReplayPlayer, resolveBookmarks } from './replay/ReplayPlayer';
import { buildSearchRequest, EMPTY_FORM, LogSearch, markLine, markRegex } from './search/LogSearch';
import { clearRuleCache, loadHighlightRules, loadSessionVendor } from './vendor';

let be: FakeBackend;
let tp: TerminalPlusApi;
beforeEach(() => {
  be = resetAll();
  tp = new TerminalPlusApi(be.api);
  clearRuleCache();
});
afterEach(() => {
  cleanup();
  settings.value = { ...DEFAULT_SETTINGS };
});

const NOW = new Date('2026-03-01T12:00:00Z');

// ---- api / vendor ------------------------------------------------------------

describe('TerminalPlusApi', () => {
  it('calls the agreed endpoints with query params', async () => {
    be.on('GET', '/vendors', () => ({ items: [{ id: 'fortinet' }] }));
    be.on('GET', '/vendors/fortinet/highlight', () => ({ vendor: 'fortinet', rules: [{ class: 'ip', pattern: 'x' }] }));
    be.on('GET', '/cli/search', (_b, u) => ({ items: [{ command: { id: u.searchParams.get('q'), template: 't' }, score: Number(u.searchParams.get('limit')) }] }));
    be.on('POST', '/cli/complete', (b) => ({ items: [{ text: (b as { line: string }).line, start: 0, echo: b }] }));
    be.on('GET', '/sessions/s1/vendor', () => ({ vendor: 'cisco', platform: 'ios', confidence: 0.9, source: 'fingerprint' }));
    be.on('GET', '/sessions/s1/replay/meta', (_b, u) => ({ start: u.searchParams.get('from'), end: 'e', duration_ms: 1 }));
    be.on('GET', '/sessions/s1/replay/frames', (_b, u) => ({ frames: [], next_ms: Number(u.searchParams.get('from_ms')) + 1, done: true }));
    be.on('POST', '/logs/search', () => ({ results: null }));
    expect(await tp.vendors()).toEqual([{ id: 'fortinet' }]);
    expect((await tp.highlight('fortinet')).rules).toHaveLength(1);
    expect(await tp.cliSearch({ q: 'bgp', vendor: 'cisco', limit: 3 })).toEqual([{ command: { id: 'bgp', template: 't' }, score: 3 }]);
    expect((await tp.cliComplete({ line: 'sh ip', vendor: 'cisco' }))[0]).toMatchObject({ text: 'sh ip', echo: { line: 'sh ip', vendor: 'cisco' } });
    expect((await tp.cliComplete({ line: 'x', session_id: 's1', cursor: 1 }))[0]).toMatchObject({ echo: { line: 'x', session_id: 's1', cursor: 1 } });
    be.on('POST', '/cli/complete', () => ({ status: 200, body: null }));
    expect(await tp.cliComplete({ line: 'y' })).toEqual([]);
    be.on('GET', '/cli/search', () => [{ command: { id: 'bare', template: 't' }, score: 1 }]);
    expect((await tp.cliSearch({ q: 'b' }))[0]!.command.id).toBe('bare');
    be.on('GET', '/cli/search', () => ({}));
    expect(await tp.cliSearch({ q: 'b' })).toEqual([]);
    expect((await tp.sessionVendor('s1')).vendor).toBe('cisco');
    expect((await tp.replayMeta('s1', { from: 'F' })).start).toBe('F');
    expect(await tp.replayFrames('s1', { from_ms: 5 })).toEqual({ frames: [], next_ms: 6, done: true });
    expect(await tp.searchLogs({ query: 'x', regex: false, case_insensitive: true })).toEqual({ results: [], cursor: null });
    expect(tp.exportUrl('s 1', { format: 'asciicast', bookmark_from: 'b1' })).toBe('/api/v1/sessions/s%201/log?format=asciicast&bookmark_from=b1&client=web&client_id=web-me');
    be.on('GET', '/vendors', () => [{ id: 'cisco' }]);
    expect(await tp.vendors()).toEqual([{ id: 'cisco' }]);
  });

  it('risk ranking', () => {
    expect(riskRank(undefined)).toBe(0);
    expect(riskRank('weird')).toBe(3);
    expect(isHighRisk('HIGH')).toBe(true);
    expect(isHighRisk('critical')).toBe(true);
    expect(isHighRisk('medium')).toBe(false);
  });
});

describe('vendor helpers', () => {
  it('caches highlight rules per vendor and falls back to generic rules', async () => {
    let n = 0;
    be.on('GET', '/vendors/fortinet/highlight', () => (n++, { vendor: 'fortinet', rules: [{ class: 'ip', pattern: 'x' }] }));
    be.on('GET', '/vendors/empty/highlight', () => ({ vendor: 'empty', rules: [] }));
    expect(await loadHighlightRules(tp, 'fortinet')).toEqual([{ class: 'ip', pattern: 'x' }]);
    await loadHighlightRules(tp, 'fortinet');
    expect(n).toBe(1);
    expect(await loadHighlightRules(tp, null)).toBe(GENERIC_RULES);
    expect(await loadHighlightRules(tp, 'empty')).toBe(GENERIC_RULES);
    expect(await loadHighlightRules(tp, 'missing')).toBe(GENERIC_RULES); // 404
  });

  it('session vendor is null when unknown', async () => {
    be.on('GET', '/sessions/s1/vendor', () => ({ vendor: 'juniper' }));
    be.on('GET', '/sessions/s2/vendor', () => ({ vendor: '' }));
    expect(await loadSessionVendor(tp, 's1')).toEqual({ vendor: 'juniper' });
    expect(await loadSessionVendor(tp, 's2')).toBeNull();
    expect(await loadSessionVendor(tp, 's3')).toBeNull();
  });
});

// ---- log search ----------------------------------------------------------------

describe('buildSearchRequest', () => {
  it('maps plain text, case, quick range and scope', () => {
    const r = buildSearchRequest({ ...EMPTY_FORM, query: ' link down ', caseInsensitive: false, range: '1h', sessionIds: ['s1'], adapterIds: ['a1', 'a2'] }, NOW);
    expect(r).toEqual({
      req: {
        query: 'link down',
        regex: false,
        case_insensitive: false,
        from: '2026-03-01T11:00:00.000Z',
        to: '2026-03-01T12:00:00.000Z',
        session_ids: ['s1'],
        adapter_ids: ['a1', 'a2'],
      },
    });
  });

  it('maps regex, preset, all-time and custom ranges', () => {
    expect(buildSearchRequest({ ...EMPTY_FORM, query: 'port\\d+', regex: true, range: 'all' }, NOW)).toEqual({ req: { query: 'port\\d+', regex: true, case_insensitive: true } });
    expect(buildSearchRequest({ ...EMPTY_FORM, preset: 'mac', range: '7d' }, NOW)).toMatchObject({ req: { query: '', preset: 'mac', from: '2026-02-22T12:00:00.000Z' } });
    expect(buildSearchRequest({ ...EMPTY_FORM, query: 'x', range: 'custom', customFrom: '2026-01-01T00:00:00Z', customTo: '2026-01-02T00:00:00Z' }, NOW)).toMatchObject({
      req: { from: '2026-01-01T00:00:00.000Z', to: '2026-01-02T00:00:00.000Z' },
    });
    expect(buildSearchRequest({ ...EMPTY_FORM, query: 'x', range: 'custom' }, NOW)).toEqual({ req: { query: 'x', regex: false, case_insensitive: true } });
  });

  it('validates', () => {
    expect(buildSearchRequest(EMPTY_FORM, NOW)).toEqual({ error: 'Enter a search term or choose a preset' });
    expect(buildSearchRequest({ ...EMPTY_FORM, query: '(', regex: true }, NOW)).toMatchObject({ error: expect.stringMatching(/Invalid regular expression/) });
    expect(buildSearchRequest({ ...EMPTY_FORM, query: 'x', range: 'custom', customFrom: 'nope' }, NOW)).toEqual({ error: 'Invalid time range' });
    expect(buildSearchRequest({ ...EMPTY_FORM, query: 'x', range: 'custom', customFrom: '2026-01-02T00:00:00Z', customTo: '2026-01-01T00:00:00Z' }, NOW)).toEqual({ error: '"From" is after "To"' });
  });

  it('markRegex / markLine', () => {
    expect(markRegex({ query: 'a.b', regex: false, caseInsensitive: true, preset: '' })!.test('xA.By')).toBe(true);
    expect(markRegex({ query: 'a.b', regex: false, caseInsensitive: true, preset: '' })!.test('axb')).toBe(false);
    expect(markRegex({ query: '', regex: false, caseInsensitive: true, preset: 'ip' })!.source).toContain('\\d{1,3}');
    expect(markRegex({ query: '', regex: false, caseInsensitive: true, preset: '' })).toBeNull();
    expect(markRegex({ query: '(', regex: true, caseInsensitive: true, preset: '' })).toBeNull();
    expect(markLine('abc', null)).toEqual(['abc']);
    expect(markLine('x', /y*/g)).toEqual(['x']);
  });
});

describe('<LogSearch/>', () => {
  const HIT = { ts: '2026-03-01T11:59:00.123Z', session_id: 's1', adapter_id: 'a1', line: 'port1 link down', before: ['prev line'], after: ['next line'] };

  it('posts the mapped request, renders hits with context and marks, pages, opens replay', async () => {
    const bodies: unknown[] = [];
    be.on('POST', '/logs/search', (b) => {
      bodies.push(b);
      return bodies.length === 1 ? { results: [HIT], cursor: 'c2' } : { results: [{ ...HIT, line: 'port2 link down', before: [], after: [] }], cursor: null };
    });
    const onOpenReplay = vi.fn();
    render(<LogSearch api={tp} tz="UTC" now={() => NOW} onOpenReplay={onOpenReplay} sessions={[{ id: 's1', label: 'FGT-LAB-A' }]} adapters={[{ id: 'a1', label: 'CONSOLE-07' }]} limit={50} />);
    fireEvent.input(screen.getByLabelText('Search query'), { target: { value: 'link down' } });
    fireEvent.click(screen.getByText('Error / crash'));
    fireEvent.change(screen.getByLabelText('Time range'), { target: { value: '15m' } });
    const sel = screen.getByLabelText('Sessions') as HTMLSelectElement;
    sel.options[0]!.selected = true;
    fireEvent.change(sel);
    const ad = screen.getByLabelText('Adapters') as HTMLSelectElement;
    ad.options[0]!.selected = true;
    fireEvent.change(ad);
    fireEvent.click(screen.getByText('Search'));
    await screen.findByText('prev line');
    expect(bodies[0]).toEqual({
      query: 'link down',
      regex: false,
      case_insensitive: true,
      preset: 'error',
      from: '2026-03-01T11:45:00.000Z',
      to: '2026-03-01T12:00:00.000Z',
      session_ids: ['s1'],
      adapter_ids: ['a1'],
      limit: 50,
    });
    expect(be.calls.find((c) => c.path === '/logs/search')?.method).toBe('POST');
    expect(screen.getByText('2026-03-01 11:59:00.123')).toBeTruthy();
    expect(document.querySelector('.tp-hit .badge')?.textContent).toBe('FGT-LAB-A');
    expect(document.querySelector('.tp-hit .badge-adapter')?.textContent).toBe('CONSOLE-07');
    expect(document.querySelector('mark')?.textContent).toBe('link down');
    fireEvent.click(screen.getByText('Load more'));
    await screen.findByText('port2');
    expect(bodies[1]).toMatchObject({ query: 'link down', cursor: 'c2' });
    expect(screen.queryByText('Load more')).toBeNull();
    fireEvent.click(screen.getAllByText('Open in replay')[0]!);
    expect(onOpenReplay).toHaveBeenCalledWith('s1', HIT.ts);
  });

  it('regex toggle, invalid regex, custom range inputs, errors and empty results', async () => {
    let fail = true;
    be.on('POST', '/logs/search', () => (fail ? { status: 503, body: { error: { code: 'unavailable', message: 'index busy' } } } : { results: [] }));
    sessions.value = [session({ id: 's9', title: 'From signal' })];
    render(<LogSearch api={tp} tz="UTC" now={() => NOW} />);
    expect(screen.getByText('From signal')).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Regex'));
    fireEvent.input(screen.getByLabelText('Search query'), { target: { value: '(' } });
    expect(screen.getByText(/Invalid regular expression/)).toBeTruthy();
    expect((screen.getByText('Search') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('Search query'), { target: { value: 'port\\d' } });
    fireEvent.click(screen.getByLabelText('Ignore case'));
    fireEvent.change(screen.getByLabelText('Time range'), { target: { value: 'custom' } });
    fireEvent.input(screen.getByLabelText('From'), { target: { value: '2026-01-01T00:00:00' } });
    fireEvent.input(screen.getByLabelText('To'), { target: { value: '2026-01-02T00:00:00' } });
    fireEvent.submit(screen.getByLabelText('Search query').closest('form')!);
    await screen.findByText('index busy');
    fail = false;
    fireEvent.submit(screen.getByLabelText('Search query').closest('form')!);
    await screen.findByText('No matches.');
    const body = be.calls.filter((c) => c.path === '/logs/search').at(-1)!.body as Record<string, unknown>;
    expect(body).toMatchObject({ query: 'port\\d', regex: true, case_insensitive: false });
    expect(typeof body.from).toBe('string');
  });

  it('default "open in replay" opens the replay modal', async () => {
    be.on('POST', '/logs/search', () => ({ results: [HIT] }));
    be.on('GET', '/sessions/s1/replay/meta', () => ({ start: '2026-03-01T11:00:00Z', end: '2026-03-01T12:00:00Z', duration_ms: 3_600_000 }));
    be.on('GET', '/sessions/s1/replay/frames', () => ({ frames: [], done: true }));
    render(<LogSearch api={tp} tz="UTC" now={() => NOW} sessions={[]} adapters={[]} />);
    fireEvent.input(screen.getByLabelText('Search query'), { target: { value: 'link' } });
    fireEvent.click(screen.getByText('Search'));
    fireEvent.click(await screen.findByText('Open in replay'));
    expect(dialogs.value).toHaveLength(1);
    dialogs.value[0]!.resolve(undefined);
  });
});

// ---- export ------------------------------------------------------------------

const BMS: Bookmark[] = [
  { id: 'b1', session_id: 's1', ts: '2026-03-01T10:00:00Z', comment: 'HA failover observed here', created_by: 'WEB' },
  { id: 'b2', session_id: 's1', ts: '2026-03-01T11:00:00Z', comment: 'recovered', created_by: 'WEB' },
];

describe('buildExportQuery', () => {
  it('whole session / time range / bookmarks', () => {
    expect(buildExportQuery({ scope: 'all', format: 'csl' })).toEqual({ query: { format: 'csl' } });
    expect(buildExportQuery({ scope: 'range', format: 'text', from: '2026-03-01T10:00:00Z', to: '2026-03-01T11:00:00Z' })).toEqual({
      query: { format: 'text', from: '2026-03-01T10:00:00.000Z', to: '2026-03-01T11:00:00.000Z' },
    });
    expect(buildExportQuery({ scope: 'range', format: 'text', to: '2026-03-01T11:00:00Z' })).toEqual({ query: { format: 'text', to: '2026-03-01T11:00:00.000Z' } });
    expect(buildExportQuery({ scope: 'bookmarks', format: 'asciicast', bookmarkFrom: 'b1', bookmarkTo: 'b2' }, BMS)).toEqual({
      query: { format: 'asciicast', bookmark_from: 'b1', bookmark_to: 'b2' },
    });
    // reversed order is normalised
    expect(buildExportQuery({ scope: 'bookmarks', format: 'raw', bookmarkFrom: 'b2', bookmarkTo: 'b1' }, BMS)).toEqual({ query: { format: 'raw', bookmark_from: 'b1', bookmark_to: 'b2' } });
    expect(buildExportQuery({ scope: 'bookmarks', format: 'raw', bookmarkTo: 'b2' }, BMS)).toEqual({ query: { format: 'raw', bookmark_to: 'b2' } });
  });

  it('validates', () => {
    expect(buildExportQuery({ scope: 'range', format: 'text' })).toEqual({ error: 'Choose a start and/or end time' });
    expect(buildExportQuery({ scope: 'range', format: 'text', from: 'x' })).toEqual({ error: 'Invalid time' });
    expect(buildExportQuery({ scope: 'range', format: 'text', from: '2026-03-02', to: '2026-03-01' })).toEqual({ error: '"From" is after "To"' });
    expect(buildExportQuery({ scope: 'bookmarks', format: 'text' }, BMS)).toEqual({ error: 'Choose at least one bookmark' });
    expect(buildExportQuery({ scope: 'bookmarks', format: 'text', bookmarkFrom: 'zz' }, BMS)).toEqual({ error: 'Unknown bookmark' });
    expect(buildExportQuery({ scope: 'bookmarks', format: 'text', bookmarkFrom: 'b1', bookmarkTo: 'b1' }, BMS)).toEqual({ error: 'Choose two different bookmarks' });
  });
});

describe('<ExportDialog/>', () => {
  it('between two bookmarks as asciicast', async () => {
    const close = vi.fn();
    render(<ExportDialog sessionId="s1" api={tp} tz="UTC" loadBookmarks={async () => [BMS[1]!, BMS[0]!]} close={close} />);
    await waitFor(() => expect((screen.getByText('Between bookmarks') as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByText('Between bookmarks'));
    const from = screen.getByLabelText('From bookmark') as HTMLSelectElement;
    expect(from.options[1]!.textContent).toContain('HA failover observed here'); // sorted by time
    fireEvent.change(from, { target: { value: 'b1' } });
    fireEvent.change(screen.getByLabelText('To bookmark'), { target: { value: 'b2' } });
    fireEvent.change(screen.getByLabelText('Format'), { target: { value: 'asciicast' } });
    expect(screen.getByText(/Plays back in asciinema/)).toBeTruthy();
    fireEvent.click(screen.getByText('Download'));
    expect(close).toHaveBeenCalledWith('/api/v1/sessions/s1/log?format=asciicast&bookmark_from=b1&bookmark_to=b2&client=web&client_id=web-me');
  });

  it('time range shows validation; whole session default; cancel', async () => {
    const close = vi.fn();
    be.on('GET', '/sessions/s1/bookmarks', () => ({ items: [] }));
    render(<ExportDialog sessionId="s1" api={tp} close={close} />);
    expect((screen.getByText(/Between bookmarks/) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByText('Time range'));
    expect(screen.getByText('Choose a start and/or end time')).toBeTruthy();
    expect((screen.getByText('Download') as HTMLButtonElement).disabled).toBe(true);
    fireEvent.input(screen.getByLabelText('From'), { target: { value: '2026-03-01T10:00:00' } });
    fireEvent.input(screen.getByLabelText('To'), { target: { value: '2026-03-01T11:00:00' } });
    fireEvent.click(screen.getByText('Download'));
    expect(close.mock.calls[0]![0]).toMatch(/^\/api\/v1\/sessions\/s1\/log\?format=text&from=.*&to=/);
    fireEvent.click(screen.getByText('Whole session'));
    fireEvent.click(screen.getByText('Download'));
    expect(close.mock.calls[1]![0]).toBe('/api/v1/sessions/s1/log?format=text&client=web&client_id=web-me');
    fireEvent.click(screen.getByText('Cancel'));
    expect(close.mock.calls[2]![0]).toBeNull();
  });

  it('openExportDialog downloads the chosen URL; triggerDownload clicks a link', async () => {
    render(<DialogHost />);
    const download = vi.fn();
    const p = openExportDialog({ sessionId: 's1', api: tp, loadBookmarks: async () => [] }, download);
    fireEvent.click(await screen.findByText('Download'));
    expect(await p).toBe('/api/v1/sessions/s1/log?format=text&client=web&client_id=web-me');
    expect(download).toHaveBeenCalledWith('/api/v1/sessions/s1/log?format=text&client=web&client_id=web-me');
    const p2 = openExportDialog({ sessionId: 's1', api: tp, loadBookmarks: () => Promise.reject(new Error('x')) }, download);
    fireEvent.click(await screen.findByText('Cancel'));
    expect(await p2).toBeNull();
    expect(download).toHaveBeenCalledTimes(1);
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    triggerDownload('/x');
    expect(click).toHaveBeenCalled();
    expect(document.querySelector('a[download]')).toBeNull();
    click.mockRestore();
  });
});

// ---- gutter ------------------------------------------------------------------

describe('TimestampGutter', () => {
  it('modes map to controller display and the ms preference', () => {
    expect(gutterMode(false, true)).toBe('off');
    expect(gutterMode(true, false)).toBe('s');
    expect(gutterMode(true, true)).toBe('ms');
    const target = { setTimestampDisplay: vi.fn() };
    applyGutterMode(target, 's', 'UTC');
    expect(settings.value.timestampsMs).toBe(false);
    const [on, fmt] = target.setTimestampDisplay.mock.calls[0]!;
    expect(on).toBe(true);
    const ns = Date.parse('2026-03-01T12:34:56.789Z') * 1e6;
    expect(fmt(ns)).toBe('12:34:56');
    applyGutterMode(target, 'ms', 'UTC');
    expect(settings.value.timestampsMs).toBe(true);
    expect(target.setTimestampDisplay.mock.calls[1]![1](ns)).toBe('12:34:56.789');
    applyGutterMode(target, 'off', 'UTC');
    expect(target.setTimestampDisplay.mock.calls[2]![0]).toBe(false);
    expect(settings.value.timestampsMs).toBe(true);
    expect(gutterFormatter('UTC', true)(ns)).toBe('12:34:56.789');
  });

  it('renders a segmented control', () => {
    const onChange = vi.fn();
    render(<TimestampGutter mode="s" onChange={onChange} />);
    expect(screen.getByText('s').getAttribute('aria-pressed')).toBe('true');
    fireEvent.click(screen.getByText('ms'));
    expect(onChange).toHaveBeenCalledWith('ms');
  });
});

// ---- replay player -----------------------------------------------------------

describe('replay helpers', () => {
  const meta = { start: '2026-03-01T10:00:00Z', duration_ms: 60_000 };
  it('resolveBookmarks accepts t_ms or ts, clamps and sorts', () => {
    expect(
      resolveBookmarks({
        ...meta,
        bookmarks: [{ id: 'x', ts: '2026-03-01T10:00:30Z', comment: 'half' }, { t_ms: 5000 }, { ts: 'bad' }, { t_ms: 999_999, comment: 'late' }],
      }),
    ).toEqual([
      { id: 'bm1', t: 5000, label: 'Bookmark' },
      { id: 'x', t: 30_000, label: 'half' },
      { id: 'bm3', t: 60_000, label: 'late' },
    ]);
    expect(resolveBookmarks(meta)).toEqual([]);
  });
  it('offsetFor', () => {
    expect(offsetFor(meta, '2026-03-01T10:00:10Z')).toBe(10_000);
    expect(offsetFor(meta, undefined, 99_999)).toBe(60_000);
    expect(offsetFor(meta, 'bad')).toBe(0);
    expect(offsetFor(meta)).toBe(0);
  });
});

describe('<ReplayPlayer/>', () => {
  const enc = new TextEncoder();
  const FR: ReplayFrame[] = [
    { t: 0, dir: 'rx', data: enc.encode('boot\r\n') },
    { t: 10_000, dir: 'rx', data: enc.encode('login: ') },
    { t: 20_000, dir: 'rx', data: enc.encode('error\r\n') },
  ];
  const source: FrameSource = async () => ({ frames: FR, done: true });
  const written = () => lastTerm!.written.map((w) => (typeof w === 'string' ? w : new TextDecoder().decode(w))).join('');

  beforeEach(() => {
    be.on('GET', '/sessions/s1/replay/meta', () => ({
      start: '2026-03-01T10:00:00Z',
      end: '2026-03-01T10:00:20Z',
      duration_ms: 20_000,
      bookmarks: [{ id: 'b1', ts: '2026-03-01T10:00:10Z', comment: 'login prompt' }],
    }));
  });

  it('seeks to the requested time, shows timestamp in tz, bookmarks, speed and play', async () => {
    render(<ReplayPlayer sessionId="s1" api={tp} tz="UTC" at="2026-03-01T10:00:10Z" createTerminal={fakeCreateTerminal} source={source} />);
    await waitFor(() => expect(written()).toBe('boot\r\nlogin: '));
    await waitFor(() => expect(screen.getByLabelText('Timestamp').textContent).toBe('2026-03-01 10:00:10.000'));
    expect(screen.getByText('10s / 20s')).toBeTruthy();
    const mark = screen.getByLabelText('Bookmark login prompt');
    expect(mark.style.left).toBe('50%');
    fireEvent.click(screen.getByText('max'));
    expect(screen.getByText('max').className).toContain('on');
    fireEvent.click(screen.getByLabelText('Play'));
    await waitFor(() => expect(written()).toBe('boot\r\nlogin: error\r\n'));
    await screen.findByText('End of recording');
    // back to the bookmark via the jump menu: terminal is reset and re-rendered
    fireEvent.change(screen.getByLabelText('Jump to bookmark'), { target: { value: 'b1' } });
    await waitFor(() => expect(screen.getByLabelText('Timestamp').textContent).toBe('2026-03-01 10:00:10.000'));
    fireEvent.click(mark);
    fireEvent.click(screen.getByText('Compress idle gaps'));
    expect((screen.getByRole('checkbox') as HTMLInputElement).checked).toBe(true);
  });

  it('slider seeks; keyboard space toggles; highlighting applies', async () => {
    render(<ReplayPlayer sessionId="s1" api={tp} tz="UTC" createTerminal={fakeCreateTerminal} source={source} highlightRules={GENERIC_RULES} autoplay />);
    await waitFor(() => expect(screen.getByLabelText('Pause')).toBeTruthy());
    const root = document.querySelector('.tp-replay') as HTMLElement;
    fireEvent.keyDown(root, { key: ' ' });
    await screen.findByLabelText('Play');
    const slider = screen.getByLabelText('Seek') as HTMLInputElement;
    fireEvent.input(slider, { target: { value: '20000' } });
    expect(screen.getByLabelText('Timestamp').textContent).toBe('2026-03-01 10:00:20.000');
    fireEvent.change(slider, { target: { value: '20000' } });
    await waitFor(() => expect(written()).toContain('\x1b[91;1merror'));
    fireEvent.keyDown(root, { key: 'ArrowLeft' });
    fireEvent.keyDown(root, { key: 'ArrowRight' });
  });

  it('shows an error when replay is unavailable; modal helper', async () => {
    const onClose = vi.fn();
    render(<ReplayPlayer sessionId="nope" api={tp} onClose={onClose} createTerminal={fakeCreateTerminal} />);
    await screen.findByText(/Replay unavailable/);
    fireEvent.click(screen.getByText('Close'));
    expect(onClose).toHaveBeenCalled();
    cleanup();
    render(<DialogHost />);
    const p = openReplayDialog({ sessionId: 's1', api: tp, createTerminal: fakeCreateTerminal, source });
    fireEvent.click(await screen.findByLabelText('Close'));
    await p;
    expect(dialogs.value).toHaveLength(0);
  });
});
