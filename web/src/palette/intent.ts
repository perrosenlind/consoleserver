// Offline natural-language intent parser for the command palette (§27).
// Pure and deterministic: (text, catalog) -> sequence of existing actions.
// No AI, no network. Example:
//   "open both FortiGates in grid and start logging"
//   -> [open{FGT-LAB-A, FGT-LAB-B, layout grid}, logging{on, targets: opened}]

export interface CatalogDevice {
  id: string;
  name: string;
  groups?: string[];
  vendor?: string;
  platform?: string;
  hostname?: string;
}
export interface CatalogGroup {
  id: string;
  name: string;
}
export interface CatalogAdapter {
  id: string;
  name: string;
  deviceId?: string;
}

export interface Catalog {
  devices: CatalogDevice[];
  groups: CatalogGroup[];
  adapters: CatalogAdapter[];
}

export interface EntityRef {
  kind: 'device' | 'adapter';
  id: string;
  name: string;
}

export type LayoutHint = { kind: 'grid'; rows?: number; cols?: number } | { kind: 'split'; dir: 'row' | 'column' } | { kind: 'tabs' };

export type ViewId =
  | 'adapters'
  | 'devices'
  | 'sessions'
  | 'workspaces'
  | 'events'
  | 'usb'
  | 'health'
  | 'terminals'
  | 'workflow-editor'
  | 'configs'
  | 'network'
  | 'files'
  | 'ops'
  | 'approvals'
  | 'policy'
  | 'captures'
  | 'settings';

export type TargetSet = EntityRef[] | 'current' | 'opened' | 'all';

export type IntentAction =
  | { type: 'open'; targets: EntityRef[]; layout?: LayoutHint }
  | { type: 'close'; targets: TargetSet }
  | { type: 'logging'; on: boolean; targets: TargetSet }
  | { type: 'bookmark'; comment: string; targets: TargetSet }
  | { type: 'broadcast'; on: boolean | 'toggle'; targets?: TargetSet }
  | { type: 'layout'; layout: LayoutHint }
  | { type: 'view'; view: ViewId };

export interface IntentResult {
  actions: IntentAction[];
  warnings: string[];
}

// ---------------------------------------------------------------------------

const STOP = new Set([
  'the', 'a', 'an', 'in', 'on', 'to', 'with', 'of', 'my', 'for', 'please', 'me', 'into', 'as', 'at', 'up', 'from',
  'terminal', 'terminals', 'console', 'consoles', 'session', 'sessions', 'device', 'devices', 'port', 'ports',
  'window', 'windows', 'it', 'them', 'those', 'these', 'this', 'that', 'now', 'mode', 'layout', 'view', 'page',
]);

const VERBS = {
  open: new Set(['open', 'connect', 'attach', 'launch', 'show', 'start', 'bring']),
  close: new Set(['close', 'kill', 'disconnect', 'detach', 'end', 'exit', 'quit']),
  log: new Set(['log', 'logs', 'logging', 'record', 'recording', 'capture']),
  on: new Set(['start', 'enable', 'begin', 'on', 'resume', 'turn']),
  off: new Set(['stop', 'disable', 'off', 'end', 'pause', 'halt', 'cancel']),
  bookmark: new Set(['bookmark', 'mark', 'annotate', 'note', 'flag']),
  broadcast: new Set(['broadcast', 'bcast', 'multicast', 'sync']),
  toggle: new Set(['toggle', 'flip', 'switch']),
  goto: new Set(['go', 'goto', 'view', 'navigate', 'show', 'open', 'display']),
};

const VIEW_WORDS: Record<string, ViewId> = {
  adapters: 'adapters', adapter: 'adapters', ports: 'adapters', serial: 'adapters',
  devices: 'devices', device: 'devices', groups: 'devices', group: 'devices', inventory: 'devices',
  sessions: 'sessions', session: 'sessions',
  workspaces: 'workspaces', workspace: 'workspaces',
  events: 'events', event: 'events', log: 'events', audit: 'events',
  usb: 'usb', topology: 'usb', tree: 'usb', hubs: 'usb',
  health: 'health', status: 'health', system: 'health',
  terminals: 'terminals', terminal: 'terminals', consoles: 'terminals',
  macros: 'workflow-editor', macro: 'workflow-editor',
  configs: 'configs', config: 'configs', configurations: 'configs', deploy: 'configs',
  workflows: 'workflow-editor', workflow: 'workflow-editor', automation: 'workflow-editor',
  approvals: 'approvals', approval: 'approvals', operations: 'ops',
  policy: 'policy', policies: 'policy', redaction: 'policy',
  network: 'network', interfaces: 'network', dhcp: 'network', dns: 'network',
  files: 'files', file: 'files', firmware: 'files',
  captures: 'captures', capture: 'captures', pcap: 'captures',
  settings: 'settings', preferences: 'settings', shortcuts: 'settings',
};

const NUMBERS: Record<string, number> = { one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, both: 2, pair: 2 };

export function norm(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]/g, '');
}

export function singular(s: string): string {
  if (s.length > 4 && s.endsWith('ies')) return s.slice(0, -3) + 'y';
  if (s.length > 4 && /(sh|ch|x|ss)es$/.test(s)) return s.slice(0, -2);
  if (s.length > 3 && s.endsWith('s') && !s.endsWith('ss')) return s.slice(0, -1);
  return s;
}

export function editDistance(a: string, b: string, max = 2): number {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let diag = prev[0]!;
    prev[0] = i;
    let rowMin = prev[0];
    for (let j = 1; j <= b.length; j++) {
      const tmp = prev[j]!;
      prev[j] = Math.min(prev[j]! + 1, prev[j - 1]! + 1, diag + (a[i - 1] === b[j - 1] ? 0 : 1));
      diag = tmp;
      rowMin = Math.min(rowMin, prev[j]!);
    }
    if (rowMin > max) return max + 1;
  }
  return prev[b.length]!;
}

interface Token {
  raw: string;
  w: string; // lowercase word, punctuation trimmed (hyphens kept)
  n: string; // normalized alnum
}

export function tokenize(text: string): Token[] {
  return text
    .split(/\s+/)
    .map((raw) => {
      const w = raw.toLowerCase().replace(/^[^a-z0-9×]+|[^a-z0-9×]+$/g, '');
      return { raw, w, n: norm(w) };
    })
    .filter((t) => t.w.length > 0);
}

/** Split into clauses on and/then/commas/semicolons, protecting quoted text. */
export function splitClauses(text: string): { text: string; quoted: string | null }[] {
  const quotes: string[] = [];
  const masked = text.replace(/"([^"]*)"|'([^']*)'|“([^”]*)”/g, (_m, a, b, c) => {
    quotes.push(String(a ?? b ?? c ?? ''));
    return ` \u0000${quotes.length - 1}\u0000 `;
  });
  return masked
    .split(/\s*(?:[,;]|\band\b|\bthen\b|\balso\b|&)\s*/i)
    .map((c) => c.trim())
    .filter(Boolean)
    .map((c) => {
      let quoted: string | null = null;
      const t = c.replace(/\u0000(\d+)\u0000/g, (_m, i) => {
        quoted = quotes[Number(i)] ?? '';
        return ' ';
      });
      return { text: t.trim(), quoted };
    });
}

type Match = { refs: EntityRef[]; quality: number; label: string };

class Resolver {
  constructor(private readonly c: Catalog) {}

  private devRef(d: CatalogDevice): EntityRef {
    return { kind: 'device', id: d.id, name: d.name };
  }

  private groupMembers(g: CatalogGroup): EntityRef[] {
    return this.c.devices.filter((d) => d.groups?.some((x) => x === g.id || norm(x) === norm(g.name))).map((d) => this.devRef(d));
  }

  /** Resolve a normalized phrase to entities. quality: 3 exact name, 2 group/platform, 1 fuzzy. */
  resolve(phrase: string): Match | null {
    if (phrase.length < 2) return null;
    const forms = [...new Set([phrase, singular(phrase)])];
    for (const f of forms) {
      const d = this.c.devices.find((x) => norm(x.name) === f || (x.hostname && norm(x.hostname) === f));
      if (d) return { refs: [this.devRef(d)], quality: 3, label: d.name };
      const a = this.c.adapters.find((x) => norm(x.name) === f);
      if (a) return { refs: [{ kind: 'adapter', id: a.id, name: a.name }], quality: 3, label: a.name };
    }
    for (const f of forms) {
      const g = this.c.groups.find((x) => norm(x.name) === f || singular(norm(x.name)) === f);
      if (g) return { refs: this.groupMembers(g), quality: 2, label: `group ${g.name}` };
    }
    for (const f of forms) {
      const byPlat = this.c.devices.filter((x) => (x.platform && norm(x.platform) === f) || (x.vendor && norm(x.vendor) === f));
      if (byPlat.length) return { refs: byPlat.map((d) => this.devRef(d)), quality: 2, label: f };
    }
    if (phrase.length >= 4) {
      // Unique name prefix ("fgtlaba" from "fgt-lab-a" typed as "fgtlab-a" etc.) or small typo.
      const pref = this.c.devices.filter((x) => norm(x.name).startsWith(phrase));
      if (pref.length === 1) return { refs: [this.devRef(pref[0]!)], quality: 1, label: pref[0]!.name };
      const apref = this.c.adapters.filter((x) => norm(x.name).startsWith(phrase));
      if (apref.length === 1 && pref.length === 0) return { refs: [{ kind: 'adapter', id: apref[0]!.id, name: apref[0]!.name }], quality: 1, label: apref[0]!.name };
    }
    if (phrase.length >= 5) {
      const s = singular(phrase);
      const gd = this.c.groups.find((x) => editDistance(singular(norm(x.name)), s, 1) <= 1);
      if (gd) return { refs: this.groupMembers(gd), quality: 1, label: `group ${gd.name}` };
      const dd = this.c.devices.filter((x) => editDistance(norm(x.name), phrase, 1) <= 1);
      if (dd.length === 1) return { refs: [this.devRef(dd[0]!)], quality: 1, label: dd[0]!.name };
      const pd = this.c.devices.filter((x) => x.platform && editDistance(norm(x.platform), s, 1) <= 1);
      if (pd.length) return { refs: pd.map((d) => this.devRef(d)), quality: 1, label: s };
    }
    return null;
  }
}

interface ClauseInfo {
  tokens: Token[];
  entities: EntityRef[];
  entityLabels: string[];
  quantity: number | 'all' | null;
  grid: { rows?: number; cols?: number } | null;
  layout: LayoutHint | null;
  words: Set<string>;
  quoted: string | null;
  text: string;
}

function dedupe(refs: EntityRef[]): EntityRef[] {
  const seen = new Set<string>();
  return refs.filter((r) => {
    const k = r.kind + ':' + r.id;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function analyze(text: string, quoted: string | null, r: Resolver, warnings: string[]): ClauseInfo {
  const tokens = tokenize(text);
  const words = new Set(tokens.map((t) => t.w));
  const used = new Array(tokens.length).fill(false) as boolean[];
  let entities: EntityRef[] = [];
  const entityLabels: string[] = [];
  let quantity: number | 'all' | null = null;
  let grid: { rows?: number; cols?: number } | null = null;
  let layout: LayoutHint | null = null;

  // Grid sizes: "2x2", "2×3", "3 by 2"
  tokens.forEach((t, i) => {
    const m = /^(\d)\s*[x×*]\s*(\d)$/.exec(t.w);
    if (m) {
      grid = { rows: Number(m[1]), cols: Number(m[2]) };
      used[i] = true;
    } else if (/^\d$/.test(t.w) && tokens[i + 1]?.w === 'by' && /^\d$/.test(tokens[i + 2]?.w ?? '')) {
      grid = { rows: Number(t.w), cols: Number(tokens[i + 2]!.w) };
      used[i] = used[i + 1] = used[i + 2] = true;
    }
  });

  // Entities: greedy longest n-gram (up to 4 tokens) exact/structured match.
  for (let i = 0; i < tokens.length; i++) {
    if (used[i]) continue;
    for (let n = Math.min(4, tokens.length - i); n >= 1; n--) {
      const slice = tokens.slice(i, i + n);
      if (slice.some((_, k) => used[i + k])) continue;
      if (n === 1 && (STOP.has(slice[0]!.w) || isKeyword(slice[0]!.w))) break;
      const phrase = slice.map((t) => t.n).join('');
      const m = r.resolve(phrase);
      if (m && (n > 1 ? m.quality >= 2 : true)) {
        for (let k = 0; k < n; k++) used[i + k] = true;
        if (m.refs.length === 0) warnings.push(`${m.label} has no members`);
        entities.push(...m.refs);
        entityLabels.push(m.label);
        break;
      }
    }
  }
  entities = dedupe(entities);

  for (const t of tokens) {
    if (t.w === 'all' || t.w === 'every' || t.w === 'everything') quantity = 'all';
    else if (NUMBERS[t.w] !== undefined && quantity === null) quantity = NUMBERS[t.w]!;
  }

  if (words.has('grid') || words.has('tile') || words.has('tiled') || grid) {
    layout = { kind: 'grid', ...(grid ?? {}) };
  } else if (words.has('split') || (words.has('side') && words.has('by')) || words.has('beside')) {
    const vertical = words.has('vertical') || words.has('vertically') || words.has('stacked') || words.has('stack') || words.has('below') || words.has('above');
    layout = { kind: 'split', dir: vertical ? 'column' : 'row' };
  } else if (words.has('stacked') || words.has('stack')) {
    layout = { kind: 'split', dir: 'column' };
  } else if (words.has('tab') || words.has('tabs')) {
    layout = { kind: 'tabs' };
  }

  return { tokens, entities, entityLabels, quantity, grid, layout, words, quoted, text };
}

const KEYWORDS = new Set<string>([
  ...Object.values(VERBS).flatMap((s) => [...s]),
  'grid', 'tile', 'tiled', 'split', 'side', 'by', 'beside', 'vertical', 'vertically', 'horizontal', 'horizontally',
  'stacked', 'stack', 'tab', 'tabs', 'all', 'every', 'everything', 'both', 'pair', 'one', 'two', 'three', 'four', 'five', 'six',
  'below', 'above', 'new',
]);

function isKeyword(w: string): boolean {
  return KEYWORDS.has(w);
}

function has(words: Set<string>, set: Set<string>): boolean {
  for (const w of words) if (set.has(w)) return true;
  return false;
}

function applyQuantity(info: ClauseInfo, warnings: string[]): EntityRef[] {
  const q = info.quantity;
  if (typeof q === 'number' && info.entities.length !== q && info.entities.length > 0) {
    warnings.push(`expected ${q} target${q === 1 ? '' : 's'} for "${info.text}", found ${info.entities.length}`);
    if (info.entities.length > q) return info.entities.slice(0, q);
  }
  return info.entities;
}

function bookmarkComment(info: ClauseInfo): string {
  if (info.quoted !== null) return info.quoted.trim();
  const raw = info.text.split(/\s+/);
  const idx = raw.findIndex((w) => VERBS.bookmark.has(w.toLowerCase().replace(/[^a-z]/g, '')));
  let rest = raw.slice(idx + 1);
  while (rest.length && /^(here|it|this|with|comment|saying|as|)$/i.test(rest[0]!.replace(/[^a-z]/gi, ''))) rest = rest.slice(1);
  return rest.join(' ').trim();
}

/** Parse a palette phrase into actions. */
export function parseIntent(text: string, catalog: Catalog): IntentResult {
  const r = new Resolver(catalog);
  const warnings: string[] = [];
  const actions: IntentAction[] = [];
  let lastVerb: 'open' | 'close' | null = null;
  let openedSomething = false;

  for (const clause of splitClauses(text)) {
    const info = analyze(clause.text, clause.quoted, r, warnings);
    const w = info.words;
    if (info.tokens.length === 0 && info.quoted === null) continue;
    const isLog = has(w, VERBS.log) && !(w.has('capture') && !w.has('log') && !w.has('logging'));
    const isOff = has(w, VERBS.off);
    const prevOpened = (): TargetSet => (openedSomething ? 'opened' : 'current');
    const tset = (): TargetSet => (info.quantity === 'all' && info.entities.length === 0 ? 'all' : info.entities.length ? applyQuantity(info, warnings) : prevOpened());

    if (isLog && !has(w, VERBS.bookmark)) {
      actions.push({ type: 'logging', on: !isOff, targets: tset() });
      lastVerb = null;
      continue;
    }
    if (has(w, VERBS.bookmark)) {
      actions.push({ type: 'bookmark', comment: bookmarkComment(info), targets: info.entities.length ? info.entities : 'current' });
      lastVerb = null;
      continue;
    }
    if (has(w, VERBS.broadcast)) {
      const on: boolean | 'toggle' = has(w, VERBS.toggle) ? 'toggle' : isOff ? false : true;
      const a: IntentAction = { type: 'broadcast', on };
      if (on !== false) {
        if (info.entities.length) a.targets = applyQuantity(info, warnings);
        else if (info.quantity === 'all') a.targets = 'all';
        else if (openedSomething) a.targets = 'opened';
      }
      actions.push(a);
      lastVerb = null;
      continue;
    }
    if (has(w, VERBS.close) && !(w.has('end') && isLog)) {
      actions.push({ type: 'close', targets: info.entities.length ? applyQuantity(info, warnings) : info.quantity === 'all' ? 'all' : 'current' });
      lastVerb = 'close';
      continue;
    }

    const hasOpenVerb = has(w, VERBS.open);
    const viewWord = info.tokens.map((t) => VIEW_WORDS[t.w]).find((v) => v !== undefined);
    if (info.entities.length > 0 && (hasOpenVerb || lastVerb === 'open' || lastVerb === null)) {
      if (lastVerb === 'close' && !hasOpenVerb) {
        const prev = actions[actions.length - 1];
        if (prev?.type === 'close' && Array.isArray(prev.targets)) prev.targets = dedupe([...prev.targets, ...info.entities]);
        continue;
      }
      const targets = applyQuantity(info, warnings);
      const prev = actions[actions.length - 1];
      if (!hasOpenVerb && prev?.type === 'open') {
        prev.targets = dedupe([...prev.targets, ...targets]);
        if (info.layout) prev.layout = info.layout;
      } else {
        const a: IntentAction = { type: 'open', targets };
        if (info.layout) a.layout = info.layout;
        actions.push(a);
      }
      openedSomething = true;
      lastVerb = 'open';
      continue;
    }
    if (info.entities.length > 0 && lastVerb === 'close') {
      const prev = actions[actions.length - 1];
      if (prev?.type === 'close' && Array.isArray(prev.targets)) prev.targets = dedupe([...prev.targets, ...info.entities]);
      continue;
    }
    if (info.layout) {
      const prev = actions[actions.length - 1];
      if (prev?.type === 'open' && !hasOpenVerb) prev.layout = info.layout;
      else actions.push({ type: 'layout', layout: info.layout });
      continue;
    }
    if (viewWord && (has(w, VERBS.goto) || info.tokens.length <= 2)) {
      actions.push({ type: 'view', view: viewWord });
      lastVerb = null;
      continue;
    }
    if (hasOpenVerb && info.entities.length === 0) {
      if (info.entityLabels.length > 0) continue; // matched, but empty (already warned)
      const rest = info.tokens.filter((t) => !STOP.has(t.w) && !isKeyword(t.w)).map((t) => t.raw);
      warnings.push(rest.length ? `no device, group or adapter matches "${rest.join(' ')}"` : `nothing to open in "${info.text}"`);
      continue;
    }
    warnings.push(`did not understand "${info.text}"`);
  }
  return { actions, warnings };
}

/** One-line human description of an action (palette preview). */
export function describeAction(a: IntentAction): string {
  const t = (s: TargetSet | undefined) =>
    s === undefined ? 'selected panes' : s === 'current' ? 'current terminal' : s === 'opened' ? 'those terminals' : s === 'all' ? 'all terminals' : s.map((x) => x.name).join(', ');
  const lay = (l: LayoutHint) => (l.kind === 'grid' ? `grid${l.rows ? ` ${l.rows}×${l.cols}` : ''}` : l.kind === 'split' ? (l.dir === 'row' ? 'side by side' : 'stacked') : 'tabs');
  switch (a.type) {
    case 'open':
      return `Open ${t(a.targets) || 'nothing'}${a.layout ? ` in ${lay(a.layout)}` : ''}`;
    case 'close':
      return `Close ${t(a.targets)}`;
    case 'logging':
      return `${a.on ? 'Start' : 'Stop'} logging on ${t(a.targets)}`;
    case 'bookmark':
      return `Bookmark ${t(a.targets)}${a.comment ? `: “${a.comment}”` : ''}`;
    case 'broadcast':
      return a.on === 'toggle' ? 'Toggle broadcast' : a.on ? `Broadcast to ${t(a.targets)}` : 'Stop broadcast';
    case 'layout':
      return `Layout: ${lay(a.layout)}`;
    case 'view':
      return `Go to ${a.view}`;
  }
}
