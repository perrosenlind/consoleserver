// Dev-only in-memory mock for the Policy & Automation endpoints: approvals,
// risk rules, maintenance windows, redaction rules, triggers, notifications,
// scripts and the timeline. Wire it from mock/plugin.ts:
//   const policyMock = createPolicyMock();
//   const r = policyMock.handle(method, path, body, url.searchParams); if (r) return send(res, r.status, r.body);
// GET /approvals/stream is SSE and not handled here (the UI falls back to polling);
// policyMock.requestApproval(...) can be called from the session input route.
//
// Fixtures use RFC 5737 addresses and fake ids only.

export interface MockResult {
  status: number;
  body?: unknown;
}

type Json = Record<string, unknown>;
type Item = Json & { id: string };

function err(status: number, code: string, message: string, details?: Json): MockResult {
  return { status, body: { error: { code, message, details } } };
}

const ok = (body?: unknown, status = 200): MockResult => ({ status, body });

let seq = 0;
function id(prefix: string): string {
  seq++;
  return `${prefix}${Date.now().toString(36)}${seq.toString(36)}`;
}

function goRegex(p: string): RegExp | null {
  let flags = '';
  let src = p;
  const m = /^\(\?([is]+)\)/.exec(src);
  if (m) {
    flags += m[1];
    src = src.slice(m[0].length);
  }
  try {
    return new RegExp(src, flags);
  } catch {
    return null;
  }
}

/** A generic CRUD collection. */
class Coll {
  items: Item[];
  constructor(
    readonly prefix: string,
    init: Item[] = [],
    readonly validate?: (b: Json) => string | null,
  ) {
    this.items = init;
  }
  handle(m: string, rest: string[], body: Json, patchOnly?: (it: Item) => string[] | null): MockResult | undefined {
    if (rest.length === 0) {
      if (m === 'GET') return ok({ items: this.items });
      if (m === 'POST') {
        const e = this.validate?.(body);
        if (e) return err(400, 'invalid_argument', e);
        const it = { ...body, id: id(this.prefix), created_at: new Date().toISOString() } as Item;
        this.items.push(it);
        return ok(it, 201);
      }
      return undefined;
    }
    if (rest.length !== 1) return undefined;
    const i = this.items.findIndex((x) => x.id === rest[0]);
    if (i < 0) return err(404, 'not_found', `${this.prefix}${rest[0]} not found`);
    const cur = this.items[i]!;
    if (m === 'GET') return ok(cur);
    if (m === 'DELETE') {
      if (cur.builtin) return err(409, 'conflict', 'built-in items cannot be deleted');
      this.items.splice(i, 1);
      return ok(undefined, 204);
    }
    if (m === 'PUT' || m === 'PATCH') {
      const allowed = patchOnly?.(cur);
      if (allowed && Object.keys(body).some((k) => !allowed.includes(k))) return err(400, 'invalid_argument', `only ${allowed.join(', ')} may be changed on this item`);
      const next = m === 'PUT' ? ({ ...body, id: cur.id, builtin: cur.builtin } as Item) : ({ ...cur, ...body, id: cur.id } as Item);
      const e = this.validate?.(next);
      if (e) return err(400, 'invalid_argument', e);
      next.updated_at = new Date().toISOString();
      this.items[i] = next;
      return ok(next);
    }
    return undefined;
  }
}

export function createPolicyMock(now: () => number = Date.now) {
  const iso = (offMs = 0) => new Date(now() + offMs).toISOString();

  const approvals: Item[] = [
    {
      id: 'ap-1',
      created_at: iso(-30_000),
      expires_at: iso(4 * 60_000),
      state: 'pending',
      source: 'MCP',
      session_id: 's-demo',
      device_id: 'd-fgt-a',
      action: 'send',
      command: 'execute factoryreset',
      rule_id: 'rr-factory',
      rule_name: 'factory reset',
      context: { client: 'mcp-agent-1', remote: '192.0.2.50' },
    },
    {
      id: 'ap-2',
      created_at: iso(-10 * 60_000),
      expires_at: iso(-5 * 60_000),
      state: 'denied',
      source: 'WORKFLOW',
      device_id: 'd-sw-1',
      action: 'config.apply',
      rule_id: 'rr-cfg',
      decided_by: 'WEB:web-1',
    },
  ];

  const risk = new Coll(
    'rr-',
    [
      { id: 'rr-factory', name: 'factory reset', pattern: '(?i)^\\s*(execute\\s+)?factoryreset', scope: 'global', action: 'approval', enabled: true },
      { id: 'rr-cfg', name: 'config apply', pattern: 'action:config\\.apply', scope: 'global', action: 'approval', enabled: true },
      { id: 'vr-fgt-format', name: 'format disk', pattern: '(?i)^\\s*execute\\s+formatlogdisk', scope: 'vendor:fortinet', vendor: 'fortinet', action: 'block', enabled: true, builtin: true },
      { id: 'vr-cisco-erase', name: 'erase startup-config', pattern: '(?i)^\\s*(write\\s+erase|erase\\s+startup-config)', scope: 'vendor:cisco', vendor: 'cisco', action: 'approval', enabled: true, builtin: true },
    ],
    (b) => (!b.name ? 'name required' : !b.pattern ? 'pattern required' : !goRegex(String(b.pattern).replace(/^action:/, '')) ? 'invalid regex' : null),
  );

  const windows = new Coll(
    'mw-',
    [{ id: 'mw-sat', name: 'Saturday night', tz: 'Europe/Stockholm', weekly: [{ days: [6], start: '22:00', end: '06:00' }], enabled: true, pre_authorized_rule_ids: ['rr-cfg'], pre_authorized_actions: [], pre_authorized_sources: ['WORKFLOW'] }],
    (b) => (!b.name ? 'name required' : null),
  );

  const redaction = new Coll(
    'rd-',
    [
      { id: 'builtin.keyword', name: 'secret keyword value', pattern: '(?i)\\b(?:password|secret|psk|community)\\s+(\\S+)', scope: 'global', enabled: true, builtin: true },
      { id: 'builtin.bearer', name: 'Bearer token', pattern: '(?i)\\bbearer[\\t ]+([A-Za-z0-9\\-._~+/]+=*)', scope: 'global', enabled: true, builtin: true },
      { id: 'rd-1', name: 'FortiGate set passwd', pattern: '(?i)set passwd (\\S+)', scope: 'vendor:fortinet', enabled: true, replacement: '***' },
    ],
    (b) => (!b.name ? 'name required' : !goRegex(String(b.pattern ?? '')) ? 'invalid regex' : null),
  );

  const triggers = new Coll(
    'trg_',
    [
      { id: 'trg_panic', name: 'kernel panic', enabled: true, builtin: true, sources: ['console', 'syslog'], condition: { type: 'regex', pattern: '(?i)kernel panic' }, limits: { cooldown: '60s' }, severity: 'critical', actions: [{ type: 'create_event' }], stats: { matches: 0, fired: 0, suppressed: 0, action_errors: 0 } },
      { id: 'trg_ha', name: 'FGT HA failover', enabled: true, sources: ['console', 'syslog'], condition: { type: 'regex', pattern: 'became (primary|master)', case_insensitive: true }, scope: { vendors: ['fortinet'], syslog_hosts: ['192.0.2.*'] }, limits: { cooldown: '1m' }, severity: 'warning', actions: [{ type: 'create_event' }, { type: 'ntfy', params: { target: 'ntg_phone' } }], stats: { matches: 3, fired: 2, suppressed: 1, action_errors: 0, last_fired: iso(-3600_000) } },
    ],
    (b) => (!b.name ? 'name required' : !(b.condition as Json | undefined)?.pattern ? 'pattern required' : null),
  );

  const targets = new Coll(
    'ntg_',
    [
      { id: 'ntg_phone', name: 'phone', type: 'ntfy', enabled: true, ntfy: { server: 'https://ntfy.example.org', topic: 'csd-lab', priority: 0, tags: ['warning'], title: '[${event.severity}] ${event.type}', message: '${event.message}' } },
      { id: 'ntg_hook', name: 'ops hook', type: 'webhook', enabled: true, webhook: { method: 'POST', url: 'https://hooks.example.org/csd', headers: { 'X-Env': 'lab' }, template: '{"text":"${event.severity}: ${event.message}"}' } },
    ],
    (b) => (!b.name ? 'name required' : null),
  );
  const routes = new Coll('ntr_', [{ id: 'ntr_health', name: 'health', enabled: true, filter: { categories: ['health'], min_severity: 'warning' }, targets: ['ntg_phone'] }]);
  const deliveries: Item[] = [{ id: 'dl-1', target_id: 'ntg_phone', event_id: 'ev_0000000000000001', status: 'delivered', attempts: 1, status_code: 200, created_at: iso(-600_000) }];

  const scripts = new Coll(
    'sc-',
    [
      {
        id: 'sc-ping',
        name: 'ping sweep',
        language: 'sh',
        timeout: '30s',
        params: [
          { name: 'subnet', type: 'subnet', required: true },
          { name: 'count', type: 'integer', default: 1 },
        ],
        body: 'echo "sweeping $CSD_PARAM_SUBNET"\necho \'{"alive":3}\'',
      },
    ],
    (b) => (!b.name ? 'name required' : !b.body ? 'body required' : null),
  );
  const runs: Item[] = [];

  function requestApproval(a: { source: string; command?: string; action?: string; session_id?: string; device_id?: string; rule_id?: string }): Item {
    const ap: Item = { id: id('ap-'), created_at: iso(), expires_at: iso(5 * 60_000), state: 'pending', action: a.action ?? 'send', rule_id: a.rule_id ?? 'rr-factory', ...a };
    approvals.unshift(ap);
    return ap;
  }

  function evaluate(text: string, source: string): Json {
    const matched = risk.items.filter((r) => {
      if (!r.enabled) return false;
      const srcs = r.sources as string[] | undefined;
      if (srcs?.length && !srcs.includes(source)) return false;
      return goRegex(String(r.pattern))?.test(text) ?? false;
    });
    const order = ['block', 'approval', 'allow'];
    matched.sort((a, b) => order.indexOf(String(a.action)) - order.indexOf(String(b.action)));
    const top = matched[0];
    return { action: top ? top.action : 'allow', rule_id: top?.id, matched_rules: matched.map((r) => ({ rule_id: r.id, name: r.name, action: r.action })), reason: top ? undefined : 'no rule matched (default allow)' };
  }

  function redactText(text: string, extra: Json[] = []): { text: string; count: number } {
    let count = 0;
    let out = text;
    for (const r of [...redaction.items.filter((x) => x.enabled), ...extra]) {
      const re = goRegex(String(r.pattern));
      if (!re) continue;
      const g = new RegExp(re.source, re.flags + 'g');
      out = out.replace(g, (m0, g1: unknown) => {
        count++;
        const rep = String(r.replacement || '«redacted»');
        return typeof g1 === 'string' ? m0.replace(g1, rep) : rep;
      });
    }
    return { text: out, count };
  }

  function testTrigger(text: string, t: Json): Json {
    const c = (t.condition ?? {}) as Json;
    const p = String(c.pattern ?? '');
    const lines = text.split(/\r?\n/);
    const matches = lines.map((line) => {
      if (c.type === 'literal') {
        const hit = c.case_insensitive ? line.toLowerCase().includes(p.toLowerCase()) : line.includes(p);
        return { matched: hit, line, match: hit ? p : undefined };
      }
      const re = goRegex((c.case_insensitive ? '(?i)' : '') + p);
      const m = re?.exec(line);
      return { matched: !!m, line, match: m?.[0], groups: m ? m.slice(1) : undefined };
    });
    return { matches: matches.filter((m) => m.matched) };
  }

  function timeline(q: URLSearchParams): Json {
    const kinds = (q.get('kinds') ?? 'event,bookmark,syslog').split(',');
    const base = now();
    const all: Json[] = [];
    for (let i = 0; i < 40; i++) {
      const kind = ['event', 'bookmark', 'syslog', 'console'][i % 4]!;
      if (!kinds.includes(kind)) continue;
      all.push({
        ts: new Date(base - i * 90_000).toISOString(),
        kind,
        id: `${kind}-${i}`,
        title: kind === 'event' ? 'trigger.fired' : kind === 'bookmark' ? 'bookmark' : undefined,
        text: kind === 'syslog' ? `<134>FGT-LAB-A: link port${i % 4} down` : kind === 'console' ? 'FGT-LAB-A # get system status' : kind === 'bookmark' ? 'before upgrade' : 'HA member became primary',
        severity: kind === 'syslog' ? 'notice' : kind === 'event' ? 'warning' : undefined,
        host: kind === 'syslog' ? '192.0.2.21' : undefined,
        device_id: 'd-fgt-a',
      });
    }
    const text = q.get('q')?.toLowerCase();
    let items = text ? all.filter((x) => String(x.text ?? '').toLowerCase().includes(text)) : all;
    if (q.get('order') !== 'desc') items = items.reverse();
    const limit = Number(q.get('limit') ?? 200);
    const start = Number(q.get('cursor') ?? 0);
    const page = items.slice(start, start + limit);
    return { items: page, next_cursor: start + limit < items.length ? String(start + limit) : undefined };
  }

  function runScript(sc: Item, body: Json): Item {
    const params = (body.params ?? {}) as Json;
    const missing = ((sc.params ?? []) as Json[]).find((p) => p.required && params[String(p.name)] === undefined);
    const run: Item = {
      id: id('run-'),
      script_id: sc.id,
      state: missing ? 'failed' : 'succeeded',
      params,
      exit_code: missing ? 2 : 0,
      stdout: missing ? '' : `sweeping ${String(params.subnet ?? '')}\n{"alive":3}\n`,
      stderr: missing ? `missing required parameter ${String(missing.name)}\n` : '',
      outputs: missing ? undefined : { alive: 3 },
      started_at: iso(),
      finished_at: iso(),
    };
    runs.unshift(run);
    return run;
  }

  function handle(method: string, path: string, body: unknown, query: URLSearchParams): MockResult | undefined {
    const m = method.toUpperCase();
    const b = (body && typeof body === 'object' ? body : {}) as Json;
    const seg = path.split('/').filter(Boolean).map(decodeURIComponent);
    const [head, ...rest] = seg;

    switch (head) {
      case 'approvals': {
        for (const a of approvals) if (a.state === 'pending' && Date.parse(String(a.expires_at)) <= now()) a.state = 'expired';
        if (rest.length === 0 && m === 'GET') {
          const st = query.get('state');
          return ok({ items: st ? approvals.filter((a) => a.state === st) : approvals });
        }
        if (rest[0] === 'stream') return undefined;
        const a = approvals.find((x) => x.id === rest[0]);
        if (!a) return err(404, 'not_found', 'approval not found');
        if (rest.length === 1 && m === 'GET') return ok(a);
        if (rest.length === 2 && m === 'POST' && (rest[1] === 'approve' || rest[1] === 'deny')) {
          if (a.state !== 'pending') return err(409, 'conflict', `approval is ${String(a.state)}`);
          a.state = rest[1] === 'approve' ? 'approved' : 'denied';
          a.decided_by = 'WEB';
          a.decided_at = iso();
          if (b.comment) a.comment = b.comment;
          return ok(a);
        }
        return undefined;
      }
      case 'risk-rules':
        if (rest[0] === 'evaluate' && m === 'POST') return ok(evaluate(String(b.text ?? ''), String(b.source ?? 'WEB')));
        return risk.handle(m, rest, b, (it) => (it.builtin ? ['enabled'] : null));
      case 'maintenance-windows':
        if (rest[0] === 'active' && m === 'GET') return ok({ items: [] });
        return windows.handle(m, rest, b);
      case 'redaction-rules':
        if (rest[0] === 'test' && m === 'POST') return ok(redactText(String(b.text ?? ''), (b.rules as Json[] | undefined) ?? []));
        return redaction.handle(m, rest, b, (it) => (it.builtin ? ['enabled'] : null));
      case 'triggers': {
        if (rest[0] === 'actions' && m === 'GET') return ok({ actions: ['create_event', 'create_bookmark', 'webhook', 'ntfy', 'start_logging', 'start_pcap', 'run_macro', 'run_workflow', 'capture_incident'], dropped_fires: 0 });
        if (rest[0] === 'test' && m === 'POST') return ok(testTrigger(String(b.text ?? ''), (b.trigger ?? {}) as Json));
        if (rest.length === 2 && m === 'POST') {
          const t = triggers.items.find((x) => x.id === rest[0]);
          if (!t) return err(404, 'not_found', 'trigger not found');
          if (rest[1] === 'enable' || rest[1] === 'disable') {
            t.enabled = rest[1] === 'enable';
            return ok(t);
          }
          if (rest[1] === 'test') return ok(testTrigger(String(b.text ?? ''), t));
        }
        return triggers.handle(m, rest, b);
      }
      case 'notifications': {
        const [sub, ...r2] = rest;
        if (sub === 'targets') {
          if (r2.length === 2 && r2[1] === 'test' && m === 'POST') {
            const t = targets.items.find((x) => x.id === r2[0]);
            if (!t) return err(404, 'not_found', 'target not found');
            const d: Item = { id: id('dl-'), target_id: t.id, status: 'delivered', attempts: 1, status_code: 200, created_at: iso() };
            deliveries.unshift(d);
            return ok(d);
          }
          return targets.handle(m, r2, b);
        }
        if (sub === 'routes') return routes.handle(m, r2, b);
        if (sub === 'deliveries' && m === 'GET') {
          const tid = query.get('target_id');
          return ok({ items: tid ? deliveries.filter((d) => d.target_id === tid) : deliveries });
        }
        return undefined;
      }
      case 'scripts': {
        if (rest[0] === 'interpreters' && m === 'GET') return ok([{ language: 'sh', path: '/bin/sh', available: true }, { language: 'python', path: '', available: false }]);
        if (rest[0] === 'runs') {
          if (rest.length === 1 && m === 'GET') {
            const sid = query.get('script_id');
            return ok({ items: sid ? runs.filter((r) => r.script_id === sid) : runs });
          }
          const r = runs.find((x) => x.id === rest[1]);
          if (!r) return err(404, 'not_found', 'run not found');
          if (rest.length === 2 && m === 'GET') return ok(r);
          if (rest[2] === 'cancel' && m === 'POST') return ok(undefined, 202);
          return undefined;
        }
        if (rest.length === 2 && rest[1] === 'run' && m === 'POST') {
          const sc = scripts.items.find((x) => x.id === rest[0]);
          if (!sc) return err(404, 'not_found', 'script not found');
          return ok(runScript(sc, b));
        }
        return scripts.handle(m, rest, b);
      }
      case 'timeline':
        if (rest[0] === 'kinds') return ok({ kinds: ['event', 'bookmark', 'syslog', 'console'], default: ['event', 'bookmark', 'syslog'] });
        if (rest.length === 0 && m === 'GET') return ok(timeline(query));
        return undefined;
      case 'macros':
        if (rest.length === 0 && m === 'GET') return ok({ items: [{ id: 'mac-backup', name: 'backup config' }] });
        return undefined;
      case 'workflows':
        if (rest.length === 0 && m === 'GET') return ok({ items: [{ id: 'wf-collect', name: 'collect diagnostics' }] });
        return undefined;
    }
    return undefined;
  }

  return { handle, requestApproval, _state: () => ({ approvals, risk: risk.items, windows: windows.items, redaction: redaction.items, triggers: triggers.items, targets: targets.items, routes: routes.items, deliveries, scripts: scripts.items, runs }) };
}
