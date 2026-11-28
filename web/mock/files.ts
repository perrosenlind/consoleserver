// Dev-only fake backend for the Files and Config Management pages:
//   /files/*, /diff, /transfers, /transfer/services, /configs/*, plus
//   read-only /secrets (metadata) and /network/interfaces lookups.
//
// Wiring: mock/plugin.ts can call `filesMock().handle(req, res)` first and fall
// through when it returns false, or vite.config.ts can add `filesMockPlugin()`
// next to mockBackend(). Fixtures use RFC 5737 addresses only.

import { createHash } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Plugin } from 'vite';

type Json = Record<string, unknown>;
export interface MockResult {
  status: number;
  body?: unknown;
  text?: string;
  headers?: Record<string, string>;
}

const CATEGORIES = [
  { name: 'firmware', description: 'firmware images', protected: true },
  { name: 'configs', description: 'device configurations', protected: true },
  { name: 'pcap', description: 'packet captures', protected: false },
  { name: 'exports', description: 'exported logs and reports', protected: false },
  { name: 'scripts', description: 'scripts', protected: true },
  { name: 'bundles', description: 'diagnostic bundles', protected: false },
  { name: 'misc', description: 'other user uploads', protected: true },
];

const LANG: [RegExp, string][] = [
  [/\.ya?ml$/, 'yaml'],
  [/\.json$/, 'json'],
  [/\.(conf|cfg)$/, 'config'],
  [/\.sh$/, 'shell'],
  [/\.py$/, 'python'],
  [/\.rsc$/, 'routeros'],
  [/\.log$/, 'log'],
  [/\.toml$/, 'toml'],
];
const lang = (p: string) => LANG.find(([re]) => re.test(p))?.[1] ?? 'plaintext';
const sha256 = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');
const etagOf = (b: Buffer | string) => `"${sha256(b).slice(0, 32)}"`;
const err = (status: number, code: string, message: string, details?: Json): MockResult => ({ status, body: { error: { code, message, details } } });
const ok = (body?: unknown, status = 200): MockResult => ({ status, body });

const FGT_A = `#config-version=FGT60F-7.4.3-FW-build2573-240201:opmode=0:vdom=0
#buildno=2573
config system global
    set hostname "FGT-LAB-A"
    set timezone 28
    set admintimeout 30
end
config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
        set allowaccess ping https ssh
    next
end
config system ntp
    set ntpsync enable
    set server-mode disable
end
`;
const FGT_B = FGT_A.replace('#buildno=2573', '#buildno=2601').replace('set admintimeout 30', 'set admintimeout 60').replace('    set server-mode disable\n', '    set server-mode disable\n    set source-ip 192.0.2.1\n');

interface FileNode {
  data: Buffer;
  mtime: number;
}

interface Job {
  id: string;
  state: string;
  request: Json;
  source: string;
  bytes: number;
  total: number;
  error?: Json;
  created_at: string;
  started_at?: string;
  finished_at?: string;
}

let seq = 1;
const id = (p: string) => `${p}${(seq++).toString(36).padStart(4, '0')}`;
const iso = (t = Date.now()) => new Date(t).toISOString();

/** Line diff with modify pairing and word spans; small inputs only (mock). */
export function mockDiff(a: string, b: string, ignoreWs = false): Json {
  const L = a.replace(/\n$/, '').split('\n');
  const R = b.replace(/\n$/, '').split('\n');
  const norm = (s: string) => (ignoreWs ? s.trim().replace(/\s+/g, ' ') : s);
  const n = L.length;
  const m = R.length;
  const dp: number[][] = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i]![j] = norm(L[i]!) === norm(R[j]!) ? dp[i + 1]![j + 1]! + 1 : Math.max(dp[i + 1]![j]!, dp[i]![j + 1]!);
  const rows: Json[] = [];
  let i = 0;
  let j = 0;
  const rem: number[] = [];
  const add: number[] = [];
  const flush = () => {
    const k = Math.min(rem.length, add.length);
    for (let x = 0; x < k; x++) {
      const l = L[rem[x]!]!;
      const r = R[add[x]!]!;
      const [ls, rs] = wordSpans(l, r);
      rows.push({ op: 'modify', left_no: rem[x]! + 1, right_no: add[x]! + 1, left: l, right: r, left_spans: ls, right_spans: rs });
    }
    for (let x = k; x < rem.length; x++) rows.push({ op: 'remove', left_no: rem[x]! + 1, left: L[rem[x]!] });
    for (let x = k; x < add.length; x++) rows.push({ op: 'add', right_no: add[x]! + 1, right: R[add[x]!] });
    rem.length = 0;
    add.length = 0;
  };
  while (i < n || j < m) {
    if (i < n && j < m && norm(L[i]!) === norm(R[j]!)) {
      flush();
      rows.push({ op: 'equal', left_no: i + 1, right_no: j + 1, left: L[i], right: R[j] });
      i++;
      j++;
    } else if (j < m && (i >= n || dp[i]![j + 1]! >= dp[i + 1]![j]!)) add.push(j++);
    else rem.push(i++);
  }
  flush();
  const stats = { equal: 0, added: 0, removed: 0, modified: 0, ignored: 0 };
  for (const r of rows) {
    if (r.op === 'equal') stats.equal++;
    else if (r.op === 'add') stats.added++;
    else if (r.op === 'remove') stats.removed++;
    else stats.modified++;
  }
  return { rows, stats, identical: stats.added + stats.removed + stats.modified === 0, approximate: false };
}

function wordSpans(l: string, r: string): [Json[], Json[]] {
  const tok = (s: string) => s.match(/\w+|\s+|[^\w\s]/g) ?? [];
  const a = tok(l);
  const b = tok(r);
  let p = 0;
  while (p < a.length && p < b.length && a[p] === b[p]) p++;
  let s = 0;
  while (s < a.length - p && s < b.length - p && a[a.length - 1 - s] === b[b.length - 1 - s]) s++;
  const mk = (t: string[], op: string) => {
    const out: Json[] = [];
    const pre = t.slice(0, p).join('');
    const mid = t.slice(p, t.length - s).join('');
    const suf = t.slice(t.length - s).join('');
    if (pre) out.push({ op: 'equal', text: pre });
    if (mid) out.push({ op, text: mid });
    if (suf) out.push({ op: 'equal', text: suf });
    return out;
  };
  return [mk(a, 'remove'), mk(b, 'add')];
}

export function toUnified(d: Json, ll: string, rl: string): string {
  const rows = d.rows as Json[];
  if (d.identical) return '';
  let out = `--- ${ll}\n+++ ${rl}\n@@ @@\n`;
  for (const r of rows) {
    if (r.op === 'equal') out += ` ${String(r.left ?? '')}\n`;
    if (r.op === 'remove' || r.op === 'modify') out += `-${String(r.left ?? '')}\n`;
    if (r.op === 'add' || r.op === 'modify') out += `+${String(r.right ?? '')}\n`;
  }
  return out;
}

export class FilesMock {
  files = new Map<string, FileNode>();
  dirs = new Set<string>(CATEGORIES.map((c) => c.name));
  trash: { id: string; path: string; deleted_at: string; node?: FileNode; dir?: string[] }[] = [];
  jobs: Job[] = [];
  services = new Map<string, Json>();
  configs: Json[] = [];
  changes = new Map<string, Json>();
  cfgJobs = new Map<string, Json>();
  /** Time source (tests advance it). */
  now = () => Date.now();

  constructor() {
    const t = Date.now();
    this.put('firmware/FGT60F-v7.4.3-build2573.out', Buffer.alloc(3 * 1024 * 1024, 0), t - 86400e3 * 3);
    this.put('configs/fgt-lab-a/running.conf', FGT_B, t - 3600e3);
    this.put('scripts/backup.sh', '#!/bin/sh\nset -eu\necho "backing up $1"\n', t - 7200e3);
    this.put('scripts/check.py', 'import sys\n\nprint("ok", sys.argv[1:])\n', t - 7200e3);
    this.put('misc/notes.yaml', 'lab:\n  rack: 1\n  hosts:\n    - 192.0.2.10\n', t - 600e3);
    this.put('pcap/port1.pcap', Buffer.alloc(2048, 1), t - 3600e3);
    this.dirs.add('configs/fgt-lab-a');
    this.addConfig('d-fgta', FGT_A, 'scheduled', t - 86400e3);
    this.addConfig('d-fgta', FGT_B, 'manual', t - 3600e3);
    this.services.set('fw-tftp', {
      name: 'fw-tftp',
      protocol: 'tftp',
      state: 'running',
      persistent: false,
      listening: ['192.0.2.1:69'],
      started_at: iso(t - 600e3),
      expires_at: iso(t + 3000e3),
      downloads: 3,
      uploads: 0,
      bytes_uploaded: 0,
      config: { name: 'fw-tftp', protocol: 'tftp', interfaces: ['lab0'], root: 'firmware', duration: '1h' },
    });
  }

  put(path: string, data: Buffer | string, mtime = this.now()) {
    this.files.set(path, { data: Buffer.isBuffer(data) ? data : Buffer.from(data), mtime });
  }

  addConfig(deviceId: string, text: string, reason: string, t = this.now(), changeId = '') {
    const ts = new Date(t).toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
    const path = `configs/${deviceId}/${ts}-${reason}.conf`;
    this.dirs.add(`configs/${deviceId}`);
    this.put(path, text, t);
    const meta = {
      id: `${deviceId}~${ts}-${reason}`,
      device_id: deviceId,
      vendor: 'fortinet',
      platform: 'fortios',
      method: 'serial',
      reason,
      change_id: changeId,
      sha256: sha256(text),
      size: Buffer.byteLength(text),
      lines: text.split('\n').length - 1,
      captured_at: iso(t),
      captured_by: 'anonymous',
      path,
    };
    this.configs.unshift(meta);
    return meta;
  }

  entry(path: string) {
    const cat = path.split('/')[0]!;
    const c = CATEGORIES.find((x) => x.name === cat);
    const f = this.files.get(path);
    return {
      name: path.slice(path.lastIndexOf('/') + 1),
      path,
      dir: !f,
      symlink: false,
      size: f?.data.length ?? 0,
      mod_time: iso(f?.mtime ?? this.now()),
      mode: f ? '-rw-r-----' : 'drwxr-x---',
      category: cat,
      protected: !!c?.protected,
      language: f ? lang(path) : undefined,
    };
  }

  exists(p: string) {
    return this.files.has(p) || this.dirs.has(p);
  }

  children(dir: string): string[] {
    const pre = dir ? dir + '/' : '';
    const out = new Set<string>();
    for (const p of [...this.files.keys(), ...this.dirs]) {
      if (!p.startsWith(pre) || p === dir) continue;
      const rest = p.slice(pre.length);
      if (!rest || rest.includes('/')) continue;
      out.add(p);
    }
    return [...out].sort();
  }

  badPath(p: string): MockResult | null {
    if (p.startsWith('/') || p.split('/').some((c) => c === '..' || c.startsWith('.csd-'))) return err(400, 'invalid_argument', `invalid path ${p}`);
    return null;
  }

  // ---------------------------------------------------------------- routing

  route(method: string, path: string, q: URLSearchParams, body: Json, raw: Buffer, headers: Record<string, string | undefined>): MockResult | null {
    const seg = path.split('/').filter(Boolean).map(decodeURIComponent);
    if (seg[0] === 'files') return this.routeFiles(method, seg, q, body, raw, headers);
    if (path === '/diff' && method === 'POST') return this.routeDiff(body);
    if (seg[0] === 'transfers') return this.routeTransfers(method, seg, body);
    if (seg[0] === 'transfer' && seg[1] === 'services') return this.routeServices(method, seg.slice(2), q, body);
    if (seg[0] === 'configs') return this.routeConfigs(method, seg.slice(1), q, body);
    if (path === '/secrets' && method === 'GET')
      return ok({
        items: [
          { id: 'sec-1', name: 'fgt-admin', kind: 'password', description: 'FortiGate lab admin' },
          { id: 'sec-2', name: 'lab-sftp-key', kind: 'ssh_private_key' },
        ],
      });
    if (path === '/network/interfaces' && method === 'GET')
      return ok({
        items: [
          { name: 'eth0', role: 'uplink', addresses: [{ cidr: '198.51.100.2/24' }] },
          { name: 'lab0', role: 'lab', addresses: [{ cidr: '192.0.2.1/24' }] },
        ],
      });
    return null;
  }

  routeFiles(m: string, seg: string[], q: URLSearchParams, body: Json, raw: Buffer, h: Record<string, string | undefined>): MockResult {
    const op = seg[1] ?? '';
    const p = (q.get('path') ?? '').replace(/^\.?$/, '');
    const bad = this.badPath(p);
    if (bad) return bad;
    if (op === 'categories') return ok({ items: CATEGORIES });
    if (op === 'list') {
      if (p && !this.dirs.has(p)) return err(404, 'not_found', `${p} not found`);
      return ok({ items: this.children(p).map((c) => this.entry(c)) });
    }
    if (op === 'stat') return this.exists(p) ? ok(this.entry(p)) : err(404, 'not_found', `${p} not found`);
    if (op === 'download') {
      const f = this.files.get(p);
      if (!f) return err(404, 'not_found', `${p} not found`);
      return { status: 200, text: f.data.toString('latin1'), headers: { 'Content-Type': 'application/octet-stream', 'Content-Disposition': `attachment; filename="${p.split('/').pop()}"` } };
    }
    if (op === 'upload' && m === 'PUT') {
      if (!p.includes('/')) return err(400, 'invalid_argument', 'files must be inside a category');
      const exp = h['x-expected-sha256'];
      const sum = sha256(raw);
      if (exp && exp !== sum) return err(400, 'invalid_argument', 'sha256 mismatch', { sha256: sum });
      if (this.files.has(p) && q.get('overwrite') !== '1') return err(409, 'conflict', `${p} exists`);
      this.put(p, raw);
      return ok({ ...this.entry(p), sha256: sum }, 201);
    }
    if (op === 'mkdir' && m === 'POST') {
      const np = String(body.path ?? '');
      if (this.badPath(np) || !np.includes('/')) return err(400, 'invalid_argument', 'invalid folder path');
      if (this.exists(np)) return err(409, 'conflict', `${np} exists`);
      this.dirs.add(np);
      return ok(this.entry(np), 201);
    }
    if ((op === 'move' || op === 'rename') && m === 'POST') {
      const from = String(body.from ?? '');
      const to = String(body.to ?? '');
      if (!this.exists(from)) return err(404, 'not_found', `${from} not found`);
      if (this.badPath(to) || !to.includes('/')) return err(400, 'invalid_argument', 'invalid destination');
      if (this.exists(to) && !body.overwrite) return err(409, 'conflict', `${to} exists`);
      this.rehome(from, to);
      return ok(this.entry(to));
    }
    if (op === '' && m === 'DELETE') {
      if (!this.exists(p)) return err(404, 'not_found', `${p} not found`);
      if (!p.includes('/')) return err(400, 'invalid_argument', 'categories cannot be deleted');
      const node = this.files.get(p);
      const sub = [...this.files.keys(), ...this.dirs].filter((x) => x === p || x.startsWith(p + '/'));
      if (!node && sub.length > 1 && q.get('recursive') !== '1') return err(409, 'conflict', 'directory not empty');
      if (q.get('permanent') !== '1') this.trash.push({ id: `${iso().replace(/[-:.]/g, '')}-${id('')}`, path: p, deleted_at: iso(), node, dir: node ? undefined : sub });
      for (const x of sub) {
        this.files.delete(x);
        this.dirs.delete(x);
      }
      return { status: 204 };
    }
    if (op === 'checksum') {
      const f = this.files.get(p);
      if (!f) return err(404, 'not_found', `${p} not found`);
      const algos = (q.get('algo') ?? 'sha256').split(',');
      const out: Json = {};
      for (const a of algos) out[a] = createHash(a === 'sha256' ? 'sha256' : a === 'md5' ? 'md5' : 'sha1').update(f.data).digest('hex');
      return ok(out);
    }
    if (op === 'text') {
      if (m === 'GET') {
        const f = this.files.get(p);
        if (!f) return err(404, 'not_found', `${p} not found`);
        if (f.data.length > 5 * 1024 * 1024 || f.data.includes(0)) return err(400, 'invalid_argument', 'not editable: larger than 5 MiB or binary (NUL)');
        return { status: 200, body: { path: p, content: f.data.toString('utf8'), etag: etagOf(f.data), language: lang(p), size: f.data.length, mod_time: iso(f.mtime) }, headers: { ETag: etagOf(f.data) } };
      }
      if (m === 'PUT') {
        const content = String(body.content ?? '');
        const want = (body.etag as string | undefined) ?? h['if-match'];
        const f = this.files.get(p);
        if (want === undefined && f) return err(409, 'conflict', `${p} exists`, { current_etag: etagOf(f.data) });
        if (want && want !== '*' && (!f || etagOf(f.data) !== want)) return f ? err(409, 'conflict', 'etag mismatch', { current_etag: etagOf(f.data) }) : err(404, 'not_found', `${p} not found`);
        this.put(p, content);
        const g = this.files.get(p)!;
        return ok({ path: p, content, etag: etagOf(g.data), language: lang(p), size: g.data.length, mod_time: iso(g.mtime) });
      }
    }
    if (op === 'trash') {
      if (m === 'GET' && seg.length === 2) return ok({ items: this.trash.map(({ id: i, path, deleted_at }) => ({ id: i, path, deleted_at })) });
      if (m === 'DELETE') {
        const n = this.trash.length;
        this.trash = [];
        return ok({ removed: n });
      }
      if (m === 'POST' && seg[3] === 'restore') {
        const t = this.trash.find((x) => x.id === seg[2]);
        if (!t) return err(404, 'not_found', 'trash item not found');
        if (this.exists(t.path)) return err(409, 'conflict', `${t.path} is occupied`);
        if (t.node) this.files.set(t.path, t.node);
        else for (const d of t.dir ?? []) this.dirs.add(d);
        this.trash = this.trash.filter((x) => x !== t);
        return ok(this.entry(t.path));
      }
    }
    return err(404, 'not_found', `no route ${m} /files/${op}`);
  }

  rehome(from: string, to: string) {
    for (const [k, v] of [...this.files]) {
      if (k === from || k.startsWith(from + '/')) {
        this.files.delete(k);
        this.files.set(to + k.slice(from.length), { ...v, mtime: this.now() });
      }
    }
    for (const d of [...this.dirs]) {
      if (d === from || d.startsWith(from + '/')) {
        this.dirs.delete(d);
        this.dirs.add(to + d.slice(from.length));
      }
    }
  }

  sideText(s: Json | undefined): string | MockResult {
    if (!s) return err(400, 'invalid_argument', 'missing side');
    if (typeof s.text === 'string') return s.text;
    const f = this.files.get(String(s.path ?? ''));
    return f ? f.data.toString('utf8') : err(404, 'not_found', `${String(s.path)} not found`);
  }

  routeDiff(b: Json): MockResult {
    const l = this.sideText(b.left as Json);
    if (typeof l !== 'string') return l;
    const r = this.sideText(b.right as Json);
    if (typeof r !== 'string') return r;
    const left = b.left as Json;
    const right = b.right as Json;
    const ll = String(left.label ?? left.path ?? 'left');
    const rl = String(right.label ?? right.path ?? 'right');
    let d = mockDiff(l, r, !!b.ignore_whitespace);
    if (b.ignore_comments) {
      const re = /^\s*[#!;]/;
      const rows = (d.rows as Json[]).map((x) => (x.op !== 'equal' && re.test(String(x.left ?? x.right ?? '')) ? { ...x, ignored: true } : x));
      const stats = d.stats as Json;
      const ign = rows.filter((x) => x.ignored);
      stats.ignored = ign.length;
      for (const x of ign) {
        const k = x.op === 'add' ? 'added' : x.op === 'remove' ? 'removed' : 'modified';
        stats[k] = (stats[k] as number) - 1;
      }
      d = { ...d, rows, identical: (stats.added as number) + (stats.removed as number) + (stats.modified as number) === 0 };
    }
    if (b.format === 'unified') return ok({ unified: toUnified(d, ll, rl), stats: d.stats, identical: d.identical });
    return ok({ ...d, left_label: ll, right_label: rl });
  }

  // ------------------------------------------------------------- transfers

  tickJobs() {
    const t = this.now();
    for (const j of this.jobs) {
      if (j.state === 'queued') {
        j.state = 'running';
        j.started_at = iso(t);
      } else if (j.state === 'running') {
        j.bytes = Math.min(j.total, j.bytes + Math.round(j.total / 6));
        if (j.bytes >= j.total) {
          j.state = String(j.request.host).endsWith('.99') ? 'failed' : 'succeeded';
          if (j.state === 'failed') j.error = { code: 'unavailable', message: 'timeout waiting for data' };
          else if (j.request.direction === 'get') this.put(String(j.request.local_path), Buffer.alloc(Math.min(j.total, 4096), 3));
          j.finished_at = iso(t);
        }
      }
    }
  }

  routeTransfers(m: string, seg: string[], b: Json): MockResult {
    this.tickJobs();
    if (seg.length === 1 && m === 'GET') return ok({ items: [...this.jobs].reverse() });
    if (seg.length === 1 && m === 'POST') {
      if (!b.host || !b.remote_path || !b.local_path) return err(400, 'invalid_argument', 'host, remote_path and local_path are required');
      const j: Job = { id: id('xfer-'), state: 'queued', request: b, source: 'WEB', bytes: 0, total: 6 * 1024 * 1024, created_at: iso() };
      this.jobs.push(j);
      return ok(j, 202);
    }
    const j = this.jobs.find((x) => x.id === seg[1]);
    if (!j) return err(404, 'not_found', 'job not found');
    if (m === 'GET') return ok(j);
    if (m === 'DELETE') {
      if (j.state === 'queued' || j.state === 'running') {
        j.state = 'canceled';
        j.finished_at = iso();
      }
      return { status: 204 };
    }
    return err(404, 'not_found', 'no route');
  }

  routeServices(m: string, seg: string[], q: URLSearchParams, b: Json): MockResult {
    for (const s of this.services.values()) {
      if (s.state === 'running' && s.expires_at && new Date(String(s.expires_at)).getTime() < this.now()) s.state = 'stopped';
    }
    if (seg.length === 0 && m === 'GET') return ok({ items: [...this.services.values()] });
    if (seg.length === 0 && m === 'POST') {
      const name = String(b.name ?? '');
      if (!name) return err(400, 'invalid_argument', 'name required');
      if (this.services.has(name)) return err(409, 'conflict', `service ${name} exists`);
      const bind = (b.bind as string[] | undefined) ?? [];
      if (!b.allow_all_interfaces && bind.some((x) => /^(0\.0\.0\.0|\[?::\]?)(:|$)/.test(x))) return err(400, 'invalid_argument', 'wildcard bind needs allow_all_interfaces');
      const s: Json = { name, protocol: b.protocol, state: 'stopped', persistent: !!b.persistent, listening: [], downloads: 0, uploads: 0, bytes_uploaded: 0, upload_quota: b.upload_quota ?? 0, config: b };
      this.services.set(name, s);
      if (q.get('start') !== '0') this.startSvc(s);
      return ok(s, 201);
    }
    const s = this.services.get(seg[0] ?? '');
    if (!s) return err(404, 'not_found', 'service not found');
    if (seg.length === 1 && m === 'GET') return ok(s);
    if (seg.length === 1 && m === 'DELETE') {
      this.services.delete(String(s.name));
      return { status: 204 };
    }
    if (seg[1] === 'start' && m === 'POST') return ok(this.startSvc(s));
    if (seg[1] === 'stop' && m === 'POST') {
      s.state = 'stopped';
      s.listening = [];
      return ok(s);
    }
    return err(404, 'not_found', 'no route');
  }

  startSvc(s: Json): Json {
    const c = s.config as Json;
    const port = Number(c.port ?? { tftp: 69, http: 80, https: 443, ftp: 21, sftp: 22 }[String(c.protocol)] ?? 0);
    const bind = (c.bind as string[] | undefined) ?? ((c.interfaces as string[] | undefined) ?? []).map((i) => (i === 'eth0' ? `198.51.100.2:${port}` : `192.0.2.1:${port}`));
    s.state = 'running';
    s.listening = c.allow_all_interfaces ? [`0.0.0.0:${port}`] : bind.map((x) => (x.includes(':') ? x : `${x}:${port}`));
    s.started_at = iso(this.now());
    s.expires_at = c.persistent ? undefined : iso(this.now() + 3600e3);
    return s;
  }

  // --------------------------------------------------------------- configs

  /** Advances capture/deploy jobs one step per poll. */
  tickConfigs() {
    const t = this.now();
    for (const j of this.cfgJobs.values()) {
      if (j.state === 'succeeded' || j.state === 'failed') continue;
      if (j.state === 'queued') {
        j.state = 'running';
        j.started_at = iso(t);
        continue;
      }
      if (j.kind === 'capture') {
        const meta = this.addConfig(String(j.device_id), FGT_B, 'manual');
        j.config_id = meta.id;
        j.state = 'succeeded';
        j.finished_at = iso(t);
        continue;
      }
      const c = this.changes.get(String(j.change_id))!;
      const ev = (state: string, level: string, message: string) => (c.events as Json[]).push({ ts: iso(t), state, level, message });
      const fail = !!(c as Json & { _fail?: boolean })._fail;
      switch (c.state) {
        case 'previewed':
          c.state = 'backing_up';
          ev('backing_up', 'info', 'capturing pre-change backup');
          break;
        case 'backing_up': {
          const b = this.addConfig(String(c.device_id), FGT_B, 'pre-change', t, String(c.id));
          c.backup = { config_id: b.id, sha256: b.sha256 };
          c.state = 'deploying';
          ev('deploying', 'info', 'sending commands');
          break;
        }
        case 'deploying': {
          const cmds = ((c.preview as Json).commands as Json[]).length;
          c.deploy = { session_id: 's-07', method: 'serial', strategy: 'paste', lines_total: cmds, lines_sent: cmds, committed: true };
          c.state = 'verifying';
          ev('verifying', 'info', 'running verification');
          break;
        }
        case 'verifying':
          c.verify = {
            ok: !fail,
            checks: [
              { check: { type: 'prompt' }, ok: true, duration: 420e6 },
              { check: { type: 'ping', target: '192.0.2.10', count: 3 }, ok: !fail, message: fail ? '0/3 replies' : '3/3 replies', duration: 3100e6 },
            ],
          };
          if (fail) {
            c.state = 'failed';
            c.error = 'verification failed: ping 192.0.2.10';
            ev('failed', 'error', String(c.error));
          } else {
            c.state = 'succeeded';
            ev('succeeded', 'info', 'change applied and verified');
            j.state = 'succeeded';
            j.finished_at = iso(t);
          }
          break;
        case 'failed':
          c.state = 'rolling_back';
          ev('rolling_back', 'warning', 'rolling back over serial');
          break;
        case 'rolling_back':
          c.rollback = { path: 'generic', session_id: 's-07', method: 'serial', config_id: (c.backup as Json).config_id, ok: true, message: 'pre-change config re-sent', commands: ['config system global', 'set admintimeout 60', 'end'], verify: { ok: true, checks: [{ check: { type: 'prompt' }, ok: true, duration: 300e6 }] } };
          c.state = 'rolled_back';
          ev('rolled_back', 'info', 'rollback verified');
          j.state = 'failed';
          j.error = { code: 'internal', message: String(c.error) };
          j.finished_at = iso(t);
          break;
      }
      c.updated_at = iso(t);
    }
  }

  routeConfigs(m: string, seg: string[], q: URLSearchParams, b: Json): MockResult {
    this.tickConfigs();
    const strip = (c: Json) => {
      const { _fail: _f, ...pub } = c as Json & { _fail?: boolean };
      return pub;
    };
    if (seg[0] === 'captured') {
      if (seg.length === 1) return ok({ items: this.configs.filter((c) => !q.get('device_id') || c.device_id === q.get('device_id')) });
      const c = this.configs.find((x) => x.id === seg[1]);
      if (!c) return err(404, 'not_found', 'config not found');
      if (seg[2] === 'content') {
        const f = this.files.get(String(c.path));
        return { status: 200, text: f?.data.toString('utf8') ?? '', headers: { 'Content-Type': 'text/plain; charset=utf-8', 'X-Config-SHA256': String(c.sha256) } };
      }
      return ok(c);
    }
    if (seg[0] === 'capture' && m === 'POST') {
      const busy = [...this.cfgJobs.values()].find((j) => j.device_id === b.device_id && (j.state === 'queued' || j.state === 'running'));
      if (busy) return err(409, 'conflict', 'a job is already running for this device', { job_id: busy.id });
      const j = { id: id('job-'), kind: 'capture', device_id: b.device_id, state: 'queued', created_at: iso() };
      this.cfgJobs.set(j.id, j);
      return ok(j, 202);
    }
    if (seg[0] === 'preview' && m === 'POST') {
      let content = typeof b.content === 'string' ? b.content : '';
      if (b.config_id) {
        const c = this.configs.find((x) => x.id === b.config_id);
        if (!c) return err(404, 'not_found', 'config not found');
        content = this.files.get(String(c.path))?.data.toString('utf8') ?? '';
      }
      if (!content.trim()) return err(400, 'invalid_argument', 'empty candidate');
      const base = this.configs.find((x) => x.device_id === b.device_id && x.reason !== 'candidate');
      const baseText = base ? (this.files.get(String(base.path))?.data.toString('utf8') ?? '') : '';
      const d = mockDiff(baseText, content);
      const lines = content.split('\n').filter((l) => l.trim() && !/^\s*#/.test(l));
      const commands = lines.map((l, i) => ({
        index: i,
        phase: 'config',
        command: l.trim(),
        risk: /execute (factoryreset|reboot)|format/.test(l) ? { action: 'block', rule_id: 'r-destructive', reason: 'destructive command' } : /^\s*(purge|delete)\b|set admin-?password/.test(l) ? { action: 'approval', rule_id: 'r-admin', reason: 'admin settings change' } : { action: 'allow' },
      }));
      const blocked = commands.filter((c) => c.risk.action === 'block').length;
      const approval = commands.filter((c) => c.risk.action === 'approval').length;
      const chId = id('chg_');
      const change: Json & { _fail?: boolean } = {
        id: chId,
        device_id: b.device_id,
        vendor: 'fortinet',
        session_id: 's-07',
        principal: { name: 'anonymous', source: 'WEB' },
        state: 'previewed',
        created_at: iso(),
        updated_at: iso(),
        preview: {
          device_id: b.device_id,
          vendor: 'fortinet',
          platform: 'fortios',
          session_id: 's-07',
          method: 'serial',
          target: `${String(b.device_id)} via CONSOLE-07 (serial 9600 8N1)`,
          strategy: b.strategy ?? 'paste',
          operation: 'merge candidate into running config (line by line)',
          candidate_id: `${String(b.device_id)}~candidate`,
          candidate_sha256: sha256(content),
          candidate_lines: content.split('\n').length - 1,
          base_config_id: base?.id,
          base_captured_at: base?.captured_at,
          diff: { unified: toUnified(d, 'running', 'candidate'), added: (d.stats as Json).added, removed: (d.stats as Json).removed, unchanged: (d.stats as Json).equal },
          commands,
          commands_total: commands.length,
          risk: { highest: blocked ? 'block' : approval ? 'approval' : 'allow', blocked, approval, rules: [...new Set(commands.map((c) => c.risk.rule_id).filter(Boolean))] },
          estimated_duration: `${Math.max(2, Math.round(commands.length * 0.25))}s`,
          verification: (b.verification as Json[] | undefined) ?? [{ type: 'prompt' }],
          save: !!b.save,
          warnings: base ? [] : ['no previous capture: diff is against an empty config'],
          generated_at: iso(),
        },
        backup: {},
        events: [{ ts: iso(), state: 'previewed', level: 'info', message: 'previewed' }],
        _fail: /fail/.test(content),
      };
      this.changes.set(chId, change);
      return ok(strip(change), 201);
    }
    if (seg[0] === 'deploy' && m === 'POST') {
      const c = this.changes.get(String(b.change_id));
      if (!c) return err(404, 'not_found', 'change not found');
      const running = [...this.cfgJobs.values()].find((j) => j.change_id === c.id || (j.device_id === c.device_id && (j.state === 'queued' || j.state === 'running')));
      if (c.state !== 'previewed' || running) return err(409, 'conflict', 'change already deployed or a job is running', running ? { job_id: running.id } : undefined);
      const risk = (c.preview as Json).risk as Json;
      if ((risk.blocked as number) > 0) return err(403, 'risk_blocked', 'blocked by risk policy');
      if ((risk.approval as number) > 0 && !b.approval_id) {
        const ap = id('apr_');
        c.approval_id = ap;
        return err(202, 'approval_required', 'config.apply needs approval', { approval_id: ap });
      }
      if (b.acknowledge_no_backup && !String(b.no_backup_reason ?? '').trim()) return err(400, 'invalid_argument', 'no_backup_reason required');
      const j = { id: id('job-'), kind: 'deploy', device_id: c.device_id, change_id: c.id, state: 'queued', created_at: iso() };
      this.cfgJobs.set(j.id, j);
      return ok(j, 202);
    }
    if (seg[0] === 'changes') {
      if (seg.length === 1) return ok({ items: [...this.changes.values()].filter((c) => !q.get('device_id') || c.device_id === q.get('device_id')).reverse().map(strip) });
      const c = this.changes.get(seg[1] ?? '');
      return c ? ok(strip(c)) : err(404, 'not_found', 'change not found');
    }
    if (seg[0] === 'jobs') {
      if (seg.length === 1) return ok({ items: [...this.cfgJobs.values()] });
      const j = this.cfgJobs.get(seg[1] ?? '');
      return j ? ok(j) : err(404, 'not_found', 'job not found');
    }
    return err(404, 'not_found', 'no route');
  }

  // ------------------------------------------------------------------ http

  async handle(req: IncomingMessage, res: ServerResponse): Promise<boolean> {
    const url = new URL(req.url ?? '/', 'http://mock');
    if (!url.pathname.startsWith('/api/v1/')) return false;
    const path = url.pathname.replace(/^\/api\/v1/, '');
    const first = path.split('/')[1] ?? '';
    if (!['files', 'diff', 'transfers', 'transfer', 'configs', 'secrets', 'network'].includes(first)) return false;
    const chunks: Buffer[] = [];
    let size = 0;
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      for await (const c of req) {
        size += (c as Buffer).length;
        if (size > 64 << 20) break;
        chunks.push(c as Buffer);
      }
    }
    const raw = Buffer.concat(chunks);
    let body: Json = {};
    if ((req.headers['content-type'] ?? '').includes('json') && raw.length) {
      try {
        body = JSON.parse(raw.toString('utf8')) as Json;
      } catch {
        body = {};
      }
    }
    const hdr: Record<string, string | undefined> = {};
    for (const [k, v] of Object.entries(req.headers)) hdr[k] = Array.isArray(v) ? v[0] : v;
    const r = this.route(req.method ?? 'GET', path, url.searchParams, body, raw, hdr);
    if (!r) return false;
    res.statusCode = r.status;
    for (const [k, v] of Object.entries(r.headers ?? {})) res.setHeader(k, v);
    if (r.text !== undefined) res.end(r.text);
    else if (r.body !== undefined) {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(r.body));
    } else res.end();
    return true;
  }
}

export function filesMock(): FilesMock {
  return new FilesMock();
}

/** Standalone Vite plugin; add before mockBackend() so it sees requests first. */
export function filesMockPlugin(): Plugin {
  const st = new FilesMock();
  return {
    name: 'csd-files-mock',
    apply: 'serve',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        st.handle(req, res).then(
          (handled) => !handled && next(),
          (e: unknown) => next(e),
        );
      });
    },
  };
}
