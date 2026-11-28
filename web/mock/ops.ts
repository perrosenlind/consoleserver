// Dev-only fake backend for the Operations section (health dashboard, storage,
// backup, diagnostics, updates, plugins, system services).
//
// Wire it in mock/plugin.ts before the main handler:
//   import { opsMiddleware } from './ops.ts';
//   server.middlewares.use(opsMiddleware());
//
// Fixtures use RFC 5737 addresses and fake identifiers only.

import type { IncomingMessage, ServerResponse } from 'node:http';

type Json = Record<string, unknown>;
export interface MockReply {
  status: number;
  body?: unknown;
  /** Binary download (Content-Disposition attachment). */
  file?: { name: string; type: string; data: Buffer };
}

const H = 3600_000;
const ok = (body?: unknown, status = 200): MockReply => ({ status, body });
const fail = (status: number, code: string, message: string): MockReply => ({ status, body: { error: { code, message } } });

function series(now: number, base: number, amp: number, n = 288): [number, number][] {
  const out: [number, number][] = [];
  for (let i = 0; i < n; i++) {
    const t = now - (n - 1 - i) * 5 * 60_000;
    out.push([Math.floor(t / 1000), Math.round((base + amp * Math.sin(i / 18) + amp * 0.3 * Math.sin(i / 3)) * 10) / 10]);
  }
  return out;
}

const STEPS = ['staged', 'backing_up', 'installing', 'activating', 'health_gate', 'committed'];

interface Job {
  id: string;
  kind: string;
  state: string;
  step: string;
  progress: number;
  message: string;
  started_at: string;
  finished_at?: string;
  backup_id?: string;
  health?: { check: string; status: string }[];
  ticks: number;
  to?: string;
  reboot_required?: boolean;
}

export class OpsMock {
  now: () => number;
  /** internal/app/health.Thresholds (JSON tags). */
  thresholds: Json = {
    temp_warn_c: 70,
    temp_crit_c: 80,
    temp_hysteresis_c: 3,
    mem_avail_warn_mib: 100,
    mem_avail_crit_mib: 50,
    mem_hysteresis_mib: 10,
    disk_warn_pct: 85,
    disk_crit_pct: 95,
    disk_hysteresis_pct: 2,
    cpu_warn_pct: 90,
    cpu_hysteresis_pct: 5,
    sustain: 3,
    undervoltage: true,
    undervoltage_occurred: true,
    throttling: true,
    usb_instability: true,
    adapter_flap_count: 5,
    adapter_flap_window: '10m0s',
    agent_failures: 3,
    notify_targets: [],
    notify_min_severity: 'warning',
  };

  targets: Json[] = [
    { id: 'local', name: 'SD card', kind: 'local', mount_point: '/var/lib/csd' },
    { id: 'ssd', name: 'USB SSD', kind: 'ssd', mount_point: '/var/lib/csd/mnt/ssd', source: 'UUID=0000-MOCK', options: ['noatime'] },
    { id: 'nas', name: 'Lab NAS', kind: 'smb', mount_point: '/var/lib/csd/mnt/nas', source: '//192.0.2.20/csd', credential_ref: 'sec-nas-01', options: ['vers=3.0'] },
  ];
  routes: Json[] = [
    { category: 'logs', target_id: 'ssd' },
    { category: 'pcap', target_id: 'ssd', subdir: 'captures' },
    { category: 'backups', target_id: 'nas' },
  ];
  policies: Json[] = [
    { category: 'logs', max_age: '720h0m0s', quota_bytes: 4 << 30, rotate_size: 64 << 20, purge_above_disk_percent: 85, protected: false },
    { category: 'pcap', max_age: '336h0m0s', quota_bytes: 2 << 30, purge_above_disk_percent: 80, protected: false },
    { category: 'firmware', quota_bytes: 8 << 30, protected: true },
    { category: 'backups', protected: true },
    { category: 'histories', max_age: '2160h0m0s', protected: false },
    { category: 'exports', max_age: '168h0m0s', protected: false },
    { category: 'uploads', protected: true },
    { category: 'configs', protected: true },
  ];
  current = '1.4.2';
  previous: string | undefined = '1.4.1';
  bundles = new Map<string, Json>();
  jobs = new Map<string, Job>();
  history: Json[] = [{ id: 'h1', at: '2026-11-01T10:00:00Z', kind: 'core', from_version: '1.4.1', to_version: '1.4.2', result: 'committed', by: 'admin' }];
  plugins: Json[];
  private seq = 1;

  constructor(now: () => number = Date.now) {
    this.now = now;
    const perm = (id: string, version: string, ps: [string, string, string][], max: string) => ({
      plugin_id: id,
      version,
      permissions: ps.map(([capability, risk, text]) => ({ capability, risk, text })),
      limits: ['memory 32 MiB', 'call timeout 2s', 'max instances 1'],
      max_risk: max,
      text: '',
    });
    const limits = { memory_pages: 512, call_timeout: '2s', max_instances: 1, host_call_budget: 256, kv_quota_bytes: 65536 };
    this.plugins = [
      {
        id: 'hello-fingerprinter',
        name: 'Hello fingerprinter',
        version: '1.0.0',
        author: 'Example',
        description: 'Detects lab devices from the login banner.',
        extension_points: ['fingerprinter'],
        status: 'enabled',
        enabled: true,
        approved: true,
        signature: { signed: true, key_id: '0123456789abcdef', digest: 'a'.repeat(64) },
        source: 'upload',
        permissions: perm('hello-fingerprinter', '1.0.0', [['serial.read', 'low', 'Read console output of bound sessions']], 'low'),
        limits,
        installed_at: '2026-10-01T09:00:00Z',
        updated_at: '2026-10-01T09:00:00Z',
      },
      {
        id: 'cfg-archiver',
        name: 'Config archiver',
        version: '0.3.0',
        description: 'Pushes config snapshots to an archive service.',
        extension_points: ['event_parser'],
        status: 'update_pending_approval',
        enabled: true,
        approved: true,
        signature: { signed: false, digest: 'b'.repeat(64), warning: 'unsigned' },
        source: 'git+https://git.example/cfg-archiver@v0.3.0',
        permissions: perm('cfg-archiver', '0.3.0', [['filesystem', 'medium', 'Read files/configs']], 'medium'),
        granted: { filesystem: [{ path: 'configs', mode: 'ro' }] },
        limits,
        previous_version: '0.2.0',
        pending_update: {
          version: '0.4.0',
          escalations: ['http.outbound:archive.example', 'secrets:archive-token'],
          permissions: perm(
            'cfg-archiver',
            '0.4.0',
            [
              ['filesystem', 'medium', 'Read files/configs'],
              ['http.outbound', 'high', 'HTTP to archive.example'],
              ['secrets', 'high', 'Use secret archive-token (no plaintext)'],
            ],
            'high',
          ),
          signature: { signed: false, digest: 'c'.repeat(64), warning: 'unsigned' },
        },
        installed_at: '2026-09-01T09:00:00Z',
        updated_at: '2026-11-20T09:00:00Z',
      },
    ];
  }

  private id(p: string): string {
    return `${p}-${(this.seq++).toString().padStart(4, '0')}`;
  }

  private iso(offsetMs = 0): string {
    return new Date(this.now() + offsetMs).toISOString();
  }

  /** GET /health/dashboard: internal/app/health.Dashboard. */
  dashboard(): Json {
    const now = this.now();
    const cpu = series(now, 22, 12);
    const mem = series(now, 61, 4);
    const temp = series(now, 58, 6);
    const ts = this.iso();
    return {
      ts,
      agent: {
        ts,
        cpu_percent: cpu[cpu.length - 1]![1],
        mem_total_bytes: 2 ** 30,
        mem_available_bytes: 412 * 2 ** 20,
        temps: [{ zone: 'thermal_zone0', type: 'cpu-thermal', celsius: temp[temp.length - 1]![1] }],
        storage: [
          { path: '/var/lib/csd', total_bytes: 29 * 2 ** 30, free_bytes: 18 * 2 ** 30, used_pct: 37.9 },
          { path: '/var/lib/csd/mnt/ssd', total_bytes: 240 * 2 ** 30, free_bytes: 26 * 2 ** 30, used_pct: 89.2 },
        ],
        throttle: { raw: 0x50000, under_voltage: false, freq_capped: false, throttled: false, soft_temp_limit: false, under_voltage_occurred: true, freq_capped_occurred: true, throttled_occurred: false, soft_temp_limit_occurred: false },
        net: [
          { name: 'eth0', mac: '02:00:00:00:00:01', up: true, oper_state: 'up', speed_mbps: 100, addrs: ['192.0.2.10/24'], mtu: 1500 },
          { name: 'eth1', up: false, oper_state: 'down', mtu: 1500 },
          { name: 'wlan0', up: true, oper_state: 'up', addrs: ['198.51.100.1/24'], mtu: 1500 },
        ],
      },
      agent_at: ts,
      usb: { devices: 2, hubs: 1, adapters: 1, unstable: [], flapping: [] },
      services: ['broker', 'app', 'agent'].map((c) => ({ component: c, status: 'ok', version: '1.4.1', uptime: '73h12m5s' })),
      conditions: [
        { name: 'disk', active: true, severity: 'warning', since: this.iso(-2 * H), message: '/var/lib/csd/mnt/ssd is 89 % full', value: 89.2, threshold: 85 },
        { name: 'undervoltage_occurred', active: true, severity: 'notice', since: this.iso(-20 * H), message: 'Under-voltage occurred since boot' },
      ],
      series: {
        resolution: '1m0s',
        points: cpu.map(([t, v], i) => ({ ts: new Date(Number(t) * 1000).toISOString(), cpu_pct: v, mem_avail_mib: 400, mem_used_pct: mem[i]![1], temp_c: temp[i]![1], disk_used_pct: 89, samples: 6 })),
      },
      thresholds: this.thresholds,
    };
  }

  services(): Json[] {
    return ['csd-agent', 'csd-broker', 'csd-app', 'csd-recovery'].map((n, i) => ({
      name: n,
      unit: `${n}.service`,
      active_state: n === 'csd-recovery' ? 'inactive' : 'active',
      sub_state: n === 'csd-recovery' ? 'dead' : 'running',
      health: n === 'csd-recovery' ? undefined : 'ok',
      since: this.iso(-(i + 1) * 26 * H),
      restarts: i === 1 ? 2 : 0,
      version: this.current,
    }));
  }

  private advance(j: Job): void {
    if (j.state !== 'running') return;
    j.ticks++;
    if (j.kind === 'os') {
      j.progress = Math.min(1, j.ticks / 3);
      j.message = j.progress < 1 ? 'apt-get upgrade running…' : 'Packages upgraded';
      if (j.progress >= 1) {
        j.state = 'succeeded';
        j.finished_at = this.iso();
      }
      return;
    }
    const i = Math.min(STEPS.length - 1, j.ticks);
    j.step = STEPS[i]!;
    j.progress = i / (STEPS.length - 1);
    if (j.step === 'backing_up') j.backup_id = 'pre-update-' + j.id;
    if (j.step === 'health_gate') j.health = ['agent', 'broker', 'app', 'db', 'serial_ports'].map((c) => ({ check: c, status: 'ok' }));
    j.message = `Step: ${j.step}`;
    if (j.step === 'committed') {
      j.state = 'succeeded';
      j.finished_at = this.iso();
      const from = this.current;
      if (j.kind === 'rollback') {
        this.current = this.previous ?? this.current;
        this.previous = undefined;
      } else if (j.to) {
        this.previous = this.current;
        this.current = j.to;
      }
      this.history.unshift({ id: this.id('h'), at: this.iso(), kind: j.kind, from_version: from, to_version: this.current, result: j.kind === 'rollback' ? 'rolled_back' : 'committed', by: 'web' });
    }
  }

  private newJob(kind: string, to?: string): Job {
    const j: Job = { id: this.id('job'), kind, state: 'running', step: 'staged', progress: 0, message: 'Queued', started_at: this.iso(), ticks: 0, to };
    this.jobs.set(j.id, j);
    return j;
  }

  private pub(j: Job): Json {
    const { ticks: _t, to: _to, ...rest } = j;
    return rest;
  }

  private plugin(id: string): Json | undefined {
    return this.plugins.find((p) => p.id === id);
  }

  /** Route an /api/v1 request. Returns null when the path is not an ops route. */
  handle(method: string, path: string, query: URLSearchParams, body: Json | null): MockReply | null {
    const m = `${method} ${path}`;
    // health
    if (m === 'GET /health/dashboard') return ok(this.dashboard());
    if (m === 'PUT /health/thresholds') {
      this.thresholds = { ...this.thresholds, ...(body ?? {}) };
      return ok(this.thresholds);
    }
    // storage
    if (m === 'GET /storage/targets') return ok({ items: this.targets });
    if (m === 'POST /storage/targets') {
      if (this.targets.some((t) => t.id === body?.id)) return fail(409, 'conflict', 'target exists');
      this.targets.push(body!);
      return ok(body, 201);
    }
    let r = /^\/storage\/targets\/([^/]+)$/.exec(path);
    if (r) {
      const i = this.targets.findIndex((t) => t.id === r![1]);
      if (i < 0) return fail(404, 'not_found', 'no such target');
      if (method === 'PUT') {
        this.targets[i] = body!;
        return ok(body);
      }
      if (method === 'DELETE') {
        if (!query.get('migrate_to') && !query.get('orphan')) return fail(409, 'conflict', 'target holds data; pass migrate_to or orphan=1');
        this.targets.splice(i, 1);
        this.routes = this.routes.filter((x) => x.target_id !== r![1]);
        return ok(undefined, 204);
      }
    }
    if (m === 'GET /storage/routes') return ok({ items: this.routes });
    if (m === 'PUT /storage/routes') {
      this.routes = (body?.items as Json[]) ?? [];
      return ok({ items: this.routes });
    }
    if (m === 'GET /storage/health')
      return ok({
        items: this.targets.map((t) => {
          const full = t.id === 'ssd' ? 89.2 : t.id === 'nas' ? 0 : 37.9;
          const mounted = t.id !== 'nas';
          return {
            target_id: t.id,
            kind: t.kind,
            mount_point: t.mount_point,
            mounted,
            usage: { total: 240 << 30, free: 26 << 30, avail: 26 << 30 },
            used_percent: full,
            status: !mounted ? 'failing' : full > 85 ? 'degraded' : 'ok',
            message: !mounted ? 'server 192.0.2.20 unreachable' : full > 85 ? 'above 85 % used' : '',
            checked_at: this.iso(),
          };
        }),
      });
    if (m === 'GET /storage/retention') return ok({ items: this.policies });
    if (m === 'PUT /storage/retention') {
      for (const p of (body?.items as Json[]) ?? []) {
        const i = this.policies.findIndex((x) => x.category === p.category);
        const forced = p.category === 'firmware' || p.category === 'uploads';
        if (i >= 0) this.policies[i] = { ...p, protected: forced || !!p.protected };
      }
      return ok({ items: this.policies });
    }
    if (m === 'POST /storage/retention/run') {
      const dry = query.get('dry_run') !== '0' && query.get('dry_run') !== 'false';
      const actions = [0, 1, 2].map((i) => ({
        path: `/var/lib/csd/mnt/ssd/logs/a-07/2026-10-0${i + 1}/sess-${i}.csl`,
        category: i === 2 ? 'pcap' : 'logs',
        target_id: 'ssd',
        size: (i + 1) * (48 << 20),
        mtime: this.iso(-(40 + i) * 24 * H),
        reason: i === 2 ? 'disk_pressure' : 'max_age',
        done: !dry,
      }));
      return ok({ generated_at: this.iso(), dry_run: dry, actions, freed_bytes: 288 << 20, skipped_protected: 4, skipped_protected_bytes: 3 << 30, skipped_in_use: 1 });
    }
    if (m === 'GET /secrets') return ok({ items: [{ id: 'sec-nas-01', name: 'nas-csd', kind: 'password' }] });
    // backup
    if (m === 'GET /backup/sections')
      return ok({
        items: ['adapters', 'devices', 'groups', 'profiles', 'macros', 'workflows', 'triggers', 'network', 'storage', 'notifications', 'workspaces', 'plugins'].map((name) => ({ name })),
      });
    if (m === 'POST /backup/export') {
      const manifest = { format_version: 1, product_version: this.current, created_at: this.iso(), sections: body?.sections ?? [], secrets_included: false };
      return { status: 200, file: { name: `csd-backup-${this.iso().replace(/[-:]/g, '').slice(0, 15)}Z.zip`, type: 'application/zip', data: Buffer.from(JSON.stringify(manifest)) } };
    }
    if (m === 'POST /backup/import') {
      const dry = query.get('dry_run') !== '0';
      const only = query.get('sections')?.split(',').filter(Boolean);
      const names = ['adapters', 'devices', 'macros', 'network', 'legacy-thing'];
      return ok({
        manifest: { format_version: 1, product_version: '1.4.1', created_at: '2026-11-20T08:00:00Z', sections: names, secrets_included: true, checksums: {} },
        mode: query.get('mode') ?? 'merge',
        dry_run: dry,
        sections: names
          .filter((n) => !only || only.includes(n) || n === 'legacy-thing')
          .map((name, i) => (name === 'legacy-thing' ? { name, added: 0, changed: 0, removed: 0, unchanged: 0, skipped: true } : { name, added: i, changed: i % 2, removed: query.get('mode') === 'replace' ? 1 : 0, unchanged: 5 + i })),
      });
    }
    // diagnostics
    if (m === 'GET /diagnostics/sources')
      return ok({ pcaps: [{ id: 'pc-01', name: 'fgt-lab-a-2026-11-27.pcap', size: 3 << 20 }], logs: ['csd-agent', 'csd-broker', 'csd-app'], event_categories: ['serial', 'storage', 'health', 'syslog'] });
    if (m === 'POST /diagnostics/bundles') {
      const id = this.id('diag');
      const entries: Json[] = [];
      for (const c of (body?.console_logs as Json[]) ?? []) entries.push({ path: `console/${c.session_id ?? c.adapter_id}.txt`, kind: 'console_log', source: String(c.session_id ?? c.adapter_id), bytes: 182_331, lines: 4120, redactions: 7, redacted: true });
      if (body?.events) entries.push({ path: 'events.jsonl', kind: 'events', bytes: 51_200, lines: 803, redactions: 2, redacted: true });
      if (body?.bookmarks) entries.push({ path: 'bookmarks.jsonl', kind: 'bookmarks', bytes: 900, lines: 6, redactions: 0, redacted: true });
      for (const p of (body?.pcaps as string[]) ?? []) entries.push({ path: `pcap/${p}.pcap`, kind: 'pcap', source: p, bytes: 3 << 20, redactions: 0, redacted: false });
      for (const l of (body?.logs as string[]) ?? []) entries.push({ path: `logs/${l}.log`, kind: 'log', source: l, bytes: 64_000, lines: 900, redactions: 1, redacted: true });
      const total = entries.reduce((n, e) => n + (e.redactions as number), 0);
      return ok({ id, size: entries.reduce((n, e) => n + (e.bytes as number), 0) / 3, filename: `diag-${id}.zip`, manifest: { format_version: 1, product_version: this.current, created_at: this.iso(), from: body?.from, to: body?.to, max_bytes: body?.max_bytes ?? 512 << 20, truncated: false, total_redactions: total, entries, notes: ['Mock bundle'] } }, 201);
    }
    r = /^\/diagnostics\/bundles\/([^/]+)\/download$/.exec(path);
    if (r && method === 'GET') return { status: 200, file: { name: `diag-${r[1]}.zip`, type: 'application/zip', data: Buffer.from('PK mock') } };
    // updates
    if (m === 'POST /system/updates/upload') {
      const id = this.id('bundle');
      this.bundles.set(id, {});
      return ok({ bundle_id: id }, 201);
    }
    r = /^\/system\/updates\/([^/]+)\/(inspect|apply)$/.exec(path);
    if (r && method === 'POST' && this.bundles.has(r[1]!)) {
      if (r[2] === 'inspect')
        return ok({
          bundle_id: r[1],
          current_version: this.current,
          manifest: {
            schema: 'csd.bundle/v1',
            bundle_id: r[1],
            created_at: '2026-11-20T10:00:00Z',
            release_seq: 42,
            channel: 'stable',
            requires: { min_from_version: '1.3.0', arch: ['linux/arm64', 'linux/arm/v7'] },
            targets: [
              { type: 'core', version: '1.5.0', arch: 'linux/arm64', size: 31457280, applicable: true },
              { type: 'core', version: '1.5.0', arch: 'linux/arm/v7', size: 30123456, applicable: false },
              { type: 'vendor-lib', id: 'fortinet-cli', version: '2026.11', size: 1200000, applicable: true },
            ],
            notes: 'Release 1.5.0\n- Health dashboard\n- Plugin permission review',
            health_gate: { timeout: '180s', required_checks: ['agent', 'broker', 'app', 'db', 'serial_ports'] },
          },
          signature: { status: 'trusted', key_id: 'RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3' },
          impact: ['csd-app and csd-broker restart; csd-agent unchanged (no serial interruption)'],
        });
      const j = this.newJob('core', '1.5.0');
      this.bundles.delete(r[1]!);
      return ok(this.pub(j), 202);
    }
    r = /^\/system\/updates\/(bundle-[^/]+)$/.exec(path);
    if (r && method === 'DELETE') {
      this.bundles.delete(r[1]!);
      return ok(undefined, 204);
    }
    r = /^\/system\/updates\/jobs\/([^/]+)$/.exec(path);
    if (r && method === 'GET') {
      const j = this.jobs.get(r[1]!);
      if (!j) return fail(404, 'not_found', 'no such job');
      this.advance(j);
      return ok(this.pub(j));
    }
    if (m === 'GET /system/updates/status') {
      const running = [...this.jobs.values()].find((j) => j.state === 'running');
      return ok({ current_version: this.current, previous_version: this.previous, rollback_available: !!this.previous, job: running ? this.pub(running) : null });
    }
    if (m === 'GET /system/updates/history') return ok({ items: this.history });
    if (m === 'POST /system/updates/rollback') {
      if (!body?.confirm) return fail(400, 'invalid_argument', 'confirm required');
      if (!this.previous) return fail(409, 'conflict', 'no previous release');
      return ok(this.pub(this.newJob('rollback')), 202);
    }
    if (m === 'GET /system/updates/os-packages')
      return ok({
        items: [
          { name: 'openssl', installed: '3.0.15-1~deb12u1', candidate: '3.0.17-1~deb12u2', upgradable: true, security: true },
          { name: 'raspberrypi-kernel', installed: '1:6.6.51-1', candidate: '1:6.6.62-1', upgradable: true, reboot_required: true },
          { name: 'tcpdump', installed: '4.99.3-1', upgradable: false },
        ],
      });
    if (m === 'POST /system/updates/os-packages/upgrade') {
      if (!body?.confirm) return fail(400, 'invalid_argument', 'confirm required');
      const j = this.newJob('os');
      j.reboot_required = ((body.packages as string[]) ?? []).includes('raspberrypi-kernel');
      return ok(this.pub(j), 202);
    }
    // system
    if (m === 'GET /system/services') return ok({ items: this.services() });
    r = /^\/system\/services\/([^/]+)\/restart$/.exec(path);
    if (r && method === 'POST') return ok(undefined, 204);
    if (m === 'POST /system/reboot' || m === 'POST /system/shutdown') {
      if (!body?.confirm || !body?.reason) return fail(400, 'invalid_argument', 'reason and confirm required');
      return ok({ accepted: true }, 202);
    }
    // plugins
    if (m === 'GET /plugins') return ok({ items: this.plugins });
    if (m === 'POST /plugins/inspect')
      return ok({
        manifest: {
          id: 'syslog-tagger',
          name: 'Syslog tagger',
          version: '0.1.0',
          capabilities: { 'serial.read': true, filesystem: [{ path: 'exports', mode: 'rw' }], 'http.outbound': { hosts: ['hooks.example'] } },
          limits: { memory_pages: 512, call_timeout: '2s', max_instances: 1, host_call_budget: 256, kv_quota_bytes: 65536 },
        },
        permissions: {
          plugin_id: 'syslog-tagger',
          version: '0.1.0',
          permissions: [
            { capability: 'serial.read', risk: 'low', text: 'Read console output of bound sessions' },
            { capability: 'filesystem', risk: 'medium', text: 'Read/write files/exports' },
            { capability: 'http.outbound', risk: 'high', text: 'HTTP to hooks.example' },
          ],
          limits: [],
          max_risk: 'high',
          text: '',
        },
        signature: { signed: true, key_id: '0123456789abcdef', digest: 'd'.repeat(64) },
      });
    if (m === 'POST /plugins' || m === 'POST /plugins/install-from-git') {
      const git = path.endsWith('git');
      const p: Json = {
        ...structuredClone(this.plugins[0]!),
        id: git ? 'git-plugin' : 'syslog-tagger',
        name: git ? 'Git plugin' : 'Syslog tagger',
        version: '0.1.0',
        status: 'pending_approval',
        enabled: false,
        approved: false,
        source: git ? `git+${String(body?.url)}` : 'upload',
        previous_version: undefined,
        installed_at: this.iso(),
      };
      (p.permissions as Json).plugin_id = p.id;
      this.plugins = this.plugins.filter((x) => x.id !== p.id).concat(p);
      return ok(p, 201);
    }
    r = /^\/plugins\/([^/]+)(?:\/([a-z-]+))?$/.exec(path);
    if (r) {
      const p = this.plugin(r[1]!);
      if (!p) return fail(404, 'not_found', 'no such plugin');
      const act = r[2];
      if (!act && method === 'GET') return ok(p);
      if (!act && method === 'DELETE') {
        this.plugins = this.plugins.filter((x) => x !== p);
        return ok(undefined, 204);
      }
      if (act === 'permissions' && method === 'GET')
        return ok({ plugin_id: p.id, version: p.version, approved: p.approved, permissions: p.permissions, granted: p.granted, signature: p.signature, pending_update: p.pending_update });
      if (method !== 'POST') return null;
      if (act === 'approve') {
        const pu = p.pending_update as Json | undefined;
        if (pu && (!body?.version || body.version === pu.version)) {
          p.previous_version = p.version;
          p.version = pu.version;
          p.permissions = pu.permissions;
          p.signature = pu.signature;
          delete p.pending_update;
        }
        p.approved = true;
        p.status = p.enabled ? 'enabled' : 'disabled';
        return ok(p);
      }
      if (act === 'enable') {
        if (!p.approved) return fail(409, 'approval_required', 'approve permissions first');
        Object.assign(p, { enabled: true, status: 'enabled' });
        return ok(p);
      }
      if (act === 'disable') {
        Object.assign(p, { enabled: false, status: p.approved ? 'disabled' : 'pending_approval' });
        return ok(p);
      }
      if (act === 'update') {
        p.pending_update = { version: '9.9.9', escalations: ['shell'], permissions: { ...(p.permissions as Json), version: '9.9.9', permissions: [...((p.permissions as Json).permissions as Json[]), { capability: 'shell', risk: 'high', text: 'Run shell commands' }], max_risk: 'high' }, signature: p.signature };
        p.status = 'update_pending_approval';
        return ok(p);
      }
      if (act === 'rollback') {
        if (!p.previous_version) return fail(409, 'conflict', 'no previous version');
        Object.assign(p, { version: p.previous_version, previous_version: undefined });
        return ok(p);
      }
    }
    return null;
  }
}

async function readJson(req: IncomingMessage): Promise<Json | null> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > 64 << 20) break; // bounded (uploads are drained, not parsed)
    chunks.push(c as Buffer);
  }
  if (!String(req.headers['content-type'] ?? '').includes('json')) return null;
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8')) as Json;
  } catch {
    return null;
  }
}

/** Connect-style middleware serving the ops routes; everything else falls through. */
export function opsMiddleware(st = new OpsMock()) {
  return (req: IncomingMessage, res: ServerResponse, next: () => void) => {
    const url = new URL(req.url ?? '/', 'http://mock');
    if (!url.pathname.startsWith('/api/v1/')) return next();
    const path = url.pathname.slice('/api/v1'.length);
    const method = req.method ?? 'GET';
    // Probe without a body first so non-ops requests are left for the main mock.
    const probe = st.handle(method === 'GET' || method === 'DELETE' ? method : 'PROBE', path, url.searchParams, null);
    const isOps = probe !== null || /^\/(health\/|storage\/|secrets|backup\/|diagnostics\/|system\/(updates|services|reboot|shutdown)|plugins)/.test(path);
    if (!isOps) return next();
    void (async () => {
      const bodyless = method === 'GET' || method === 'DELETE';
      const body = bodyless ? null : await readJson(req);
      const out = bodyless ? probe : st.handle(method, path, url.searchParams, body);
      if (!out) {
        res.statusCode = 404;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: { code: 'not_found', message: `mock: no route ${method} ${path}` } }));
        return;
      }
      res.statusCode = out.status;
      if (out.file) {
        res.setHeader('Content-Type', out.file.type);
        res.setHeader('Content-Disposition', `attachment; filename="${out.file.name}"`);
        res.end(out.file.data);
        return;
      }
      if (out.body === undefined) return void res.end();
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(out.body));
    })();
  };
}
