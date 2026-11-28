// Config Management page (§62–66): capture, history, diff, prepare → preview → deploy.

import { useEffect, useState } from 'preact/hooks';
import { errorText } from '../../api/client';
import type { Device } from '../../api/types';
import { devices } from '../../state/data';
import { api } from '../../state/services';
import { toast } from '../../state/toasts';
import { Icon } from '../../ui/Icon';
import { formatBytes, formatDateTime, relativeTime } from '../../util/format';
import { CodeEditor } from '../files/CodeEditor';
import { DiffPanel, defaultDiffOptions, vendorPreset } from '../files/DiffView';
import '../files/files.css';
import { configsApi, timing } from './api';
import { ChangeFlow, LiveChange } from './ChangeView';
import './configs.css';
import type { Change, Check, CheckType, ConfigJob, ConfigMeta, PreviewRequest, Strategy } from './types';

export const REASON_CLASS: Record<string, string> = {
  manual: 'cx-reason-manual',
  'pre-change': 'cx-reason-pre-change',
  scheduled: 'cx-reason-scheduled',
  candidate: 'cx-reason-candidate',
};

export function ReasonBadge({ reason }: { reason: string }) {
  return <span class={`badge ${REASON_CLASS[reason] ?? ''}`}>{reason}</span>;
}

export function deviceVendor(d: Device | undefined): string | undefined {
  return d?.inventory?.vendor?.value || undefined;
}

// ---- capture ----

export function useCapture(deviceId: string, onDone: (configId?: string) => void, pollMs = timing.pollMs) {
  const [job, setJob] = useState<ConfigJob | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const running = !!job && (job.state === 'queued' || job.state === 'running');
  useEffect(() => {
    if (!running) return;
    const t = setTimeout(async () => {
      try {
        const j = await configsApi.job(job.id);
        setJob(j);
        if (j.state === 'succeeded') {
          toast(`Captured ${j.config_id ?? 'config'}`, 'success');
          onDone(j.config_id);
        } else if (j.state === 'failed') setErr(j.error?.message ?? 'capture failed');
      } catch (e) {
        setErr(errorText(e));
        setJob(null);
      }
    }, pollMs);
    return () => clearTimeout(t);
  }, [job, running]);
  const start = async () => {
    setErr(null);
    try {
      setJob(await configsApi.capture({ device_id: deviceId, reason: 'manual' }));
    } catch (e) {
      setErr(errorText(e));
    }
  };
  return { job, err, running, start };
}

// ---- prepare change ----

export interface PrepareState {
  source: 'captured' | 'edited';
  configId: string;
  content: string;
  strategy: '' | Strategy;
  confirmMinutes: string;
  save: boolean;
  checks: Check[];
}

export function previewRequest(deviceId: string, vendor: string | undefined, s: PrepareState): PreviewRequest {
  const r: PreviewRequest = { device_id: deviceId };
  if (vendor) r.vendor = vendor;
  if (s.source === 'captured') r.config_id = s.configId;
  else r.content = s.content;
  if (s.strategy) r.strategy = s.strategy;
  if (s.confirmMinutes && (s.strategy === 'commit' || s.strategy === 'replace')) r.confirm_minutes = Number(s.confirmMinutes);
  if (s.save) r.save = true;
  if (s.checks.length) r.verification = s.checks;
  return r;
}

export function validatePrepare(s: PrepareState): string | null {
  if (s.source === 'captured' && !s.configId) return 'Pick a captured config';
  if (s.source === 'edited' && !s.content.trim()) return 'Enter the config to deploy';
  if (s.confirmMinutes && !(Number(s.confirmMinutes) >= 1 && Number(s.confirmMinutes) <= 60)) return 'Confirm minutes must be 1–60';
  for (const c of s.checks) {
    if ((c.type === 'ping' || c.type === 'ssh') && !c.target?.trim()) return `${c.type} check needs a target`;
    if (c.type === 'expect' && (!c.command?.trim() || !c.expect?.trim())) return 'expect check needs a command and a pattern';
    if (c.type === 'expect' && c.expect) {
      try {
        new RegExp(c.expect);
      } catch {
        return `Invalid pattern /${c.expect}/`;
      }
    }
  }
  return null;
}

function ChecksEditor({ checks, set }: { checks: Check[]; set: (c: Check[]) => void }) {
  const upd = (i: number, p: Partial<Check>) => set(checks.map((c, j) => (j === i ? { ...c, ...p } : c)));
  return (
    <div class="cx-checks-editor">
      {checks.length === 0 && <p class="small muted">Default: the CLI prompt must return.</p>}
      {checks.map((c, i) => (
        <div class="row cx-check-row" key={i}>
          <select class="mini-select" value={c.type} onChange={(e) => upd(i, { type: e.currentTarget.value as CheckType })} aria-label={`Check ${i + 1} type`}>
            <option value="prompt">prompt returns</option>
            <option value="ping">ping</option>
            <option value="ssh">SSH reachable</option>
            <option value="expect">expected output</option>
          </select>
          {(c.type === 'ping' || c.type === 'ssh') && (
            <input class="mono" value={c.target ?? ''} placeholder={c.type === 'ssh' ? '192.0.2.1:22' : '192.0.2.1'} onInput={(e) => upd(i, { target: e.currentTarget.value })} aria-label={`Check ${i + 1} target`} />
          )}
          {c.type === 'expect' && (
            <>
              <input class="mono" value={c.command ?? ''} placeholder="show running-config | include ntp" onInput={(e) => upd(i, { command: e.currentTarget.value })} aria-label={`Check ${i + 1} command`} />
              <input class="mono" value={c.expect ?? ''} placeholder="regex" onInput={(e) => upd(i, { expect: e.currentTarget.value })} aria-label={`Check ${i + 1} pattern`} />
            </>
          )}
          <button type="button" class="icon-btn" aria-label={`Remove check ${i + 1}`} onClick={() => set(checks.filter((_, j) => j !== i))}>
            <Icon name="x" />
          </button>
        </div>
      ))}
      <button type="button" class="btn btn-xs" onClick={() => set([...checks, { type: 'ping', target: '' }])}>
        <Icon name="plus" /> Add check
      </button>
    </div>
  );
}

export function PrepareChange({ device, configs, initial, onPreview, onCancel }: { device: Device; configs: ConfigMeta[]; initial?: Partial<PrepareState>; onPreview: (c: Change) => void; onCancel: () => void }) {
  const candidates = configs;
  const [s, setS] = useState<PrepareState>({ source: 'captured', configId: candidates[0]?.id ?? '', content: '', strategy: '', confirmMinutes: '', save: false, checks: [], ...initial });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [rev, setRev] = useState(0);
  const set = (p: Partial<PrepareState>) => setS((x) => ({ ...x, ...p }));
  const invalid = validatePrepare(s);
  const loadIntoEditor = async (id: string) => {
    try {
      const r = await configsApi.content(id);
      set({ source: 'edited', content: r.text });
      setRev((x) => x + 1);
    } catch (e) {
      setErr(errorText(e));
    }
  };
  const preview = async () => {
    setBusy(true);
    setErr(null);
    try {
      // vendor is left to the backend (it resolves and normalizes the inventory value).
      onPreview(await configsApi.preview(previewRequest(device.id, undefined, s)));
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <section class="card cx-prepare">
      <header class="row">
        <h2>Prepare change for {device.name}</h2>
        <span class="spacer" />
        <button class="btn btn-sm" onClick={onCancel}>
          Cancel
        </button>
      </header>
      <div class="seg">
        <button type="button" class={s.source === 'captured' ? 'on' : ''} onClick={() => set({ source: 'captured' })}>
          Captured config
        </button>
        <button type="button" class={s.source === 'edited' ? 'on' : ''} onClick={() => set({ source: 'edited' })}>
          Edited config
        </button>
      </div>
      {s.source === 'captured' ? (
        <div class="row">
          <select value={s.configId} onChange={(e) => set({ configId: e.currentTarget.value })} aria-label="Config to deploy">
            <option value="">— pick a captured config —</option>
            {candidates.map((c) => (
              <option value={c.id}>
                {formatDateTime(c.captured_at)} · {c.reason} · {c.lines} lines
              </option>
            ))}
          </select>
          <button class="btn btn-sm" disabled={!s.configId} onClick={() => loadIntoEditor(s.configId)}>
            <Icon name="edit" /> Edit a copy
          </button>
        </div>
      ) : (
        <div class="cx-edit">
          <CodeEditor value={s.content} language="config" revision={rev} onChange={(content) => set({ content })} />
        </div>
      )}
      <div class="form-grid cx-options">
        <label class="field">
          <span>Strategy</span>
          <select value={s.strategy} onChange={(e) => set({ strategy: e.currentTarget.value as PrepareState['strategy'] })} aria-label="Strategy">
            <option value="">vendor default</option>
            <option value="paste">paste (line by line)</option>
            <option value="merge">merge</option>
            <option value="replace">replace</option>
            <option value="commit">commit (candidate)</option>
          </select>
        </label>
        {(s.strategy === 'commit' || s.strategy === 'replace') && (
          <label class="field">
            <span>Commit confirmed (minutes)</span>
            <input value={s.confirmMinutes} placeholder="5" onInput={(e) => set({ confirmMinutes: e.currentTarget.value })} aria-label="Confirm minutes" />
          </label>
        )}
        <label class="check">
          <input type="checkbox" checked={s.save} onChange={(e) => set({ save: e.currentTarget.checked })} aria-label="Save after success" />
          save config on the device after success (e.g. write memory)
        </label>
      </div>
      <h3 class="dlg-sub">Post-change verification</h3>
      <ChecksEditor checks={s.checks} set={(checks) => set({ checks })} />
      {invalid && <div class="field-error">{invalid}</div>}
      {err && <div class="callout callout-err">{err}</div>}
      <div class="row">
        <span class="spacer" />
        <button class="btn btn-primary" disabled={!!invalid || busy} onClick={preview}>
          {busy ? 'Previewing…' : 'Preview'}
        </button>
      </div>
    </section>
  );
}

// ---- page ----

type Pane = { kind: 'none' } | { kind: 'view'; meta: ConfigMeta } | { kind: 'diff'; a: ConfigMeta; b: ConfigMeta } | { kind: 'prepare'; initial?: Partial<PrepareState> } | { kind: 'change'; change: Change } | { kind: 'history'; id: string };

/** A change opened from history: attach its deploy job (if retained) so a
 *  failed change that is still rolling back keeps polling. */
export function HistoryChange({ changeId }: { changeId: string }) {
  const [job, setJob] = useState<ConfigJob | null | undefined>(undefined);
  useEffect(() => {
    configsApi.jobs().then(
      (l) => setJob(l.filter((j) => j.kind === 'deploy' && j.change_id === changeId).pop() ?? null),
      () => setJob(null),
    );
  }, [changeId]);
  if (job === undefined) return <p class="muted">Loading change…</p>;
  return <LiveChange changeId={changeId} job={job} />;
}

function ConfigViewer({ meta }: { meta: ConfigMeta }) {
  const [text, setText] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    setText(null);
    configsApi.content(meta.id).then(
      (r) => setText(r.text),
      (e: unknown) => setErr(errorText(e)),
    );
  }, [meta.id]);
  if (err) return <div class="callout callout-err">{err}</div>;
  if (text === null) return <p class="muted">Loading…</p>;
  return (
    <div class="cx-edit">
      <CodeEditor value={text} language="config" readOnly />
    </div>
  );
}

export default function ConfigsPage() {
  const [devList, setDevList] = useState<Device[]>(devices.value);
  const [deviceId, setDeviceId] = useState<string>(devices.value[0]?.id ?? '');
  const [configs, setConfigs] = useState<ConfigMeta[] | null>(null);
  const [changes, setChanges] = useState<Change[]>([]);
  const [sel, setSel] = useState<string[]>([]);
  const [pane, setPane] = useState<Pane>({ kind: 'none' });
  const [rev, setRev] = useState(0);
  const [listErr, setListErr] = useState<string | null>(null);
  const device = devList.find((d) => d.id === deviceId);
  const reload = () => setRev((r) => r + 1);
  const capture = useCapture(deviceId, reload);

  useEffect(() => {
    if (devices.value.length) setDevList(devices.value);
    else
      api()
        .listDevices()
        .then((l) => {
          setDevList(l);
          setDeviceId((cur) => cur || l[0]?.id || '');
        }, () => {});
  }, [devices.value]);

  useEffect(() => {
    if (!deviceId) return;
    let dead = false;
    setListErr(null);
    configsApi.captured(deviceId).then(
      (l) => !dead && setConfigs(l),
      (e: unknown) => !dead && (setConfigs([]), setListErr(errorText(e))),
    );
    configsApi.changes(deviceId).then(
      (l) => !dead && setChanges(l),
      () => !dead && setChanges([]),
    );
    return () => {
      dead = true;
    };
  }, [deviceId, rev]);

  const pick = (id: string) => {
    setDeviceId(id);
    setSel([]);
    setPane({ kind: 'none' });
    setConfigs(null);
  };
  const toggle = (id: string) => setSel((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s.slice(-1), id]));
  const byId = (id: string) => configs?.find((c) => c.id === id);
  const compare = () => {
    const [x, y] = sel.map(byId);
    if (!x || !y) return;
    const [a, b] = x.captured_at <= y.captured_at ? [x, y] : [y, x];
    setPane({ kind: 'diff', a, b });
  };

  return (
    <div class="view cx-page">
      <header class="view-head row">
        <h1>Config Management</h1>
        <select value={deviceId} onChange={(e) => pick(e.currentTarget.value)} aria-label="Device">
          {devList.length === 0 && <option value="">no devices</option>}
          {devList.map((d) => (
            <option value={d.id}>{d.name}</option>
          ))}
        </select>
        {device && <span class="muted small">{[deviceVendor(device), device.inventory?.platform?.value, device.inventory?.version?.value].filter(Boolean).join(' · ')}</span>}
        <span class="spacer" />
        <button class="btn btn-sm" disabled={!deviceId || capture.running} onClick={capture.start}>
          <Icon name="download" /> {capture.running ? `Capturing (${capture.job?.state})…` : 'Capture now'}
        </button>
        <button class="btn btn-sm btn-primary" disabled={!device} onClick={() => setPane({ kind: 'prepare' })}>
          <Icon name="flow" /> Prepare change
        </button>
      </header>
      {capture.running && <progress class="cx-capture-progress" aria-label="Capture progress" />}
      {capture.err && <div class="callout callout-err">Capture failed: {capture.err}</div>}
      {!deviceId ? (
        <section class="card placeholder">
          <h2>No devices</h2>
          <p class="muted">Add a device under Devices &amp; Groups first.</p>
        </section>
      ) : (
        <div class="view-split cx-split">
          <aside class="card cx-side">
            <header class="row">
              <h2>Captured configs</h2>
              <span class="spacer" />
              <button class="icon-btn" title="Refresh" onClick={reload}>
                <Icon name="refresh" />
              </button>
            </header>
            {listErr && <div class="callout callout-err small">{listErr}</div>}
            <ul class="cx-configs">
              {configs?.map((c) => (
                <li key={c.id} class={`cx-config${sel.includes(c.id) ? ' on' : ''}`}>
                  <input type="checkbox" checked={sel.includes(c.id)} onChange={() => toggle(c.id)} aria-label={`Select ${c.id}`} />
                  <button class="link cx-config-main" onClick={() => setPane({ kind: 'view', meta: c })} title={c.id}>
                    <span class="small">{formatDateTime(c.captured_at)}</span>
                    <span class="muted small">
                      {relativeTime(c.captured_at)} · {c.lines} lines · {formatBytes(c.size)}
                    </span>
                  </button>
                  <ReasonBadge reason={c.reason} />
                </li>
              ))}
              {configs && configs.length === 0 && <li class="muted small">No captures yet. Use “Capture now”.</li>}
              {!configs && <li class="muted small">Loading…</li>}
            </ul>
            <div class="row">
              <button class="btn btn-sm" disabled={sel.length !== 2} onClick={compare}>
                <Icon name="splitRow" /> Diff selected
              </button>
              <span class="muted small">{sel.length}/2 selected</span>
            </div>
            <h2 class="cx-h2">Changes</h2>
            <ul class="cx-changes">
              {changes.map((ch) => (
                <li key={ch.id}>
                  <button class="link" onClick={() => setPane(ch.state === 'previewed' ? { kind: 'change', change: ch } : { kind: 'history', id: ch.id })}>
                    <span class={`badge cx-state-${ch.state}`}>{ch.state.replace('_', ' ')}</span> <span class="small">{relativeTime(ch.created_at)}</span>
                  </button>
                  <span class="muted small mono"> {ch.preview?.operation}</span>
                </li>
              ))}
              {changes.length === 0 && <li class="muted small">No changes.</li>}
            </ul>
          </aside>
          <div class="grow cx-main">
            {pane.kind === 'none' && (
              <section class="card placeholder">
                <Icon name="flow" size={24} />
                <h2>Select a capture, diff two, or prepare a change</h2>
                <p class="muted">Every deploy captures the running config first (mandatory pre-change backup) and can roll back over the serial console.</p>
              </section>
            )}
            {pane.kind === 'view' && (
              <section class="card">
                <header class="row">
                  <h2 class="mono small">{pane.meta.id}</h2>
                  <ReasonBadge reason={pane.meta.reason} />
                  <span class="spacer" />
                  <button class="btn btn-sm" onClick={() => setPane({ kind: 'prepare', initial: { source: 'captured', configId: pane.meta.id } })}>
                    Deploy this…
                  </button>
                </header>
                <p class="small muted">
                  {pane.meta.vendor}
                  {pane.meta.platform ? `/${pane.meta.platform}` : ''} via {pane.meta.method} · by {pane.meta.captured_by} · sha256 <span class="mono">{pane.meta.sha256.slice(0, 16)}</span>
                  {pane.meta.change_id && <> · change {pane.meta.change_id}</>}
                </p>
                <ConfigViewer meta={pane.meta} />
              </section>
            )}
            {pane.kind === 'diff' && (
              <section class="card">
                <header class="row">
                  <h2>Diff</h2>
                </header>
                <DiffPanel
                  key={pane.a.id + pane.b.id}
                  left={{ path: pane.a.path, label: `${formatDateTime(pane.a.captured_at)} (${pane.a.reason})` }}
                  right={{ path: pane.b.path, label: `${formatDateTime(pane.b.captured_at)} (${pane.b.reason})` }}
                  options={{ ...defaultDiffOptions(vendorPreset(deviceVendor(device))), ignoreComments: true }}
                />
              </section>
            )}
            {pane.kind === 'prepare' && device && (
              <PrepareChange key={JSON.stringify(pane.initial ?? {})} device={device} configs={configs ?? []} initial={pane.initial} onPreview={(change) => setPane({ kind: 'change', change })} onCancel={() => setPane({ kind: 'none' })} />
            )}
            {pane.kind === 'change' && (
              <ChangeFlow
                change={pane.change}
                onClose={() => {
                  setPane({ kind: 'none' });
                  reload();
                }}
              />
            )}
            {pane.kind === 'history' && (
              <section class="card">
                <header class="row">
                  <h2>Change</h2>
                  <span class="spacer" />
                  <button class="btn btn-sm" onClick={() => setPane({ kind: 'none' })}>
                    Close
                  </button>
                </header>
                <HistoryChange changeId={pane.id} />
              </section>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
