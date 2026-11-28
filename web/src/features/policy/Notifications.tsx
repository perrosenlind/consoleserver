import { useState } from 'preact/hooks';
import { EVENT_CATEGORIES } from '../../api/types';
import { effectiveTimeZone } from '../../state/settings';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { formatDateTime, parseGoDuration } from '../../util/format';
import {
  createRoute,
  createTarget,
  deleteRoute,
  deleteTarget,
  listDeliveries,
  listRoutes,
  listSecretMeta,
  listTargets,
  testTarget,
  updateRoute,
  updateTarget,
  type Delivery,
  type NotifyRoute,
  type NotifyRouteInput,
  type NotifyTarget,
  type NotifyTargetInput,
  type SecretMeta,
} from './api';
import { act } from './lib/http';
import { useLoad } from './lib/hooks';
import { SecretRefPicker } from './lib/secretRef';
import { EVENT_FIELDS, checkTemplate } from './lib/template';
import { ChipSelect, EmptyRow, ErrorCallout, SectionHead, StringList, Toggle } from './lib/ui';
import { SEVERITIES } from './Triggers';

export function emptyTarget(type: 'webhook' | 'ntfy' = 'webhook'): NotifyTargetInput {
  return type === 'webhook'
    ? { name: '', type, enabled: true, webhook: { method: 'POST', url: '', headers: {}, template: '' }, rate_max: 30, rate_per: '1m', max_retries: 3, timeout: '10s' }
    : { name: '', type, enabled: true, ntfy: { server: 'https://ntfy.sh', topic: '', priority: 0, tags: [], title: '[${event.severity}] ${event.type}', message: '${event.message}' }, rate_max: 30, rate_per: '1m', max_retries: 3, timeout: '10s' };
}

function isUrl(s: string): boolean {
  try {
    const u = new URL(s);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
}

export function validateTarget(t: NotifyTargetInput): string | null {
  if (!t.name.trim()) return 'Name is required';
  if (t.type === 'webhook') {
    if (!t.webhook || !isUrl(t.webhook.url)) return 'Webhook URL must be http(s)://…';
    const c = checkTemplate(t.webhook.template ?? '', { json: true });
    if (c.errors.length) return `Template: ${c.errors[0]}`;
    if (t.webhook.hmac_secret_ref && !t.webhook.hmac_header) return 'HMAC header name is required with an HMAC secret';
    for (const k of Object.keys(t.webhook.headers ?? {})) if (!/^[A-Za-z0-9-]+$/.test(k)) return `Invalid header name “${k}”`;
  } else {
    if (!t.ntfy || !isUrl(t.ntfy.server)) return 'ntfy server must be http(s)://…';
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(t.ntfy.topic)) return 'ntfy topic: 1–64 letters, digits, _ or -';
    for (const f of [t.ntfy.title ?? '', t.ntfy.message ?? '']) {
      const c = checkTemplate(f, { json: false });
      if (c.errors.length) return `Template: ${c.errors[0]}`;
    }
    const p = t.ntfy.priority ?? 0;
    if (p < 0 || p > 5) return 'Priority must be 0–5 (0 = from severity)';
  }
  if (t.max_retries !== undefined && (t.max_retries < 0 || t.max_retries > 10)) return 'Max retries must be 0–10';
  for (const d of [t.rate_per, t.timeout]) if (d && !Number.isFinite(parseGoDuration(d))) return `Invalid duration “${d}”`;
  return null;
}

export function TemplateHelp() {
  return (
    <div class="pa-help" aria-label="Template help">
      Placeholders: {EVENT_FIELDS.map((f) => <code>{'${event.' + f + '}'}</code>)} are inserted JSON-escaped — put them inside quotes. <code>{'${event.data.<key>}'}</code> inserts strings escaped and other values as raw JSON. <code>{'${event.data}'}</code> and <code>{'${event.json}'}</code> insert raw JSON. An empty template sends the event JSON.
    </div>
  );
}

function HeadersEditor({ headers, onChange }: { headers: Record<string, string>; onChange: (h: Record<string, string>) => void }) {
  const rows = Object.entries(headers);
  return (
    <div class="field">
      <span>Headers (do not put tokens here — use the token secret)</span>
      {rows.map(([k, v], i) => (
        <div class="pa-row">
          <input value={k} aria-label={`Header name ${i + 1}`} onInput={(e) => onChange(Object.fromEntries(rows.map(([kk, vv], j) => (j === i ? [e.currentTarget.value, vv] : [kk, vv]))))} />
          <input value={v} aria-label={`Header value ${i + 1}`} onInput={(e) => onChange(Object.fromEntries(rows.map(([kk, vv], j) => (j === i ? [kk, e.currentTarget.value] : [kk, vv]))))} />
          <button type="button" class="icon-btn danger" aria-label={`Remove header ${i + 1}`} onClick={() => onChange(Object.fromEntries(rows.filter((_, j) => j !== i)))}>
            <Icon name="trash" />
          </button>
        </div>
      ))}
      <div>
        <button type="button" class="btn btn-xs" onClick={() => onChange({ ...headers, [`X-Header-${rows.length + 1}`]: '' })}>
          <Icon name="plus" /> Header
        </button>
      </div>
    </div>
  );
}

export function TargetEditor({ initial, secrets, onSave, onCancel }: { initial: NotifyTargetInput; secrets: SecretMeta[]; onSave: (t: NotifyTargetInput) => Promise<boolean>; onCancel: () => void }) {
  const [t, setT] = useState(initial);
  const up = (p: Partial<NotifyTargetInput>) => setT((c) => ({ ...c, ...p }));
  const wh = (p: Partial<NonNullable<NotifyTargetInput['webhook']>>) => setT((c) => ({ ...c, webhook: { ...c.webhook!, ...p } }));
  const nt = (p: Partial<NonNullable<NotifyTargetInput['ntfy']>>) => setT((c) => ({ ...c, ntfy: { ...c.ntfy!, ...p } }));
  const err = validateTarget(t);
  const tpl = t.type === 'webhook' ? checkTemplate(t.webhook?.template ?? '', { json: true }) : null;
  const tokenKinds = ['token', 'password', 'generic'];
  return (
    <form
      class="card pa-editor"
      aria-label="Notification target editor"
      onSubmit={async (e) => {
        e.preventDefault();
        if (!err) await onSave(t);
      }}
    >
      <div class="form-grid">
        <label class="field">
          <span>Name</span>
          <input value={t.name} aria-label="Target name" onInput={(e) => up({ name: e.currentTarget.value })} />
        </label>
        <label class="field">
          <span>Type</span>
          <select value={t.type} aria-label="Target type" onChange={(e) => setT({ ...emptyTarget(e.currentTarget.value as 'webhook' | 'ntfy'), name: t.name })}>
            <option value="webhook">Generic webhook</option>
            <option value="ntfy">ntfy</option>
          </select>
        </label>
      </div>
      {t.type === 'webhook' && t.webhook && (
        <>
          <div class="pa-row">
            <label class="field" style="flex: 0 0 100px">
              <span>Method</span>
              <select value={t.webhook.method ?? 'POST'} aria-label="Method" onChange={(e) => wh({ method: e.currentTarget.value })}>
                {['POST', 'PUT'].map((m) => (
                  <option value={m}>{m}</option>
                ))}
              </select>
            </label>
            <label class="field" style="flex: 3 1 300px">
              <span>URL</span>
              <input class="mono" value={t.webhook.url} aria-label="Webhook URL" placeholder="https://hooks.example.org/csd" onInput={(e) => wh({ url: e.currentTarget.value })} />
            </label>
          </div>
          <HeadersEditor headers={t.webhook.headers ?? {}} onChange={(headers) => wh({ headers })} />
          <div class="form-grid">
            <SecretRefPicker label="Bearer token secret" value={t.webhook.token_ref} secrets={secrets} kinds={tokenKinds} onChange={(token_ref) => wh({ token_ref })} />
            <SecretRefPicker label="HMAC secret" value={t.webhook.hmac_secret_ref} secrets={secrets} kinds={tokenKinds} onChange={(hmac_secret_ref) => wh({ hmac_secret_ref, hmac_header: hmac_secret_ref ? (t.webhook?.hmac_header ?? 'X-CSD-Signature') : t.webhook?.hmac_header })} />
            {t.webhook.hmac_secret_ref && (
              <label class="field">
                <span>HMAC header</span>
                <input value={t.webhook.hmac_header ?? ''} aria-label="HMAC header" onInput={(e) => wh({ hmac_header: e.currentTarget.value })} />
              </label>
            )}
          </div>
          <label class="field">
            <span>Body template (JSON)</span>
            <textarea class="pa-textarea" rows={5} value={t.webhook.template ?? ''} aria-label="Webhook template" placeholder={'{"text":"${event.severity}: ${event.message}","raw":${event.json}}'} onInput={(e) => wh({ template: e.currentTarget.value })} />
          </label>
          <TemplateHelp />
          {tpl && tpl.errors.length > 0 && (
            <ul class="field-error" aria-label="Template errors">
              {tpl.errors.map((x) => (
                <li>{x}</li>
              ))}
            </ul>
          )}
          {tpl && tpl.errors.length === 0 && (
            <details>
              <summary class="small">Preview with a sample event</summary>
              <pre class="pa-output mono small">{tpl.preview}</pre>
            </details>
          )}
        </>
      )}
      {t.type === 'ntfy' && t.ntfy && (
        <>
          <div class="form-grid">
            <label class="field">
              <span>Server</span>
              <input class="mono" value={t.ntfy.server} aria-label="ntfy server" onInput={(e) => nt({ server: e.currentTarget.value })} />
            </label>
            <label class="field">
              <span>Topic</span>
              <input class="mono" value={t.ntfy.topic} aria-label="ntfy topic" onInput={(e) => nt({ topic: e.currentTarget.value })} />
            </label>
            <label class="field">
              <span>Priority (0 = from severity)</span>
              <input type="number" min={0} max={5} value={t.ntfy.priority ?? 0} aria-label="ntfy priority" onInput={(e) => nt({ priority: Number(e.currentTarget.value) })} />
            </label>
            <SecretRefPicker label="Access token secret" value={t.ntfy.token_ref} secrets={secrets} kinds={tokenKinds} onChange={(token_ref) => nt({ token_ref })} />
            <label class="field">
              <span>Title template</span>
              <input value={t.ntfy.title ?? ''} aria-label="ntfy title" onInput={(e) => nt({ title: e.currentTarget.value })} />
            </label>
            <label class="field">
              <span>Message template</span>
              <input value={t.ntfy.message ?? ''} aria-label="ntfy message" onInput={(e) => nt({ message: e.currentTarget.value })} />
            </label>
          </div>
          <div class="field">
            <span>Tags</span>
            <StringList label="ntfy tags" values={t.ntfy.tags ?? []} placeholder="warning" onChange={(tags) => nt({ tags })} />
          </div>
          <TemplateHelp />
        </>
      )}
      <div class="pa-row">
        <label class="field">
          <span>Rate max</span>
          <input type="number" min={1} value={t.rate_max ?? 30} aria-label="Rate max" onInput={(e) => up({ rate_max: Number(e.currentTarget.value) })} />
        </label>
        <label class="field">
          <span>Per</span>
          <input value={t.rate_per ?? '1m'} aria-label="Rate per" onInput={(e) => up({ rate_per: e.currentTarget.value })} />
        </label>
        <label class="field">
          <span>Max retries</span>
          <input type="number" min={0} max={10} value={t.max_retries ?? 3} aria-label="Max retries" onInput={(e) => up({ max_retries: Number(e.currentTarget.value) })} />
        </label>
        <label class="field">
          <span>Timeout</span>
          <input value={t.timeout ?? '10s'} aria-label="Timeout" onInput={(e) => up({ timeout: e.currentTarget.value })} />
        </label>
      </div>
      <label class="check small">
        <input type="checkbox" checked={t.enabled} onChange={(e) => up({ enabled: e.currentTarget.checked })} /> Enabled
      </label>
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={onCancel}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err}>
          Save target
        </button>
      </div>
    </form>
  );
}

export function validateRoute(r: NotifyRouteInput): string | null {
  if (!r.name.trim()) return 'Name is required';
  if (r.targets.length === 0) return 'Pick at least one target';
  return null;
}

export function RouteEditor({ initial, targets, onSave, onCancel }: { initial: NotifyRouteInput; targets: NotifyTarget[]; onSave: (r: NotifyRouteInput) => Promise<boolean>; onCancel: () => void }) {
  const [r, setR] = useState(initial);
  const f = (p: Partial<NotifyRouteInput['filter']>) => setR((c) => ({ ...c, filter: { ...c.filter, ...p } }));
  const err = validateRoute(r);
  return (
    <form
      class="card pa-editor"
      aria-label="Route editor"
      onSubmit={async (e) => {
        e.preventDefault();
        if (!err) await onSave(r);
      }}
    >
      <div class="form-grid">
        <label class="field">
          <span>Name</span>
          <input value={r.name} aria-label="Route name" onInput={(e) => setR({ ...r, name: e.currentTarget.value })} />
        </label>
        <label class="field">
          <span>Min severity</span>
          <select value={r.filter.min_severity ?? ''} aria-label="Route min severity" onChange={(e) => f({ min_severity: e.currentTarget.value || undefined })}>
            <option value="">any</option>
            {SEVERITIES.map((s) => (
              <option value={s}>{s}</option>
            ))}
          </select>
        </label>
      </div>
      <div class="field">
        <span>Categories (none = all; notify events are never routed)</span>
        <ChipSelect label="Route categories" options={(EVENT_CATEGORIES as readonly string[]).filter((c) => c !== 'notify')} values={r.filter.categories ?? []} onChange={(categories) => f({ categories })} allLabel="All" />
      </div>
      <div class="field">
        <span>Event types (exact or prefix*)</span>
        <StringList label="Route types" values={r.filter.types ?? []} placeholder="trigger.*" onChange={(types) => f({ types })} />
      </div>
      <div class="field">
        <span>Targets</span>
        <ChipSelect label="Route targets" options={targets.map((t) => t.id)} values={r.targets} onChange={(ids) => setR({ ...r, targets: ids })} />
        <span class="muted small">{r.targets.map((id) => targets.find((t) => t.id === id)?.name ?? id).join(', ')}</span>
      </div>
      <label class="check small">
        <input type="checkbox" checked={r.enabled} onChange={(e) => setR({ ...r, enabled: e.currentTarget.checked })} /> Enabled
      </label>
      {err && <div class="field-error">{err}</div>}
      <div class="dlg-actions">
        <button type="button" class="btn" onClick={onCancel}>
          Cancel
        </button>
        <button type="submit" class="btn btn-primary" disabled={!!err}>
          Save route
        </button>
      </div>
    </form>
  );
}

export function deliveryClass(s: string): string {
  if (s === 'delivered') return 'state-active';
  if (s === 'failed' || s === 'dropped') return 'state-closed err';
  if (s === 'rate_limited' || s === 'retrying' || s === 'queued') return 'state-degraded';
  return '';
}

export function NotificationsTab() {
  const targets = useLoad(listTargets, [] as NotifyTarget[]);
  const routes = useLoad(listRoutes, [] as NotifyRoute[]);
  const secrets = useLoad(() => listSecretMeta().catch(() => [] as SecretMeta[]), [] as SecretMeta[]);
  const [filterTarget, setFilterTarget] = useState('');
  const deliveries = useLoad(() => listDeliveries(filterTarget || undefined), [] as Delivery[], [filterTarget]);
  const [editT, setEditT] = useState<{ id?: string; init: NotifyTargetInput } | null>(null);
  const [editR, setEditR] = useState<{ id?: string; init: NotifyRouteInput } | null>(null);
  const tz = effectiveTimeZone();
  const tname = (id: string) => targets.data.find((t) => t.id === id)?.name ?? id;

  const saveT = async (t: NotifyTargetInput) => {
    const id = editT?.id;
    const res = await act(attempt, () => (id ? updateTarget(id, t) : createTarget(t)), 'Save target');
    if (!res) return false;
    const s = res.v ?? { ...t, id: id ?? '' };
    toast(`Target “${s.name}” saved`, 'success');
    setEditT(null);
    await targets.reload();
    return true;
  };
  const saveR = async (r: NotifyRouteInput) => {
    const id = editR?.id;
    const res = await act(attempt, () => (id ? updateRoute(id, r) : createRoute(r)), 'Save route');
    if (!res) return false;
    const s = res.v ?? { ...r, id: id ?? '' };
    toast(`Route “${s.name}” saved`, 'success');
    setEditR(null);
    await routes.reload();
    return true;
  };
  const test = async (t: NotifyTarget) => {
    const d = await attempt(() => testTarget(t.id), `Test ${t.name}`);
    if (!d) return;
    toast(`Test to ${t.name}: ${d.status}${d.status_code ? ` (HTTP ${d.status_code})` : ''}${d.error ? ` — ${d.error}` : ''}`, d.status === 'delivered' ? 'success' : 'warning');
    await deliveries.reload();
  };
  const removeT = async (t: NotifyTarget) => {
    const used = routes.data.filter((r) => r.targets.includes(t.id));
    if (!(await confirmDialog({ title: `Delete target “${t.name}”?`, body: used.length ? `Used by routes: ${used.map((r) => r.name).join(', ')}. Triggers referencing it will fail.` : 'Triggers referencing it will fail.', confirmLabel: 'Delete', danger: true }))) return;
    if ((await attempt(() => deleteTarget(t.id).then(() => true), 'Delete target')) !== undefined) await targets.reload();
  };
  const removeR = async (r: NotifyRoute) => {
    if (!(await confirmDialog({ title: `Delete route “${r.name}”?`, confirmLabel: 'Delete', danger: true }))) return;
    if ((await attempt(() => deleteRoute(r.id).then(() => true), 'Delete route')) !== undefined) await routes.reload();
  };
  const toggleT = async (t: NotifyTarget, enabled: boolean) => {
    const { id: _id, ...rest } = t;
    const s = await act(attempt, () => updateTarget(t.id, { ...rest, enabled }), 'Toggle target');
    if (s) targets.set((cur) => cur.map((x) => (x.id === t.id ? { ...x, enabled } : x)));
  };
  const toggleR = async (r: NotifyRoute, enabled: boolean) => {
    const { id: _id, ...rest } = r;
    const s = await act(attempt, () => updateRoute(r.id, { ...rest, enabled }), 'Toggle route');
    if (s) routes.set((cur) => cur.map((x) => (x.id === r.id ? { ...x, enabled } : x)));
  };

  return (
    <div>
      <SectionHead title="Targets" sub="Generic webhook and ntfy; used by triggers and routes (e.g. system health).">
        <button class="btn btn-sm btn-primary" onClick={() => setEditT({ init: emptyTarget() })}>
          <Icon name="plus" /> New target
        </button>
      </SectionHead>
      <ErrorCallout error={targets.error} what="notification targets" />
      {editT && <TargetEditor key={editT.id ?? 'new'} initial={editT.init} secrets={secrets.data} onSave={saveT} onCancel={() => setEditT(null)} />}
      <section class="card flush">
        <table class="table" aria-label="Notification targets">
          <thead>
            <tr>
              <th>On</th>
              <th>Name</th>
              <th>Type</th>
              <th>Destination</th>
              <th>Secrets</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {targets.data.map((t) => (
              <tr key={t.id}>
                <td>
                  <Toggle checked={t.enabled} label={`Enable ${t.name}`} onChange={(v) => toggleT(t, v)} />
                </td>
                <td>{t.name}</td>
                <td>
                  <span class="badge">{t.type}</span>
                </td>
                <td class="mono small">{t.type === 'webhook' ? `${t.webhook?.method ?? 'POST'} ${t.webhook?.url ?? ''}` : `${t.ntfy?.server ?? ''}/${t.ntfy?.topic ?? ''}`}</td>
                <td class="small">{[t.webhook?.token_ref, t.webhook?.hmac_secret_ref, t.ntfy?.token_ref].filter(Boolean).join(', ') || '—'}</td>
                <td class="actions">
                  <button class="btn btn-xs" onClick={() => test(t)}>
                    Test send
                  </button>
                  <button
                    class="icon-btn"
                    aria-label={`Edit ${t.name}`}
                    onClick={() => {
                      const { id: _id, ...rest } = t;
                      setEditT({ id: t.id, init: rest });
                    }}
                  >
                    <Icon name="edit" />
                  </button>
                  <button class="icon-btn danger" aria-label={`Delete ${t.name}`} onClick={() => removeT(t)}>
                    <Icon name="trash" />
                  </button>
                </td>
              </tr>
            ))}
            {targets.data.length === 0 && <EmptyRow cols={6} text={targets.loading ? 'Loading…' : 'No targets.'} />}
          </tbody>
        </table>
      </section>

      <SectionHead title="Routes" sub="Send matching system events to targets.">
        <button class="btn btn-sm" onClick={() => setEditR({ init: { name: '', enabled: true, filter: { categories: ['health'], min_severity: 'warning' }, targets: [] } })}>
          <Icon name="plus" /> New route
        </button>
      </SectionHead>
      <ErrorCallout error={routes.error} what="routes" />
      {editR && <RouteEditor key={editR.id ?? 'new'} initial={editR.init} targets={targets.data} onSave={saveR} onCancel={() => setEditR(null)} />}
      <section class="card flush">
        <table class="table" aria-label="Notification routes">
          <thead>
            <tr>
              <th>On</th>
              <th>Name</th>
              <th>Filter</th>
              <th>Targets</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {routes.data.map((r) => (
              <tr key={r.id}>
                <td>
                  <Toggle checked={r.enabled} label={`Enable route ${r.name}`} onChange={(v) => toggleR(r, v)} />
                </td>
                <td>{r.name}</td>
                <td class="small">
                  {(r.filter.categories ?? []).join(', ') || 'all'}
                  {r.filter.min_severity && ` ≥ ${r.filter.min_severity}`}
                  {(r.filter.types ?? []).length > 0 && <span class="mono"> {r.filter.types!.join(', ')}</span>}
                </td>
                <td class="small">{r.targets.map(tname).join(', ')}</td>
                <td class="actions">
                  <button
                    class="icon-btn"
                    aria-label={`Edit route ${r.name}`}
                    onClick={() => {
                      const { id: _id, ...rest } = r;
                      setEditR({ id: r.id, init: rest });
                    }}
                  >
                    <Icon name="edit" />
                  </button>
                  <button class="icon-btn danger" aria-label={`Delete route ${r.name}`} onClick={() => removeR(r)}>
                    <Icon name="trash" />
                  </button>
                </td>
              </tr>
            ))}
            {routes.data.length === 0 && <EmptyRow cols={5} text={routes.loading ? 'Loading…' : 'No routes.'} />}
          </tbody>
        </table>
      </section>

      <SectionHead title="Deliveries" sub="Recent, newest first">
        <select value={filterTarget} aria-label="Deliveries target filter" onChange={(e) => setFilterTarget(e.currentTarget.value)}>
          <option value="">all targets</option>
          {targets.data.map((t) => (
            <option value={t.id}>{t.name}</option>
          ))}
        </select>
        <button class="btn btn-sm" onClick={() => deliveries.reload()}>
          <Icon name="refresh" /> Refresh
        </button>
      </SectionHead>
      <ErrorCallout error={deliveries.error} what="deliveries" />
      <section class="card flush">
        <table class="table" aria-label="Deliveries">
          <thead>
            <tr>
              <th>Time</th>
              <th>Target</th>
              <th>Status</th>
              <th class="num">Attempts</th>
              <th>HTTP</th>
              <th>Event</th>
              <th>Error</th>
            </tr>
          </thead>
          <tbody>
            {deliveries.data.map((d) => (
              <tr key={d.id}>
                <td class="small nowrap mono">{formatDateTime(d.updated_at ?? d.created_at, tz)}</td>
                <td class="small">{tname(d.target_id)}</td>
                <td>
                  <span class={`state ${deliveryClass(d.status)}`}>{d.status}</span>
                </td>
                <td class="num">{d.attempts ?? ''}</td>
                <td class="small">{d.status_code ?? ''}</td>
                <td class="mono small">{d.event_id ?? ''}</td>
                <td class="small err">{d.error ?? ''}</td>
              </tr>
            ))}
            {deliveries.data.length === 0 && <EmptyRow cols={7} text={deliveries.loading ? 'Loading…' : 'No deliveries yet.'} />}
          </tbody>
        </table>
      </section>
    </div>
  );
}
