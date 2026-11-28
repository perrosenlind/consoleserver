// NTP (chrony): upstream servers, serving on selected interfaces, sync status, timezone.

import { useEffect, useState } from 'preact/hooks';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { timeZoneOptions } from '../../util/format';
import { net } from './api';
import { Card, ErrorCallout, Errors, IfaceChecks, PersistBadge, PersistToggle, StateDot, useLoad } from './common';
import { interfaces } from './state';
import type { NtpConfig, NtpServer, NtpStatus } from './types';
import { isMgmt } from './util';

export function validateNtp(c: NtpConfig): string[] {
  const e: string[] = [];
  for (const s of c.servers) {
    if (!s.host.trim()) e.push('Every server needs a host');
    else if (!/^[A-Za-z0-9.:_-]+$/.test(s.host)) e.push(`${s.host}: not a host name or address`);
  }
  return e;
}

export function fmtOffset(s: number | undefined): string {
  if (s === undefined || s === null) return '—';
  const a = Math.abs(s);
  if (a >= 1) return `${s.toFixed(3)} s`;
  if (a >= 1e-3) return `${(s * 1e3).toFixed(3)} ms`;
  return `${(s * 1e6).toFixed(1)} µs`;
}

function ServersEditor({ value, onChange }: { value: NtpServer[]; onChange: (v: NtpServer[]) => void }) {
  const set = (i: number, p: Partial<NtpServer>) => onChange(value.map((x, j) => (j === i ? { ...x, ...p } : x)));
  return (
    <div>
      <table class="table compact" aria-label="NTP upstream servers">
        <thead>
          <tr>
            <th>Host</th>
            <th>Pool</th>
            <th>iburst</th>
            <th>Prefer</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {value.map((s, i) => (
            <tr>
              <td>
                <input value={s.host} onInput={(e) => set(i, { host: e.currentTarget.value.trim() })} aria-label={`Server ${i + 1} host`} placeholder="ntp.example" />
              </td>
              <td>
                <input type="checkbox" checked={!!s.pool} onChange={(e) => set(i, { pool: e.currentTarget.checked })} aria-label={`Server ${i + 1} pool`} />
              </td>
              <td>
                <input type="checkbox" checked={!!s.iburst} onChange={(e) => set(i, { iburst: e.currentTarget.checked })} aria-label={`Server ${i + 1} iburst`} />
              </td>
              <td>
                <input type="checkbox" checked={!!s.prefer} onChange={(e) => set(i, { prefer: e.currentTarget.checked })} aria-label={`Server ${i + 1} prefer`} />
              </td>
              <td class="actions">
                <button type="button" class="icon-btn" aria-label={`Remove server ${i + 1}`} onClick={() => onChange(value.filter((_, j) => j !== i))}>
                  <Icon name="trash" />
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <button type="button" class="btn btn-sm" onClick={() => onChange([...value, { host: '', iburst: true }])}>
        <Icon name="plus" /> Server
      </button>
    </div>
  );
}

function Status({ st }: { st: NtpStatus }) {
  const t = st.tracking;
  return (
    <div>
      <div class="kv small net-kv">
        <span>
          <StateDot state={t?.synced ? 'synced' : 'unsynced'} /> <b>{t?.synced ? 'Synchronised' : 'Not synchronised'}</b>
        </span>
        {t && (
          <>
            <span>
              ref <span class="mono">{t.ref_name || t.ref_id}</span> · stratum {t.stratum}
            </span>
            <span>
              offset <span class="mono">{fmtOffset(t.system_offset_s)}</span> · rms <span class="mono">{fmtOffset(t.rms_offset_s)}</span>
            </span>
            <span>leap: {t.leap}</span>
          </>
        )}
        {st.timezone && (
          <span>
            timezone <span class="mono">{st.timezone}</span> (storage stays UTC)
          </span>
        )}
      </div>
      {(st.errors ?? []).map((e) => (
        <div class="err small mono">{e}</div>
      ))}
      <table class="table compact" aria-label="NTP sources">
        <thead>
          <tr>
            <th />
            <th>Source</th>
            <th>Mode</th>
            <th class="num">Stratum</th>
            <th class="num">Reach</th>
            <th class="num">Last rx</th>
            <th class="num">Offset</th>
            <th class="num">± Error</th>
          </tr>
        </thead>
        <tbody>
          {(st.sources ?? []).map((s) => (
            <tr>
              <td>
                <StateDot state={s.state} />
              </td>
              <td class="mono">
                {s.name} <span class="muted small">{s.state}</span>
              </td>
              <td class="small">{s.mode}</td>
              <td class="num">{s.stratum}</td>
              <td class="num mono">{s.reach.toString(8)}</td>
              <td class="num">{s.last_rx_s}s</td>
              <td class="num mono">{fmtOffset(s.adjusted_offset_s)}</td>
              <td class="num mono">{fmtOffset(s.error_s)}</td>
            </tr>
          ))}
          {(st.sources ?? []).length === 0 && (
            <tr>
              <td colSpan={8} class="muted">
                No sources.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

export function NtpCard() {
  const { data, error, reload, set } = useLoad(() => net().ntp(), 20_000);
  const [cfg, setCfg] = useState<NtpConfig | null>(null);
  const [tz, setTz] = useState('');
  const [saveErr, setSaveErr] = useState<unknown>(null);
  useEffect(() => {
    if (data && !cfg) setCfg({ servers: data.config.servers ?? [], serve_interfaces: data.config.serve_interfaces ?? [], persistent: data.config.persistent });
    if (data?.timezone && !tz) setTz(data.timezone);
  }, [data]);
  const errs = cfg ? validateNtp(cfg) : [];
  const mgmtServe = (cfg?.serve_interfaces ?? []).filter((n) => isMgmt(interfaces.value, n));
  const save = async () => {
    if (!cfg || errs.length) return;
    try {
      const st = await net().putNtp(cfg);
      set(st);
      setSaveErr(null);
      toast('NTP configuration applied', 'success');
    } catch (e) {
      setSaveErr(e);
    }
  };
  const setZone = async () => {
    const ok = await confirmDialog({ title: `Set system timezone to ${tz}?`, body: 'Only the display/system zone changes; all timestamps are stored in UTC.', confirmLabel: 'Set timezone' });
    if (!ok) return;
    if (await attempt(() => net().putTimezone(tz), 'Timezone')) {
      toast(`Timezone set to ${tz}`, 'success');
      await reload();
    }
  };
  return (
    <Card title={<>NTP {data && <PersistBadge persistent={data.config.persistent} />}</>} actions={<button class="btn btn-sm" onClick={() => void reload()}><Icon name="refresh" /> Refresh</button>}>
      <ErrorCallout error={error} />
      {data && <Status st={data} />}
      {cfg && (
        <form
          class="net-sub"
          onSubmit={(e) => {
            e.preventDefault();
            void save();
          }}
        >
          <div class="net-cols">
            <div>
              <strong class="small">Upstream servers</strong>
              <ServersEditor value={cfg.servers} onChange={(servers) => setCfg({ ...cfg, servers })} />
            </div>
            <div>
              <IfaceChecks label="Serve NTP on" value={cfg.serve_interfaces ?? []} onChange={(serve_interfaces) => setCfg({ ...cfg, serve_interfaces })} mgmtNote="Serving NTP on the management network" />
              {mgmtServe.length > 0 && <div class="callout callout-warn small">Serving NTP on the management interface {mgmtServe.join(', ')} answers every client on that network.</div>}
            </div>
          </div>
          <PersistToggle checked={cfg.persistent} onChange={(persistent) => setCfg({ ...cfg, persistent })} />
          <Errors list={errs} />
          <ErrorCallout error={saveErr} onDismiss={() => setSaveErr(null)} />
          <div class="row gap">
            <button type="submit" class="btn btn-primary" disabled={errs.length > 0}>
              Apply NTP config
            </button>
            <span class="spacer" />
            <label class="field inline">
              <span>Timezone&nbsp;</span>
              <input list="net-tz" value={tz} onInput={(e) => setTz(e.currentTarget.value)} aria-label="Timezone" placeholder="Europe/Stockholm" />
              <datalist id="net-tz">
                {timeZoneOptions().map((z) => (
                  <option value={z} />
                ))}
              </datalist>
            </label>
            <button type="button" class="btn" disabled={!tz.trim() || tz === data?.timezone} onClick={() => void setZone()}>
              Set timezone
            </button>
          </div>
        </form>
      )}
    </Card>
  );
}
