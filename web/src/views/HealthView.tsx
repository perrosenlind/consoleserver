import { useEffect, useState } from 'preact/hooks';
import type { Health, HealthResponse, SystemInfo } from '../api/types';
import { backendOnline, systemInfo } from '../state/data';
import { api } from '../state/services';
import { Icon } from '../ui/Icon';
import { effectiveTimeZone } from '../state/settings';
import { formatDateTime, formatDuration, parseGoDuration } from '../util/format';

/** Uptime in ms: prefer the numeric uptime_seconds, fall back to the Go duration string. */
export function systemUptimeMs(info: SystemInfo): number {
  if (typeof info.uptime_seconds === 'number' && Number.isFinite(info.uptime_seconds)) return info.uptime_seconds * 1000;
  return parseGoDuration(info.uptime);
}

/** Normalize the health response ({status, components} or a legacy single Health). */
export function healthComponents(h: HealthResponse | null): { status: string; components: Health[] } {
  if (!h) return { status: 'unknown', components: [] };
  if ('components' in h && Array.isArray(h.components)) return { status: h.status, components: h.components };
  const single = h as Health;
  return { status: single.status, components: single.component ? [single] : [] };
}

export function statusClass(s: string): string {
  return s === 'ok' ? 'st-ok' : s === 'degraded' ? 'st-warn' : s === 'unknown' ? 'st-off' : 'st-err'; // failing/down
}

export function HealthView() {
  const [h, setH] = useState<HealthResponse | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const load = async () => {
    try {
      setH(await api().health());
      setErr(null);
    } catch (e) {
      setErr(String((e as Error).message ?? e));
    }
  };
  useEffect(() => {
    void load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, []);
  const { status, components } = healthComponents(h);
  const info = systemInfo.value;
  return (
    <div class="view">
      <header class="view-head">
        <h1>Health</h1>
        <span class={`dot ${statusClass(err ? 'failing' : status)}`} />
        <span class="small">{err ? 'unreachable' : status}</span>
        <span class="spacer" />
        <button class="btn btn-sm" onClick={load}>
          <Icon name="refresh" /> Refresh
        </button>
      </header>
      {err && <div class="callout callout-err">Health endpoint unreachable: {err}</div>}
      <SystemInfoCard />
      <div class="cards">
        {components.map((c) => (
          <section class="card" key={c.component}>
            <h2>
              <span class={`dot ${statusClass(c.status)}`} /> {c.component}
              <span class="muted small"> {c.version}</span>
            </h2>
            <p class="small muted">
              {c.status} · up {formatDuration(parseGoDuration(c.uptime))}
            </p>
            {c.checks && (
              <table class="table compact">
                <tbody>
                  {Object.entries(c.checks).map(([k, v]) => (
                    <tr>
                      <td class="muted">{k}</td>
                      <td class={v === 'ok' ? '' : 'warn-text'}>{v}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        ))}
      </div>
      <p class="muted small">CPU/RAM/temperature/storage and Pi power flags dashboard arrives with the system service (§76).</p>
    </div>
  );
}

/** Host / version / platform / uptime from GET /system/info (also shown on Operations → Health). */
export function SystemInfoCard() {
  const info = systemInfo.value;
  if (!info) return null;
  return (
    <section class="card kv">
      <div>
        <span class="muted">Host</span> <span class="mono">{info.hostname}</span>
      </div>
      <div>
        <span class="muted">Version</span> <span class="mono">{info.version}</span>
      </div>
      <div>
        <span class="muted">Platform</span>{' '}
        <span class="mono">
          {info.platform}
          {info.arch && !info.platform.includes(info.arch) ? ` (${info.arch})` : ''}
        </span>
      </div>
      {info.started_at && (
        <div>
          <span class="muted">Started</span> <span class="mono">{formatDateTime(info.started_at, effectiveTimeZone())}</span>
        </div>
      )}
      <div>
        <span class="muted">Uptime</span> <span class="mono">{formatDuration(systemUptimeMs(info))}</span>
      </div>
      {info.timezone && (
        <div>
          <span class="muted">Timezone</span> <span class="mono">{info.timezone}</span>
        </div>
      )}
      <div>
        <span class="muted">API</span> <span>{backendOnline.value === false ? 'offline' : 'online'}</span>
      </div>
    </section>
  );
}
