import { useMemo, useState } from 'preact/hooks';
import { errorText } from '../../api/client';
import { attempt, toast } from '../../state/toasts';
import { confirmDialog, openDialog } from '../../ui/dialogs';
import { Icon } from '../../ui/Icon';
import { countdown, useLoad, useNow } from '../policy/lib/hooks';
import { ErrorCallout, SectionHead, StringList, Toggle } from '../policy/lib/ui';
import { PendingChangesBanner } from './pending';
import {
  isCurrentListener,
  isWildcardHost,
  listenersOf,
  listenerUrl,
  parseAddress,
  settingsApi,
  validateBind,
  validatePem,
  type AcmeSettings,
  type CertInfo,
  type Listener,
  type LocationLike,
  type PendingListenerChange,
} from './api';

export const CONFIRM_WITHIN = '120s';

interface Row extends Listener {
  key: number;
  ack: boolean;
  /** index in the loaded list, -1 for new rows */
  orig: number;
}

let rowKey = 1;
const toRows = (ls: Listener[]): Row[] => ls.map((l, i) => ({ ...l, key: rowKey++, ack: !!l.allow_any, orig: i }));
const strip = (r: Row): Listener => {
  const l: Listener = { service: r.service, address: r.address.trim(), tls: r.tls };
  if (r.allow_any) l.allow_any = true;
  return l;
};
const same = (a: Listener | undefined, b: Listener) =>
  !!a && a.service === b.service && a.address.trim() === b.address.trim() && a.tls === b.tls && !!a.allow_any === !!b.allow_any;

export function rowError(r: Row): string | null {
  return validateBind(r.address, !!r.allow_any, r.ack);
}

/** Does saving `next` touch a listener the browser is connected through? */
export function touchesCurrent(orig: Listener[], next: Row[], loc: LocationLike): boolean {
  const kept = new Set(next.filter((r) => r.orig >= 0).map((r) => r.orig));
  return orig.some((o, i) => isCurrentListener(o, loc) && (!kept.has(i) || !same(o, strip(next.find((r) => r.orig === i)!))));
}

export function NoAuthWarning() {
  return (
    <div class="pa-warning" role="alert">
      <h2>
        <Icon name="warn" /> Exposure
      </h2>
      <p>
        The Web UI, REST API and MCP server require a login (ADR-028), but anyone who can reach a listener can try to sign in. Bind every service
        only to trusted management interfaces/addresses — never to an internet-facing or shared network.
      </p>
    </div>
  );
}

export function PendingDialog({ pending, url, close }: { pending: PendingListenerChange; url: string; close: (v: string) => void }) {
  const now = useNow(1000);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const left = countdown(pending.revert_at, now);
  const expired = left === 'expired';
  const act = async (fn: () => Promise<void>, v: string) => {
    setBusy(true);
    try {
      await fn();
      close(v);
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div>
      <h2 class="dlg-title">Confirm listener change</h2>
      <div class="dlg-body">
        {expired ? (
          <p class="err" role="status">
            The confirmation window has passed. The server reverted to the previous listener configuration.
          </p>
        ) : (
          <>
            <p>
              The change is applied provisionally. Unless it is confirmed, it reverts automatically in{' '}
              <span class="pa-countdown soon" role="timer">
                {left}
              </span>
              .
            </p>
            <p>
              Open the new address and confirm there (Settings → Listeners shows a confirm banner), so you know it is reachable:{' '}
              <a href={pending.confirm_url ?? url} target="_blank" rel="noopener" class="mono">
                {pending.confirm_url ?? url}
              </a>
            </p>
          </>
        )}
        {err && <div class="field-error">{err}</div>}
      </div>
      <div class="dlg-actions">
        {expired ? (
          <button class="btn" onClick={() => close('expired')}>
            Close
          </button>
        ) : (
          <>
            <button class="btn" disabled={busy} onClick={() => act(() => settingsApi.revertListeners(pending.id), 'reverted')}>
              Revert now
            </button>
            <button class="btn btn-primary" disabled={busy} onClick={() => act(() => settingsApi.confirmListeners(pending.id), 'confirmed')}>
              Confirm
            </button>
          </>
        )}
      </div>
    </div>
  );
}

export function ListenersCard({ loc = location }: { loc?: LocationLike }) {
  const ld = useLoad(async () => listenersOf(await settingsApi.getListeners()), [] as Listener[]);
  const [rows, setRows] = useState<Row[] | null>(null);
  const [saving, setSaving] = useState(false);
  const base = useMemo(() => toRows(ld.data), [ld.data]);
  const cur = rows ?? base;
  const upd = (key: number, p: Partial<Row>) => setRows(cur.map((r) => (r.key === key ? { ...r, ...p } : r)));
  const errors = cur.map(rowError);
  const dirty = rows !== null;
  const valid = errors.every((e) => e === null);

  const save = async () => {
    const next = cur.map(strip);
    const touches = touchesCurrent(ld.data, cur, loc);
    if (touches) {
      const ok = await confirmDialog({
        title: 'Change the listener you are connected through?',
        body: (
          <p>
            This page is served by a listener you are changing. The new configuration is applied provisionally and <b>reverts automatically after{' '}
            {CONFIRM_WITHIN}</b> unless you confirm it from the new address. If the new address is unreachable, just wait.
          </p>
        ),
        confirmLabel: 'Apply with auto-revert',
      });
      if (!ok) return;
    }
    setSaving(true);
    try {
      const res = await attempt(() => settingsApi.putListeners(next, touches ? CONFIRM_WITHIN : undefined), 'Save listeners');
      if (!res) return;
      const saved = listenersOf(res);
      ld.set(saved.length ? saved : next);
      setRows(null);
      if (res.pending) {
        const target = next.find((l) => l.service === 'web') ?? next[0];
        const v = await openDialog<string>((close) => <PendingDialog pending={res.pending!} url={target ? listenerUrl(target, loc) : '/'} close={close} />, 'dismissed');
        if (v === 'confirmed') toast('Listener change confirmed', 'success');
        else if (v === 'reverted' || v === 'expired') {
          toast('Listener change reverted', 'warning');
          void ld.reload();
        }
      } else toast('Listeners saved', 'success');
    } finally {
      setSaving(false);
    }
  };

  return (
    <section class="card">
      <SectionHead title="Listeners" sub="Where the Web UI, REST API and MCP server accept connections">
        <button class="btn btn-sm" onClick={() => ld.reload().then(() => setRows(null))}>
          <Icon name="refresh" /> Reload
        </button>
      </SectionHead>
      <ErrorCallout error={ld.error} what="listeners" />
      <table class="table">
        <thead>
          <tr>
            <th>Service</th>
            <th>Bind address</th>
            <th>TLS</th>
            <th>Allow any</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {cur.map((r, i) => {
            const p = parseAddress(r.address);
            const wild = !p || isWildcardHost(p.host);
            const current = r.orig >= 0 && ld.data[r.orig] && isCurrentListener(ld.data[r.orig]!, loc);
            return (
              <tr key={r.key}>
                <td>
                  <select value={r.service} aria-label={`Service ${i + 1}`} onChange={(e) => upd(r.key, { service: e.currentTarget.value as Listener['service'] })}>
                    <option value="web">web</option>
                    <option value="api">api</option>
                    <option value="mcp">mcp</option>
                  </select>
                  {current && (
                    <span class="badge badge-warn" title="This browser is connected through this listener">
                      this connection
                    </span>
                  )}
                </td>
                <td>
                  <input class="mono" value={r.address} placeholder="192.0.2.10:443" aria-label={`Address ${i + 1}`} onInput={(e) => upd(r.key, { address: e.currentTarget.value })} />
                  {errors[i] && <div class="field-error">{errors[i]}</div>}
                  {wild && r.allow_any && (
                    <label class="check small warn-text">
                      <input type="checkbox" checked={r.ack} aria-label={`Acknowledge any ${i + 1}`} onChange={(e) => upd(r.key, { ack: e.currentTarget.checked })} />I understand anyone
                      who can reach this host on any interface can reach the login page and API.
                    </label>
                  )}
                </td>
                <td>
                  <select value={r.tls} aria-label={`TLS ${i + 1}`} onChange={(e) => upd(r.key, { tls: e.currentTarget.value as Listener['tls'] })}>
                    <option value="self-signed">self-signed</option>
                    <option value="uploaded">uploaded</option>
                    <option value="acme">ACME</option>
                  </select>
                </td>
                <td>
                  <Toggle checked={!!r.allow_any} label={`Allow any ${i + 1}`} onChange={(v) => upd(r.key, { allow_any: v, ack: v ? r.ack : false })} />
                </td>
                <td class="actions">
                  <button class="icon-btn danger" aria-label={`Remove listener ${i + 1}`} onClick={() => setRows(cur.filter((x) => x.key !== r.key))}>
                    <Icon name="trash" />
                  </button>
                </td>
              </tr>
            );
          })}
          {cur.length === 0 && !ld.loading && (
            <tr>
              <td colSpan={5} class="muted">
                No listeners configured.
              </td>
            </tr>
          )}
        </tbody>
      </table>
      <div class="pa-row" style={{ marginTop: '8px' }}>
        <button class="btn btn-sm" onClick={() => setRows([...cur, { service: 'web', address: '', tls: 'self-signed', key: rowKey++, ack: false, orig: -1 }])}>
          <Icon name="plus" /> Add listener
        </button>
        <span class="spacer" />
        {dirty && (
          <button class="btn btn-sm" onClick={() => setRows(null)}>
            Discard
          </button>
        )}
        <button class="btn btn-sm btn-primary" disabled={!dirty || !valid || saving} onClick={save}>
          Apply listeners
        </button>
      </div>
    </section>
  );
}

async function readFile(f: File | undefined): Promise<string> {
  if (!f) return '';
  return typeof f.text === 'function' ? f.text() : new Response(f).text();
}

export function TlsUploadCard() {
  const [cert, setCert] = useState('');
  const [key, setKey] = useState('');
  const [busy, setBusy] = useState(false);
  const [info, setInfo] = useState<CertInfo | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const certErr = cert ? validatePem(cert, 'cert') : null;
  const keyErr = key ? validatePem(key, 'key') : null;
  const ready = !!cert && !!key && !certErr && !keyErr;
  const upload = async () => {
    setBusy(true);
    setErr(null);
    const k = key;
    setKey(''); // the key never stays in UI state once submitted
    try {
      const r = await settingsApi.uploadTls(new Blob([cert], { type: 'application/x-pem-file' }), new Blob([k], { type: 'application/x-pem-file' }));
      setInfo(r ?? {});
      setCert('');
      toast('Certificate uploaded; the private key is stored in the vault', 'success');
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <section class="card">
      <SectionHead title="Uploaded certificate" sub="Used by listeners with TLS = uploaded (§34)" />
      <div class="form-grid">
        <label class="field">
          <span>Certificate (PEM, chain allowed)</span>
          <textarea class="pa-textarea" rows={5} value={cert} aria-label="Certificate PEM" placeholder="-----BEGIN CERTIFICATE-----" onInput={(e) => setCert(e.currentTarget.value)} />
          <input type="file" accept=".pem,.crt,.cer" aria-label="Certificate file" onChange={async (e) => setCert(await readFile(e.currentTarget.files?.[0]))} />
          {certErr && <div class="field-error">{certErr}</div>}
        </label>
        <label class="field">
          <span>Private key (PEM, write-only — goes straight to the vault)</span>
          <textarea
            class="pa-textarea"
            rows={5}
            value={key}
            autocomplete="off"
            spellcheck={false}
            aria-label="Private key PEM"
            placeholder="-----BEGIN PRIVATE KEY-----"
            onInput={(e) => setKey(e.currentTarget.value)}
          />
          <input type="file" accept=".pem,.key" aria-label="Private key file" onChange={async (e) => setKey(await readFile(e.currentTarget.files?.[0]))} />
          {keyErr && <div class="field-error">{keyErr}</div>}
        </label>
      </div>
      {err && <div class="callout callout-err">Upload failed: {err}</div>}
      <button class="btn btn-sm btn-primary" disabled={!ready || busy} onClick={upload}>
        Upload certificate + key
      </button>
      {info && (
        <dl class="small" aria-label="Uploaded certificate">
          {info.subject && (
            <>
              <dt class="muted">Subject</dt>
              <dd class="mono">{info.subject}</dd>
            </>
          )}
          {info.sans && info.sans.length > 0 && (
            <>
              <dt class="muted">SANs</dt>
              <dd class="mono">{info.sans.join(', ')}</dd>
            </>
          )}
          {info.not_after && (
            <>
              <dt class="muted">Expires</dt>
              <dd class="mono">{info.not_after}</dd>
            </>
          )}
          {info.fingerprint && (
            <>
              <dt class="muted">Fingerprint</dt>
              <dd class="mono">{info.fingerprint}</dd>
            </>
          )}
        </dl>
      )}
    </section>
  );
}

const ACME_DEFAULT: AcmeSettings = { directory_url: '', email: '', domains: [], challenge: 'http-01', enabled: false };

export function validateAcme(a: AcmeSettings): string | null {
  if (!a.enabled) return null;
  if (!/^https:\/\/\S+$/.test(a.directory_url.trim())) return 'Directory URL must be https://…';
  if (a.email && !/^[^\s@]+@[^\s@]+$/.test(a.email.trim())) return 'Invalid e-mail';
  if (a.ca_pem && a.ca_pem.trim() && !a.ca_pem.includes('-----BEGIN CERTIFICATE-----')) return 'CA root must be a PEM certificate';
  if (a.domains.length === 0) return 'At least one domain is required';
  if (a.domains.some((d) => !/^(\*\.)?[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(d))) return 'Invalid domain name';
  if (a.domains.some((d) => d.startsWith('*.')) && a.challenge !== 'dns-01-hook') return 'Wildcard domains need the dns-01 challenge';
  return null;
}

export function AcmeCard() {
  const ld = useLoad(async () => ({ ...ACME_DEFAULT, ...(await settingsApi.getAcme()) }), ACME_DEFAULT);
  const [draft, setDraft] = useState<AcmeSettings | null>(null);
  const a = draft ?? ld.data;
  const set = (p: Partial<AcmeSettings>) => setDraft({ ...a, ...p });
  const err = validateAcme(a);
  const save = async () => {
    const { status: _s, last_renewal: _l, next_renewal: _n, last_error: _e, ...body } = a;
    const r = await attempt(() => settingsApi.putAcme(body).then((x) => x ?? body), 'Save ACME');
    if (r) {
      ld.set({ ...a, ...r });
      setDraft(null);
      toast('ACME settings saved', 'success');
    }
  };
  return (
    <section class="card">
      <SectionHead title="ACME (automatic certificates)" sub="Used by listeners with TLS = ACME; renews automatically">
        {ld.data.status && <span class="badge">{ld.data.status}</span>}
      </SectionHead>
      <ErrorCallout error={ld.error} what="ACME settings" />
      <label class="check">
        <Toggle checked={a.enabled} label="ACME enabled" onChange={(v) => set({ enabled: v })} /> Enabled
      </label>
      <div class="form-grid">
        <label class="field">
          <span>Directory URL</span>
          <input class="mono" value={a.directory_url} aria-label="ACME directory URL" placeholder="https://acme.example.org/directory" onInput={(e) => set({ directory_url: e.currentTarget.value })} />
        </label>
        <label class="field">
          <span>Contact e-mail</span>
          <input value={a.email} aria-label="ACME e-mail" placeholder="ops@example.org" onInput={(e) => set({ email: e.currentTarget.value })} />
        </label>
        <div class="field">
          <span>Domains</span>
          <StringList values={a.domains} label="ACME domain" placeholder="csd.example.org" onChange={(d) => set({ domains: d })} />
        </div>
        <label class="field">
          <span>Challenge</span>
          <select value={a.challenge} aria-label="ACME challenge" onChange={(e) => set({ challenge: e.currentTarget.value as AcmeSettings['challenge'] })}>
            <option value="http-01">http-01 (needs port 80 reachable by the CA)</option>
            <option value="dns-01-hook">dns-01 via hook script</option>
          </select>
        </label>
        <label class="field">
          <span>Private CA root (PEM, optional)</span>
          <textarea class="mono" rows={4} value={a.ca_pem ?? ''} aria-label="ACME CA root PEM" placeholder="-----BEGIN CERTIFICATE-----"
            onInput={(e) => set({ ca_pem: e.currentTarget.value })} />
          <span class="small muted">Only for a private ACME server such as step-ca whose certificate is not publicly trusted.</span>
        </label>
      </div>
      {(ld.data.last_renewal || ld.data.next_renewal || ld.data.last_error) && (
        <p class="small muted">
          {ld.data.last_renewal && <>Last renewal {ld.data.last_renewal}. </>}
          {ld.data.next_renewal && <>Next renewal {ld.data.next_renewal}. </>}
          {ld.data.last_error && <span class="err">Last error: {ld.data.last_error}</span>}
        </p>
      )}
      {err && <div class="field-error">{err}</div>}
      <button class="btn btn-sm btn-primary" disabled={!draft || !!err} onClick={save}>
        Save ACME settings
      </button>
    </section>
  );
}

export function ListenersTab({ loc }: { loc?: LocationLike }) {
  return (
    <>
      <NoAuthWarning />
      <PendingChangesBanner kinds={['listener']} />
      <ListenersCard loc={loc} />
      <TlsUploadCard />
      <AcmeCard />
    </>
  );
}
