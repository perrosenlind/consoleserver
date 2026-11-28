# Shared interfaces (wire, config, paths)

These are binding for all components. Types referenced are in `internal/contracts`.

## 1. Filesystem layout (native install)

| Path | Purpose | Owner |
|---|---|---|
| `/etc/csd/csd.yaml` | Main config (all components read their section) | root:csd 0640 |
| `/var/lib/csd/` | State root (`CSD_STATE_DIR` overrides) | csd |
| `/var/lib/csd/db/csd.db` | SQLite database | csd |
| `/var/lib/csd/pki/ca/` | Internal CA (key 0600) | root |
| `/var/lib/csd/pki/<component>/` | `cert.pem`, `key.pem`, `ca.pem` per component | component user |
| `/var/lib/csd/logs/` | Session logs (`<adapter-id>/<YYYY-MM-DD>/<session-id>.csl`+`.idx`) | csd |
| `/var/lib/csd/files/` | File manager root (firmware/, configs/, pcap/, exports/, scripts/, bundles/, misc/) | csd |
| `/var/lib/csd/vault/` | Secrets vault | csd 0700 |
| `/run/csd/` | Runtime sockets/pids | — |

Container profile: same paths mounted as volumes.

## 2. Config file (`csd.yaml`)

```yaml
state_dir: /var/lib/csd
timezone: UTC                    # display only; storage is UTC
database:
  driver: sqlite                  # sqlite | postgres
  dsn: ""                         # postgres DSN; sqlite uses <state_dir>/db/csd.db
agent:
  listen: 127.0.0.1:7443          # internal mTLS; container profile: host bridge IP
  ring_size: 1MiB                 # per serial port
  shell_user: csd-shell
broker:
  listen: 127.0.0.1:7444          # internal mTLS
  agent_url: https://127.0.0.1:7443
  session_ring: 256KiB
  lock_ttl: 30s
app:
  broker_url: https://127.0.0.1:7444
  agent_url: https://127.0.0.1:7443
  listeners:                      # PUBLIC; explicit only. Never 0.0.0.0 unless configured.
    - { service: web, address: "192.0.2.10:443", tls: self-signed }
    # tls: self-signed (persisted in <state_dir>/app/tls) | uploaded (+ cert_file, key_file)
    #      | plain (loopback only) | acme (M6). Wildcard hosts need allow_wildcard: true.
log:
  level: info
```

Env overrides: `CSD_CONFIG` (path), `CSD_STATE_DIR`, `CSD_LOG_LEVEL`. Every binary accepts `--config`.
Sizes accept `KiB/MiB/GiB`; durations Go syntax.

## 3. Ports

| Port | Bind | Service |
|---|---|---|
| 7443 | loopback / private net | csd-agent internal API (mTLS) |
| 7444 | loopback / private net | csd-broker internal API (mTLS) |
| 443 (or configured) | management interface only | csd-app Web UI + `/api/v1` + `/mcp` |
| 8080 | loopback only | csd-recovery (activated by watchdog/recovery path; may bind mgmt iface in recovery mode) |

## 4. Broker internal API (mTLS, identity `app` only), base `/broker/v1`

Mirrors `contracts.Broker` 1:1:

```
GET    /broker/v1/sessions
POST   /broker/v1/sessions                         OpenSessionRequest -> Session
GET    /broker/v1/sessions/{id}
DELETE /broker/v1/sessions/{id}
POST   /broker/v1/sessions/{id}/input              TXRequest
POST   /broker/v1/sessions/{id}/resize             {"cols","rows"}
PUT    /broker/v1/sessions/{id}/tx-mode            {"mode","owner","principal"}
POST   /broker/v1/sessions/{id}/config-lock        {"principal","ttl"}            -> Lease   (acquire)
PUT    /broker/v1/sessions/{id}/config-lock        {"principal"}                  -> Lease   (heartbeat)
DELETE /broker/v1/sessions/{id}/config-lock        {"principal"}                             (release)
POST   /broker/v1/sessions/{id}/config-lock/force-release  {"principal"}
POST   /broker/v1/sessions/{id}/config-lock/force-takeover {"principal","ttl"}  -> Lease
PUT    /broker/v1/sessions/{id}/settings           {"settings","principal"}
PUT    /broker/v1/sessions/{id}/lines              {"lines","principal"}
POST   /broker/v1/sessions/{id}/break              {"duration","principal"}
PUT    /broker/v1/sessions/{id}/logging            {"enabled","principal"}
POST   /broker/v1/sessions/{id}/bookmarks          {"comment","principal"}        -> Bookmark
GET    /broker/v1/sessions/{id}/log?from=RFC3339&to=RFC3339&format=text|raw|csl   (streamed download;
                                                   from/to optional = whole session; Content-Type per format)
GET    /broker/v1/sessions/{id}/stream?from_seq=N&client_id=..&source=..&interactive=1   (WebSocket)
GET    /broker/v1/health
```

`DELETE /sessions/{id}` and `DELETE .../config-lock` carry a JSON body `{"principal":Principal}`.
`ttl`/`duration` fields are Go duration strings (`contracts.Duration`); an omitted `ttl` means the
broker default. Errors use the same `{"error": contracts.Error}` envelope as the public API.
`Session.head_seq` is the newest seq in the session ring. `Session.lines` (optional, `contracts.ModemLines`)
is the current DTR/RTS state of a serial session; the app fills it from
`GET /broker/v1/sessions/{id}/port-state` when the broker omits it. The app also calls
`POST /broker/v1/policy/reload` after every risk/redaction/maintenance-window change (the broker re-reads
the `risk_rules`, `redaction_rules` and `maintenance_windows` tables) and delivers approval decisions for
held TX with `POST /broker/v1/sessions/{id}/approvals/{approval_id} {"decision"}` (404 tolerated).

Stream: server→client **binary** messages, each one `contracts.Frame` encoded **big endian** as:
`u8 dir(1 rx,2 tx,3 event) | u64 seq | i64 ts_ns | u8 len(source) | source | u16 len(client) | client | u32 len | payload`
where payload for events is JSON `SessionEvent`. Client→server: binary = TX bytes.
`from_seq` is exclusive (frames with seq > from_seq; 0 = live tail); when from_seq is older than the
ring tail the stream starts with an `EvGap` event frame. Query `principal`/`remote` may also be sent.

The broker also hosts adapters' runtime state: it consumes agent hotplug events and keeps the
`adapters` table in sync (via the shared DB). **Only the broker writes adapter presence fields;
the app writes user-configured fields.**

## 5. Public REST API (`csd-app`), base `/api/v1`

State-changing requests (not GET/HEAD/OPTIONS) under `/api/v1/` must carry `X-CSD-Client` (`web`, `rest`
or `mcp`), and requests whose `Origin` does not match `Host` are refused with 403 (ADR-026; `/mcp` only
gets the Origin check). Conventions: JSON; errors `{"error": contracts.Error}` with HTTP status mapped from code
(`not_found`→404, `invalid_argument`→400, `conflict`/`locked`/`tx_denied`→409, `risk_blocked`→403,
`approval_required`→202, `resource_limit`→429, `unavailable`→503); list responses `contracts.Page`;
`Idempotency-Key` honoured on POST. Every request gets a `Principal{name:"anonymous", source:"REST"|"WEB"}`
(header `X-CSD-Client: web` marks the web UI; `X-CSD-Client-Id` carries the client id).

M1 resources:

```
GET    /api/v1/health                              {status:"ok"|"degraded", version, components:[contracts.Health]}
                                                   (app first, then broker, agent, database, vault ... sorted)
GET    /api/v1/system/info                         {version, hostname, platform, arch, go_version, started_at,
                                                    uptime (Go duration), uptime_seconds, timezone}

GET    /api/v1/adapters                            Page<Adapter>   (?configured=false for new ones)
GET    /api/v1/adapters/{id}
PATCH  /api/v1/adapters/{id}                       {name, settings, background_logging, device_id, configured}
POST   /api/v1/adapters/{id}/identify              {"duration":"10s"}
GET    /api/v1/usb/topology                        USBNode

GET    /api/v1/devices          POST /api/v1/devices
GET    /api/v1/devices/{id}     PATCH /api/v1/devices/{id}     DELETE /api/v1/devices/{id}
GET    /api/v1/groups           POST /api/v1/groups   ...      (device groups, §14)

GET    /api/v1/sessions
POST   /api/v1/sessions                            {kind, target, title}   -> Session
GET    /api/v1/sessions/{id}
DELETE /api/v1/sessions/{id}
POST   /api/v1/sessions/{id}/input                 {"text": "..."} | {"data_b64": "..."}
GET    /api/v1/sessions/{id}/output?from_seq=N&wait=5s&max_bytes=65536
                                                   -> {"frames":[Frame], "next_seq":N}
PUT    /api/v1/sessions/{id}/tx-mode               {"mode","owner"}
POST|PUT|DELETE /api/v1/sessions/{id}/config-lock  acquire | heartbeat | release
POST   /api/v1/sessions/{id}/config-lock/force-release | force-takeover
PUT    /api/v1/sessions/{id}/settings              SerialSettings
PUT    /api/v1/sessions/{id}/lines                 {"dtr","rts"}
POST   /api/v1/sessions/{id}/break                 {"duration":"250ms"}
PUT    /api/v1/sessions/{id}/logging               {"enabled":true}
GET    /api/v1/sessions/{id}/bookmarks   POST /api/v1/sessions/{id}/bookmarks {"comment"}
GET    /api/v1/sessions/{id}/log?from=RFC3339&to=RFC3339&format=text|raw|csl   (download)

GET    /api/v1/events?since=<id>&category=..&limit=..
WS     /api/v1/sessions/{id}/stream?client_id=..&from_seq=N

POST   /api/v1/sessions/{id}/resize                {"cols","rows"}
GET    /api/v1/openapi.yaml                        OpenAPI 3.1 description of all of the above
GET    /healthz                                    liveness (outside /api/v1)
```

Output cursor (`/output`, MCP `read_output`, WS `from_seq`): `from_seq` is **exclusive** — frames with
seq > from_seq are returned, 0 = live tail. `next_seq` is the seq of the last returned frame (or the
session `head_seq` if none); pass it back as `from_seq`. Lost frames appear as `ev` frames of type `gap`.
List pagination: `?limit=` (1..1000, default 100) and opaque `?cursor=` from `next_cursor`
(`/events` pages with `?since=<next_cursor>`). Mutating requests reject unknown JSON fields.

Web UI WebSocket protocol (`/api/v1/sessions/{id}/stream`), JSON text messages:
- server→client: `{"t":"rx"|"tx"|"ev","seq":N,"ts":<ns>,"src":"WEB","cid":"..","d":"<base64>","ev":{SessionEvent}}`;
  first message is `{"t":"hello","session":Session,"head_seq":N}`. Errors for a client message (e.g.
  `tx_denied`, invalid input) arrive as `{"t":"error","error":contracts.Error}` without closing the socket.
  A slow browser loses frames, reported as one `ev` of type `gap` (message "websocket client too slow").
  Close codes: 1000 after an `ev` of type `closed` (session closed); 1013 (try again later) when the
  stream ended otherwise (e.g. broker restart) — reconnect with `from_seq` = last seen seq.
- client→server: `{"t":"in","d":"<base64>","bid":"<broadcast id, optional>"}` (`bid` becomes
  `TXRequest.broadcast_id`, ≤ 128 chars), `{"t":"resize","cols":N,"rows":N}`,
  `{"t":"ping"}` (server replies `{"t":"pong"}`; also keeps config-lock heartbeats alive for this client).
- Browsers cannot set headers on the upgrade, so the stream principal has source `WEB` and its client id
  from `?client_id=` (send the same id as `X-CSD-Client-Id` on REST calls, e.g. to acquire the lock).
  Cross-origin upgrades are refused.

## 6. MCP (`/mcp`, Streamable HTTP, protocol 2025-06-18+)

Tools (M1): `list_adapters`, `list_devices`, `list_sessions`, `open_session{kind,target}`,
`read_output{session_id, from_seq?, wait_ms?, max_bytes?, strip_ansi?}` → text + `next_seq`,
`send_input{session_id, text, append_newline?}`, `send_and_expect{session_id, text, expect_regex, timeout_ms}`,
`close_session`, `send_break`, `set_tx_mode`, `add_bookmark`, `get_usb_topology`.
Resources: `csd://adapters`, `csd://sessions/{id}/buffer`. All input via MCP is tagged `Source=MCP`
and passes the same risk/redaction pipeline as REST.
Transport: POST JSON-RPC (single or batch) → `application/json` responses; notifications → 202; no SSE
stream (GET → 405); `Mcp-Session-Id` issued on `initialize`, `DELETE /mcp` ends it; versions 2025-06-18
and 2025-03-26; browser `Origin` must match `Host`. Argument errors → JSON-RPC -32602; tool failures →
`isError:true` results carrying the `contracts.Error` JSON. Other packages add tools via
`mcp.ToolProvider` (`Server.Register`).

## 7. mTLS identities

Component identities (cert CN and URI SAN `spiffe://csd/<name>`): `agent`, `broker`, `app`, `recovery`,
`csdctl`. Authorization matrix:

| Caller → Server | Allowed |
|---|---|
| broker → agent | serial/*, pty/*, usb/*, events, health |
| app → agent | usb/topology, usb/identify, network/*, services/*, pcap/*, system/*, health, events |
| app → broker | everything under /broker/v1 |
| recovery → agent | system/*, health |
| csdctl → agent | pki/*, system/* |
| any identity → agent | `pki/renew` (own identity only), `pki/crl` |

## 8. Cross-links

Full agent API: [09-host-agent-api](09-host-agent-api.md). Full REST: [06-rest-api](06-rest-api.md).
Full MCP: [07-mcp](07-mcp.md). Proposed additions to this contract, not yet accepted:
- `OpenSessionRequest.credentials` / `connection` ([ADR-011](decisions/ADR-011-credential-delivery-to-broker.md));
- authz rows `* → pki/renew (self)`, `app → exec/*, vault/*, storage/*` ([ADR-010](decisions/ADR-010-vault-key-protection.md), [ADR-012](decisions/ADR-012-script-execution-host.md), [ADR-017](decisions/ADR-017-pki-clock-and-expiry.md));
- broker endpoints added by [10-session-broker](10-session-broker.md) §14: `PUT /broker/v1/policy/risk`, `PUT /broker/v1/policy/redaction`, `POST /broker/v1/sessions/{id}/approvals/{approval_id}`, `input?check_only=1`, `tx-acquire`, `sol/listeners`, `baud-detect`, `readonly_allow_sources` ([ADR-022](decisions/ADR-022-risk-policy-ownership-and-tx-queues.md));
- `X-CSD-Mgmt-Peers` / `MgmtContext` ([ADR-027](decisions/ADR-027-container-internal-reachability-and-mgmt-peers.md));
- `X-CSD-Client` required on state-changing requests ([ADR-026](decisions/ADR-026-no-auth-web-hardening-and-listener-safety.md));
- recovery activation, and port 8443 in recovery mode ([ADR-016](decisions/ADR-016-recovery-independence.md)).
