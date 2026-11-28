# 09 — Host Agent API

Status: design, v1. The host agent (`csd-agent`) is the only privileged component (§2). This document
specifies its full internal API. The M1 subset is already fixed in `internal/contracts/agent.go` and
[`02-interfaces.md`](02-interfaces.md). Everything here extends that subset and never contradicts it.

Binding references:
- ADR-001 (agent owns serial FDs and PTYs) and ADR-005 (PKI), in [`01-architecture.md`](01-architecture.md);
- [ADR-008](decisions/ADR-008-syslog-receiver-placement.md) (no syslog in the agent);
- [ADR-010](decisions/ADR-010-vault-key-protection.md) (vault KEK);
- [ADR-012](decisions/ADR-012-script-execution-host.md) (script runner);
- [ADR-016](decisions/ADR-016-recovery-independence.md) (recovery);
- [ADR-017](decisions/ADR-017-pki-clock-and-expiry.md) (PKI renew and clock).

## 1. Design principles

| Principle | Consequence |
|---|---|
| Small and boring (ADR-001) | The agent parses no lab-network protocols. Syslog, TFTP, FTP, HTTP, SFTP servers, SSH/Telnet clients and Serial-over-IP all live in unprivileged processes (ADR-008, ADR-009). The agent only *configures* daemons that need host access: dnsmasq, hostapd, chrony, tcpdump, nftables. |
| Declarative and idempotent | Network and service endpoints take a **desired state** (`PUT`). The agent converges the host to it and returns the applied state. Repeating a `PUT` with the same body is a no-op that returns `200` with `"changed": false`. |
| Explicit binding (§46, §88 (5)) | Every network-facing service config names an interface. The agent refuses wildcard binds unless the request sets `"allow_wildcard": true`. |
| Management-session safety | Changes that can cut the management path are transactional, with confirm and auto-revert (§5). |
| Persistence separation (§79) | Each object has `persist: true\|false`. Only persistent objects are restored at boot. Temporary objects die with the agent process or a reboot (§9). |
| Bounded everything (§92) | Long-polls, streams, command output and capture rings all have explicit limits. Requests that would exceed them get `resource_limit`. |
| Testable | All host mutation goes through a `CommandRunner` / netlink interface with a fake implementation (CLAUDE.md). |

## 2. Transport, identity, authorization

- Listener: `agent.listen` (default `127.0.0.1:7443`; in the container profile, the host loopback reachable
  by host-network containers, see [`14-deployment.md`](14-deployment.md)). TLS 1.3 only, mutual auth,
  certificates from the internal CA (ADR-005).
- Identity is read from the client certificate's URI SAN `spiffe://csd/<name>`. A request whose identity is
  not allowed gets `403 {"error":{"code":"forbidden"}}` and a `pki`/`audit` event.
- Control calls are HTTPS/JSON. Streams are WebSocket over the same listener.
- Errors use the `contracts.Error` envelope and the status mapping in `02-interfaces.md` §5.

### 2.1 Authorization matrix (complete)

This extends `02-interfaces.md` §7 with the additions of ADR-010, ADR-012, ADR-016 and ADR-017 (marked ✚).

| Prefix | broker | app | recovery | csdctl |
|---|---|---|---|---|
| `health` | ✓ | ✓ | ✓ | ✓ |
| `serial/*` | ✓ | — | — | — |
| `pty/*` | ✓ | — | — | — |
| `usb/topology`, `usb/identify` | ✓ | ✓ | — | — |
| `events` | ✓ | ✓ | — | — |
| `network/*` | — | ✓ | ✓ (✚ `network/interfaces`, `network/addresses`, `network/changes` on the mgmt iface only; ADR-016) | — |
| `services/*` | — | ✓ | — | — |
| `pcap/*` | — | ✓ | — | — |
| `storage/*` ✚ | — | ✓ | — | — |
| `exec/*` ✚ | — | ✓ | — | — |
| `vault/*` ✚ | — | ✓ | — | — |
| `system/*` | — | ✓ | ✓ | ✓ |
| `pki/renew` ✚ | ✓ (self) | ✓ (self) | ✓ (self) | ✓ (self) |
| `pki/crl`, `pki/ca` (GET) | ✓ | ✓ | ✓ | ✓ |
| `pki/issue`, `pki/revoke` | — | — | — | ✓ |

The matrix is a static table compiled into the agent, so no configuration can widen it. A matrix
violation counts toward the `pki.authz_denied` health counter.

## 3. Common conventions

| Item | Rule |
|---|---|
| Base | `/agent/v1` |
| Request ID | `X-Request-Id` (ULID). Generated if absent and echoed back; appears in every agent log line. |
| Principal | Mutating requests carry `X-CSD-Principal`: a JSON-encoded `contracts.Principal` of the *end user* on whose behalf the caller acts. It is used for audit only. **Authorization uses the mTLS identity, never this header.** |
| Idempotency | `PUT` is idempotent by construction. `POST` that creates something accepts `Idempotency-Key`. The agent keeps the last 256 keys per identity for 24 h in memory and returns the original response on replay. On agent restart, objects carry a caller-supplied `id`, so a replayed create with a known id returns `200` with the existing object instead of `201`. |
| Desired-state response | `{"applied": <object>, "changed": bool, "warnings": [..]}` |
| Long-poll | `?wait=<dur>` (max 30 s). Returns early as soon as data exists. |
| Async operations | Operations longer than 2 s return `202 {"operation_id":..}`. Poll `GET /agent/v1/operations/{id}` → `{id, kind, state: running\|succeeded\|failed\|canceled, progress, result, error}`. At most 64 operations are retained, for 1 h. The app maps these to public `jobs`. |
| Sizes | JSON request bodies ≤ 1 MiB, except `system/update` uploads, which are streamed from a file path, never sent as a body. |
| Time | RFC3339Nano UTC. Durations use Go syntax (`contracts.Duration`). |

## 4. Serial, PTY, USB (M1, fixed)

These are already defined in `contracts/agent.go`. Only behaviour details are added here.

```
GET    /agent/v1/serial/ports                       -> []PortInfo
POST   /agent/v1/serial/ports/{key}/open            PortOpenRequest -> PortInfo
POST   /agent/v1/serial/ports/{key}/close
PUT    /agent/v1/serial/ports/{key}/settings        SerialSettings  -> PortInfo
PUT    /agent/v1/serial/ports/{key}/lines           ModemLines      -> PortInfo
POST   /agent/v1/serial/ports/{key}/break           {"duration":"250ms"}
GET    /agent/v1/serial/ports/{key}/stream?from_seq=N   (WebSocket, AgentFrame binary)
POST   /agent/v1/pty                                PTYOpenRequest  -> PortInfo (key "pty:<id>")
POST   /agent/v1/pty/{key}/resize                   {"cols":120,"rows":40}   (PUT /agent/v1/pty/{key}/size: deprecated alias)
POST   /agent/v1/pty/{key}/signal                   {"signal":"INT"|"HUP"|"TERM"}
DELETE /agent/v1/pty/{key}                          (SIGHUP, then SIGKILL after 5 s)
GET    /agent/v1/usb/topology                       -> USBNode
POST   /agent/v1/usb/identify                       {"path":"1-1.4","duration":"10s"}
GET    /agent/v1/events?since=<seq>&wait=25s        -> {"events":[HostEvent], "next_seq":N}
```

### 4.1 Serial semantics

- **Open is idempotent.** Opening a port that is already open returns the current `PortInfo`. It does not
  reopen, and it applies `Settings` only if they differ (a `settings_changed` HostEvent is emitted).
- **Keys are persistent identities** (`AdapterIdentity.Key`, §5), never device nodes. The agent resolves
  key → `/dev/tty*` on every hotplug event.
- **Unplug.** The ring and seq counter survive. The stream emits `AgentFramePortGone`. On re-plug, the agent
  reopens with the last settings and emits `AgentFramePortBack`. The broker session goes
  `degraded` → `active` (doc 10). The seq never resets while the agent runs.
- **Ring.** The default is 1 MiB (`agent.ring_size`). `PortOpenRequest.RingSize` may set 64 KiB–16 MiB.
  Global cap: the sum of rings ≤ `agent.ring_total_max` (default 48 MiB; doc 15). A port opened beyond the cap is never refused (§88 (1)): it gets
  a 256 KiB ring and a `resource.ring_reduced` warning event (doc 15).
- **Stream.**
  - `from_seq=N` replays from N+1 if N+1 ≥ `TailSeq`. Otherwise it first emits `AgentFrameGap` with the lost
    count, then continues from `TailSeq`.
  - Exactly one stream per port may write. A second writer connection gets `409 conflict`. Extra read-only
    streams (`?readonly=1`) are allowed, for ADR-014 pre-trigger reads.
  - Client→agent binary messages are TX bytes, written in arrival order. Each written chunk is echoed as
    `AgentFrameTXEcho`, carrying its own seq.
- **Writes never block reads.** The reader goroutine owns the FD read side. TX goes through a bounded
  per-port write queue (default 64 KiB). When the queue is full, the WebSocket stops reading
  (TCP backpressure towards the broker only). RX continues.
- **BREAK**: duration 10 ms–5 s (`tcsendbreak` / `TIOCSBRK`+`TIOCCBRK`).
- **Lock checks happen in the broker** (ADR-003). The agent trusts the broker identity and only validates
  ranges (`SerialSettings` baud 50–4 000 000, data bits 5–8).

### 4.2 PTY

- Spawned as `PTYOpenRequest.User` (default `csd-shell`). `root` is refused unless
  `agent.allow_root_shell: true` is set in `csd.yaml`; there is no API override (doc 04).
- The environment is cleared, then `TERM=xterm-256color`, `LANG=C.UTF-8`, `HOME` and `USER` are set, plus
  the `Env` allowlist (names matching `^[A-Z_][A-Z0-9_]{0,63}$`).
- The PTY has the same ring and stream semantics as serial, with key `pty:<ulid>`. When the process exits,
  the stream emits `AgentFramePortGone` with payload `{"exit_code":N}`. PTYs are never re-spawned
  automatically (temporary per §79), but the broker may open a new one.
- Limit: `agent.pty_max` (default 8).

### 4.3 USB

- **Topology** is built from sysfs `/sys/bus/usb/devices`. Hubs that support per-port power switching
  (`uhubctl`-style, via the `usb-ports` sysfs `disable` attribute where available) are marked
  `Identifiable`.
- **Identify**, in order of preference:
  1. toggle the port power for an LED blink pattern (on/off at 1 Hz for `duration`, max 30 s);
  2. for FTDI chips, toggle CBUS/DTR if the adapter is not open.

  If neither is possible, the call fails with `invalid_argument` and `details.reason="not_identifiable"`.
  Identify never runs on a port with an open session unless `"force": true` (power-cycling disconnects the
  adapter).
- **Instability detection.** More than 3 disconnects in 10 min on the same physical path raises
  `usb.unstable` with `{path, count, window}`, and the `USBNode` gets `Unstable=true` until 30 min pass
  without a disconnect.
- **Events** (`HostEvent.Type`): `adapter.added`, `adapter.removed`, `adapter.reconnected`, `usb.unstable`,
  `usb.stable`, `usb.hub_added`, `usb.hub_removed`, `health.*` (§10), `network.*` (§5), `pcap.*`,
  `service.*`, `time.*`. The event ring holds 4096 events. A `since` older than the ring returns a
  synthetic `events.gap` event first.

## 5. Network interfaces, VLANs, addresses, routes, NAT (§46, §47, §51)

### 5.1 Objects

```json
// GET /agent/v1/network/interfaces -> [Interface]
{
  "name": "eth0",
  "kind": "ethernet",            // ethernet | wifi | vlan | usb-ethernet | bridge | loopback | other
  "mac": "00:00:5e:00:53:01",
  "up": true, "carrier": true, "mtu": 1500, "speed_mbps": 100,
  "addresses": [{"cidr": "192.0.2.10/24", "source": "static"}],   // static | dhcp | link
  "dhcp_client": false,
  "role": "management",           // management | service | lab | unmanaged
  "carries_management_session": true,
  "managed": true                 // csd manages config; false = leave alone
}
```

`carries_management_session` is computed live, not configured. It is true when either holds:
- the interface has the local address of any **currently established** connection to a public
  `listeners` entry of service `web`, or to the recovery listener;
- the interface is the egress interface of the default route **and** a management listener is bound to an
  address on it.

The app passes the remote addresses of active web/API/MCP clients in `X-CSD-Mgmt-Peers`, so that the
agent can do route lookups for each peer (`ip route get`) and mark the egress interfaces.

### 5.2 Endpoints

| Method & path | Body → response | Notes |
|---|---|---|
| `GET network/interfaces` | → `[Interface]` | Live netlink view merged with managed config |
| `PUT network/interfaces/{name}` | `InterfaceConfig` → desired-state response | `{up, mtu, dhcp_client, role, persist}` |
| `GET/PUT network/addresses/{name}` | `{"addresses":["198.51.100.1/24"], "persist":true}` | Replaces the full set of static addresses |
| `GET network/vlans` | → `[VLAN]` | |
| `PUT network/vlans/{parent}.{vid}` | `{"parent":"eth1","vid":30,"name":"eth1.30","persist":true}` | Creates or updates. Name ≤ 15 chars (IFNAMSIZ). |
| `DELETE network/vlans/{name}` | | Refused (`conflict`) while a service references it, unless `?cascade=1` |
| `GET/PUT network/routes` | `{"routes":[{"dst":"203.0.113.0/24","via":"198.51.100.254","dev":"eth1","table":"csd","metric":100}],"persist":true}` | Only in table `csd` (id 4242) plus `ip rule`s the agent owns. The main table is never edited, except for the mgmt default route through `network/changes`. |
| `GET/PUT network/nat` | `NATConfig` | See below |
| `POST network/changes` | `ChangeSet` → `202 {change_id, revert_at}` | Transactional; §5.3 |
| `POST network/changes/{id}/confirm` | → `{state:"committed"}` | |
| `POST network/changes/{id}/revert` | → `{state:"reverted"}` | |
| `GET network/changes/{id}` | → `ChangeSet` with state | |

`NATConfig` lists explicit forwarding plus masquerade rules. Nothing is implicit (§51):

```json
{
  "rules": [{
    "id": "01JD3K6Q8Z5V7N2M4P6R8T0W2Y",
    "from_interface": "eth1",          // service/lab side
    "from_cidr": "198.51.100.0/24",
    "to_interface": "wlan0",           // upstream
    "masquerade": true,
    "persist": true
  }],
  "ip_forward": "auto"                  // auto = on iff at least one rule exists
}
```

The agent renders the whole `table inet csd` (forward and postrouting chains, default policy accept for
non-csd traffic, which it leaves to distro rules) and applies it atomically with `nft -f`. A render failure
leaves the previous table intact. `net.ipv4.ip_forward` is set only while rules exist. On removal of the
last rule, it is restored to the value the agent recorded at first start.

### 5.3 Management-interface safety (confirm with auto-revert)

A change is **dangerous** if it can break the path an operator is using. That covers any address, route,
up/down, DHCP-client, MTU, VLAN-parent or NAT change on an interface where
`carries_management_session=true`, and any change to the main-table default route.

- A dangerous change sent to the plain `PUT` endpoints is refused with `409 conflict`,
  `details.reason="management_interface"` and `details.use="network/changes"`.
- Dangerous changes must go through `POST network/changes`:

```json
{
  "id": "01JD3M0000000000000000000A",
  "description": "Move management to 192.0.2.20/24",
  "operations": [
    {"op": "put", "path": "network/addresses/eth0", "body": {"addresses": ["192.0.2.20/24"], "persist": true}}
  ],
  "confirm_timeout": "120s"        // 30s..600s, default 120s
}
```

Agent algorithm:
1. Validate all operations and render them in a **dry run**. Refuse if any fails.
2. Snapshot the current state of every touched object, in memory and in
   `/var/lib/csd/run/netchange-<id>.json` (so that an agent crash during the window still reverts on restart).
3. Apply the operations in order. If any fails, revert immediately → `state=reverted`.
4. Start a timer. Until `confirm`, the state is `pending_confirm`. The UI must reconnect through the new
   path and call confirm. The app proxies the confirm from the **new** connection, which proves reachability.
5. If the timer expires, or the agent restarts and finds an unexpired change file whose deadline has passed,
   the agent reverts from the snapshot, emits `network.change_reverted` and deletes the file.
6. Only one change set may be pending at a time. A second one gets `409 conflict`.

```mermaid
stateDiagram-v2
    [*] --> validating
    validating --> rejected : dry run fails
    validating --> applying : ok
    applying --> reverted : apply error
    applying --> pending_confirm : applied, timer started
    pending_confirm --> committed : confirm received
    pending_confirm --> reverted : timer expired
    pending_confirm --> reverted : revert requested
    committed --> [*]
    reverted --> [*]
    rejected --> [*]
```

```mermaid
sequenceDiagram
    participant UI as Browser (old path 192.0.2.10)
    participant App as csd-app
    participant Ag as csd-agent
    UI->>App: change mgmt IP to 192.0.2.20
    App->>Ag: POST network/changes (confirm_timeout 120s)
    Ag->>Ag: snapshot, apply, start timer
    Ag-->>App: 202 change_id, revert_at
    App-->>UI: open https://192.0.2.20 and confirm within 120 s
    UI->>App: (new path) POST confirm
    App->>Ag: POST network/changes/{id}/confirm
    Ag-->>App: committed
    Note over Ag: without confirm the timer reverts to 192.0.2.10
```

Non-dangerous changes, on service or lab interfaces, apply directly and are still atomic per request.

### 5.4 Network tools (§48)

These run in the agent because interface-bound raw sockets need `CAP_NET_RAW`. Each is a bounded operation.

| Endpoint | Body | Limits |
|---|---|---|
| `POST network/tools/ping` | `{"target":"198.51.100.20","interface":"eth1","count":4,"interval":"1s","size":56,"timeout":"10s"}` | count ≤ 100, interval ≥ 200 ms |
| `POST network/tools/traceroute` | `{"target":"203.0.113.5","interface":"wlan0","max_hops":30,"proto":"icmp\|udp\|tcp","port":443}` | max_hops ≤ 64, 3 probes/hop |
| `POST network/tools/dns` | `{"name":"fortimanager.lab","type":"A","server":"198.51.100.1","interface":"eth1"}` | 5 s timeout |
| `GET network/tools/neighbors?interface=eth1` | → `[{ip, mac, state, interface}]` | |
| `POST network/tools/tcp-test` | `{"host":"198.51.100.20","port":22,"interface":"eth1","timeout":"3s"}` | → `{open, rtt_ms, error}` |

- Results stream as NDJSON when the caller sends `Accept: application/x-ndjson`. Otherwise one JSON result
  is returned at the end.
- Concurrency: at most 4 tools at once. More gives `resource_limit`.
- Implementation:
  - ping and traceroute use raw ICMP sockets in Go, bound with `SO_BINDTODEVICE`;
  - dns uses Go `net.Resolver` with a dialer bound to the interface;
  - neighbors uses netlink.

  No shelling out, so there is no injection surface.

## 6. Services: dnsmasq, hostapd, chrony (§49, §50, §52, §53)

All services are **instances** with a caller-supplied ULID `id`, desired state via `PUT`, and live status
via `GET .../status`. The agent writes configs under `/run/csd/services/<kind>-<id>/` (temporary) or
`/var/lib/csd/services/<kind>-<id>/` (persistent). It runs daemons as its own supervised children, never
through the distro units, which the installer masks (§01 tech table).

### 6.1 dnsmasq (DHCP + DNS), one instance per service network

```json
// PUT /agent/v1/services/dnsmasq/{id}
{
  "id": "01JD3N00000000000000000001",
  "interface": "eth1",
  "listen_address": "198.51.100.1",
  "dhcp": {
    "enabled": true,
    "range_start": "198.51.100.100", "range_end": "198.51.100.199",
    "netmask": "255.255.255.0",
    "gateway": "198.51.100.1",
    "dns_servers": ["198.51.100.1"],
    "lease_time": "1h",
    "static_leases": [{"mac": "00:00:5e:00:53:10", "ip": "198.51.100.10", "hostname": "fgt-lab-a"}],
    "options": [{"code": 66, "value": "198.51.100.1"}]       // e.g. TFTP server (§60)
  },
  "dns": {
    "enabled": true,
    "records": [{"name": "fortimanager.lab", "type": "A", "value": "198.51.100.10"}],
    "upstreams": ["203.0.113.53"],
    "upstream_interface": "wlan0"
  },
  "persist": false
}
```

- Generated flags always include `--interface=<if> --bind-interfaces --except-interface=lo
  --no-resolv --no-hosts --leasefile-ro`, with lease state kept by the agent via `--dhcp-script` into
  `<dir>/leases.json`, and `--conf-file=<generated>`. `DHCP-option` values are validated per code; free-text
  options are not passed through.
- Refusals:
  - the interface is the management interface and DHCP is enabled → `409 conflict`,
    `reason="dhcp_on_management"`. Override with `"allow_on_management": true`, which the UI gates with an
    explicit warning;
  - the range is not inside the interface subnet → `invalid_argument`;
  - two instances on the same interface → `conflict`.
- `GET services/dnsmasq/{id}/leases` → `[{mac, ip, hostname, expires_at}]`.
- Restart policy: exponential backoff from 1 s up to 60 s. After 5 failures in 10 min the instance becomes
  `failed`, and a `service.failed` event is raised.

### 6.2 hostapd (Wi-Fi AP)

```json
// PUT /agent/v1/services/hostapd/{id}
{
  "interface": "wlan0", "ssid": "csd-lab", "country": "SE", "channel": 6, "hw_mode": "g",
  "security": "wpa2-psk",                 // open | wpa2-psk | wpa3-sae | wpa2-wpa3
  "passphrase_secret": "01JD3P00000000000000000001",   // vault reference
  "passphrase": "<resolved by app, write-only, never echoed>",
  "address": "198.51.100.65/26",
  "dnsmasq_id": "01JD3N00000000000000000002",  // optional DHCP/DNS instance on the AP
  "persist": true
}
```

- The app resolves `passphrase_secret` and sends `passphrase` only over mTLS. The agent writes it to a 0600
  root-owned config under `/run/csd`, even for persistent instances: at boot the app re-sends the desired
  state (§9). Persistent hostapd therefore starts once the app has reconciled. That delay is accepted
  because the vault DEK is app-side (ADR-010).
- If `wlan0` is the management interface (`carries_management_session`), the request is refused unless it
  goes through `network/changes`.
- Status: `{state, clients:[{mac, signal_dbm, connected_for}]}`.

### 6.3 chrony (NTP client and optional server)

```json
// PUT /agent/v1/services/chrony
{
  "servers": [{"host": "203.0.113.123", "iburst": true}],
  "serve": [{"interface": "eth1", "allow": "198.51.100.0/24"}],   // §53 explicit service interfaces only
  "timezone": "Europe/Stockholm"                                   // sets host tz (display); storage stays UTC
}
// GET /agent/v1/services/chrony/status
{"synced": true, "stratum": 3, "offset_ms": 0.4, "source": "203.0.113.123", "leap": "normal", "last_step": "2026-11-28T08:00:01Z"}
```

- chrony is a singleton. The agent owns `/etc/chrony/conf.d/csd.conf` and reloads chrony with `chronyc reload sources`.
- Serving is limited to an `allow` per bound interface. `bindaddress` uses the interface address. Without
  `serve` entries, chrony serves nobody (`port 0` is not used; `cmdport` stays local).
- `synced` feeds `system/time` and the `time_synced` health check (ADR-017).

### 6.4 Not in the agent (ADR-008, ADR-009)

The agent has **no syslog endpoints**. Syslog reception runs unprivileged in `csd-app` (events service)
with `CAP_NET_BIND_SERVICE`, binding a specific interface address. The same holds for the TFTP, FTP,
HTTP(S) and SFTP file-transfer servers (§60) and for Serial-over-IP listeners (broker, §35). The agent's
role for them is limited to:
- providing interface addresses (`network/interfaces`);
- optional nftables accept rules if the host firewall is restrictive.

That last role uses `network/nat`'s sibling `PUT network/filter`, with
`{"accept":[{"interface","proto","port"}]}`, rendered into the same `inet csd` table, input chain.

## 7. Packet capture (§41, §55)

Captures run `tcpdump` as a child process with dropped privileges (`-Z csd`; tcpdump drops to the user
after opening the socket). It writes into the pcap storage category, resolved by the storage routing in
doc 12.

```json
// POST /agent/v1/pcap/captures
{
  "id": "01JD3Q00000000000000000001",
  "interface": "eth1",
  "filter": "host 198.51.100.20 and not port 22",   // BPF; validated with `tcpdump -d` before start
  "snaplen": 262144,
  "max_duration": "10m",
  "max_bytes": 104857600,
  "output": {"category": "pcap", "name": "fgt-lab-a-ha.pcap"},
  "persist": false
}
// -> 201 {"id":..., "state":"running", "path":"files/pcap/2026-11-28/fgt-lab-a-ha.pcap", "started_at":..}
POST   /agent/v1/pcap/captures/{id}/stop        -> {"state":"stopped","bytes":N,"packets":N}
GET    /agent/v1/pcap/captures                  -> [Capture]
GET    /agent/v1/pcap/captures/{id}
DELETE /agent/v1/pcap/captures/{id}             (stop + leave file; file deletion is a files operation)
```

- BPF filters are passed as a single argv element (no shell) and must compile with `tcpdump -d`.
- The output path is computed by the agent from `category` + `name` (name sanitized to
  `[A-Za-z0-9._-]{1,128}`). Callers never pass absolute paths.

### 7.1 Disk ring pre-trigger (`pcap/rings`)

A ring is a long-running `tcpdump -C <file_mb> -W <files>` writing to
`/var/lib/csd/pcap/rings/<id>/ring.pcapN` (ADR, 01 §1). RAM use is just tcpdump's buffer (`-B 2048` KiB).

```json
// PUT /agent/v1/pcap/rings/{id}
{"interface":"eth1","filter":"","file_size":"8MiB","files":8,"persist":true}
// -> {"applied":{..., "capacity_bytes": 67108864, "estimated_window": "4m20s"}}
POST /agent/v1/pcap/rings/{id}/snapshot
{"pre":"60s","post":"5m","output":{"category":"pcap","name":"trigger-ha-failover.pcap"}}
// -> 202 {"operation_id":..}
```

Snapshot algorithm:
1. Note `T0 = now`.
2. Keep the ring running and wait `post`.
3. Select the ring files whose time spans overlap `[T0-pre, T0+post]`. The agent tracks first and last
   packet timestamps per file.
4. Merge them into one output, filtering packets to the window (a pure-Go pcap reader and writer, no mergecap).
5. If the oldest retained packet is newer than `T0-pre`, the result carries
   `"pre_truncated": true, "achieved_pre": "41s"`.

Admission control:
- the sum of all `files × file_size` must stay ≤ `agent.pcap_ring_quota` (default 512 MiB, and at most
  25 % of the free space on the target);
- at most 2 rings run at once;
- at most 2 snapshots run at once.

Over the limit, the request fails with `resource_limit` and `details.quota`, `details.used`. The pcap
quota is also enforced at retention level (doc 12).

## 8. Storage targets and mounts (§67)

The agent alone mounts filesystems. The app's storage service owns the model and the routing (doc 12) and
asks the agent to converge mounts.

```json
// PUT /agent/v1/storage/targets/{id}
{
  "id": "01JD3R00000000000000000001",
  "kind": "nfs",                     // local | usb | ssd | smb | nfs
  "source": "198.51.100.30:/export/csd",
  "options": {"vers": "4.1"},
  "smb": {"username": "csd", "password": "<resolved by app>", "domain": ""},   // smb only; write-only
  "device": {"fs_uuid": "8c1e0000-0000-4000-8000-000000000001"},              // usb/ssd: by UUID, never /dev/sdX
  "mount_point": "/var/lib/csd/mnt/01JD3R00000000000000000001",
  "read_only": false,
  "persist": true
}
// -> {"applied":..., "state":"mounted", "free_bytes":N, "total_bytes":N}
GET  /agent/v1/storage/targets/{id}/status   -> {state: mounted|unmounted|error|missing, free_bytes, total_bytes, fs_type, last_error}
POST /agent/v1/storage/targets/{id}/unmount  {"force":false}
GET  /agent/v1/storage/devices               -> block devices (by UUID, label, size, fs, removable)
POST /agent/v1/storage/devices/{uuid}/format {"fs":"ext4","label":"CSD-DATA","confirm":"8c1e0000-..."}  // destructive; confirm must equal uuid
```

Rules:
- Mount points are always under `/var/lib/csd/mnt/<target-id>`.
- Mount options always include `nodev,nosuid,noexec`, and for local filesystems `noatime,commit=60`
  (SD wear, doc 12).
- SMB credentials go to a 0600 root credentials file under `/run/csd`.
- The root filesystem and the filesystem containing `/var/lib/csd/db` can never be unmounted or formatted
  (`conflict`).
- Hot-unplug of a USB target emits `storage.target_missing`. Writers that route to it then fall back as
  doc 12 specifies.
- Ownership: after a mount the agent ensures `csd:csd 0750` on the category subdirectories.

## 9. Script execution (`exec/runs`, ADR-012)

```json
// POST /agent/v1/exec/runs
{
  "id": "01JD3S00000000000000000001",
  "interpreter": "python3",              // sh | bash | python3
  "script": "import sys\nprint(sys.argv[1])\n",
  "args": ["198.51.100.20"],
  "env": {"TARGET_IP": "198.51.100.20", "API_TOKEN": "<resolved secret>"},
  "stdin": "",
  "timeout": "60s",
  "limits": {"memory": "64MiB", "cpu_quota": "50%", "tasks": 32, "stdout_max": "1MiB", "stderr_max": "1MiB"},
  "network": true,
  "input_files": [{"name": "config.txt", "file_ref": "configs/fgt-lab-a.conf"}],
  "collect_files": ["result.json"]
}
// -> 202 {"id":..., "state":"running"}
GET    /agent/v1/exec/runs/{id}?wait=25s
// -> {"state":"succeeded|failed|timeout|oom|canceled","exit_code":0,"stdout":"..","stderr":"..",
//     "stdout_truncated":false,"duration":"1.2s","files":[{"name":"result.json","size":120,"sha256":".."}]}
GET    /agent/v1/exec/runs/{id}/files/{name}     (download collected file; max 16 MiB)
DELETE /agent/v1/exec/runs/{id}                   (cancel: SIGTERM, SIGKILL after 5 s; or purge result)
```

- The process runs as `csd-script` in a transient systemd **service** (`systemd-run --wait --pipe --collect -p User=csd-script ...`) with the properties listed in ADR-012. The
  work dir is `/var/lib/csd/run/scripts/<id>/`. `input_files` are copied in by the agent from the files
  root (paths validated against the files root, no `..`, no symlinks out).
- `env` keys must match `^[A-Z_][A-Z0-9_]{0,63}$`. Values are never logged; the agent logs only the key names.
- Concurrency: `exec.max_concurrent` (default 2). Excess runs → `resource_limit`. Results are retained for
  15 min or until fetched and deleted.
- Idempotency: a repeated `POST` with the same `id` returns the existing run.

## 10. Health (§76)

```json
// GET /agent/v1/health  -> contracts.Health
{
  "component": "agent", "status": "ok", "version": "1.0.0", "uptime": "72h3m",
  "checks": {"serial": "ok", "time_synced": "ok", "pki": "ok", "storage": "ok", "power": "ok"}
}
// GET /agent/v1/system/info
{
  "hostname": "csd-lab", "platform": "linux/arm64", "model": "Raspberry Pi 3 Model B Rev 1.2",
  "kernel": "6.12.0", "os": "Debian GNU/Linux 13", "uptime": "72h3m",
  "cpu": {"cores": 4, "load1": 0.31, "temp_c": 51.2},
  "memory": {"total": 949100544, "available": 612000000},
  "power": {"undervoltage_now": false, "undervoltage_occurred": true, "throttled_now": false,
            "freq_capped_occurred": false, "soft_temp_limit_now": false, "raw": "0x50000"},
  "watchdog": {"device": "/dev/watchdog", "enabled": true, "timeout": "15s"},
  "csd_units": [{"name": "csd-broker", "state": "active", "restarts": 0}]
}
```

- Pi power flags come from the firmware mailbox (`vcgencmd get_throttled` equivalent, read through
  `/dev/vcio` or `/sys/devices/platform/soc/soc:firmware/get_throttled`). On other platforms `power` is
  omitted.
- Health events (`HostEvent`): `health.undervoltage`, `health.throttled`, `health.temp_high` (≥ 80 °C),
  `health.disk_low` (< 10 % free on any target), `health.memory_low` (MemAvailable < 64 MiB),
  `health.recovered`. All are edge-triggered with a 60 s hysteresis.
- Sampling every 5 s. No unbounded history: the agent keeps 1 h at 5 s resolution in a fixed ring
  (720 samples). Long-term history is the app's job (sampled into events only on threshold crossings, no
  time-series DB on SD).

## 11. System: time, units, packages, update, reboot, shutdown, watchdog (§76–§82)

| Endpoint | Body / response | Notes |
|---|---|---|
| `GET system/info` | above | |
| `GET system/time` | `{"now","time_synced","source","clock_last","last_step_ms"}` | ADR-017 |
| `PUT system/time` | `{"set":"2026-11-28T10:00:00Z"}` | Only when `time_synced=false`; refused if earlier than `clock.last` (ADR-017) |
| `GET system/units` | `[{"name","state","restarts","since"}]` | csd units only |
| `POST system/units/{name}/restart` | | Allowed for `csd-broker`, `csd-app*`, `csd-recovery`. The agent restarting itself uses `system/agent/restart` (systemd restarts it; the response is sent before exit). |
| `GET system/packages/updates` | → `[{name, current, candidate, security}]` | `apt-get -s upgrade` parsed; needs network or a local mirror (§77) |
| `POST system/packages/upgrade` | `{"packages":["openssl"]\|"all","reboot_if_required":false}` → 202 op | Runs `apt-get` non-interactively with a pre-update backup hook (doc 13) |
| `POST system/update/stage` | `{"bundle_path":"/var/lib/csd/updates/incoming/csd-1.1.0.csdb"}` → 202 op | Verifies the signature and manifest (doc 13), unpacks into `/opt/csd/releases/<ver>.staging/` |
| `POST system/update/activate` | `{"version":"1.1.0","health_timeout":"180s"}` → 202 op | Switches the `current` symlink, restarts units, starts the health gate; auto-rollback on failure (doc 13) |
| `POST system/update/commit` | `{"version":"1.1.0"}` | Called by the app after the health gate passes; marks the version good |
| `POST system/update/rollback` | `{"to":"1.0.0"}` | |
| `GET system/update/state` | → `{current, previous, pending, state, boot_attempts}` | |
| `POST system/reboot` | `{"reason":"..","delay":"5s"}` | Audited. Persists the reason to `/var/lib/csd/run/last-reboot.json`. |
| `POST system/shutdown` | `{"reason":"..","delay":"5s"}` | |
| `GET/PUT system/watchdog` | `{"enabled":true,"timeout":"15s"}` | Hardware watchdog `/dev/watchdog` (bcm2835_wdt). The agent pets it only while its own health loop is alive. Escalation lives in doc 13 (§81). |

Bundle files reach `updates/incoming/` through the app's upload (the files service writes the path). The
agent then reads them from there. Uploads never travel through the agent API body.

### 11.1 Reboot/shutdown guard

`reboot` and `shutdown` return `409 conflict` with `details.active` when any of these are running:
- active config deployments, signalled through the `X-CSD-Busy` hint from the app;
- pending network change sets;
- running update operations.

Override with `"force": true`.

## 12. Vault (ADR-010)

```
POST /agent/v1/vault/unwrap   {"vault_id":"01JD3T00000000000000000001","wrapped_dek_b64":".."} -> {"dek_b64":".."}
POST /agent/v1/vault/rewrap   {"vault_id":..,"wrapped_dek_b64":..}  -> {"wrapped_dek_b64":..,"kek_version":2}
GET  /agent/v1/vault/status   -> {"kek_version":2,"sealed":false,"mode":"auto|sealed"}
POST /agent/v1/vault/unseal   {"passphrase":".."}    (sealed mode only)
POST /agent/v1/vault/kek/rotate                       (new KEK; old kept until rewrap of all vault_ids confirmed)
```

- Identity `app` only (and `recovery` for `unseal`).
- `unwrap` is rate-limited to 10/min and audited (`audit.vault_unwrap`, no key material).
- In sealed mode `unwrap` returns `503 unavailable`, `details.reason="vault_sealed"`.
- Responses carry `Cache-Control: no-store`. The agent zeroes buffers after use.

## 13. PKI (ADR-005, ADR-017)

```
POST /agent/v1/pki/renew   {"csr_pem":"-----BEGIN CERTIFICATE REQUEST-----..."} -> {"cert_pem":..,"chain_pem":..,"not_after":..}
GET  /agent/v1/pki/ca      -> {"ca_pem":..}
GET  /agent/v1/pki/crl     -> application/pkix-crl (DER)
POST /agent/v1/pki/issue   {"component":"app","san":["spiffe://csd/app"],"ttl":"720h"}   (csdctl only)
POST /agent/v1/pki/revoke  {"serial":"..","reason":"keyCompromise"}                       (csdctl only)
```

- `renew` checks that the CSR subject and URI SAN equal the caller's identity. It issues with
  `NotBefore = now − 48h` and `NotAfter = now + 30d`.
- Key type: ECDSA P-256, generated by the component. Private keys never leave the component.
- On start the agent re-issues locally any component certificate that has expired or expires within 7 days
  (ADR-017).

## 14. Restart persistence and reconciliation (§79)

```mermaid
sequenceDiagram
    participant SD as systemd
    participant Ag as csd-agent
    participant App as csd-app
    SD->>Ag: start (boot)
    Ag->>Ag: PKI self-check / local re-issue (ADR-017)
    Ag->>Ag: revert expired pending network change files
    Ag->>Ag: restore persist=true objects from /var/lib/csd/services, network, storage
    Note over Ag: VLANs, addresses, routes, nft table, mounts, dnsmasq, chrony, pcap rings
    Ag->>Ag: open serial ports marked open-persistent (background logging)
    App->>Ag: PUT desired state for all objects (reconcile)
    Ag-->>App: changed=false for restored objects, hostapd started with resolved passphrase
```

- The agent persists only `persist=true` objects. The app is the source of truth: after (re)connecting it
  PUTs the full desired state. Objects the agent knows of but the app does not re-assert within 5 min of
  app health `ok` are **not** deleted automatically. They are reported in `GET /agent/v1/reconcile/orphans`
  for the app to decide, so a buggy app cannot wipe host networking.
- Temporary objects (`persist=false`): DHCP servers for a staging session, ad-hoc captures, PTYs. They are
  never restored after an agent restart or a reboot.
- Serial ports: the broker re-opens on reconnect. The agent additionally pre-opens ports listed in
  `/var/lib/csd/run/serial-open.json` (written when the broker opens a port whose adapter has
  `background_logging=true`), so that the ring starts filling before the broker is up.

## 15. Testing

- Every host mutation goes through `CommandRunner` (exec), `Netlinker`, `NftApplier` and `SysfsReader`
  interfaces with fakes. Golden-file tests cover the rendered dnsmasq, hostapd and chrony configs and the
  nft scripts.
- Auto-revert is tested with a fake clock and a fake netlink: apply, no confirm, assert revert, and assert
  that a change file found on restart reverts.
- Authz matrix: table-driven test over every route × every identity using test certificates.
- Integration tests (tag `integration`, root, on the reference Pi) cover the real VLAN, nft, dnsmasq and
  tcpdump-ring paths.
