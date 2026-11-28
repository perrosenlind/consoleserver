# 09 — Host Agent API

Status: implemented (v1, with gaps listed in §16). The host agent (`csd-agent`) is the only privileged
component (§2). This document describes the agent's internal API **as built**. The M1 subset is fixed in
`internal/contracts/agent.go` and [`02-interfaces.md`](02-interfaces.md). The package-level references are
authoritative for field-level detail:

- [`internal/agent/netsvc/API.md`](../internal/agent/netsvc/API.md): network, services, pcap, syslog;
- [`internal/agent/system/API.md`](../internal/agent/system/API.md): system, updates, packages, power, time, units, storage mounts;
- `internal/agent/server` (serial, PTY, USB, events, health routes), `internal/agent/agentd` (wiring and authorization).

Where the original design (exec runner, vault KEK, generic `network/changes`, `Idempotency-Key`, ...) was not
built, §16 lists it. Sections that describe unbuilt behaviour say so at the top.

Binding references:
- ADR-001 (agent owns serial FDs and PTYs) and ADR-005 (PKI), in [`01-architecture.md`](01-architecture.md);
- [ADR-008](decisions/ADR-008-syslog-receiver-placement.md) (syslog placement; the implementation note there records that the receiver currently lives in the agent);
- [ADR-010](decisions/ADR-010-vault-key-protection.md) (vault KEK, not built);
- [ADR-012](decisions/ADR-012-script-execution-host.md) (script runner, not built);
- [ADR-016](decisions/ADR-016-recovery-independence.md) (recovery);
- [ADR-017](decisions/ADR-017-pki-clock-and-expiry.md) (PKI renew and clock).

## 1. Design principles

| Principle | Consequence |
|---|---|
| Small and boring (ADR-001) | The agent parses almost no lab-network protocols. SSH/Telnet clients, TFTP/FTP/HTTP/SFTP servers and Serial-over-IP live in unprivileged processes. The exception is the syslog receiver (§6.4), which currently runs in the agent. The agent *configures* daemons that need host access: dnsmasq, hostapd, chrony, tcpdump, nftables. |
| Explicit binding (§46, §88 (5)) | Every network-facing service config names interfaces. Syslog and NTP serving bind selected interfaces only. |
| Management-session safety | Changes that can cut the management path run as a transaction with confirm and automatic revert (§5.3). |
| Persistence separation (§79) | Service specs carry `persistent` (default `false`). Only persistent specs are restored at start (§14). |
| Bounded everything (§92) | Bodies, long-polls, streams, jobs, tool output and capture rings all have explicit limits. Requests beyond them get `resource_limit` (429). |
| Testable | All host mutation goes through injectable seams (`Runner`, `Netlink`, `FS`, `Deps`) with fakes. |
| Declarative where it fits | The service endpoints are `POST`/`PUT` of a spec that replaces the previous one with the same `id`. The generic `{"applied","changed","warnings"}` envelope of the original design was **not** built. Mount PUTs return `changed`. |

## 2. Transport, identity, authorization

- Listener: `agent.listen` (default `127.0.0.1:7443`; container profile: the hostlink bridge gateway, see
  [`14-deployment.md`](14-deployment.md)). The listener retries binding for up to 60 s while the address is
  missing. TLS 1.3 only, mutual auth, certificates from the internal CA (ADR-005). The agent's own certificate is
  rotated in process (`pki.Rotator`).
- Identity is the client certificate's identity (`spiffe://csd/<name>`). A request whose identity is not allowed
  gets `403 {"error":{"code":"forbidden"}}` with `details.identity`.
- Control calls are HTTPS/JSON. Streams are WebSocket on the same listener.
- Errors use the `contracts.Error` envelope and the status mapping in `02-interfaces.md` §5. Status mapping
  inside the agent: `invalid_argument` 400, `forbidden` 403, `not_found` 404, `conflict` 409 (also `locked`,
  `tx_denied`), `resource_limit` 429, `unavailable` 503, `internal` 500.
- `--insecure-dev` serves plain HTTP on loopback only **with no authentication or authorization**. It exists for
  development and tests, logs a warning three times at start, and must never be used on a real host.
- A manual certificate override (`agent.tls.{cert,key,client_ca}`) replaces `<state>/pki/agent`. In that mode
  `pki/renew` and `pki/crl` are served only if the CA is present on the host.

### 2.1 Authorization matrix (complete)

Two layers, both static tables compiled into the agent (no configuration can widen them):

1. A **path matrix** (`pki.AgentMatrix` plus the `agentd` additions). The **longest matching prefix** decides; no
   match means deny. Matching is on path-segment boundaries.
2. **Per-action checks** inside `netsvc` (app identity only) and `system` (`system.IdentityActions` plus csdctl).

Path matrix:

| Prefix | broker | app | recovery | csdctl | agent |
|---|---|---|---|---|---|
| `health` | ✓ | ✓ | ✓ | — | ✓ (own `--healthcheck`) |
| `serial/*` | ✓ | — | — | — | — |
| `pty/*` | ✓ | — | — | — | — |
| `usb/*` (other than below) | ✓ | — | — | — | — |
| `usb/topology`, `usb/identify` | ✓ | ✓ | — | — | — |
| `events` | ✓ | ✓ | — | — | — |
| `network/*`, `services/*`, `pcap/*` | — | ✓ | — | — | — |
| `storage/*` | — | ✓ | — | — | — |
| `system/*` | — | ✓ | ✓ | ✓ | — |
| `pki/*` | — | — | — | ✓ | — |
| `pki/renew`, `pki/crl` | ✓ | ✓ | ✓ | ✓ | ✓ |

`pki/renew` accepts a CSR for the **caller's own identity only**. Only `pki/renew` and `pki/crl` are mounted
(§13), so the `pki/*` row for csdctl is a reservation.

Per-action table for `system/*` and `storage/*` (`agentd.SystemActions`):

| Action | Routes | app | recovery | csdctl |
|---|---|---|---|---|
| `system.read` | every `GET system/*` | ✓ | ✓ | ✓ |
| `system.write` | `PUT system/timezone`, `POST system/services/{name}/restart` | ✓ | — | ✓ |
| `system.update` | `update/stage`, `update/activate`, `update/commit`, `update/trust`, `images/load` | ✓ | — | ✓ |
| `system.rollback` | `update/rollback` | ✓ | ✓ | ✓ |
| `system.packages` | `packages/upgrade`, `packages/upgradable?refresh=1` | ✓ | — | — |
| `system.power` | `reboot`, `shutdown`, `DELETE power` | ✓ | ✓ | — |
| `storage.read` / `storage.write` | `GET storage/*` / mounts PUT, DELETE, trim | ✓ | — | csdctl has `storage.read` in the table but the path matrix denies it |

`netsvc` actions (`network.read|write|tools`, `services.read|write`, `pcap.read|write`) are allowed for the `app`
identity only.

A matrix violation returns 403. A `pki.authz_denied` health counter and a `pki`/`audit` event were designed but not
built (§16).

## 3. Common conventions

| Item | Rule |
|---|---|
| Base | `/agent/v1` |
| Bodies | JSON. Unknown fields are rejected with 400 on the netsvc and system routes. Body limit: 64 KiB on serial, PTY and USB routes, 1 MiB on network, services, pcap, system and storage routes. |
| Durations / times | Go duration strings (`"60s"`); timestamps RFC 3339 UTC. |
| Lists | `contracts.Page` (`{"items":[...]}`), except where noted (serial ports return a bare array, events a bare array). |
| Long-poll | `GET events` and `GET services/syslog/messages` take `wait=<dur>`; they return early as soon as data exists. |
| Async operations | Long system operations return `202 {"operation_id","job"}` and are polled at `GET system/jobs/{id}` (§11). There is no generic `/operations` resource. Package, update and rollback jobs are exclusive. |
| Idempotency | Operations are idempotent by construction: serial `open` returns the existing port, mount `PUT` with the same spec returns `changed:false`, `commit` of the current version returns 200, creating a service with an existing `id` replaces it. |

The design's `X-Request-Id`, `X-CSD-Principal`, `Idempotency-Key`, `X-CSD-Mgmt-Peers` and `X-CSD-Busy` headers are
**not** read by the agent (§16). Authorization uses the mTLS identity only. Management-interface detection is done by
the agent itself from netlink data (§5.3).

## 4. Serial, PTY, USB (M1, fixed)

These are defined in `contracts/agent.go`. Only behaviour details are added here.

```
GET    /agent/v1/serial/ports                       -> []PortInfo
GET    /agent/v1/serial/ports/{key}                 -> PortInfo
POST   /agent/v1/serial/ports/{key}/open            PortOpenRequest -> PortInfo
POST   /agent/v1/serial/ports/{key}/close
PUT    /agent/v1/serial/ports/{key}/settings        SerialSettings  -> PortInfo
PUT    /agent/v1/serial/ports/{key}/lines           ModemLines      -> PortInfo
POST   /agent/v1/serial/ports/{key}/break           {"duration":"250ms"}
GET    /agent/v1/serial/ports/{key}/stream?from_seq=N   (WebSocket, AgentFrame binary)
POST   /agent/v1/pty                                PTYOpenRequest  -> PortInfo (key "pty:<id>")
POST   /agent/v1/pty/{key}/resize                   {"cols":120,"rows":40}   (PUT /agent/v1/pty/{key}/size: deprecated alias)
DELETE /agent/v1/pty/{key}                          (SIGHUP, then SIGKILL after 2 s)
GET    /agent/v1/usb/topology                       -> USBNode
POST   /agent/v1/usb/identify                       {"path":"1-1.4","duration":"10s"}  -> 202
GET    /agent/v1/events?since=<seq>&wait=25s&limit=N   -> []HostEvent
GET    /agent/v1/health                             -> contracts.Health
GET    /agent/v1/health/system                      -> health.Snapshot (§10)
```

Port keys are one path segment and may be path-escaped. There is no `pty/{key}/signal` route.

### 4.1 Serial semantics

- **Open is idempotent.** Opening an already open port returns the current `PortInfo`. Settings are **not**
  re-applied by `open`; use `PUT .../settings`.
- **Keys are persistent identities** (`AdapterIdentity.Key`, §5), never device nodes. The agent resolves
  key → `/dev/tty*` on every hotplug event.
- **Unplug.** The ring and seq counter survive. The stream emits `AgentFramePortGone`. The agent retries
  reopening every second and emits `AgentFramePortBack` on success. Events: `port.gone` (`reason`) and
  `port.back` (`dev_node`). The broker session goes `degraded` → `active` (doc 10). Seq never resets while the
  agent runs.
- **Ring.** Default `agent.ring_size` (1 MiB; config range 4 KiB–64 MiB). `PortOpenRequest.RingSize` may be up to
  16 MiB. There is **no global ring cap** (`ring_total_max`) and no `resource.ring_reduced` event (§16).
- **Stream.**
  - `from_seq=N` replays from N+1 when still retained. Otherwise an `AgentFrameGap` with the lost count comes
    first. Without `from_seq` the stream is live-only. The response carries `X-CSD-Ring-Epoch`.
  - At most `agent.max_streams` (default 32) streams run at once. More returns `resource_limit`.
  - The agent does **not** enforce "one writing stream per port" or a `readonly` flag: any stream may send TX, and
    TX from several streams is serialized in arrival order. Single-writer arbitration is the broker's job
    (ADR-021).
  - Client→agent binary messages (≤ 64 KiB each) are TX bytes, applied in arrival order. Text messages close the
    stream. Each written chunk is echoed as `AgentFrameTXEcho` with its own seq. The agent pings every 30 s.
- **Writes never block reads.** The reader goroutine owns the FD read side. TX goes through a bounded per-port
  queue (64 messages). When it is full, `Send` blocks and the WebSocket stops reading, so TCP backpressure reaches
  the broker only. RX continues.
- **BREAK**: bounded duration (`tcsendbreak`).
- **Lock checks happen in the broker** (ADR-003). The agent trusts the broker identity and validates only ranges
  (`SerialSettings` baud, data bits).

### 4.2 PTY

- Spawned as `PTYOpenRequest.User` (default `csd-shell`). `root` is refused unless `agent.allow_root_shell: true`
  (or `--allow-root-shell`) is set. `agent.shell_user` must not be `root`.
- The environment is built by the agent: `TERM=xterm-256color`, `HOME`, `USER`, `LOGNAME` and the shell are set.
  Caller `Env` entries (at most 64, 4 KiB each) pass through a **denylist**: `LD_*`, `DYLD_*`, `HOME`, `USER`,
  `LOGNAME`, `SHELL`, `PATH`, `IFS`, `ENV` and `BASH_ENV` are dropped.
- PTYs use the same ring and stream semantics as serial, key `pty:<id>`. They are never re-spawned. At most 8
  sessions (fixed, not configurable).
- Local shells inherit the agent unit's sandbox (read-only `/usr` and `/etc`, private `/tmp`, closed device policy).
  See `deploy/README.md` §2.

### 4.3 USB

- **Topology** is built from sysfs `/sys/bus/usb/devices`, rescanned on netlink hotplug events and every
  `agent.rescan` (default 10 s).
- **Identify** toggles the port for a blink pattern for up to 60 s. It returns `202` immediately and runs in the
  background. If the port cannot be identified the call fails with `invalid_argument` before starting.
- **Instability detection.** More than 3 disconnects within 10 min on the same adapter or hub port raises
  `usb.unstable`. `usb.stable` follows when it clears. The `USBNode` carries the flag.
- **Events** (`HostEvent.Type`): `adapter.added`, `adapter.removed`, `adapter.reconnected`, `usb.unstable`,
  `usb.stable`, `port.gone`, `port.back` and `health.<condition>[.cleared]` (§10). The event ring holds **1024**
  events. `since` older than the ring returns a synthetic `events.gap` event first (`Data.lost`). A `since` beyond
  the head (a cursor from a previous agent run) is treated as 0. `wait` defaults to 25 s (max 60 s). The response
  is a bare JSON array with the header `X-CSD-Events-Head`. At most 16 concurrent long-polls.
- `network.*`, `pcap.*`, `service.*` and `time.*` events are **not** emitted by the agent (§16). Callers poll the
  status endpoints.

## 5. Network interfaces, VLANs, addresses (§46, §47, §51)

Field-level reference: [`netsvc/API.md`](../internal/agent/netsvc/API.md). Summary of what exists:

### 5.1 Objects

`GET network/interfaces[/{name}]` returns `Interface`: `name`, `index`, `kind` (`ethernet | wifi | usb-ethernet |
vlan | bridge | loopback | other`), `mac`, `mtu`, `admin_up`, `oper_state`, `addrs`, `speed_mbps?`, `driver?`,
`usb_path?`, `parent?` and `vlan_id?` (VLANs), `management` (bool), `owner?` (`networkmanager`, `dhcpcd` or
`systemd-networkd` when one owns the link) and `dhcp?` (client lease status).

The **management set** is computed by the agent from configured names (`agent.management_interfaces`), the
interfaces holding `app.listeners` addresses, and the interface of the default route. `management: true` marks
members of the set. There are no `role`, `carries_management_session`, `managed` or `dhcp_client` fields, and the
`X-CSD-Mgmt-Peers` hint is not used.

### 5.2 Endpoints

| Method & path | Body → response |
|---|---|
| `GET network/interfaces`, `GET network/interfaces/{name}` | `Page<Interface>`, `Interface` |
| `PUT network/interfaces/{name}/static` | `{addrs, gateway?, gateway6?, takeover?, revert_after?, persistent?}` → `ChangeResult` |
| `POST network/interfaces/{name}/dhcp` | `{takeover?, revert_after?, persistent?}` → `ChangeResult` (starts the built-in DHCP client) |
| `DELETE network/interfaces/{name}/dhcp[?revert_after=]` | `ChangeResult` (409 if not running) |
| `PUT network/interfaces/{name}/link` | `{up, revert_after?}` → `ChangeResult` |
| `POST network/vlans` | `{parent, id (1..4094), name?, persistent?}` → 201 `Interface` |
| `DELETE network/vlans/{name}[?revert_after=]` | `ChangeResult` |
| `GET network/transactions`, `GET network/transactions/{id}` | `Page<Transaction>` (0 or 1), `Transaction` |
| `POST network/transactions/{id}/confirm`, `.../revert` | `Transaction` (`confirmed` / `reverted`) |
| `GET services/nat`, `POST services/nat`, `GET services/nat/ruleset`, `GET|DELETE services/nat/{id}` | NAT (below) |

`ChangeResult` is `{applied, pending, transaction?, interface?}`. A `Transaction` is `{id, link, description,
state: pending|confirmed|reverted, created_at, deadline, before}`.

The DHCP client is pure Go (`nclient4`): it installs the lease address and router, renews at T1, and releases on
stop. Taking over an interface from NetworkManager, dhcpcd or systemd-networkd needs `takeover: true`; the
takeover is runtime-only (`nmcli ... managed no`, `dhcpcd -k`, or a transient `Unmanaged=yes` file in
`/run/systemd/network`).

**NAT** is never implicit (§51). Rules `{id, from_interface?, from_subnet?, to, masquerade, persistent?}` are
rendered into the agent's own tables `inet csd` (forward) and `ip csd_nat` (postrouting) and applied atomically
with `nft -f -`. `net.ipv4.ip_forward` is set to 1 only while a rule exists. The previous value is persisted in
`<state>/netsvc/nat-state.json` and restored when the last rule goes, at shutdown, and after a crash. Removing the
last rule deletes both tables.

There are **no** generic `network/addresses`, `network/routes`, `network/filter` or `PUT network/nat` endpoints,
and no `table csd` policy routing (§16).

### 5.3 Management-interface safety (confirm with auto-revert)

A change is **guarded** if it touches an interface in the management set, or adds an address that overlaps a
management subnet. Guarded changes (static address, DHCP start/stop, link up/down, VLAN delete) use the
transaction mechanism built into the endpoints above:

1. The agent snapshots the interface: addresses, admin state, default routes, DHCP state and VLAN parent.
2. It writes `<state>/netsvc/iface-pending.json` (0600) **before** applying anything.
3. It applies the change and arms the revert timer. `revert_after` defaults to 60 s, range 10 s–10 min.
4. The response is a `ChangeResult` with `pending:true` and a `transaction`.
5. The client must call `POST network/transactions/{id}/confirm` before `deadline`, otherwise the snapshot is
   restored.
6. Only one transaction may be pending. A second guarded change returns `409` with `details.transaction_id`.
7. If the agent crashes, the pending file is reverted at the next start (`Service.Start`).

Unguarded changes (service and lab interfaces) apply directly.

Other management-plane refusals (all `409`): DHCP **serving** on a management interface; a Wi-Fi AP on a
management interface without `confirm_management: true`; a DHCP **client** on an interface owned by another network
manager without `takeover: true`.

```mermaid
stateDiagram-v2
    [*] --> pending : guarded change applied, timer armed
    pending --> confirmed : confirm received before deadline
    pending --> reverted : deadline passed
    pending --> reverted : revert requested
    pending --> reverted : agent restart (iface-pending.json found)
    confirmed --> [*]
    reverted --> [*]
```

```mermaid
sequenceDiagram
    participant UI as Browser (old path 192.0.2.10)
    participant App as csd-app
    participant Ag as csd-agent
    UI->>App: change management IP to 192.0.2.20
    App->>Ag: PUT network/interfaces/eth0/static (revert_after 120s)
    Ag->>Ag: snapshot, write iface-pending.json, apply, arm timer
    Ag-->>App: ChangeResult pending, transaction id and deadline
    App-->>UI: open https://192.0.2.20 and confirm in time
    UI->>App: (new path) confirm
    App->>Ag: POST network/transactions/{id}/confirm
    Ag-->>App: Transaction confirmed
    Note over Ag: without confirm the timer restores 192.0.2.10
```

The csd-app side (a change-set API, and the proxying of the confirm over the new path) is **not wired**: `csd-app`
does not yet expose these agent calls (§16).

### 5.4 Network tools (§48)

These run in the agent because interface-bound raw sockets need `CAP_NET_RAW`. Each run is capped at 5 minutes.

| Endpoint | Request (all fields optional unless marked) | Limits |
|---|---|---|
| `POST network/tools/ping` | `{host (required), iface, count=4, interval="1s", timeout="2s", size=56, ipv6}` | count ≤ 100, interval 200 ms–10 s, timeout ≤ 10 s, size 8–1400 |
| `POST network/tools/traceroute` | `{host, iface, max_hops=30, wait="2s", ipv6}` | max_hops ≤ 64, wait 1–10 s |
| `POST network/tools/dns` | `{name, type=A, server, transport=udp\|tcp, timeout="5s", iface}` | timeout ≤ 30 s |
| `POST network/tools/tcp-test` | `{host, port, iface, timeout="5s", ipv6}` | timeout ≤ 30 s |
| `GET network/tools/neighbors?iface=` | → `{"items":[{link, ip, mac?, state}]}` | ≤ 4096 entries |

- The default response is aggregated `{"events":[...],"summary":{...},"truncated"?}` (≤ 1024 events). With
  `?stream=1` or `Accept: application/x-ndjson` the response is NDJSON, one event per line plus a summary line.
- Ping uses raw ICMP/ICMPv6 sockets bound with `SO_BINDTODEVICE`. DNS uses `miekg/dns` (A, AAAA, MX, TXT, NS,
  CNAME, PTR, SOA, SRV, ANY). Neighbors come from netlink.
- **Traceroute shells out** to the Debian `traceroute` binary (`traceroute -n -q 1 ...`), which the installer does
  not install (§16). Arguments are passed as argv, never through a shell.
- The design's global "at most 4 tools at once" limit is not implemented; each request is bounded individually.

## 6. Services: dnsmasq, hostapd, chrony, syslog (§49, §50, §52–§54)

Services are **instances** with a caller-supplied `id` (`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`) and `persistent`
(default `false`). The agent writes configs under `<run_dir>` (`/run/csd/agent`, tmpfs) and keeps leases under
`/var/lib/csd/dnsmasq`. It runs the daemons as supervised children (restart with backoff), never through the distro
units, which the installer masks. `GET /agent/v1/services` lists the stored specs
(`{id, kind, persistent, config, updated_at}`). Persisted specs live in `<state>/netsvc/services.json`.

### 6.1 dnsmasq (DHCP + DNS)

`GET|POST services/dnsmasq`, `GET|DELETE services/dnsmasq/{id}`, `GET services/dnsmasq/{id}/leases`.
`Spec` = `{id, interface, dhcp, dns, persistent}`:

- `dhcp`: `{enabled, subnet, range_start, range_end, gateway, dns_servers, lease_time, domain?}`;
- `dns`: `{enabled, records:[{name, addrs, wildcard?}], upstreams, use_system_resolv?}`.

There are no static leases, free-form DHCP options or per-instance `listen_address`.

- Rendered to `<run_dir>/dnsmasq/<id>.conf` with `bind-interfaces`, `interface=`, `except-interface=lo`, `no-resolv`
  (unless `use_system_resolv`), `port=0` when DNS is disabled. Lease file `/var/lib/csd/dnsmasq/<id>.leases`.
  The agent runs `dnsmasq --conf-file=… --keep-in-foreground` under a supervisor with restart backoff.
- Refusals: DHCP on a management interface (`409`, DNS-only is allowed); the interface must hold an address inside
  `subnet`; one instance per interface; at most 8 instances (`429`).

### 6.2 hostapd (Wi-Fi AP) and service AP

`GET|POST services/wifiap`, `GET|DELETE services/wifiap/{id}`, `POST services/wifiap/{id}/secret`, and the
combined `services/service-ap` family (AP + gateway address + dnsmasq instance `sap-<id>` + optional NAT rule).

- Required: `ssid`, `security` (`wpa2 | wpa3 | wpa2-wpa3`), `passphrase` (8–63 printable ASCII), `channel`,
  `country` (ISO 3166 alpha-2). `hw_mode` is derived from `channel`. There is no `open` security mode.
- The passphrase exists only at call time and in `<run_dir>/hostapd/<id>.conf` (tmpfs, 0600), which is zero-filled
  and removed on stop. It is never persisted, logged or returned.
- A persistent AP is restored **without** its passphrase. If a `SecretSource` is configured it is asked;
  otherwise the AP waits in state `needs_secret` until the app calls `POST .../{id}/secret`. (The agent has no vault
  reference; the app resolves the secret and sends it, §12.)
- A Wi-Fi AP on a management interface needs `confirm_management: true`.
- The service AP applies steps in order (address, hostapd, dnsmasq, NAT) and undoes completed steps in reverse
  order on failure.

### 6.3 chrony (NTP)

`GET services/ntp`, `PUT services/ntp/config`, `PUT services/ntp/timezone`.

- Upstream servers go to `/etc/chrony/sources.d/csd.sources` (applied with `chronyc reload sources`). Serving NTP
  to selected interfaces goes to `/etc/chrony/conf.d/csd.conf` (one `allow <subnet>` per address of each selected
  interface, `binddevice` when exactly one is selected); `systemctl restart chrony` runs only when that file
  changed. Config shape: `{servers:[{host, pool?, iburst?, prefer?}], serve_interfaces, persistent?}`.
- Status comes from `chronyc -c tracking` and `chronyc -c sources`.
- The timezone is set only on explicit request (`timedatectl set-timezone`, validated against
  `/usr/share/zoneinfo`). Storage stays UTC. `PUT system/timezone` (§11) does the same through `timedatectl`.
- The installer keeps the distro `chrony` service. The agent only manages the two drop-in files above.

### 6.4 Syslog receiver (implemented in the agent)

ADR-008 proposes an unprivileged receiver in `csd-app`. What exists is a receiver in the agent
(`internal/agent/netsvc/syslogd`), kept there for now (see the implementation note in ADR-008).

`GET services/syslog/receivers`, `GET|PUT|DELETE services/syslog/receivers/{id}`, `POST .../{id}/start|stop`,
`GET services/syslog/stats`, `GET services/syslog/messages?since=N&limit=N&wait=5s`.

- `ReceiverConfig` = `{id?, interfaces, port=514, udp, tcp, max_message?, persistent?}`. It binds UDP and/or TCP
  on every address of each selected interface. Use a high port (for example 5514) to avoid the privileged 514.
- RFC 3164 and RFC 5424 are parsed. TCP accepts octet-counting and LF framing (RFC 6587). No TLS (6514).
- Buffers are bounded: an output channel of 1024 (when full, messages are dropped and counted), a 512-entry ring
  behind `/messages` (long-poll `wait` ≤ 30 s), at most 16 receivers with 32 TCP connections each.
- `csd-agent` drains the output channel itself so the drop counter stays meaningful. **Nothing persists syslog
  messages**: there is no `.slg` segment writer and no trigger consumer (§16). Consumers read the ring through
  `/messages`.
- The same agent also hosts none of the TFTP, FTP, HTTP(S), SFTP or Serial-over-IP servers.

## 7. Packet capture (§41, §55)

Field-level reference: [`netsvc/API.md`](../internal/agent/netsvc/API.md) "Packet capture". All paths are below
`/agent/v1/pcap`.

| Method & path | Notes |
|---|---|
| `GET limits` | `{limits, usage:{running, ring_bytes}}` |
| `POST validate-filter` | `{interface?, filter}` → `{valid:true, program}` or 400 (`tcpdump -d`) |
| `GET captures`, `POST captures`, `GET captures/{id}`, `POST captures/{id}/stop`, `DELETE captures/{id}[?keep_file=1]` | `CaptureSpec{id?, interface, filter?, duration?, max_bytes?, count?, snaplen?, background?, persistent?}` |
| `GET captures/{id}/file` | download as `application/vnd.tcpdump.pcap` |
| `GET rings`, `POST rings`, `GET rings/{id}`, `POST rings/{id}/trigger`, `POST rings/{id}/stop`, `DELETE rings/{id}` | pre-trigger rings (§7.1) |
| `GET files`, `GET files/{name}`, `DELETE files/{name}` | finished pcap files (409 while being written) |

- Command: `tcpdump -i IF -n -U -w <state>/files/pcap/<id>.pcap [-c N] [-s N] -- <filter>`. The filter tokens come
  after `--` so they can never parse as options. The output path is computed from the validated id; callers never
  pass paths. The design's `output {category, name}` and the `files/pcap/<date>/` layout were not built, and
  captures are **not** routed through the storage categories of doc 12 (they always land under `<state>/files/pcap`).
- `stop_reason` is one of `duration`, `size_limit`, `count`, `exited`, `stopped`, `shutdown`, `error`.
- tcpdump runs as a supervised child. The agent does not drop tcpdump's privileges with `-Z`.
- Only captures with `background: true` and rings with `persistent: true` are restored after an agent restart.

### 7.1 Disk ring pre-trigger (`pcap/rings`)

A ring runs `tcpdump … -C <file_mb> -W <file_count> -w <state>/pcap-ring/<id>/ring.pcap` and is always
disk-backed (it is never moved to network storage).

`RingSpec{id, interface, filter?, pre_window, post_window?, file_mb=8, file_count=8, snaplen?, rearm?, persistent?}`.

Trigger algorithm (`POST rings/{id}/trigger`, `409` unless armed):
1. Record the trigger time and keep capturing for `post_window`, then stop tcpdump.
2. Merge the ring files in **pure Go**, ordered by packet timestamp across files (wrapped files are handled, file
   names are never trusted for ordering). Packets older than trigger − `pre_window` are dropped. All four classic
   pcap formats (µs and ns, either byte order) are read, with bounded memory.
3. Write `<state>/files/pcap/<id>-<YYYYMMDDTHHMMSSZ>.pcap` and record it under `outputs`.
4. With `rearm`, the ring is armed again.

There is no `snapshot` endpoint and no `pre_truncated` / `achieved_pre` result.

Admission control (`429 resource_limit` with a message naming the limit and current usage):

| Limit | Default |
|---|---|
| Concurrent tcpdump processes | 2 |
| Ring disk quota (sum of `file_mb × 1e6 × file_count`) | 256 MB |
| Per-capture size | 100 MB |
| Ring file size / count | 64 MB / 32 files |
| Duration / window | 24 h / 1 h |

The 25 %-of-free-space bound and pcap retention integration of doc 12 are not implemented.

## 8. Storage targets and mounts (§67)

The agent alone mounts filesystems. The app's storage service owns the model and routing (doc 12) and asks the
agent to converge mounts through `internal/agent/system/mountclient` (which implements `storage.Mounter`). Field
level: [`system/API.md`](../internal/agent/system/API.md) "Storage".

```
GET    /agent/v1/storage/devices                    -> {"items":[BlockDevice]}   (lsblk, flattened, ≤ 128)
PUT    /agent/v1/storage/mounts/{id}                -> {"applied","changed","status","warnings"}
GET    /agent/v1/storage/mounts                     -> {"items":[MountStatus]}
GET    /agent/v1/storage/mounts/{id}                -> MountStatus
DELETE /agent/v1/storage/mounts/{id}[?force=1]      -> 204 (busy: 409, force: lazy umount)
POST   /agent/v1/storage/mounts/{id}/trim           -> {"trimmed_bytes","output"}   (usb/ssd)
```

PUT body: `{kind: smb|nfs|usb|ssd, source, options:[..], credentials?{username,password,domain}, read_only, persist,
mount_point?, timeout}`. `local` is not a mountable kind. There is **no** `unmount` POST and **no format
endpoint** (the agent never formats anything).

Rules:
- Mount points are always `/var/lib/csd/mnt/<id>`. Any other `mount_point` is `invalid_argument`.
- Mount options always include `nodev,nosuid,noexec` (plus `ro` when read-only). Other options must be on an
  allowlist per kind (`user=`, `password=`, `uid=`, `exec`, `suid`, `dev`, `rw` are refused).
  Defaults: SMB `vers=3.0` with `uid/gid` of the `csd` user, `file_mode=0640,dir_mode=0750`; NFS `nfs4` with
  `soft,timeo=50,retrans=2`; usb/ssd `noatime` and `commit=60` on ext3/ext4.
- Mounting uses `systemd-mount` / `systemd-umount` (mount units in the host namespace) because the agent runs
  with `ProtectSystem=strict` and a private mount namespace.
- USB/SSD sources are resolved by UUID, PARTUUID or LABEL and checked against `lsblk`. Only external, eligible
  devices (never the root disk) qualify.
- SMB credentials go to `<run_dir>/mnt/<id>.cred` (0600), are passed as `credentials=<file>` and removed after the
  attempt. They are never stored.
- After a read-write mount of a POSIX filesystem the agent runs `chown csd` and `chmod 0750` on the mount point and
  writes the marker file `.csd-target` (the target id). A different id yields `marker: "mismatch"` and a warning.
- A `PUT` with the same kind, source, options and read-only on a mounted target returns `changed:false`. Different
  settings on a mounted target return `409` (unmount first).
- Specs (without credentials) persist in `<state>/system/mounts.json`. At agent start, **in the background**,
  persistent specs are mounted again (failures go to `error` with `last_error`), SMB specs that need credentials go
  to `needs_credentials` until the app PUTs them again, and temporary specs are unmounted and dropped.
- `MountStatus.state`: `mounted | unmounted | error | needs_credentials`.
- Hot-unplug: the status reports the failure on the next read. There is no `storage.target_missing` event and no
  protection that refuses unmounting the filesystem that holds the DB (§16).

## 9. Script execution (`exec/runs`, ADR-012)

**Not implemented.** There is no `exec/*` route, no `csd-script` user and no transient-unit runner in the agent
(§16). ADR-012 remains the design intent. The only systemd-run use in the agent is the system service (§11).

## 10. Health (§76)

```json
// GET /agent/v1/health  -> contracts.Health
{
  "component": "agent", "status": "ok", "version": "1.0.0", "uptime": "72h3m0s",
  "checks": {"host": "ok", "certificate": "ok", "api": "ok", "netsvc": "ok"}
}
```

- Registered checks: `host` (degraded when a host condition below is active, with a list in the message),
  `certificate` (degraded when expired or past 2/3 of its lifetime; **never failing**, so the watchdog cannot
  restart the agent over a clock or expiry problem, ADR-017), `api` (the listener accepts connections) and `netsvc`.
  The report is `ok`, `degraded` or `failing`. Each check has a 2 s budget.
- The agent notifies systemd (`READY=1`, `WATCHDOG=1` while health is not failing, `STOPPING=1`).
- `agent --healthcheck` calls this endpoint with the agent's own certificate and exits 0 for `ok`/`degraded`.
- `GET /agent/v1/health/system` returns the latest `health.Snapshot` (sampled every `agent.health_interval`,
  default 10 s): `{ts, cpu_percent, mem_total_bytes, mem_available_bytes, temps[], storage[{path, total_bytes,
  free_bytes, used_pct}], throttle{raw, under_voltage, freq_capped, throttled, soft_temp_limit, *_occurred},
  net[], conditions{}, collect_errors[]}`. Throttle flags come from the firmware (`get_throttled` via sysfs, else
  `vcgencmd`, else the `rpi_volt` hwmon driver: under-voltage only, `partial: true`, "occurred" tracked since agent start);
  `throttle.source` is `sysfs`, `vcgencmd` or `hwmon`. They are omitted on other platforms. Storage paths default to `/` and the state dir
  (`agent.storage_paths`).
- Conditions and thresholds: `undervoltage`, `freq_capped`, `throttled`, `soft_temp_limit`, `temperature_high`
  (≥ 80 °C), `memory_low` (available < 5 %), `storage_low` (used ≥ 90 %). Each transition emits a `HostEvent`
  `health.<condition>` and, on recovery, `health.<condition>.cleared`. There is **no hysteresis**, and no
  720-sample history ring (the agent keeps only the latest sample).
- There is no `GET system/info`; the design's `hostname`, `os`, `watchdog` and `csd_units` fields are covered
  by `health/system` (resources) and `system/services` (units, §11).

## 11. System: time, units, packages, update, power (§76–§82)

Field-level reference: [`system/API.md`](../internal/agent/system/API.md). All routes are below `/agent/v1/system`.

| Endpoint | Action | Notes |
|---|---|---|
| `GET time` | `system.read` | `timedatectl show`: `now`, `timezone`, `ntp_enabled`, `ntp_synchronized`, ... No `clock.last` and no `PUT time`. |
| `GET timezone[?list=0]`, `PUT timezone` | read / write | Validated against `timedatectl list-timezones`. |
| `GET services` | read | `UnitStatus` of csd units, `chrony`, `dnsmasq`, `hostapd` and any `csd*`, `dnsmasq*`, `hostapd*`, `chrony*` unit (≤ 64). `dnsmasq`/`hostapd` show `masked` (csd runs its own instances). |
| `POST services/{name}/restart` | write | Allowlist: `csd-broker`, `csd-app`, `csd-recovery`, `csd-agent` (`--no-block`, so the response is sent first). |
| `GET versions` (alias `GET update/versions`) | read | `{current, previous, installed, staged, recovery}` from `/usr/lib/csd`. |
| `GET packages/upgradable[?refresh=1]` | read (+ packages) | `{items:[{name, suite, candidate, current, arch, security}], refreshed, truncated}` from `apt list --upgradable` (≤ 2000). `refresh=1` runs `apt-get update` first (5 min; `409` while a dpkg/apt lock is held or a package job runs). Alias `GET packages/updates` returns the bare `items` array. |
| `POST packages/upgrade` | packages | `{packages (≤ 200, empty = all), confirm:true, force}` → 202 job (`packages.upgrade`, result `{reboot_required, reboot_packages}`). `409` when the installer maintenance flag is live (unless `force`) or a dpkg/apt lock is held; an apt `Could not get lock` failure ends the job with `conflict`. |
| `POST update/stage`, `POST update/activate`, `POST update/rollback` | update / rollback | 202 jobs. `stage {bundle_path, target_id?, version?, bundle_id?}`: the agent copies and verifies the uploaded bundle itself (anti-rollback, `min_from_version`); `activate {version, health_timeout, commit_timeout?, breaking_schema?, backup_ref?, force?}`; `rollback {to?, reason?, force?}`. See [`13-update-recovery.md`](13-update-recovery.md) §4. |
| `POST update/commit`, `GET update/state` | update / read | `commit {version}` → 200 (idempotent). `state` → `{current, previous, pending, state, staged, last_known_good, commit_deadline, last_error, job}`. |
| `POST update/trust` | update | `{version?, add_keys?, revoke_keys?}` → 200: applies only the key rotation announced by the committed, re-verified bundle. |
| `POST images/load` | update | `{bundle_path, target_id}` → 202 job (`images.load`); `501` without docker/podman. Loads only an `images` member of a bundle the agent verified itself. |
| `GET jobs`, `GET jobs/{id}` | read | Async operations. |
| `POST reboot`, `POST shutdown`, `GET power`, `DELETE power` | power / read | Two-step with a confirm token (§11.1). |

**Why everything goes through systemd.** `csd-agent.service` runs with `ProtectSystem=strict`,
`DevicePolicy=closed` and a private mount namespace: it cannot write `/usr/lib/csd`, `/var/lib/apt`, and a mount it
makes itself is invisible to `csd-app`. So installer runs, `apt-get upgrade` and mounts are started as
transient units (`systemd-run --unit=csd-update-<id>`, `csd-os-update.service`, `systemd-mount`), outside the
agent's cgroup and sandbox.

**Jobs.** `stage`, `activate`, `rollback`, `images/load` and `packages/upgrade` return `202 {"operation_id","job"}`. Only one job
runs at a time (`409` with `details.active`). `Job` = `{id, kind (update.stage | update.activate |
update.rollback | images.load | packages.upgrade), state (running|succeeded|failed|canceled), progress, result, error, unit,
params, output, created_at, finished_at, deadline, kill_on_deadline}`. 64 jobs are retained (finished ones for
1 h) with 64 KiB of output each. The journal `/var/lib/csd/system/jobs.json` (0600) survives restarts: on start the
first running unit job is polled again, and running in-process jobs (stage) are marked `failed`. Installer jobs
get 2 × health timeout + 30 min and are never killed; apt jobs get 1 h.

### 11.1 Reboot/shutdown guard

Power actions use a confirm token: the first call returns `200 {"state":"confirm_required","confirm_token",
"expires_at"}`, the second (same body plus `confirm_token`) returns `202 {"state":"scheduled","at"}`. The token is
single use, bound to the action and valid for 60 s. `reason` is 1–200 characters, `delay` 1 s–1 h (default 5 s).

Without `"force": true` the request returns `409 conflict` (`details.active`) while the installer maintenance flag
(`/var/lib/csd/watchdog/maintenance`, valid only while its pid is alive in the same boot) is live or a job is
running. It always returns `409` while another power action is scheduled. `DELETE power` cancels.

When the timer fires the agent appends one line to `/var/lib/csd/watchdog/history.jsonl` in the exact format of
`scripts/csd-escalate.sh` (`action:"manual_reboot"`), writes `/var/lib/csd/run/last-reboot.json`, and runs
`systemctl reboot` or `poweroff`. Manual reboots do not use the escalation reboot budget. A scheduled action lives in
memory only and is dropped if the agent restarts first. The design's `X-CSD-Busy` hint (active config deployments)
and pending-network-transaction check are not part of the guard (§16).

## 12. Vault (ADR-010)

**Not implemented in the agent.** There are no `vault/*` routes. The vault is app-local
(`internal/app/secrets`): `/var/lib/csd/vault/{master.key, keyring.json, records/}` (csd:csd 0700), with an optional
master passphrase (argon2id). The root-held KEK, `unwrap`/`rewrap` and sealed-mode unseal of ADR-010 are not built,
so anyone who can read `master.key` as `csd` can decrypt all secrets (documented in the package). See §16.

## 13. PKI (ADR-005, ADR-017)

Mounted: `POST /agent/v1/pki/renew` and `GET /agent/v1/pki/crl` (only when the CA is present on the host). The
design's `pki/ca`, `pki/issue` and `pki/revoke` endpoints do not exist: issuing and revoking is done locally by
root with `csdctl pki init | issue <component> | revoke <component|serial> | list --state-dir DIR`.

```
POST /agent/v1/pki/renew   {"csr":"-----BEGIN CERTIFICATE REQUEST-----..."}
                           -> {"certificate":"<PEM>","ca":"<PEM>","serial":"<32 hex>","not_after":"..."}
GET  /agent/v1/pki/crl     -> PEM "X509 CRL" (application/x-pem-file)
```

- `renew` accepts the request only if the CSR names the caller's authenticated identity.
- Key type is ECDSA P-256, generated by the component; private keys never leave it.
- Issued certificates are valid **30 days** with `NotBefore = now − 5 min`. (ADR-017 specifies −48 h to tolerate
  clock skew on a Pi without an RTC. Not implemented, §16.)
- Components renew at 2/3 of their lifetime (`pki.Rotator`, checked every minute) and load the CRL (the agent
  refreshes `<state>/pki/crl.pem` hourly). The agent renews **its own** certificate locally, in process.
- The agent starts only if the CA is present (`csdctl pki init`) and its own certificate loads.

## 14. Restart persistence and reconciliation (§79)

```mermaid
sequenceDiagram
    participant SD as systemd
    participant Ag as csd-agent
    participant App as csd-app
    SD->>Ag: start (boot)
    Ag->>Ag: load CA and own certificate
    Ag->>Ag: revert iface-pending.json if present
    Ag->>Ag: restore persistent specs from netsvc/services.json
    Note over Ag: NAT, dnsmasq, Wi-Fi AP (needs_secret), NTP, syslog receivers, background pcap, rings
    Ag->>Ag: resume update jobs, re-arm commit timer, mount persistent targets in background
    SD-->>Ag: READY
    App->>Ag: (planned) PUT desired state for all objects
```

- The agent persists only `persistent: true` specs (and `persist: true` mounts). Temporary ones are dropped and their
  leftovers cleaned at start.
- There is no `reconcile/orphans` endpoint. Reconciliation by the app is not wired in `csd-app` yet (§16).
- Serial ports: the broker re-opens its ports on reconnect and resumes from its persisted cursor. There is no
  `serial-open.json` pre-open list, so the agent ring starts filling when the broker opens the port.
- Update state is restored from `<state>/system/{jobs.json,update-state.json}` (doc 13 §4).

## 15. Testing

- Host mutation goes through `Runner` (exec), `Netlink`, `FS` and `Deps` seams with fakes. Golden-file tests cover
  rendered dnsmasq, hostapd and chrony configs and the nft scripts.
- Management-guard revert is tested with a fake clock and a fake netlink (apply, no confirm, assert revert, crash
  recovery from `iface-pending.json`).
- The authorization matrix is tested with test certificates (`agentd/mtls_test.go`), and the system routes with the
  per-action table.
- Integration tests (tag `integration`, root, on the reference Pi) are planned for the real VLAN, nft, dnsmasq and
  tcpdump-ring paths.

## 16. Known gaps (design vs implementation)

Designed in the original version of this document and **not built** (do not rely on them):

| Area | Gap |
|---|---|
| Cross-cutting | `X-Request-Id`, `X-CSD-Principal` (audit principal), `Idempotency-Key`, `X-CSD-Mgmt-Peers`, `X-CSD-Busy`; generic `/operations`; `reconcile/orphans`; `pki.authz_denied` counter and audit events. |
| Events | `network.*`, `pcap.*`, `service.*`, `time.*` and `storage.target_missing` host events; health hysteresis and the 1 h sample history. |
| Serial | Global `ring_total_max` and the reduced-ring fallback; read-only streams; single-writer enforcement in the agent; `serial-open.json` pre-open at boot. |
| Network | `network/addresses`, `routes` (table `csd`, policy routing), generic `PUT network/nat`, `network/filter`, generic `network/changes` change sets; static DHCP leases and DHCP options. |
| Packet capture | Storage-category output routing, ring `snapshot` with `pre_truncated`, quota tied to free space, retention integration, `-Z` privilege drop. |
| Storage | Formatting, `unmount` endpoint, refusing to unmount the DB filesystem, hot-unplug event. |
| Exec | `exec/runs` and the `csd-script` runner (ADR-012). |
| Vault | `vault/*` KEK service (ADR-010). |
| PKI | `clock.last` and `PUT system/time` (ADR-017). Built since: csdctl-only `pki/issue`, `pki/revoke`, `pki/certs`, `pki/ca`; `NotBefore = now − 48 h`; re-issue of stale component certificates at agent start and hourly; DER CRL. |
| System | `system/info`, `system/units` (replaced by `system/services`), `system/watchdog`, `system/agent/restart`, `X-CSD-Busy` guard. |
| Syslog | The receiver is in the agent instead of the app (ADR-008 not applied), and nothing persists its messages (no `.slg` writer, no trigger consumer). |

Implementation problems worth fixing:
- `csd-app` does not mount the agent-facing network, services, pcap or storage endpoints, so none of this surface
  is reachable from the web UI or REST yet (see doc 06 for the public API status).
