# Host agent network-service API (`/agent/v1/network`, `/agent/v1/services`, `/agent/v1/pcap`)

These endpoints are mounted by `netsvc.Service.Register(mux, authz)`. They live on the agent's internal
mTLS listener. Per `docs/02-interfaces.md` §7, only the `app` identity may call them. The agent server
enforces this through the `httpx.Authorizer` it passes in.

## Conventions

- **Bodies:** JSON request and response bodies. Unknown request fields are rejected with 400. Bodies are
  limited to 1 MiB.
- **Durations:** Go duration strings (`"60s"`).
- **Timestamps:** RFC 3339, UTC.
- **Errors:** errors use the envelope `{"error": contracts.Error}`. Error codes map to HTTP status as in
  `02-interfaces.md` §5:

  | Code | Status |
  |---|---|
  | `invalid_argument` | 400 |
  | `forbidden` | 403 |
  | `not_found` | 404 |
  | `conflict` | 409 |
  | `resource_limit` | 429 |
  | `unavailable` | 503 |
  | `internal` | 500 |
- **Lists:** list endpoints return `contracts.Page` (`{"items":[...]}`).
- **Authorization actions** passed to `Authorizer.Allow(r, action)`:
  - `network.read`, `network.write`, `network.tools`
  - `services.read`, `services.write`
  - `pcap.read`, `pcap.write`
- **Interface names:** every interface name is validated (`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$`). Every
  id is validated (`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`) before it reaches a command line or file name.
- **Persistence (§79):** every service spec carries `persistent` (default `false`). Persistent services
  are restored at agent start. Temporary ones are discarded and their leftovers cleaned up.
  `GET /agent/v1/services` lists the stored specs (`persist.Spec{id, kind, persistent, config, updated_at}`).

### Management guard

Any change to an interface in the management set needs a transaction with automatic revert. The
management set is the configured names, plus the interfaces holding csd-app listener IPs, plus the
default-route interface. A change also needs one if it adds an address overlapping a management subnet.

1. The agent snapshots the interface: addresses, admin state, default routes, DHCP state and VLAN
   parent.
2. It writes `<state>/netsvc/iface-pending.json` (0600) **before** applying anything.
3. It applies the change and arms the revert timer. `revert_after` defaults to `60s`; the allowed range
   is 10s to 10m.
4. The response is a `ChangeResult` carrying `transaction`.
5. The client must call `POST /agent/v1/network/transactions/{id}/confirm` before the deadline.
   Otherwise the snapshot is restored.

Only one transaction can be pending at a time. A second management change returns 409 with
`details.transaction_id`. If the agent crashes, the pending file is reverted at the next start
(`Service.Start` → `iface.RecoverPending`). Changes that don't touch management interfaces are applied
directly.

Other management-plane refusals (all return 409):

- DHCP serving on a management interface is refused.
- A Wi-Fi AP on a management interface needs `confirm_management: true`.
- A DHCP client on an interface owned by NetworkManager, dhcpcd or systemd-networkd is refused unless
  `takeover: true`.

## Network interfaces (`network.read` / `network.write`)

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/agent/v1/network/interfaces` | – | `Page<Interface>` |
| GET | `/agent/v1/network/interfaces/{name}` | – | `Interface` |
| PUT | `/agent/v1/network/interfaces/{name}/static` | `{addrs:["198.51.100.5/24","2001:db8::5/64"], gateway?, gateway6?, takeover?, revert_after?, persistent?}` | `ChangeResult` |
| POST | `/agent/v1/network/interfaces/{name}/dhcp` | `{takeover?, revert_after?, persistent?}` | `ChangeResult` |
| DELETE | `/agent/v1/network/interfaces/{name}/dhcp[?revert_after=30s]` | – | `ChangeResult` (409 if not running) |
| PUT | `/agent/v1/network/interfaces/{name}/link` | `{up, revert_after?}` | `ChangeResult` |
| POST | `/agent/v1/network/vlans` | `{parent, id (1..4094), name?, persistent?}` | 201 `Interface` |
| DELETE | `/agent/v1/network/vlans/{name}[?revert_after=]` | – | `ChangeResult` |
| GET | `/agent/v1/network/transactions` | – | `Page<Transaction>` (0 or 1 item) |
| GET | `/agent/v1/network/transactions/{id}` | – | `Transaction` |
| POST | `/agent/v1/network/transactions/{id}/confirm` | – | `Transaction` (`state: confirmed`) |
| POST | `/agent/v1/network/transactions/{id}/revert` | – | `Transaction` (`state: reverted`, `revert_error?`) |

**`Interface`** fields:

- Identity: `name`, `index`, `kind`, `mac`, `mtu`.
- `kind` is one of `ethernet`, `wifi`, `usb-ethernet`, `vlan`, `bridge`, `loopback` or `other`.
- State: `admin_up`, `oper_state`, `addrs`, `speed_mbps?`.
- Hardware: `driver?`, `usb_path?` (for example `"1-1.4"`).
- VLAN: `parent?`, `vlan_id?`.
- Ownership and DHCP: `management`, `owner?` (`networkmanager`/`dhcpcd`/`systemd-networkd`), `dhcp?`
  (DHCP client status: lease address, router, T1/expiry).

**`ChangeResult`**: `{applied, pending, transaction?, interface?}`. `pending: true` means the change must be confirmed before `transaction.deadline`.

**`Transaction`**: `{id, link, description, state: pending|confirmed|reverted, created_at, deadline, before}`.

**DHCP client.** The client is pure Go (`insomniacslk/dhcp` nclient4) and managed by the agent. It
applies the lease address and router, and renews at T1. Once a lease expires it removes the address
and acquires again. When stopped it releases the lease.

Takeover is runtime only:

- NetworkManager: `nmcli device set X managed no`.
- dhcpcd: `dhcpcd -k X`.
- systemd-networkd: an `Unmanaged=yes` file is written to `/run/systemd/network/00-csd-X.network`, then
  `networkctl reload` runs.

## Network tools (`network.tools`; neighbours `network.read`)

POST bodies may contain a JSON object. By default the response is aggregated:
`{"events":[...],"summary":{...},"truncated"?}`, with at most 1024 events. With `?stream=1` or
`Accept: application/x-ndjson` the response is NDJSON: one event per line, then a summary line. An
error that happens after streaming has started arrives as a final `{"error":{...}}` line. Every run is
capped at 5 minutes.

| Method | Path | Request | Events / summary |
|---|---|---|---|
| POST | `/agent/v1/network/tools/ping` | `{host, iface?, count?=4 (≤100), interval?="1s" (200ms..10s), timeout?="2s" (≤10s), size?=56 (8..1400), ipv6?}` | `{type:"reply"\|"timeout", seq, from?, bytes?, rtt_ms?}`; `{type:"summary", host, addr, sent, received, loss_pct, min_ms, avg_ms, max_ms}` |
| POST | `/agent/v1/network/tools/traceroute` | `{host, iface?, max_hops?=30 (≤64), wait?="2s" (1..10s), ipv6?}` | `{type:"hop", ttl, addr?, rtt_ms?, timeout?, note?}`; `{type:"summary", host, hops, reached, header?}` |
| POST | `/agent/v1/network/tools/dns` | `{name, type?=A, server?, transport?=udp\|tcp, timeout?="5s" (≤30s), iface?}` | `{type:"record", section, name, rr_type, ttl, data}`; `{type:"summary", name, qtype, server, rcode, rtt_ms, truncated?, records}` |
| POST | `/agent/v1/network/tools/tcp-test` | `{host, port, iface?, timeout?="5s" (≤30s), ipv6?}` | single `{type:"summary", host, addr, port, open, rtt_ms?, local?, error?, result: open\|refused\|timeout\|error}` |
| GET | `/agent/v1/network/tools/neighbors?iface=` | – | `{"items":[{link, ip, mac?, state}]}` (≤4096) |

How each tool runs:

- **Ping** uses raw ICMP/ICMPv6 bound to the interface with `SO_BINDTODEVICE` (Linux).
- **Traceroute** runs the system `traceroute -n -q 1 -w W -m H [-i IF]`, which needs Debian package
  `traceroute`.
- **DNS** uses `miekg/dns` and supports A, AAAA, MX, TXT, NS, CNAME, PTR, SOA, SRV and ANY. `server`
  defaults to the first resolver in `/etc/resolv.conf`.

## DHCP / DNS server — dnsmasq (`services.read` / `services.write`)

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/agent/v1/services/dnsmasq` | – | `Page<Status>` |
| POST | `/agent/v1/services/dnsmasq` | `Spec` (create or replace) | `Status` |
| GET | `/agent/v1/services/dnsmasq/{id}` | – | `Status` |
| DELETE | `/agent/v1/services/dnsmasq/{id}` | – | 204 |
| GET | `/agent/v1/services/dnsmasq/{id}/leases` | – | `Page<Lease{expires, infinite, mac, iaid?, ip, hostname?, client_id?}>` |

**`Spec`** is `{id, interface, dhcp, dns, persistent}`:

- `dhcp`: `{enabled, subnet, range_start, range_end, gateway, dns_servers, lease_time, domain?}`.
  `gateway` is option 3 and `dns_servers` is option 6.
- `dns`: `{enabled, records:[{name, addrs, wildcard?}], upstreams, use_system_resolv?}`. A record with
  `wildcard` renders as `address=/name/ip`; otherwise it renders as `host-record=`.

**`Status`** is `{spec, paths, process}`.

Rendered to `/run/csd/dnsmasq/<id>.conf`:

- Directives: `bind-interfaces`, `interface=`, `except-interface=lo`.
- `no-resolv` unless `use_system_resolv` is set. `port=0` when DNS is disabled.
- `dhcp-range`, `dhcp-option=3`, `dhcp-option=6`, `server=`.
- Lease file `/var/lib/csd/dnsmasq/<id>.leases`.

The agent runs `dnsmasq --conf-file=… --keep-in-foreground` under a supervisor with restart backoff.

Refusals:

- DHCP on a management interface is refused (409). DNS-only is allowed.
- The interface must hold an address in `subnet`.
- One instance per interface; at most 8 instances (429 beyond that).

## NAT / routing — nftables (`services.*`)

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/agent/v1/services/nat` | – | `Status{rules, ip_forward_managed, previous_ip_forward}` |
| POST | `/agent/v1/services/nat` | `Rule{id, from_interface?, from_subnet?, to, masquerade, persistent?}` | `Rule` |
| GET | `/agent/v1/services/nat/ruleset` | – | `text/plain` rendered nft script |
| GET | `/agent/v1/services/nat/{id}` | – | `Rule` |
| DELETE | `/agent/v1/services/nat/{id}` | – | 204 |

NAT is never implicit (§51). Only these rules exist, in the agent's own tables `inet csd` (forward
chain) and `ip csd_nat` (postrouting masquerade).

- **Atomic apply:** every change applies one atomic script through `nft -f -`. The script recreates
  both tables (`table …{}; delete table …;` followed by the full definition).
- **Removing the last rule** deletes both tables.
- **IP forwarding:**
  - `net.ipv4.ip_forward` is set to 1 only while at least one rule is active.
  - The previous value is persisted (`nat-state.json`) before it is flipped. It is restored when the
    last rule is removed, at shutdown, or after a crash.
  - After a crash, `Settle` also removes stale tables.

## Wi-Fi AP — hostapd (`services.*`)

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/agent/v1/services/wifiap` | – | `Page<Status{spec, state, process?}>` |
| POST | `/agent/v1/services/wifiap` | `{id, interface, ssid, security: wpa2\|wpa3\|wpa2-wpa3, passphrase, channel, country, hidden?, confirm_management?, persistent?}` | `Status` |
| GET | `/agent/v1/services/wifiap/{id}` | – | `Status` |
| DELETE | `/agent/v1/services/wifiap/{id}` | – | 204 |
| POST | `/agent/v1/services/wifiap/{id}/secret` | `{passphrase}` | `Status` (409 if already running) |
| GET | `/agent/v1/services/service-ap` | – | `Page<ServiceAPStatus{spec, state, address_added, ap?, dnsmasq?, nat?}>` |
| POST | `/agent/v1/services/service-ap` | `{ap:{…wifiap fields}, passphrase, address:"192.0.2.1/24", range_start, range_end, lease_time?, records?, dns_upstreams?, upstream?, persistent?}` | `ServiceAPStatus` |
| GET | `/agent/v1/services/service-ap/{id}` | – | `ServiceAPStatus` |
| DELETE | `/agent/v1/services/service-ap/{id}` | – | 204 |
| POST | `/agent/v1/services/service-ap/{id}/secret` | `{passphrase}` | `ServiceAPStatus` |

**Request fields:**

- `country` (ISO 3166 alpha-2) is required.
- `hw_mode` is derived from `channel`.
- The passphrase must be 8–63 printable ASCII characters.

**Passphrase handling:**

- The passphrase exists only at call time and in `/run/csd/hostapd/<id>.conf` (tmpfs, mode 0600).
- That file is zero-filled and removed on stop.
- It is never persisted, logged or returned.

**Service AP:** one call brings everything up. If any step fails, the earlier steps are undone in
reverse order.

1. Add the gateway address to the Wi-Fi interface.
2. Start hostapd.
3. Start dnsmasq instance `sap-<id>`, handing out the gateway as both router and DNS server.
4. If `upstream` is set, add NAT rule `sap-<id>` masquerading towards it.

**Persistent APs and the passphrase:** a persistent AP is restored without its passphrase. If a
`SecretSource` is configured, it is asked for the passphrase. Otherwise the AP waits in state
`needs_secret` until the app re-supplies it via `…/{id}/secret`.

## NTP — chrony (`services.*`)

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/agent/v1/services/ntp` | – | `Status{config, tracking?, sources, timezone?, errors?}` |
| PUT | `/agent/v1/services/ntp/config` | `Config{servers:[{host, pool?, iburst?, prefer?}], serve_interfaces, persistent?}` | `Status` |
| PUT | `/agent/v1/services/ntp/timezone` | `{"timezone":"Europe/Stockholm"}` | same body |

**Upstream servers** go to `/etc/chrony/sources.d/csd.sources`, applied with `chronyc reload sources`.

**Serving NTP** goes to `/etc/chrony/conf.d/csd.conf`:

- One `allow <subnet>` per address of each selected interface.
- `binddevice` when exactly one interface is selected.
- `systemctl restart chrony` runs only when this file changed.

**Status** comes from `chronyc -c tracking` and `chronyc -c sources`.

**Timezone:**

- It is set only on explicit request, with `timedatectl set-timezone`.
- The zone is validated against `/usr/share/zoneinfo`.
- Storage stays UTC.

## Syslog receiver (`services.*`)

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/agent/v1/services/syslog/receivers` | – | `Page<ReceiverStatus>` |
| GET | `/agent/v1/services/syslog/receivers/{id}` | – | `ReceiverStatus` |
| PUT | `/agent/v1/services/syslog/receivers/{id}` | `ReceiverConfig{id?, interfaces, port?=514, udp, tcp, max_message?, persistent?}` | `ReceiverStatus` (create or replace, then start) |
| DELETE | `/agent/v1/services/syslog/receivers/{id}` | – | 204 |
| POST | `/agent/v1/services/syslog/receivers/{id}/start` | – | `ReceiverStatus` |
| POST | `/agent/v1/services/syslog/receivers/{id}/stop` | – | `ReceiverStatus` |
| GET | `/agent/v1/services/syslog/stats` | – | `Stats` (received, dropped, per receiver) |
| GET | `/agent/v1/services/syslog/messages?since=N&limit=N&wait=5s` | – | `MessagePage{items, next_seq, missed}` (long-poll, `wait` ≤30s) |

**Binding:** UDP and/or TCP on every address of each selected interface. Use port 5514 or another
high port to avoid the privileged 514.

**Parsing:** RFC 3164 and RFC 5424 messages are parsed. TCP accepts both octet-counting and LF framing
(RFC 6587).

**Bounded buffers:**

- Messages go to a bounded output channel (1024 by default, `Manager.Out()`). When it is full the
  message is dropped and the drop counted.
- A 512-entry ring backs `/messages`.
- At most 16 receivers, each with at most 32 TCP connections.

The package documentation explains why this lives in the agent: port 514 is privileged and each
receiver binds to specific interfaces.

## Packet capture — tcpdump (`pcap.read` / `pcap.write`)

All paths below are relative to `/agent/v1/pcap`.

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/limits` | – | `{limits, usage:{running, ring_bytes}}` |
| POST | `/validate-filter` | `{interface?, filter}` | `{valid:true, program}` or 400 |
| GET | `/captures` | – | `Page<Capture>` |
| POST | `/captures` | `CaptureSpec{id?, interface, filter?, duration?, max_bytes?, count?, snaplen?, background?, persistent?}` | `Capture{spec, state, file, bytes, started_at, ended_at?, stop_reason?, error?}` |
| GET | `/captures/{id}` | – | `Capture` |
| POST | `/captures/{id}/stop` | – | `Capture` |
| DELETE | `/captures/{id}[?keep_file=1]` | – | 204 |
| GET | `/captures/{id}/file` | – | `application/vnd.tcpdump.pcap` download |
| GET | `/rings` | – | `Page<Ring>` |
| POST | `/rings` | `RingSpec{id, interface, filter?, pre_window, post_window?, file_mb?=8, file_count?=8, snaplen?, rearm?, persistent?}` | `Ring{spec, state, started_at, triggered_at?, quota_bytes, outputs:[{file, triggered_at, stats, error?}], error?}` |
| GET | `/rings/{id}` | – | `Ring` |
| POST | `/rings/{id}/trigger` | – | `Ring` (409 unless armed) |
| POST | `/rings/{id}/stop` | – | `Ring` (no merge) |
| DELETE | `/rings/{id}` | – | 204 |
| GET | `/files` | – | `Page<{name, size, mod_time}>` |
| GET | `/files/{name}` | – | pcap download |
| DELETE | `/files/{name}` | – | 204 (409 while being written) |

**Filters** are validated with `tcpdump -d`. Filter tokens are passed after `--`, so they can never be
parsed as options.

**Captures:**

- Command: `tcpdump -i IF -n -U -w <state>/files/pcap/<id>.pcap [-c N] [-s N] -- <filter>`.
- Time limit: a timer.
- Size limit: the agent polls the file size.
- `stop_reason` is one of `duration`, `size_limit`, `count`, `exited`, `stopped`, `shutdown` or
  `error`.

**Pre-trigger rings:**

- A ring runs `tcpdump … -C <file_mb> -W <file_count> -w <state>/pcap-ring/<id>/ring.pcap` and is
  always disk-backed.
- `trigger` records the trigger time and keeps capturing for `post_window`. tcpdump is then stopped.
- The ring files are merged in pure Go:
  - Order is by packet timestamp across files. Wrapped files are handled, and file names are never
    trusted for ordering.
  - Packets older than trigger − `pre_window` are dropped.
  - Output goes to `<id>-<YYYYMMDDTHHMMSSZ>.pcap`.
  - Memory per input is bounded.
  - All four classic pcap formats are read: µs and ns, each in either byte order.
- With `rearm`, the ring is armed again after the merge.

**Admission control.** These limits return 429 `resource_limit`, with a message naming the limit and
the current usage:

- Concurrent tcpdump processes: default 2.
- Ring disk quota, the sum of `file_mb × 1e6 × file_count`: default 256 MB.
- Per-capture size: default 100 MB.
- Ring file size and count: 64 MB and 32 files.
- Duration and window: 24 h and 1 h.

Only background captures and rings with `persistent: true` are restored after a restart.
