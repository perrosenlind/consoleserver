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
- Wi-Fi client changes that can drop a management interface use their own transactions under
  `/agent/v1/network/wifi/transactions` with the same pattern (default window 90s). See "Wi-Fi client
  profiles".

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

## Wi-Fi client profiles — NetworkManager (`network.read` / `network.write`)

The console server's own Wi-Fi radios join known networks as a client (station). Several networks can
be saved, and NetworkManager (NM) joins whichever known one is in range (roaming between sites). The
app proxies `/agent/v1/network/*` to `/api/v1/network/*` 1:1.

### Backend

- Everything goes through `env LC_ALL=C nmcli …` via the command runner. There is no D-Bus dependency.
- Parsed output uses terse, escaped mode (`-t -e yes`). In that mode `\:` stands for `:` and `\\` for
  `\`, so SSIDs with colons, spaces or Unicode are safe.
- `LC_ALL=C` keeps state words untranslated. Device state is parsed from its numeric code
  (`GENERAL.STATE: 100 (connected)`).

### Ownership

- **csd-managed profiles** are NM keyfiles that csd writes itself:
  - Path: `/etc/NetworkManager/system-connections/csd-<uuid>.nmconnection`, mode 0600.
  - They are loaded with `nmcli connection load <file>` and verified with `connection show uuid`.
  - `connection.id` is `csd-<name>`.
  - Their UUIDs are recorded in `<state>/netsvc/wificlient.json` (0600). That record is the managed
    tag.
  - csd never runs `nmcli connection modify` on its own profiles. Every change rewrites the keyfile,
    keeping the same UUID and file name. So NM's netplan write-back never touches csd profiles.
- **Every other Wi-Fi connection** is listed read-only (`managed: false`). Examples: the
  netplan-generated `netplan-wlan0-<ssid>` on the reference Pi, and profiles made by other tools.
  - Update and delete return 403 `details.reason="not_managed"`.
  - Connect and disconnect are allowed (with the guard below).
  - The only change csd ever makes to a foreign connection is the explicit **adopt** action.
- **`storage`** is derived from NM's `FILENAME`:

  | Value | Source |
  |---|---|
  | `csd-keyfile` | the csd keyfile path |
  | `netplan` | `/run/NetworkManager/system-connections/netplan-*.nmconnection` generated from `/etc/netplan/*.yaml`, or NM's own netplan store `/etc/netplan/90-NM-<uuid>.yaml` (NM built with netplan integration) |
  | `keyfile` | any other `*.nmconnection` |
  | `other` | anything else |

  Run `nmcli -f connection.id,connection.filename connection show` on the device to see which case
  applies. csd handles both identically.

### Secrets

- The passphrase is write-only. It is accepted per call (the app resolves it from the vault) and
  written only into the 0600 keyfile, the same way NM itself stores PSKs.
- It never appears in argv (`/proc/*/cmdline`) or on stdin, and is never logged.
- No GET returns it. GET reports `has_passphrase` instead.
- Adopt reads an existing PSK with `nmcli -s … connection show uuid X`. The secret travels on nmcli's
  stdout only.
- Pending-transaction snapshots (below) contain the previous keyfile, PSK included. They are stored
  0600 under `/var/lib/csd/netsvc` and zero-filled and removed on confirm or revert.

### csd profile defaults

- `connection.autoconnect-retries=0`: retry forever.
- `autoconnect` is true unless the request sets it.
- `hidden: true` sets `802-11-wireless.hidden`. NM then probes the SSID actively (wpa_supplicant
  `scan_ssid=1`).

### Roaming behaviour (NM, not csd)

- On boot, and whenever the device becomes disconnected (the current network disappeared), NM
  activates the **available** profile with the highest `autoconnect-priority`. Available means seen
  in a scan, or hidden and probed.
- Ties go to the most recently used profile.
- NM does **not** pre-empt an active connection when a higher-priority network comes into range.
- csd only assigns priorities (`profiles/order`) and reports which profile it expects to win
  (`roaming.would_win`).
- This is NM's documented behaviour; it has not been verified on the reference device in this
  change.

### Endpoints

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/agent/v1/network/wifi/interfaces` | – | `Page<Radio>` |
| GET | `/agent/v1/network/wifi/scan?interface=wlan0&rescan=auto\|yes\|no` | – | `Page<ScanResult>` (≤256) |
| GET | `/agent/v1/network/wifi/status` | – | `Status{devices:[DeviceStatus]}` |
| GET | `/agent/v1/network/wifi/profiles` | – | `Page<Profile>`, highest priority first |
| POST | `/agent/v1/network/wifi/profiles` | `ProfileRequest` | 201 `ChangeResult` |
| POST | `/agent/v1/network/wifi/profiles/bulk` | `{profiles:[ProfileRequest…]}` (1..32) | `Page<BulkItem>` |
| GET | `/agent/v1/network/wifi/profiles/export` | – | `Export` (no passphrases) |
| PUT | `/agent/v1/network/wifi/profiles/order` | `{ids:[uuid…]}` | `Page<Profile>` |
| GET | `/agent/v1/network/wifi/profiles/{id}` | – | `Profile` |
| PUT | `/agent/v1/network/wifi/profiles/{id}` | `ProfileRequest` (full replace) | `ChangeResult` |
| DELETE | `/agent/v1/network/wifi/profiles/{id}[?revert_after=90s]` | – | `ChangeResult` |
| POST | `/agent/v1/network/wifi/profiles/{id}/connect` | `{interface?, revert_after?}` | `ChangeResult` |
| POST | `/agent/v1/network/wifi/profiles/{id}/disconnect` | `{revert_after?}` | `ChangeResult` |
| POST | `/agent/v1/network/wifi/profiles/{id}/adopt` | `AdoptRequest` | `ChangeResult` |
| GET | `/agent/v1/network/wifi/roaming` | – | `RoamingStatus` |
| PUT | `/agent/v1/network/wifi/roaming` | `RoamingUpdate` | `RoamingStatus` |
| GET | `/agent/v1/network/wifi/transactions` | – | `Page<Transaction>` (0 or 1 item) |
| GET | `/agent/v1/network/wifi/transactions/{id}` | – | `Transaction` (pending or last finished) |
| POST | `/agent/v1/network/wifi/transactions/{id}/confirm` | – | `Transaction` (`state: confirmed`) |
| POST | `/agent/v1/network/wifi/transactions/{id}/revert` | – | `Transaction` (`state: reverted`, `revert_error?`) |

- **Ids:** `{id}` is the NM connection UUID.
- **Authorization:** reads need `network.read`; everything else needs `network.write`.
- **Wi-Fi devices:** devices are NM devices of type `wifi`.

#### Objects

```jsonc
// Profile (read view; never contains the passphrase)
{
  "id": "aaaaaaaa-0000-4000-8000-000000000001",  // NM UUID
  "name": "Field-AP",                // csd: connection.id without "csd-"; foreign: connection.id
  "connection_id": "csd-Field-AP",
  "managed": true,                   // csd-managed (editable)
  "storage": "csd-keyfile",          // csd-keyfile | netplan | keyfile | other
  "filename": "/etc/NetworkManager/system-connections/csd-aaaaaaaa-….nmconnection",
  "ssid": "Field-AP: 5G",
  "hidden": false,
  "security": "wpa2-psk",            // none | wpa2-psk | wpa3-sae | wpa2-enterprise (listing only) | other (WEP/OWE, listing only)
  "has_passphrase": true,
  "autoconnect": true,
  "autoconnect_priority": 700,
  "autoconnect_retries": 0,          // 0 = forever, -1 = NM default
  "interface": "wlan0",              // "" = any Wi-Fi device
  "ipv4": {"method": "auto"},        // or {"method":"manual","address":"192.0.2.5/24","gateway":"192.0.2.1","dns":["192.0.2.53"]}
  "ipv6": {"method": "auto"},        // auto | dhcp | link-local | ignore | disabled
  "metered": "unknown",              // unknown | yes | no
  "mac_randomization": "default",    // default | permanent | random | stable | preserve
  "active": true,
  "active_device": "wlan0",
  "is_management": true              // active on a management interface
}

// ProfileRequest (create / full replace / bulk item / export item)
{
  "name": "Field-AP",                // optional, default = ssid; 1..64 UTF-8, unique among csd profiles
  "ssid": "Field-AP: 5G",            // required, 1..32 bytes UTF-8, no control characters
  "hidden": false,
  "security": "wpa2-psk",            // none | wpa2-psk (default) | wpa3-sae
  "passphrase": "…",                 // write-only; wpa2-psk: 8..63 printable ASCII or 64 hex; wpa3-sae: 8..128
                                     // create: required unless none; update: omitted = keep stored
  "autoconnect": true,               // default true
  "priority": 690,                   // optional -999..999; create default = below the lowest csd profile
                                     // (first one: 700); update default = keep
  "interface": "wlan0",              // optional binding
  "ipv4": {"method": "auto|manual", "address": "192.0.2.5/24", "gateway": "192.0.2.1", "dns": ["192.0.2.53"]},
                                     // ≤4 DNS; gateway must be inside address
  "ipv6": {"method": "auto"},
  "metered": "unknown",
  "mac_randomization": "default",
  "connect": false,                  // create only: activate right away (guarded on management)
  "revert_after": "90s"              // window for a guarded change
}

// ChangeResult
{"applied": true, "pending": false, "transaction": Transaction?, "profile": Profile?}

// Transaction (API view: never contains snapshots or secrets)
{"id": "wtx-…", "interface": "wlan0", "description": "connect wlan0 to Wi-Fi profile Depot",
 "state": "pending|confirmed|reverted", "created_at": "…", "deadline": "…",
 "previous_connection": "uuid reactivated on revert (absent = device is disconnected on revert)",
 "profiles": ["uuid…"], "revert_error": "…"}

// ScanResult
{"in_use": true, "ssid": "LabNet", "bssid": "02:00:00:00:00:01", "channel": 6, "freq_mhz": 2437,
 "rate_mbps": 130, "signal": 82, "security": "WPA2", "interface": "wlan0",
 "known_profile": "uuid of the highest-priority saved profile with this SSID (omitted if none)"}
// ssid "" = hidden BSS; security "none" = open.

// DeviceStatus (Status.devices[])
{"interface": "wlan0", "state": "connected", "state_code": 100, "connection": "csd-LabNet",
 "connection_uuid": "…", "ssid": "LabNet", "bssid": "02:00:00:00:00:01", "signal": 82, "rate_mbps": 130,
 "addresses": ["192.0.2.50/24"], "gateway": "192.0.2.1", "dns": ["192.0.2.53"],
 "management": true, "service_ap": "id of an AP on this radio", "transaction": Transaction?}

// Radio (interfaces)
{"interface": "wlan0", "phy": "phy0", "mac": "02:00:00:00:00:aa",
 "modes": ["IBSS","managed","AP","P2P-client","P2P-GO","P2P-device"], "supports_ap": true,
 "concurrent_ap_station": false,     // a valid interface combination allows AP + managed at once
 "combinations": ["#{ managed } <= 1, #{ P2P-device } <= 1, #{ P2P-client, P2P-GO } <= 1, total <= 3, #channels <= 2"],
 "bands": ["2.4GHz"], "nm_state": "connected", "management": true, "service_ap": "…"}

// BulkItem
{"name": "Site-A", "id": "uuid (on success)", "error": contracts.Error (on failure)}

// Export
{"version": 1, "profiles": [ProfileRequest without passphrase/connect/revert_after, priority set]}

// AdoptRequest
{"name": "LabNet",            // default: foreign name without "netplan-"
 "passphrase": "…",           // optional; default: the PSK NM has stored (read via stdout)
 "disable_original": true,    // default true: original gets connection.autoconnect=no
 "priority": 700}             // default: max(original priority, below lowest csd profile)
```

#### Semantics

- **Create, bulk and import never disturb the current connection.** NM does not switch away from an
  active connection because a new profile exists. Saving a network that is not active is always
  direct, with no transaction.
- **Bulk:**
  - Items are independent: one failure does not stop the others.
  - `connect` is ignored.
  - Request order becomes priority order below the existing profiles, unless `priority` is set.
- **Export** writes `ProfileRequest`s in priority order. To pre-provision another device, POST them to
  `profiles/bulk` with the passphrases filled in.
- **Update** rewrites the keyfile.
  - A change to priority, autoconnect, name or metered is applied without reactivation, so it takes
    effect on the next connect.
  - Any other change to an **active** profile reactivates it (`connection up`).
  - When that profile is active on a management interface, the update is a guarded transaction.
- **Order:**
  - `ids` must list every csd-managed profile exactly once.
  - Priorities become 700, 690, 680, … (first = most preferred).
  - Order has no immediate effect and never needs a transaction.
  - Foreign profiles keep their own priority, usually 0, so they rank below csd profiles. Adopt them to
    include them in the order.
- **Delete:**
  - Refused with 409 `details.reason="last_management_network"` when it would leave a management
    interface without any saved **autoconnecting** network. Profiles bound to the interface and
    unbound profiles both count; profiles with `autoconnect: false` (for example an adopted original)
    do not. An update that turns `autoconnect` off on that last profile is refused the same way.
  - Deleting the active management connection is guarded.
- **Adopt** turns a foreign connection (for example `netplan-wlan0-LabNet`) into a csd profile.
  - The new profile has a new UUID and copies SSID, security, PSK, interface, IPv4 and IPv6.
  - The current connection is **not** interrupted. The copy is used from the next (re)connect.
  - With `disable_original`, the original gets `nmcli connection modify uuid X connection.autoconnect no`.
    That is the only modify csd ever issues. With NM's netplan integration, NM persists it to
    `/etc/netplan/90-NM-<uuid>.yaml`.
  - The original is never deleted by csd.
- **Radio busy:** creating a profile, or changing its interface, is refused with 409
  `details.reason="radio_busy"` when:
  - the target radio runs a service AP (wifiap); and
  - the radio cannot run AP and station concurrently (`iw list` valid interface combinations). The
    reference Pi 3 (BCM43430) cannot.

  Connect on such a radio is refused the same way. The offline-fallback AP is exempt, because an
  operator who joined it must still be able to save the local network. While the fallback AP holds
  the radio itself (no concurrency), connect returns 409 `details.reason="fallback_ap_active"`. Saved
  networks are tried automatically in the next client window.

#### Management guard (§88)

The guard applies to any operation that can drop the management path:

- connect on a management interface to a profile other than the active one;
- disconnect, update with reactivation, or delete of the profile active on a management interface.

The steps:

1. The agent writes `<state>/netsvc/wificlient-pending.json` (0600) **before** changing anything. It
   holds the transaction, the previous keyfile and the previously active connection UUID.
2. It applies the change, then arms the auto-revert timer. `revert_after` defaults to **90s**; the
   allowed range is 10s to 10m.
3. The response has `pending: true` and a `transaction`.
4. The client that can still (or newly) reach the device calls `…/wifi/transactions/{id}/confirm`
   before `deadline`.
5. Otherwise the agent reverts:
   - rewrite and `load` the previous keyfile;
   - `nmcli connection up uuid <previous> ifname <dev>`, or `nmcli connection down uuid <activated>` if nothing
     was active before.
6. If applying fails, the change is reverted immediately and 503 is returned.

Pending state and timing:

- Only one Wi-Fi transaction can be pending at a time (409 `details.transaction_id`).
- A Wi-Fi transaction is also refused while an interface transaction (`/network/transactions`) is
  pending. The reverse check is not yet wired in iface.
- After an agent crash, `netsvc.Service.Start` reverts a leftover pending file, right after the iface
  one. `StartReport.reverted_wifi_transaction` names it.
- The fallback state machine is suspended while a transaction is pending.
- All nmcli mutations run detached from the HTTP request (2 min timeout), because switching networks
  may drop the request's own connection.

#### Roaming status and offline fallback

```jsonc
// RoamingUpdate (PUT /network/wifi/roaming)
{
  "fallback": {
    "enabled": false,                 // default off
    "interface": "wlan0",             // Wi-Fi device (required when enabled)
    "ap_profile": "field-ap",         // wifiap profile id (/services/wifiap/profiles), required
    "address": "192.0.2.1/24",        // gateway address on the AP (IPv4 /8../30), required
    "range_start": "192.0.2.100", "range_end": "192.0.2.150",   // optional DHCP pool
    "after": "120s",                  // 30s..1h: no client network for this long → AP
    "retry_interval": "5m",           // 1m..24h: AP up this long → try client mode
    "client_window": "60s"            // 20s..10m: client-mode attempt length
  },
  "ap_passphrase": "…",               // optional, write-only, 8..63 ASCII
  "clear_ap_passphrase": false
}

// RoamingStatus (GET, and PUT response)
{
  "config": {"fallback": {...}},
  "has_ap_passphrase": true,
  "phase": "disabled|client|ap|probe",
  "phase_since": "…",
  "connected": true, "active_profile": "uuid",
  "fallback_active": false, "fallback_interface": "wlan0", "fallback_address": "192.0.2.1/24",
  "concurrent_ap_station": false,
  "last_scan": "…",                   // NM cached scan list refreshed every 60 s (no forced rescan)
  "candidates": [{"id","name","ssid","priority","managed","autoconnect","hidden",
                  "in_range","last_seen?","signal?","active"}],   // by priority, desc
  "would_win": "uuid",                // highest-priority autoconnect candidate seen in the last scan
  "last_error": "…"
}
```

**Fallback AP passphrase.** It is resolved first through the agent's `SecretSource` (the vault, keyed
by the AP profile id), then from the agent-side copy
`<state>/netsvc/wifi-fallback.secret` (0600). That copy is written only when `ap_passphrase` is
sent; it exists so the AP can start while the app or vault is unreachable. Enabling the fallback is
refused (400) if neither source yields a passphrase. Disabling the fallback or `clear_ap_passphrase`
wipes the copy.

**State machine** (a 5 s monitor tick):

- **`client` phase.** When the device has not been connected for `after`, the AP starts.
- **Radio without AP+STA concurrency** (Pi 3):
  - The radio is handed over with `nmcli device set wlan0 managed no`. That is recorded in
    `wificlient.json` first, so a crash hands it back at the next start.
  - The service AP `csd-fallback` starts: hostapd `sap-csd-fallback`, the address, and dnsmasq DHCP/DNS
    with no NAT.
  - After `retry_interval` the AP stops, NM gets the radio back, and for `client_window` NM tries the
    known networks (phase `probe`). If one connects, the phase becomes `client`; otherwise the AP
    starts again.
- **Radio with concurrency:**
  - The AP runs on a virtual interface `<iface>ap` (`iw dev wlan0 interface add wlan0ap type __ap`,
    unmanaged in NM) while NM keeps trying on `wlan0`.
  - The AP stops once a client network connects, which kicks clients connected to it.
- **Management set.** Before the AP starts and after it stops, netsvc recomputes the management set.
  A disconnected radio drops out of it, which lets dnsmasq serve DHCP there. If the radio is in the
  configured `ManagementInterfaces`, DHCP stays refused and `last_error` says so.

**Integration requirement (app).** The fallback AP address (`fallback_address`, `fallback_active`) is
exposed so that the app can add a listener on it. That listener must exist only if the operator opted
in. The agent never changes the app's listener binding.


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

Rendered to `/run/csd/agent/dnsmasq/<id>.conf` (`RunDir=/run/csd/agent`, the agent's `RuntimeDirectory=csd/agent`):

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

- The passphrase exists only at call time and in `/run/csd/agent/hostapd/<id>.conf` (tmpfs, mode 0600).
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

### AP profiles (multiple named AP configurations)

Several AP definitions can be stored by name. At most one AP runs per radio (interface). Profiles are
stored without passphrase in `<state>/netsvc/wifiap-profiles.json` (0600, max 16). They are data only:
storing one starts nothing.

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/agent/v1/services/wifiap/profiles` | – | `Page<ProfileStatus>` |
| GET | `/agent/v1/services/wifiap/profiles/{id}` | – | `ProfileStatus` |
| PUT | `/agent/v1/services/wifiap/profiles/{id}` | wifiap `Spec` without passphrase: `{id?, interface, ssid, security?, channel, country, hidden?, confirm_management?, persistent?}` | `ProfileStatus` (create or replace; a running AP is not touched, re-activate to apply) |
| DELETE | `/agent/v1/services/wifiap/profiles/{id}` | – | 204 (409 while active) |
| POST | `/agent/v1/services/wifiap/profiles/{id}/activate` | `{passphrase, persistent?}` | `Status` (the AP, id = profile id) |
| POST | `/agent/v1/services/wifiap/profiles/{id}/deactivate` | – | 204 (profile kept) |

- **`ProfileStatus`:** `{spec, active, state?}`. `state` is the AP state while active.
- **Ids:** `id` must match the path. Ids starting with `sap-` are reserved for service APs (400).
- **Activate:**
  - Stops every other plain AP on the same interface, then starts this profile as the AP with
    `id = profile id`. It goes through the normal `POST /wifiap` path, so the management refusal and
    the store entry apply.
  - `persistent` overrides the profile's flag for this activation.
  - A service AP on that interface is a 409; stop it explicitly.
- **Deactivate** is `DELETE /wifiap/{id}`, but the profile is kept.
- **NetworkManager:** activating a profile on a radio NetworkManager still manages as a client is not
  coordinated (the offline fallback below does that).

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
