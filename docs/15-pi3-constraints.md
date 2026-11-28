# 15 — Raspberry Pi 3 Constraints, Budgets and Admission Control

Status: design (v1). Requirements: §1, §5, §41, §55, §67, §75, §76, §88 (7: low resource usage; and the
closing sentence "Degrade gracefully under resource pressure; bound resources and surface limits clearly"),
§92 (bounded queues, resource limits).
Extends, never replaces, [`01-architecture.md`](01-architecture.md) §11: agent ring 1 MiB/port; session
ring 256 KiB; ≤ 150 MB idle RSS for all csd processes with 8 ports; concurrency workflows/scripts/plugin
instances = 4/2/4; log flush 1 s or 64 KiB; SQLite WAL `synchronous=NORMAL`.
Architecture columns per proposed ADR-007: **arm64 is the reference**, arm/v7 is noted where it differs.

## 1. Platform facts

| Resource | Raspberry Pi 3 Model B / B+ | Consequence |
|---|---|---|
| CPU | 4× Cortex-A53, 1.2 GHz (B) / 1.4 GHz (B+), **no ARMv8 Crypto Extensions** | AES is software-only even on arm64. Go's TLS stack then prefers ChaCha20-Poly1305, which must stay enabled in the cipher suite order. Thermal throttling at 80–85 °C (§76) |
| RAM | 1 GiB LPDDR2; about **905 MB** visible to Linux with `gpu_mem=16` (headless) | The hard budget |
| Storage | microSD (SDHCI, ~20 MB/s read, 10–20 MB/s sequential write on A1/A2 cards, much less random); wear-limited | Coalesced writes; DB on local disk; heavy data → USB SSD |
| USB | **Single USB 2.0 host** (DWC OTG) behind the on-board LAN9514/LAN7515 hub; **Ethernet is on the same USB bus**; 4 ports; 1.2 A total port current | Serial adapters, USB storage, USB Ethernet and the on-board Ethernet all share about 480 Mbit/s with high per-transaction overhead. Interrupt load from many full-speed devices is the practical port-count limit |
| Ethernet | 100 Mbit/s (B), ~300 Mbit/s (B+, over USB 2.0) | Upper bound for PCAP and transfer servers |
| Wi-Fi | 2.4 GHz 802.11n (B+: also 5 GHz), single radio | AP and client concurrently only on the same channel; AP mode (§52) normally means no Wi-Fi uplink |
| RTC | **none** | ADR-017 time handling |
| Power | 5.1 V / 2.5 A; undervoltage flag via `get_throttled` | Health events (§76); hub power advice |

OS baseline (Debian 13 arm64 lite, headless, systemd, chrony, journald volatile): **≈ 110–140 MB used**,
leaving about **760 MB** for csd, children, page cache and headroom.

## 2. Memory budget

### 2.1 Idle budget (8 serial ports, no clients, logging off) — acceptance ≤ 150 MB total (01 §11)

Measured as PSS (proportional set size) from `/proc/<pid>/smaps_rollup`.

| Process | Base (arm64) | Serial data (8 ports) | Total arm64 | arm/v7 | `GOMEMLIMIT` |
|---|---|---|---|---|---|
| csd-agent | 18 MB | 8 × 1 MiB rings = 8 MiB (allocated at port open) | **27 MB** | 24 MB | 48 MiB |
| csd-broker | 20 MB | 8 × 256 KiB session rings = 2 MiB; attachments 0 | **23 MB** | 20 MB | 64 MiB |
| csd-app | 55 MB (incl. ≈ 4 MB embedded web assets, SQLite page cache 8 MiB, vendor profile index ≈ 6 MB) | — | **62 MB** | 55 MB | 192 MiB |
| csd-recovery | not running (started only in recovery mode or on demand by its socket) | — | **0 MB** | 0 | 24 MiB |
| **Sum** | | | **≈ 112 MB** | ≈ 99 MB | |
| Headroom to the 150 MB acceptance limit | | | 38 MB | 51 MB | |

Go runtime settings for all csd processes: `GOGC=50` (agent, broker) / `GOGC=75` (app), `GOMEMLIMIT` per
the table (soft limit; the GC works harder before the limit is reached), `GOMAXPROCS` unset (4).

### 2.2 Per-feature incremental cost and limits

"Default limit" is the Pi 3 default. Each is configurable under `limits:` in `csd.yaml` and scaled up
automatically on hosts with more RAM (`auto` = proportional to `MemTotal / 1 GiB`, capped at 8×).

| Feature (unit) | RAM per unit | Default limit (Pi 3) | Where counted | On exceed |
|---|---|---|---|---|
| Serial port opened (agent ring) | 1 MiB (configurable 64 KiB–16 MiB) | **total agent ring budget 48 MiB**; ports opened beyond it get a 256 KiB ring and a `resource.ring_reduced` warning | agent | never refused: console access is priority 1 (§88) |
| Serial session (broker) | 256 KiB ring + 16 KiB state | 64 sessions | broker | `resource_limit` |
| Attachment (WebSocket / cursor consumer) | 32–64 KiB (write buffer + frame batch) | 16 per session; 96 global | broker/app | `resource_limit` on attach |
| Log writer (per logging session) | channel up to 1 MiB, allocated lazily in 64 KiB chunks | bounded per session; overflow → `EvLogOverflow` | broker | drop + count, never block |
| SSH / Telnet session | ≈ 400 KiB (x/crypto/ssh channel window 64 KiB × 2, cipher state, 256 KiB ring) | **16** concurrent | broker | `resource_limit` |
| Local shell PTY | ≈ 300 KiB agent + shell process (bash ≈ 4 MB) | **4** | agent | `resource_limit` |
| Serial-over-IP client | 64 KiB | 8 per port; 32 global | broker | TCP accept then close with RFC 2217 notice / log event |
| Workflow run | 1–4 MiB (state, variables ≤ 1 MiB enforced) | **4** concurrent (01 §11); queue 32 | app | queued (`pending`); queue full → `resource_limit` |
| Macro run | ≈ 256 KiB | 8 concurrent (macros are lightweight; doc 11) | app | queued |
| Script run (ADR-012) | outside csd RSS: cgroup `MemoryMax=64M` each; Python start ≈ 10 MB | **2** concurrent (01 §11); queue 16 | agent scope | queued |
| Plugin instance (wazero) | linear memory cap 16 MiB + ≈ 2 MiB runtime; compiled module cache ≈ 1–5 MiB per module (arm64 compiler); arm/v7 interpreter ≈ 0.5–2 MiB | **4** instances (01 §11); pool per extension point | app | caller waits ≤ 100 ms, then `resource_limit` (hot paths skip the plugin and log `plugin.skipped`) |
| PCAP capture (tcpdump) | ≈ 5 MB RSS + kernel buffer 2 MiB (`-B 2048`) | **2** concurrent captures + **1** pre-trigger ring | agent | `resource_limit` |
| PCAP pre-trigger ring (disk) | RAM as a capture; disk = ring size | global PCAP ring quota **512 MiB** (on SD; 4 GiB if routed to USB SSD) | agent | `resource_limit` with `details.quota` |
| Console pre-trigger | 0 extra RAM (ADR-014) | shadow logs: 8 ports | broker | `resource_limit` |
| dnsmasq instance | ≈ 1.5 MB | 4 | agent | `resource_limit` |
| hostapd | ≈ 3 MB | 1 (single radio) | agent | `conflict` |
| File-transfer server | ≈ 0.5 MB idle; ≈ 256 KiB per active transfer | 6 services; **8 concurrent transfers** total | app | protocol-level refusal (TFTP error 0 "busy", FTP 421) + event |
| File-transfer client job | ≈ 256 KiB | 4 concurrent | app | queued |
| Syslog listener | queue 4096 msgs ≈ 4 MiB max | 4 listeners; 500 msg/s per source (ADR-008), 2000 msg/s total | app | drop + `syslog.overflow` |
| Trigger (regex set) | ≈ 10–50 KiB compiled | 256 triggers; evaluation budget per session 2 ms per 4 KiB of RX | app | triggers over budget are deferred (eval continues on a lower-priority goroutine; the console path is unaffected) |
| MCP session | ≈ 128 KiB | 32 sessions; 8 concurrent tool calls each | app | `resource_limit` |
| Upload stream | 64 KiB buffer | 4 concurrent uploads; size limited by the storage quota | app | 429 |
| Diagnostics/backup bundle build | ≈ 8 MiB (streaming zip) | 1 concurrent | app | queued job |
| Config deploy/capture job | ≈ 1 MiB | 2 concurrent | app | queued |

### 2.3 Worst-case reference load (acceptance profile "busy")

32 serial ports open, 8 with background logging at 115 200 baud bursts; 8 web attachments; 4 SSH sessions;
4 workflows; 2 scripts; 4 plugin instances; 1 PCAP + 1 pre-trigger ring; 2 dnsmasq; 1 AP; 2 transfer
servers active; 1 syslog listener at 200 msg/s.

| Component | Estimate |
|---|---|
| OS + page cache floor | 140 MB + 100 MB cache floor |
| agent (32 MiB rings + base) + tcpdump ×2 + dnsmasq ×2 + hostapd | 52 + 10 + 3 + 3 = 68 MB |
| broker (32 × 256 KiB + 4 SSH + 8 attachments + log writers) | 23 + 8 + 2 + 1 + 4 = 38 MB |
| app (base + 4 workflows + 4 plugins at 18 MiB + transfers + syslog queue) | 62 + 16 + 72 + 2 + 4 = 156 MB |
| scripts 2 × up to 64 MiB (cgroup cap) | ≤ 128 MB (typically 20 MB) |
| **Total** | ≈ 630 MB worst, ≈ 520 MB typical → ≥ 270 MB headroom |

## 3. CPU budget

| Path | Budget on Pi 3 (arm64, 1.2 GHz) | Notes |
|---|---|---|
| Serial RX pump, per port at 115 200 baud | < 0.5 % of one core | read(2) with VMIN/VTIME batching; frames ≤ 4 KiB |
| 32 ports at full rate (≈ 368 KB/s aggregate) | < 15 % of one core (agent + broker + log writer) | |
| mTLS agent↔broker stream | ChaCha20-Poly1305 ≈ 60–80 MB/s per core → negligible for serial | No AES hardware (§1) |
| Web UI HTTPS | the same cipher preference | |
| Risk check per TX line | < 50 µs for the default rule set (ADR-019) | Go `regexp` is linear time |
| Trigger evaluation | ≤ 2 ms per 4 KiB RX per session | combined alternation regex per scope |
| Fingerprinting | runs on the first 64 KiB after attach/reconnect and on prompt detection, ≤ 20 ms per run | deferred under CPU pressure |
| PCAP | tcpdump at ~ 90 Mbit/s with `-s 256` is about 1 core; full snaplen at 100 Mbit/s may drop | drops reported from `pcap_stats` |
| Transfer servers | SFTP throughput limited by cipher: ≈ 8–12 MB/s (chacha20) | |
| Plugin call (hot path: highlighter, event parser) | wall-time limit 250 ms per call; expected arm64 compiled < 1 ms; arm/v7 interpreter 5–20× slower | ADR-007 |

Scheduling priorities: `csd-agent` `Nice=-5`, `CPUWeight=200`; `csd-broker` `Nice=-2`, `CPUWeight=150`;
`csd-app` `CPUWeight=100`; scripts `CPUQuota=50%`, `CPUWeight=50`; tcpdump `CPUWeight=80`;
`IOWeight` analogous (agent and broker 200, app 100, scripts 50).

## 4. USB budget

| Item | Practical limit | Guidance |
|---|---|---|
| Serial adapters | **32** tested target (Pi 3), more possible; no application limit (§5) | Use powered USB 2.0 hubs with per-port power switching (enables Identify, §6). Prefer FTDI/CP210x with unique serial numbers |
| USB device tree | ≤ 5 hub tiers (USB spec); the Pi's internal hub counts as one tier | Topology view shows tiers |
| FTDI latency timer | default 16 ms (kernel default); 1 ms optional per adapter | 1 ms on many adapters raises interrupt load; document the trade-off |
| Aggregate serial bandwidth | trivial vs USB capacity | The limit is the transaction rate, not bandwidth |
| USB storage concurrent with Ethernet capture | expect ≤ 50 % of nominal throughput | PCAP to USB SSD while capturing on eth0 competes on the same bus |
| Power | 1.2 A total from the Pi's ports | Hubs must be self-powered for > 4 adapters or any SSD; undervoltage events (§76) correlate with USB resets (`usb.unstable`) |
| Hotplug storm | debounce 500 ms per path; instability = ≥ 3 reconnects in 5 min (§6) | |

## 5. SD-card / storage budget

### 5.1 Write sources and coalescing

| Source | Mechanism | Idle writes/day (target) | Busy (8 ports logging, ~200 B/s avg each) |
|---|---|---|---|
| Session logs | append-only `.csl`, flush every 1 s or 64 KiB (01 §11); `.idx` every 10 s | 0 (logging off by default, §16) | ≈ 140 MB |
| SQLite | WAL, `synchronous=NORMAL`, `wal_autocheckpoint=1000` pages, `journal_size_limit=16 MiB`; events batched every 1 s | < 10 MB | ≈ 30 MB |
| Syslog | daily `.slg` segments, flush 1 s / 64 KiB | 0 | depends on senders (200 msg/s ≈ 1.7 GB/day — route to USB/SSD; warning in UI if routed to SD above 100 MB/day) |
| journald | `Storage=volatile` (installer sets it, `RuntimeMaxUse=16M`); csd structured logs go to journald | 0 | 0 |
| PCAP rings | only when enabled; tcpdump ring files | 0 | ring size × turnover |
| Agent state snapshots | written only on change, fsync'd | < 1 MB | < 1 MB |
| `boot.json`, `clock.last` | once per boot, once per hour | < 1 MB | < 1 MB |

The **idle target** is < 50 MB/day of SD writes with 8 ports and no logging. It is verified by sampling
`/sys/block/mmcblk0/stat` (sectors written) over 24 h.

### 5.2 Rules
- `tmpfs` is **not** used for logs or rings: they must survive a power loss (§79, §88 (2)). `/run/csd` is tmpfs.
- `noatime` on the state filesystem (installer advice; not enforced).
- The DB and `pki/` always stay on local disk (doc 12); per-category routing may move logs, pcap, syslog,
  backups, firmware and exports to USB/SSD/SMB/NFS.
- Reserve: the storage service keeps **≥ 64 MiB free** on the state filesystem for the DB and state;
  category writes are refused below the reserve (disk degradation, §6.3).
- Retention defaults on SD: logs 30 days / 2 GiB; pcap 512 MiB; syslog 14 days / 1 GiB; events 90 days;
  exports/bundles 1 GiB. Firmware and uploads are never auto-purged (§68).

## 6. Degradation under pressure (§88)

### 6.1 Signals
- Memory: `MemAvailable` and PSI `/proc/pressure/memory` (`some avg10`).
- CPU: PSI `/proc/pressure/cpu`; SoC temperature and throttling flags (`vcgencmd get_throttled` /
  `/sys/devices/platform/soc/soc:firmware/get_throttled`).
- I/O: PSI `/proc/pressure/io`; free space per storage target.

The agent samples these every 2 s and publishes `HostEvent{type:"health.pressure", data:{level, signal}}`.
Every service subscribes and applies the rules for its own area.

### 6.2 Memory ladder

| Level | Enter when (any) | Exit when | Actions | Never done |
|---|---|---|---|---|
| L0 normal | — | — | — | — |
| L1 elevated | MemAvailable < 200 MiB, or PSI mem some avg10 > 10 % | MemAvailable > 260 MiB for 60 s | Event `health.memory_pressure` (notice); new workflow runs queue instead of start; no new PCAP pre-trigger rings; plugin pool shrinks idle instances; `GOGC` lowered to 30 at runtime (`debug.SetGCPercent`) | — |
| L2 constrained | MemAvailable < 120 MiB, or PSI > 25 % | < L1 threshold for 60 s | Warning event + notification; SQLite cache 8 → 2 MiB; CLI-library index evicted (reloaded lazily); new SSH/Telnet/shell sessions refused (`resource_limit`); new WebSocket attachments limited to 4 per session; schedules defer; new ports get 256 KiB agent rings; file-transfer servers refuse new transfers | Serial RX path, existing sessions, logging |
| L3 critical | MemAvailable < 60 MiB, or PSI full avg10 > 10 % | < L2 threshold for 120 s | Critical event; running scripts killed (newest first; `failed: pressure`); running workflows paused at the next step boundary (`waiting`, reason `pressure`); background PCAPs without `persist` stopped; plugin instances terminated (hot-path extension points bypassed); MCP new sessions refused | Agent serial rings, broker rings, log writer, DHCP/DNS/NAT/AP |

OOM protection order (`OOMScoreAdjust`): agent −900, broker −800, recovery −700, dnsmasq/hostapd −500,
app 0, tcpdump +300, script scopes +800. If the kernel OOM killer acts, it hits scripts first and csd
console components last.

### 6.3 CPU, thermal and disk

| Condition | Action |
|---|---|
| CPU PSI some avg10 > 40 % | Defer fingerprinting; trigger evaluation runs at reduced priority (but is still in order); syslog token buckets halved; UI shows a "system busy" badge |
| Throttled / temp > 80 °C | Health event (§76); same as CPU pressure; no automatic shutdown (firmware throttles) |
| Undervoltage flag | Health event + notification; correlate with `usb.unstable` |
| Storage target free < 10 % or category over quota | Retention purge of the oldest disposable data in that category (§68) |
| Free < 5 % | Stop PCAP rings on that target; syslog writes drop with counter |
| State fs free < reserve (64 MiB) | Session logging pauses with an `EvLogOverflow` + critical event (live sessions continue, §88 (1)); DB writes continue in the reserve |

All limits surface clearly (§88): every refusal is `resource_limit` with
`details: {resource, limit, current, level}`. The health dashboard shows the current level and which
features are restricted.

## 7. Admission control mechanics

- Each bounded resource is a named **semaphore or budget** in the owning service (agent: rings, pcap,
  dnsmasq, PTYs; broker: sessions, attachments, SSH; app: workflows, scripts (also enforced by the agent),
  plugins, MCP, transfers).
- Each acquisition is checked against the static limit **and** the current pressure level.
- Queues (workflow 32, script 16, transfer jobs 32) are FIFO with per-item timeout (default 10 min →
  `failed: queue_timeout`).
- `GET /api/v1/system/health` returns `limits: [{resource, limit, in_use, queued, level_effect}]`.
- Admission decisions are deterministic for a given state (§88 (9)): no random shedding.

## 8. Measurement plan

### 8.1 Instruments
- PSS/RSS from `/proc/<pid>/smaps_rollup`; Go `runtime/metrics` (heap, GC CPU fraction, goroutines),
  exported in component health as `metrics`.
- PSI files, `/proc/stat`, `/sys/class/thermal/thermal_zone0/temp`, throttling flags.
- SD writes: `/sys/block/mmcblk0/stat` field 7 (sectors written) diff per hour.
- Serial loss: an end-to-end checker writes a seq-numbered pattern into a pty pair (hardware tests use a
  loopback cable on a dedicated test adapter only, never production adapters) and verifies the log and
  WebSocket output; gap counters from `EvGap`/`EvLogOverflow`.
- Latency: RX byte → WebSocket frame p50/p99; TX keystroke → agent write p50/p99.

### 8.2 Test profiles (run on the reference Pi 3, arm64; arm/v7 smoke under the same profiles at reduced duration)

| Profile | Load | Pass criteria |
|---|---|---|
| idle-8 | 8 ports open, no clients, 1 h | total csd PSS ≤ 150 MB (01 §11); CPU < 2 %; SD writes < 2 MB/h |
| busy | §2.3 load, 4 h | no csd OOM; no serial gaps on logged sessions; RX→WS p99 < 150 ms; TX p99 < 50 ms |
| soak | busy profile at 50 % for 72 h | PSS growth < 5 % after the first hour; zero unexpected restarts |
| slow-consumer | 4 WebSocket clients throttled to 1 KB/s on a 115 200-baud flood | session and other clients unaffected; throttled clients get `gap`; log complete |
| broker-restart | kill −9 broker during flood | no RX loss if downtime < ring coverage; explicit gap otherwise |
| pressure | `stress-ng --vm` stepping MemAvailable down to 50 MiB | ladder L1→L3 reached in order; serial path unaffected; recovery to L0 after release |
| pcap | 50 Mbit/s iperf on eth0 with ring capture to SD | drop rate reported; serial p99 latency within the busy criteria |
| usb-32 | 32 adapters via powered hubs, hotplug cycling every 10 s on 4 of them | identity stable; `usb.unstable` raised; no agent restart |

Results are recorded per release in `docs/benchmarks/<version>.md` (generated by the benchmark
harness). A failed criterion blocks the release.

### 8.3 arm/v7 notes (ADR-007)
- RSS about 10–15 % lower; `GOARM=7`.
- wazero interpreter: hot-path plugins may exceed the 250 ms wall-time limit on large inputs. Plugin authors
  are advised to chunk input. The plugin manager reports timeouts per plugin in health.
- SQLite `mmap_size=0` on 32-bit (address-space conservation); arm64 uses `mmap_size=32 MiB`.
