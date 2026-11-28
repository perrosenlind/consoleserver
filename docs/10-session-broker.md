# 10 — Session Broker

Status: design (v1). Binding inputs: [`01-architecture.md`](01-architecture.md) ADR-001 to ADR-004,
[`02-interfaces.md`](02-interfaces.md) §4, `internal/contracts/session.go`, `internal/contracts/agent.go`.
Proposed decisions this document builds on: [ADR-011](decisions/ADR-011-credential-delivery-to-broker.md),
[ADR-014](decisions/ADR-014-console-pretrigger-source.md), [ADR-015](decisions/ADR-015-log-path-non-serial-sessions.md),
[ADR-017](decisions/ADR-017-pki-clock-and-expiry.md), [ADR-018](decisions/ADR-018-tx-modes-automation-broadcast.md),
[ADR-019](decisions/ADR-019-interactive-input-risk-redaction.md).

Requirements covered: §8, §9, §10, §11 (server side), §15, §16, §17, §18, §19, §21, §29, §30, §35, §41, §43, §44,
§80, §88, §92.

---

## 1. Responsibilities and non-responsibilities

| The broker owns | The broker does **not** own |
|---|---|
| Logical sessions (`contracts.Session`) of kind `serial`, `ssh`, `telnet`, `shell` (§8) | Physical serial FDs and PTYs (the host agent owns them, ADR-001) |
| Client attachments (`contracts.Attachment`) and per-client cursors | Secrets. Credentials arrive in `OpenSessionRequest` (ADR-011) |
| TX modes (§9) and exclusive ownership; **TX approvals** it holds (persisted in the `approvals` table, §7) | Risk-rule *definitions*. The app's `risk` service owns them; the broker loads the compiled policy |
| Configuration lock leases (§10) | Trigger *actions*. The trigger service consumes the broker stream as a normal non-interactive attachment |
| Fan-out: the session ring and cursors (ADR-002) | Fingerprinting, highlighting, autocomplete (vendor service in the app) |
| The TX pipeline: mode check, line assembly, risk gate, redaction of the log copy (§21, §43) | Workflow and macro execution (they are clients, doc 11) |
| Session logging: `.csl` / `.idx` segments (ADR-004, ADR-015) and shadow logs (ADR-014) | Retention and purge (storage service, doc 12) |
| Serial-over-IP listeners, raw TCP and RFC 2217 (§35) | |
| In-process SSH and Telnet clients (§29) | |
| Adapter presence fields in the DB ([`02`](02-interfaces.md) §4) | |

The broker is a **single process** (`csd-broker`, user `csd`). Its only privileged peer is the agent, reached over
mTLS as identity `broker` (authz: `serial/*`, `pty/*`, `usb/*`, `events`, `health`, `pki/renew`). Its only
inbound control peer is `app` (`/broker/v1/*`). Serial-over-IP clients connect directly to the broker's
explicitly bound listeners.

---

## 2. Internal structure

```mermaid
flowchart LR
  subgraph Agent["csd-agent (root)"]
    AR["port ring 1 MiB<br/>seq per port"]
  end
  subgraph Broker["csd-broker"]
    UP["upstream reader<br/>(per session)"]
    SR["session ring 256 KiB<br/>Frame seq per session"]
    TXQ["TX queue<br/>bounded FIFO"]
    PIPE["TX pipeline<br/>mode → assemble → risk → redact-copy"]
    WR["upstream writer<br/>(single goroutine)"]
    LOG["log writer<br/>bounded chan"]
    C1["cursor WEB"]
    C2["cursor MCP"]
    C3["cursor SoIP"]
    C4["cursor trigger"]
  end
  AR -- "AgentFrame RX/gap/gone/back/txecho" --> UP --> SR
  SR --> C1 & C2 & C3 & C4
  SR --> LOG
  C1 -. "TXRequest" .-> TXQ
  C2 -. "TXRequest" .-> TXQ
  C3 -. "raw bytes" .-> TXQ
  TXQ --> PIPE --> WR -- "binary TX" --> AR
  PIPE -- "Frame dir=tx (echo)" --> SR
```

There are four goroutine roles per session, and each owns its data exclusively:
- **upstream reader:** reads agent frames, or SSH/Telnet bytes;
- **TX loop:** consumes the TX queue, runs the pipeline and writes upstream;
- **log writer;**
- **one goroutine per attachment:** cursor to transport.

The session ring is the only shared structure. It is a single-writer, multi-reader ring guarded by an
`RWMutex`, with a condition broadcast for waiting readers. The writers are the upstream reader (RX/event)
and the TX loop (TX echo/event); a short mutex section serialises them, and it **assigns `seq` under that
lock**. Nothing outside the ring lock ever blocks the upstream reader.

---

## 3. Session lifecycle

### 3.1 States

`contracts.SessionState`: `starting`, `active`, `degraded`, `closed`.

```mermaid
stateDiagram-v2
  [*] --> starting : OpenSession
  starting --> active : upstream ready (agent port open / ssh handshake / pty spawned)
  starting --> closed : open failed (error returned to caller)
  active --> degraded : adapter removed / agent stream lost / ssh transport dropped
  degraded --> active : adapter back / stream resumed / reconnect succeeded
  degraded --> closed : reconnect budget exhausted (ssh, telnet) / CloseSession
  active --> closed : CloseSession / pty exited / remote closed (ssh, telnet, no reconnect)
  closed --> [*]
```

| Transition | Trigger | Side effects |
|---|---|---|
| → starting | `OpenSession` (`OpenSessionRequest`) | Allocate the session ring; serial: `POST /agent/v1/serial/ports/{key}/open` then stream `from_seq` (§3.3); ssh/telnet: dial using `Connection`/`Credentials` (ADR-011); shell: `POST /agent/v1/pty` |
| starting → active | upstream ready | Emit `attach` events for pending attachments; persist `session_history` row via app callback event |
| active → degraded | `AgentFramePortGone`, mTLS stream error, ssh `EOF` with reconnect policy | Ring event `device_gone` (serial) or `degraded` message; **TX is refused** with `unavailable`; locks and attachments are retained |
| degraded → active | `AgentFramePortBack` + reopen with stored settings, stream resumed, or ssh redial | Ring event `device_back`; gap event if frames were lost |
| → closed | explicit close, pty exit, final failure | Flush log writer; release lock; cursors receive `closed`; credentials zeroed (ADR-011); session kept in `GET /sessions` for 60 s as `closed`, then dropped |

### 3.2 One session per physical port

For `kind=serial`, `OpenSession` on an adapter that already has a live session (`starting`, `active` or
`degraded`) **returns the existing session**, as described on `OpenSessionRequest`. This, together with the
agent accepting a stream from identity `broker` only, guarantees one logical owner of the port (§92). SSH,
Telnet and shell sessions are independent: each open creates a new session.

### 3.3 Serial session open sequence

```mermaid
sequenceDiagram
  participant App as csd-app
  participant B as broker
  participant A as agent
  App->>B: POST /broker/v1/sessions {kind serial, target adapter-id}
  B->>B: lookup adapter (DB) -> identity.key, settings
  B->>A: POST /agent/v1/serial/ports/{key}/open {settings}
  A-->>B: PortInfo {head_seq, tail_seq, open}
  B->>A: WS /agent/v1/serial/ports/{key}/stream?from_seq=<persisted last_agent_seq+1 or head_seq+1>
  A-->>B: AgentFrame RX ... (or gap first)
  B-->>App: Session {state active}
```

The agent port may already be open when the broker restarts (the agent keeps reading). `open` is
idempotent: it returns `PortInfo` without reopening when the settings are equal.

### 3.4 Persistent sessions and restart restore (§79)

`sessions_persistent` (doc 05) lists sessions that must exist without any client:
- serial ports with `background_logging=true`;
- ports referenced by an enabled trigger;
- ports with a Serial-over-IP listener;
- SSH/Telnet profiles marked `persistent`.

On start, the broker opens the serial and shell sessions that need no credentials. The app reconciles
SSH/Telnet persistent sessions by calling `OpenSession` with fresh credentials, because the broker cannot
fetch them itself (ADR-011). Temporary sessions (opened by a browser, MCP or a workflow) are **not**
restored after a broker restart unless still in use: the app re-attaches only sessions that have a live
client, and serial sessions are re-created on demand by the next attach.

---

## 4. Attachments and cursors

An attachment is `contracts.Attachment{client_id, source, remote, attached_at, interactive}`, created by
`Broker.Attach(ctx, id, principal, fromSeq, interactive)`.

| Attachment kind | `interactive` | Typical source | Counts for "logging while interactive" (§16, ADR-004) | Holds TX? |
|---|---|---|---|---|
| Web terminal | true | WEB | yes | may write |
| REST long-poll cursor (`GET /sessions/{id}/output`) | false | REST | no | writes via `input` |
| MCP reader | false | MCP | no | writes via `send_input` |
| Macro / workflow step | false | MACRO, WORKFLOW | no | writes |
| Trigger engine | false | TRIGGER | no | never writes directly; actions call macros/workflows |
| Serial-over-IP client | true | TCP / RFC2217 | yes | may write |
| Log writer | internal | — | — | — |

Cursor rules:
- `fromSeq = 0` attaches at the live tail. `fromSeq = N` delivers frames with `seq > N` that are still in the
  ring. If `N` is older than the ring tail, the first frame delivered is a `gap` event with
  `Count = tail_seq − N − 1`, followed by the oldest retained frame. Stored history comes from
  `GET /api/v1/sessions/{id}/log` or `replay` (doc 12), not from `Attach`.
- Every subscription channel is **bounded** (default 256 frames). The attachment goroutine copies frames from
  the ring into the channel. When the channel is full, the goroutine **does not wait**: it sets a
  `lagging` flag and stops copying. Once the consumer drains, it resumes from the ring at the current cursor.
  If the cursor has meanwhile fallen behind the ring tail, it emits a `gap`, sets the cursor to the tail, and
  continues. The upstream reader is never involved.
- Transport writes (WebSocket, TCP) run with a per-write deadline (default 10 s). A consumer that exceeds it
  twice in a row is detached with a `detach` event reason `slow_consumer` (Web) or the connection is closed
  (SoIP). The session itself is unaffected (§92, slow WebSocket clients).
- `client_id` is stable per connection. Web clients send `X-CSD-Client-Id` so that a reconnecting browser
  tab keeps its exclusive ownership and lock lease within the lease TTL.

---

## 5. TX modes (§9, ADR-003, ADR-018)

Per session: `tx_mode ∈ {shared, exclusive, readonly}`, `tx_owner` (client id when exclusive),
`readonly_allow_sources` (default empty).

| Mode | Interactive writers (WEB, TCP, RFC2217 data) | Automation writers (MACRO, WORKFLOW, TRIGGER, REST, MCP) | SYSTEM |
|---|---|---|---|
| shared | allowed | allowed | allowed |
| exclusive | owner only | owner only (a run can become owner via `acquire_tx`) | deploy rollback only (§66), audited |
| readonly | denied | denied unless the source is in `readonly_allow_sources` | deploy rollback only, audited |

Rules:
- A denied write fails with `tx_denied`, `details{mode, owner}`. For Serial-over-IP clients the bytes are
  dropped, and a rate-limited `tx_denied` session event records the client id.
- `SetTXMode` is audited (`tx_mode_changed` ring event + `audit` event). Setting `exclusive` with an owner
  that is not attached is `invalid_argument`.
- **Owner departure.** When the exclusive owner detaches, and does not reattach with the same `client_id`
  within the lock TTL (default 30 s), the mode reverts to the mode that was active before exclusive was set,
  with an audited event. A crashed browser therefore cannot keep a port exclusive forever.
- **`acquire_tx` from automation** (doc 11). It records `{previous_mode, previous_owner}`, sets `exclusive`
  with the run's client id, and restores both on step end, run end, cancellation, or broker restart
  (persisted in the run). It fails with `tx_denied` if another client is already exclusive owner
  (`on_tx_denied: fail | wait(timeout)`).

---

## 6. Configuration locks (§10, §35, ADR-003)

`contracts.Lease{holder, source, acquired_at, expires_at, ttl}`. Default TTL is 30 s (`broker.lock_ttl`). The
maximum TTL is 10 min. A per-port idle timeout is configurable (default 15 min without any lock-requiring
operation, after which the lease is released even if heartbeats continue).

```mermaid
stateDiagram-v2
  [*] --> free
  free --> held : Acquire
  held --> held : Heartbeat (expires_at = now + ttl)
  held --> held : Force-takeover (new holder, audited)
  held --> free : Release (holder) / detach of holder
  held --> free : Lease expired (no heartbeat within ttl)
  held --> free : Idle timeout
  held --> free : Force-release (audited)
  held --> free : Session closed
```

| Operation | Requires lock | Notes |
|---|---|---|
| `ApplySettings` (baud, data bits, parity, stop bits, flow) | yes | Persisted to the adapter row by the app after success |
| `SetLines` (DTR, RTS) | yes | |
| `SendBreak` | **no** (contract) | It is subject to the TX mode: a writer that may not write may not send BREAK. Audited |
| Baud detection (§7) | yes | Runs as a broker-internal job holding the lock; it restores the original settings unless accepted |
| RFC 2217 `SET-BAUDRATE`, `SET-DATASIZE`, `SET-PARITY`, `SET-STOPSIZE`, `SET-CONTROL` (flow/DTR/RTS) | implicit | §6 below |

- **Heartbeats.** Web clients heartbeat implicitly with the WebSocket `ping` ([`02`](02-interfaces.md) §5).
  REST and MCP holders must `PUT .../config-lock`.
- **Expiry.** A timer wheel at 1 s resolution expires leases. Lease expiry and force operations emit
  `lock_changed` ring events and `lock.*` events (`lock.acquired`, `lock.released`, `lock.expired`,
  `lock.force_release`, `lock.force_takeover`) with timestamps (§10).
- **Persistence.** Leases are not persisted. After a broker restart all locks are free, because the restart
  itself is a "crashed client" recovery, and §92 requires that disconnected clients cannot retain locks.
- **Without the lock.** The change is refused with `locked`, `details{holder, source, expires_at, current}`,
  where `current` holds the effective settings.

---

## 7. TX pipeline (exact order)

Every write, whatever its source, enters **one bounded FIFO queue per session** (default 256 entries or
256 KiB, whichever is hit first). `Send` enqueues with a short timeout (default 2 s). A full queue returns
`resource_limit`, or for SoIP pushes back on TCP reading (the per-client socket is not read while the queue is
full). Serial RX is unaffected because TX and RX are independent goroutines.

The **TX loop** dequeues one `TXRequest` at a time and runs these stages in order:

| # | Stage | Applies to | Outcome |
|---|---|---|---|
| 1 | **State check** | all | `degraded` / `closed` → `unavailable` |
| 2 | **TX mode check** (§5) | all | deny → `tx_denied` |
| 3 | **Broadcast pre-evaluation** | requests with `broadcast_id` | performed by the app's broadcast coordinator *before* enqueue (§10 below); the broker re-checks stage 2 only |
| 4 | **Line split / line assembler** (ADR-019) | line-oriented sources: split payload on CR/LF into lines. Interactive sources: feed bytes to the per-(session, client) assembler; bytes before a terminator pass on immediately | produces *candidate lines* at each terminator |
| 5 | **Risk gate** (§43, §44, §45) | each candidate line. Interactive: only the terminator is held. Line-oriented: the whole line is held | `allow` → continue; `block` → drop (line-oriented: whole request fails `risk_blocked`; interactive: terminator dropped, the typed text stays on the device line until the user sends `^U`/`^C` — every further Enter is blocked again and reported again); `confirm` → interactive: hold as an approval with `mode: confirm` that the typing user decides in the pane (Run anyway = approve, the held terminator is resent once; Cancel = `^U`, withdraws and clears the line); automation: same as `approval`; `approval` → create an approval (`approval_required`, `details.approval_id`, `details.mode`) |
| 6 | **Upstream write** | all | serial/shell: binary message on the agent stream (single writer); ssh: channel write; telnet: IAC-escaped write |
| 7 | **TX echo into session ring** | all | `Frame{dir: tx, source, client, data}` where `data` is the **redacted line-level view** (stage 8): one frame per completed line, nothing while a line is being typed |
| 8 | **Redaction** (§21) | TX going to the ring, log, export, event, approval context | redacted bytes in `.csl` and in ring TX frames (ADR-019 §4 amendment); ring RX is unredacted |

Notes:
- **Risk evaluation.** It uses a compiled rule snapshot (`contracts.RiskRule` list) pushed by the app with a
  version number. Scope resolution order: `device:<id>`, then `profile:<id>`, then `vendor:<id>`, then
  `global`. The most specific matching rule wins; among equals, the most restrictive action wins
  (`block` > `confirm` > `approval` > `allow`).
  - Scope target: a serial session's vendor is the linked device's inventory vendor, else the app's
    persisted identification of the adapter (`inventory.identified.<adapterId>`). The broker cannot see
    live (not yet persisted) identification. **Unknown vendor:** the `approval`/`confirm`/`block` rules of
    every vendor apply (vendor `allow` rules and vendor-scoped pre-authorizations do not), so protection
    never depends on identification having succeeded. Targets are cached 30 s (5 s while unknown) and
    re-resolved after every policy reload; a new device link or identification takes effect without a
    restart.
  - Global defaults (`vendor-profiles/common.yaml`, `global.*`) cover unmistakable destructive commands
    of any vendor (factory reset/zeroize, erase startup-config, format, reboot/reload as approval).
  - Every block and every approval/confirm hold emits a `risk` event (`risk.blocked`,
    `risk.approval_requested`) with rule, session, adapter, device, source and the redacted command; the
    app imports broker-written events into its event sequence (doc 02 §Persistence).
  - Maintenance windows (§45) are evaluated by the app and expressed in the snapshot as time-bounded
    `allow` overrides.
  - If the broker has no snapshot (the app never connected), automation sources are refused with
    `unavailable: risk policy not loaded` and interactive sources are allowed. This preserves console access
    (§88 (1)) and is audited.
- **Approval holds.** A held line-oriented request **blocks the session's TX queue for that source only.**
  The queue is per session, so to keep deterministic ordering the broker uses one sub-queue per
  `client_id`, and merges them round-robin in arrival order. A held entry stops its own sub-queue; other
  clients continue. The approval expires by default after 10 min (`approval.expired`, request fails).
- **Approval persistence across broker restarts.** Approvals are written through to the DB document table
  `approvals` (row name = approval id, `enabled` = pending, body `{"approval": contracts.Approval, "hold":
  {session_id, source, client_id, data_hmac}}`; decided rows pruned beyond 1024). `data_hmac` is an
  HMAC-SHA256 of the held bytes under a broker-local 32-byte key (`<state>/run/broker/approval-hold.key`,
  0600, not in the DB or backups), so the table never holds the raw line or an unkeyed hash that would allow
  offline guessing of a secret in it; with the key missing, restored holds simply need re-approval. On start the broker
  reloads them: past-due pending ones expire; pending **interactive** holds (WEB/TCP/RFC2217) are dropped,
  i.e. set `expired` with `decided_by: system:broker_restart` and an `approval.dropped` risk event (the
  held keystroke line lived in the old broker's line assembler and must be re-entered); pending
  **automation** approvals stay pending and waitable (`GET /broker/v1/approvals/{id}`), the client stays
  held, and after approval its identical resend (same session, source, client id and bytes) is sent once
  within the grant TTL (5 min) without a new approval. Serial sessions keep their ids across restarts, so
  the hold still matches; SSH/Telnet sessions get new ids and their restored holds simply expire.
- **Approved requests** are re-checked at stage 2 (the mode may have changed meanwhile) and then sent. They
  are **not** re-evaluated for risk.
- **Redaction rules** (`contracts.RedactionRule`) apply to assembled lines and to line-oriented input. The
  secret-prompt detector (ADR-019 §3) marks the RX-prompt-to-terminator span.
- **TX in the ring is redacted** (security fix, ADR-019 §4 amendment). The ring is what a newly attaching
  client replays (`tail=1`, or a WEB attach at `from_seq=0`) and what every attachment receives live, so
  the broker never puts raw TX keystrokes there. A second redactor instance (`policy.ViewRedactor`, same
  rules, own per-session state, armed by the session's RX) turns TX into completed, redacted lines: a
  password typed after `Password:` appears as `«redacted»`, `show ver` typed key by key appears as one
  `show ver\r` frame. The pending partial line is flushed (redacted) into the ring on close. The log writer
  keeps receiving raw TX and redacts it with its own redactor, so `.csl` content is unchanged. The device's
  own RX echo is not altered (devices normally suppress echo at password prompts).

### 7.1 Ordering guarantee

- TX order **for a single client** is its submission order (FIFO sub-queue).
- TX order **across clients** is the arrival order at the broker's enqueue point. The stage-6 writer is a
  single goroutine per session, so the order in which bytes reach the agent equals the order of TX echo
  frames in the ring, which equals the order in the log. The agent applies TX in arrival order on a single
  connection (ADR-001). Therefore **TX ordering is deterministic and observable** (§92).
- No interleaving within a request: each `TXRequest` is written as a single upstream message.
- Interleaving across requests happens only at request boundaries. Interactive keystrokes are one request
  per WebSocket `in` message.

---

## 8. RX path, backpressure and gaps

```mermaid
sequenceDiagram
  participant FD as tty FD
  participant A as agent ring
  participant B as broker session ring
  participant W as slow WebSocket
  participant L as log writer
  FD->>A: read() chunk -> seq 1001
  A->>B: AgentFrame RX seq 1001
  B->>B: append Frame seq 5001 (never blocks)
  B-->>W: cursor copy (channel full -> lagging, skip)
  B-->>L: log chan (full -> count overflow)
  Note over W: drains later -> gap Count=n, jump to tail
  Note over L: emits log_overflow Count=n once space is available
```

There are two levels of `seq`:
- **Agent seq.** Per port, monotonic across broker restarts while the agent lives.
- **Session seq.** Per session, monotonic for the life of the session. The broker persists the mapping
  `{session_id, last_agent_seq, last_session_seq}` every 1 s and on clean shutdown in
  `/var/lib/csd/run/broker/cursors.json`. The file is atomically replaced, and SD wear from it is small:
  a few hundred bytes per second at most.

| Where loss can happen | Bound | Signal |
|---|---|---|
| Agent ring overflow while the broker is down or slow | agent ring 1 MiB per port | agent `AgentFrameGap{lost}` → broker ring `gap` event with `Count` |
| Broker session ring overrun for one consumer | 256 KiB per session | `gap` to that consumer only |
| Log writer channel full | default 1024 frames / 4 MiB | `log_overflow` event in ring and log, with counted frames/bytes |
| Agent ↔ broker link loss | as agent ring | `gap` after resume, or `device_gone`/`device_back` |

**No silent loss**: every lost frame is accounted for in a `gap` or `log_overflow` count (§88 (2)).

---

## 9. Resume after restart (§80)

### 9.1 Broker restart (agent alive)

1. The agent keeps reading every open port into its ring. It is not affected (ADR-001).
2. The new broker reads `cursors.json`, lists `GET /agent/v1/serial/ports`, and for each `open` port with a
   persistent or remembered session re-creates the session **with the same session id** and
   `session seq = last_session_seq + 1`.
3. It opens the stream with `from_seq = last_agent_seq + 1`. If that is older than `tail_seq`, the agent sends
   `gap` first. This loses nothing within the ring window.
4. The log writer opens a new segment for the same session (a restart never appends to a possibly torn
   segment; see doc 12 for segment recovery).
5. SSH and Telnet sessions are lost (TCP state is in-process). They get `closed` with reason
   `broker_restart`, and the app reopens persistent ones (ADR-011).
6. Shell PTYs survive, because they belong to the agent (`pty:<id>` key) and are resumed like serial ports.
7. Web clients reconnect with `from_seq` = their last seen session seq. Gaps are explicit.
8. Locks start free (§6). TX modes are persisted per session in `cursors.json` and restored, but exclusive
   ownership is kept only if the owner reattaches within the TTL.

### 9.2 Agent restart (broker alive)

The agent ring is lost; the FD is closed and reopened by the new agent. The broker sees the stream close.
The session goes `degraded`, the broker retries with exponential backoff (100 ms doubling to 5 s), reopens
the port with the stored settings, and attaches at `from_seq=0`, i.e. from the **tail of the new ring** (output
the new agent read before the broker reconnected is delivered). The broker records exactly one ring `gap`
event with `Count` unknown (`Data{"reason":"agent_restarted","count":"unknown"}`), because bytes received
by the old agent but not yet streamed cannot be counted. Shell sessions are closed (the PTY died with the agent).

**Ring epoch.** Every agent stream response carries `X-CSD-Ring-Epoch`, a random id per agent ring
instance. The broker keeps its agent cursor as `{epoch, seq}` (also persisted, 02 §4). A seq is compared
only within its epoch: if a stream reports a different epoch than the cursor's (agent restarted, possibly
while the broker was down too, with the new ring already past the old seq), the broker resets the cursor,
reconnects with `from_seq=0` and emits the single `agent_restarted` gap above. Without the epoch, a new
ring whose head had passed the old cursor would have been resumed mid-ring, silently skipping its first
frames.

### 9.3 App restart

Nothing happens to sessions. App-side consumers (triggers, workflows, MCP readers) re-attach from their
persisted cursors (doc 11 persists `last_seq` per waiting step).

---

## 10. Broadcast (§15, ADR-018)

```mermaid
sequenceDiagram
  participant UI as Web UI
  participant App as broadcast coordinator (app)
  participant B as broker
  UI->>App: POST /api/v1/sessions/broadcast {session_ids, text, mode atomic}
  App->>B: dry-check each target (mode + risk) via POST /broker/v1/sessions/{id}/input?check_only=1
  alt any block (atomic)
    App-->>UI: 403 risk_blocked details.targets
  else any approval (atomic)
    App-->>UI: 202 approval_required (one grouped approval)
    Note over App: on approval -> dispatch all
  else all allow
    App->>B: input to each target, same broadcast_id
    App-->>UI: 200 per-target results
  end
```

- The `check_only=1` flag on the broker input endpoint runs pipeline stages 1–5 without enqueueing and
  returns the would-be outcome. It is the contract used by broadcast coordination, by dry runs (doc 11 §9)
  and by MCP previews.
- Dispatch to all targets happens concurrently, one `TXRequest` per session, all with the same
  `broadcast_id`. The time between check and send is a race window: a mode change in between makes that
  target fail at stage 2. It is reported per target, never partially within a single target.
- UI requirement (§15): when broadcast is enabled every member terminal shows a persistent high-contrast
  banner and border, and the WebSocket `hello` carries `broadcast_group` so that other windows show it too.
  Broadcast is a client-side grouping in the Web UI and an explicit list for REST and MCP.
- Broadcast applies only to sessions whose kind accepts text input (all four kinds). Serial-over-IP clients
  cannot initiate broadcasts.

---

## 11. Serial-over-IP (§35)

Listeners are configured per adapter: `{adapter_id, protocol: raw|rfc2217, bind_address, port, max_clients
(default 4), tx_policy: follow_session}`. They bind only to the explicit address, never `0.0.0.0` unless
configured. In the container profile the broker runs with host networking (ADR-009).

| Aspect | Behaviour |
|---|---|
| Session | The listener ensures the adapter's serial session exists, so it counts as a persistent session (§3.4). Each TCP client is an **interactive attachment** with source `TCP` (raw) or `RFC2217` |
| Exclusivity | A TCP client does **not** make the port exclusive. RX goes to all consumers, including WEB, MCP and logging (§35) |
| TX | Follows the session TX mode (§5). Raw bytes go through the interactive path of the pipeline (line assembler + terminator gating) |
| Telnet framing (RFC 2217) | Telnet option negotiation (BINARY, SGA, COM-PORT-OPTION 44). IAC escaping on both directions. Unknown options refused |
| `SET-BAUDRATE` etc. | Implicitly acquire the config lock for this client (TTL = lock TTL, heartbeat by any activity on the connection). If another holder exists, the broker replies with the **current** value (the RFC 2217 "notify current" semantics) and emits `lock_changed`/`settings_changed` audit. Settings applied with the lock trigger `NOTIFY-*` to other RFC 2217 clients |
| `SET-CONTROL` BREAK on/off | Mapped to `SendBreak` (duration = time between on and off, capped at 5 s). Subject to the TX mode |
| `PURGE-DATA` | Purges only that client's pending TX sub-queue; it never touches the agent ring |
| Modem state (`NOTIFY-MODEMSTATE`) | Sent on line changes reported by the agent, filtered by the client's `SET-MODEMSTATE-MASK` |
| Disconnect | Releases the client's lock lease immediately; detaches cleanly |
| Backpressure | Socket writes with a 10 s deadline. A client exceeding it twice is disconnected. Its cursor never blocks the ring |

---

## 12. SSH, Telnet and local shell (§29, §30)

| Kind | Upstream | Open input | Specifics |
|---|---|---|---|
| ssh | `golang.org/x/crypto/ssh` client in-process | `OpenSessionRequest.Connection` + `Credentials` (ADR-011) | PTY request with `cols`/`rows`, `TERM=xterm-256color`. Auth order: key, then password, then keyboard-interactive (answered with the password). Host key: pinned keys in `Connection.HostKeys`; empty means TOFU, which returns the key in a session event for the app to store; a mismatch is `conflict`. Bind: `Connection.BindAddress` sets the dialer's local address (§29 "preferred network/interface binding where supported"). Keepalive 30 s. Reconnect policy for `persistent` sessions: backoff 1 s doubling to 60 s, credentials reused from memory |
| telnet | in-process client | `Connection` | Negotiates NAWS (window size), TTYPE, SGA, ECHO. Strips IAC from RX before the ring and escapes 0xFF in TX. Optional `Credentials` drive a scripted login, see below |
| shell | agent PTY (`POST /agent/v1/pty`, `contracts.PTYOpenRequest`, user `csd-shell`) | none | Resize forwarded to the agent. The PTY child exit closes the session. MCP may open shell sessions (§30) with the same pipeline |

**Telnet scripted login.** When `OpenSessionRequest.credentials` carries a username or password, the telnet
endpoint watches the tail of RX (bounded, 512 B): on a login prompt it sends the username (credentials, else the
profile `username`) + CR, on a password prompt the password + CR, each **at most once**. A login/password prompt
or a failure message after the password ends the script with stage `failed` (never retried, so a wrong
password cannot lock an account by looping); the script also ends after `login_timeout` (default 30 s, stage
`timeout` if nothing was sent yet). The script is also **disarmed by the user**: any session TX after the
password was sent, or TX other than a bare CR/LF before it, ends it, so credentials are never typed into a
prompt of another system reached from this session (nested telnet, `enable`). Credentials are written straight to the TCP connection: they never become
TX frames, so they are not in the ring, the log or any event; the endpoint's copy of the password is zeroed
after sending and on close. Progress is reported as `EvLogin` session events (`data.stage`:
`username_sent`, `password_sent`, `failed`, `timeout`), without values. Prompt regexes (Go RE2, matched at the
end of recent RX) come from the `telnet_profiles` body (`login_prompt`, `password_prompt`,
`login_failure_prompt`, `login_timeout`) or `connection.options` with the same keys; defaults:
`(?i)(login|user ?name|user)\s*:\s*$`, `(?i)pass(word|code|phrase)?\s*:\s*$`, and a failure pattern for
"login incorrect", "authentication failed", "access denied", "% Login invalid". An invalid regex fails the
open with `invalid_argument`.

`Resize` applies to ssh (`window-change`), telnet (NAWS) and shell (agent TIOCSWINSZ). For serial it only
updates `cols`/`rows` metadata. All four kinds share the ring, cursors, TX modes, risk gate, logging,
bookmarks and broadcast. Config locks apply to serial only: other kinds return `invalid_argument` for
settings and lines.

---

## 13. Logging policy (§16–§19, ADR-004, ADR-014, ADR-015)

| Condition | Logging active? |
|---|---|
| `background_logging=true` on the adapter (persisted, default **false**) | always, while the session exists |
| Mode `auto` (default) and the session has ≥ 1 interactive attachment (WEB, TCP, RFC2217) | yes |
| Logging mode `on` (`PUT .../logging {"mode":"on"}` / legacy `enabled:true`; REST/MCP/palette/trigger action "start console logging") | yes, until the mode changes or the session closes; not persisted unless the adapter field is changed |
| Logging mode `off` (`{"mode":"off"}` / legacy `enabled:false`) | **no**, even with interactive clients attached (the user stopped logging from the terminal), unless `background_logging=true` |
| Only non-interactive attachments (MCP, REST, workflow) and no flag | no. The workflow/MCP may call `SetLogging(true)` explicitly |
| Trigger with `pre_buffer_mode: guaranteed` | shadow log only (ADR-014), not user-visible logging |

- **Reporting.** `Session.logging_mode` (`auto|on|off`) and `Session.logging_reason`
  (`explicit|interactive|background|off`) explain the state; every change of the reason emits a
  `logging_changed` ring event (02 §4).
- **Paths.** `logs/<owner-key>/<YYYY-MM-DD>/<session-id>.csl` + `.idx`, with the owner key from ADR-015.
  A new file starts at UTC midnight; a broker restart on the same day reopens the day's file after
  truncating a torn tail (doc 12 §4.2).
- **Records.** CSL2 framed records (sync word, length, CRC32C; `ts_ns, seq, dir, source, client, bytes`),
  doc 12 §4.2; CSL1 files from older brokers stay readable. Event frames are recorded as `dir=event` with a
  JSON payload: gap, overflow, lock, mode, bookmark, settings, clock_step (ADR-017).
- **Writes.** Coalesced every 1 s or 64 KiB, whichever comes first (01 §11). `fsync` every
  `broker.log_sync_interval` (default 5 s) while unsynced, and on close. Log writes run on the dedicated
  log goroutine; the ring never waits for it (§92).
- **Redaction.** Applied before write (stage 8). Raw unredacted bytes are never on disk.
- **Bookmarks** (§18). `AddBookmark` stores the session seq and timestamp, emits a `bookmark` ring event (so
  it is also in the log), and the app persists the `bookmarks` row. Bookmarks act as export boundaries via
  `seq`.
- **Replay** (§19). Timing comes from `ts_ns` in `.csl`. The broker serves only live data; replay and export
  are served by the app reading files (doc 12).
- **Clock steps** (ADR-017). The seq order is authoritative. When the agent reports a step larger than 2 s,
  a `clock_step` event is written, so replays show a discontinuity instead of negative durations.

---

## 14. Broker internal API additions

These are additions to [`02-interfaces.md`](02-interfaces.md) §4 required by this design. They are all
additive.

| Endpoint | Purpose |
|---|---|
| `POST /broker/v1/sessions/{id}/input?check_only=1` | Pipeline stages 1–5 without sending. Returns `{outcome: allow\|block\|approval\|tx_denied, rule_id, lines}` |
| `POST /broker/v1/sessions/{id}/approvals/{approval_id}` `{decision}` | App delivers an approval decision for a held request |
| `PUT /broker/v1/policy/risk` `{version, rules, overrides}` | Compiled risk snapshot push (app → broker) |
| `PUT /broker/v1/policy/redaction` `{version, rules, secret_prompts}` | Redaction snapshot push |
| `PUT /broker/v1/sessions/{id}/tx-mode` | gains `readonly_allow_sources` |
| `POST /broker/v1/sessions/{id}/tx-acquire` / `DELETE` | `acquire_tx` for runs (ADR-018) with restore semantics |
| `GET /broker/v1/sol/listeners`, `POST /broker/v1/sol/reload` | Serial-over-IP listener state; reconcile after the app changed the `broker.serial_over_ip` setting (02 §4). The config itself is written by the app, so there is no `PUT` |
| `POST /broker/v1/sessions/{id}/baud-detect` | Baud detection job (§7) |

---

## 15. Bounded resources (summary)

| Resource | Default | Config key | On exhaustion |
|---|---|---|---|
| Session ring | 256 KiB | `broker.session_ring` | gap to lagging consumers |
| Subscription channel | 256 frames | `broker.sub_buffer` | lagging → gap |
| TX queue per session | 256 entries / 256 KiB | `broker.tx_queue` | `resource_limit` / TCP read pause |
| Held approvals per session | 16 | `broker.max_held` | `resource_limit` |
| Log writer channel | 1024 frames / 4 MiB | `broker.log_buffer` | `log_overflow` counted |
| Attachments per session | 32 | `broker.max_attachments` | `resource_limit` |
| SoIP clients per listener | 4 | per listener | connection refused |
| Sessions total | 64 (Pi 3 profile, see doc 15) | `broker.max_sessions` | `resource_limit` |
| Line assembler buffer | 4 KiB per client | fixed | oldest bytes discarded; risk check marked `incomplete` |

---

## 16. §92 invariants: enforcement and tests

| Invariant | Enforcement | Test |
|---|---|---|
| Only one component owns the physical serial descriptor | Agent opens FDs (ADR-001). The agent authorizes `serial/*` for identity `broker` only and allows **one** stream connection per port: a second stream on a port is refused with `conflict` unless the first is closed. The broker returns the existing session for repeated serial opens (§3.2) | Agent unit test: second stream → 409. Broker test: two `OpenSession(serial, X)` return the same id. mTLS authz test: `app` identity on `serial/*` → 403 |
| Multiple logical clients may consume the session | Ring + independent cursors (§4) | Attach 10 consumers to a pty session, write 1 MiB, each receives identical bytes (or explicit gaps) |
| TX ordering is deterministic | Per-client FIFO sub-queues, single upstream writer per session, TX echo frames in ring (§7.1) | Race test: N goroutines send numbered lines; ring TX echo order equals pty receive order; per-client order is preserved; run under `-race` |
| Configuration changes require locks | `ApplySettings`/`SetLines`/RFC 2217 SET-* check `lease.holder == principal.client_id` (§6) | Table test of each op without lock → `locked`; RFC 2217 SET without lock while another client holds → current value returned, settings unchanged |
| Disconnected clients cannot permanently retain locks | Lease TTL expiry, release on detach, idle timeout, locks not persisted across restart, exclusive owner revert (§5–§6) | Fake clock: acquire, stop heartbeat, advance 31 s → free + `lock.expired`; kill WS → released; restart broker → free |
| Log writers must not block serial IO | Log writer is a cursor with a bounded channel; overflow counted (§8, §13) | Inject a log sink that blocks forever; pump 10 MiB through a pty; upstream reader throughput unchanged; `log_overflow` count = dropped |
| Slow WebSocket clients must not block the session | Bounded subscription channel, lagging/gap, write deadline, detach (§4) | Client that never reads + fast producer: other client receives everything; slow client gets `gap`; goroutine count stable |
| Unbounded memory queues are forbidden | All queues in §15 have caps; lint check (`go vet` analyzer in `internal/obs/lint`) forbids `make(chan T)` without capacity in broker packages and `append` on externally fed slices without a cap check | Analyzer unit test; heap test: 1 hour soak with slow consumers keeps heap below 2× baseline |

Additional invariants this document adds:

| Invariant | Enforcement | Test |
|---|---|---|
| No silent output loss | Every loss path emits a counted event (§8) | Fault injection: drop the agent link for 5 s at 115 200 baud, resume → `gap.Count` equals the missing seq range |
| Credentials never reach disk or logs | ADR-011 wrapper type with `LogValuer`, excluded from `cursors.json` | Canary password in a test; grep `.csl`, slog output and `cursors.json` |
| Automation cannot type into a console a human locked | ADR-018 matrix in stage 2 | Table test over (mode × source × owner) |
