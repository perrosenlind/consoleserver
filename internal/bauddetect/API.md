# Baud detection API (§7)

Package `bauddetect` scores received bytes for readability. It also runs a detection over candidate
rates on a `Port`. `bauddetect.Handler` exposes the detection over HTTP.

```
POST /api/v1/adapters/{id}/baud-detect           (Register; doc 06 §5.2)
POST /broker/v1/sessions/{id}/baud-detect        (RegisterAt; doc 10 §14), or any pattern with {id}
```

## Configuration lock: caller responsibility

Changing physical settings requires the session's configuration lock (§10, doc 10 table "Baud
detection | yes"). **`Detect` does not take the lock.** The caller must hold it, and keep heartbeating it,
for the whole run. Through HTTP, `Opener.Open` must acquire the lock and its `release` gives it back.
`BrokerOpener` does this over `contracts.Broker`:
1. `AcquireConfigLock`;
2. `HeartbeatConfigLock` every TTL/3;
3. `ReleaseConfigLock` on release.

If another client holds the lock, `Open` fails with `locked`, which maps to 409.

## Wiring

```go
h := bauddetect.NewHandler(bauddetect.BrokerOpener{
    Broker:  broker,                 // contracts.Broker
    Resolve: func(ctx context.Context, adapterID string) (string, contracts.SerialSettings, error) {
        // adapter -> open serial session id + adapter.Settings (current settings)
    },
    LockTTL: 30 * time.Second,
})
h.Accepter = adapterSettingsStore    // optional: persists accepted settings (Accept(ctx, target, s, p))
h.Authorize = func(r *http.Request, action, target string) error { ... } // "serial.baud_detect"
h.Register(mux)
```

| Type | Purpose |
|---|---|
| `Port` | `ApplySettings(SerialSettings) error` and `Read(ctx, d) []byte`. `ApplySettings` must not depend on the caller's cancellation, because it also restores the settings after a cancel. It should discard input buffered at the old rate. |
| `Prober` (optional) | `SendCR() error` |
| `Opener` | `Open(ctx, target, principal) (Port, original SerialSettings, release func(), error)` returns a port with the lock held. |
| `BrokerPort` | A Port over a non-interactive broker attachment, with RX only and at most 64 KiB per read. Settings and the CR probe use a context that is detached from cancellation and limited to 5 s. |
| `Accepter` | Persists accepted settings. |

## Request

```json
{"candidates":[9600,19200,38400,57600,115200],"dwell":"1.5s","allow_probe":false,"accept":false,"threshold":0.6,"margin":0.15}
```

| Field | Meaning |
|---|---|
| `candidates` | Rates from 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800 and 921600. At most 12, with no duplicates. The default is the five §7 rates. |
| `dwell` | The passive listen window per rate, between 100 ms and 10 s. The default is 1.5 s. A 100 ms settle read before each window discards bytes that were in flight when the rate changed. |
| `allow_probe` | **Default `false`.** When `true`, a rate whose passive sample has fewer than 16 bytes gets **one CR** and a second listen window. Sending a CR is real input to the device: it can confirm a pending prompt or menu choice, submit a half-typed command, or interrupt a bootloader's autoboot countdown. The CR goes through the normal TX path, so the TX mode and risk policy apply. |
| `accept` | Leave the port at the recommended setting and store it through `Accepter`. With no recommendation, the original settings are restored as usual. |
| `threshold`, `margin` | A rate is recommended when its score is at least `threshold` **and** leads the runner-up by at least `margin`. |

The worst-case run time is rates × (settle + dwell, × 2 with probe). It must be ≤ `Handler.MaxRun` (default 60 s), otherwise the request gets 400. One detection runs per target (409 if one is already running), and at most `MaxConcurrent` (default 2) run in total (429).

## Response

```json
{
  "candidates": [
    {"baud":115200,"score":0.97,"bytes":402,"preview":"\\r\\nU-Boot 2026.01 ...","probed":false,
     "breakdown":{"bytes":402,"printable":1,"garbage":0,"burst_ratio":0,"line_breaks":24,"entropy":4.6,"wordiness":0.86,"tokens":6,"prompt":true}},
    {"baud":57600,"score":0,"bytes":201,"preview":"\\x00\\xf8\\x00...","probed":false,"breakdown":{}}
  ],
  "recommended": {"baud":115200,"data_bits":8,"parity":"none","stop_bits":1,"flow":"none"},
  "reason": "",
  "original": {"baud":9600,"data_bits":8,"parity":"none","stop_bits":1,"flow":"none"},
  "restored": true, "applied": false, "duration_ms": 8000,
  "accepted": false
}
```

- Candidates are ranked best first. Only the baud rate changes; data bits, parity, stop bits and flow control are kept from `original`.
- When `recommended` is absent, `reason` is one of:
  - `silent`: no bytes at any rate. Retry with `allow_probe` or a longer `dwell`.
  - `low_score`
  - `ambiguous`
  - `canceled`
- A rate that fails to apply is recorded in that candidate's `error`, and detection continues with the next rate.
- **Restore.** On every exit (success, error or cancellation) the port is set back to `original`. The only exception is `accept` with a recommendation, where it is set to `recommended` (`applied:true`). If the restore fails, the response is a 500 error.
- `preview` is at most 160 bytes of printable ASCII. Other bytes are shown as `\r`, `\n`, `\t` or `\xNN`, so a preview cannot inject terminal escapes into the UI (threat T6).

## Scoring (`Score(sample) (float64, Breakdown)`)

```
quality = 0.40·printable + 0.15·lines + 0.15·entropy_fit + 0.15·wordiness + 0.15·tokens
score   = quality · (1 − min(1, 1.5·garbage + burst_ratio)) · min(1, 0.5 + bytes/40)
```

| Term | What it measures |
|---|---|
| printable | ASCII 0x20–0x7e, CR/LF/TAB/ESC/BEL/BS, and valid UTF-8 |
| garbage | NUL, 0xFF, invalid high-bit bytes, and other C0 controls |
| burst_ratio | Bytes in NUL/0xFF runs of 3 or more. A receiver faster than the sender reads start bits as NUL with framing errors. |
| lines | Whether CR/LF is present with a plausible line length. A short sample without line breaks, such as a bare prompt, counts as half. |
| entropy_fit | 1 for 2.5–5.8 bits per byte, falling off outside that range. Samples under 32 bytes get a neutral value. |
| wordiness | The share of letters, digits and spaces among printable ASCII |
| tokens | `login:`, `Password:`, `Username:`, `U-Boot`, `BIOS`, `Linux`, `Cisco`, `FortiGate`, `Juniper`, `Arista`, `MikroTik`, … The term is raised when the sample ends like a prompt (`#`, `>`, `$`, `:`, `%`, `]`). |

The size factor stops a 3-byte sample from looking certain.

## Tests

The tests use a bit-level UART simulation:
- text is framed 8N1 at a "true" rate, with idle gaps of 0, 2 or 30 bit times;
- a receiver at each candidate rate resynchronizes on every falling start edge and samples mid-bit at its own bit period;
- a stop bit sampled low is a framing error. Both termios behaviors are simulated:
  - with INPCK set, the misframed byte is read as NUL;
  - in raw mode (INPCK clear), n_tty delivers the misframed byte as decoded.

For every true rate from 2400 to 230400, in both modes and including the hard 2× neighbors, the true rate scores ≥ 0.8 and beats every other rate by ≥ 0.15. In the simulation the observed margin is ≥ 0.75.

High-bit density is part of the `garbage` term: bytes ≥ 0x80 that are not valid UTF-8 count as garbage.
