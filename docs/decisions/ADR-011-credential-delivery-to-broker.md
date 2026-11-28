# ADR-011: SSH/Telnet credential delivery from the secrets service to the broker

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §8, §29, §71 |
| Related | ADR-001, ADR-005 in [`01-architecture.md`](../01-architecture.md); authz matrix in [`02-interfaces.md`](../02-interfaces.md) §7; [ADR-010](ADR-010-vault-key-protection.md) |
| Affects | `contracts.OpenSessionRequest`, broker ssh/telnet, [`10-session-broker.md`](../10-session-broker.md), [`03`](../03-component-boundaries.md) |

## Context

SSH and Telnet sessions run inside the broker (ADR-001), but the secrets service is part of `csd-app`.
The authorization matrix defines only `app → broker`; there is no `broker → app` direction. The broker
therefore cannot fetch a password or a private key. `OpenSessionRequest` currently has no credential field
and no field for connection parameters.

## Options

| # | Option | Pros | Cons |
|---|---|---|---|
| A | Add a `broker → app /secrets/resolve` call | Broker can reconnect on its own | New reverse dependency; ties broker availability to the app; permanently gives a second identity access to secrets |
| B | The app resolves the profile and secret and passes **ephemeral credential material** in the open request over mTLS; the broker holds it in memory only, for the lifetime of the session | No reverse call; the secrets service stays the only reader of the vault; a broker restart does not need the app | After a broker restart the app must reopen SSH sessions (they die anyway, because the TCP state is in-process) |

## Decision (proposed)

Option B. Add to `contracts` (non-breaking: new optional fields):

```go
type SessionCredentials struct {
    Username   string `json:"username,omitempty"`
    Password   []byte `json:"password,omitempty"`    // never logged, zeroed on close
    PrivateKey []byte `json:"private_key,omitempty"` // PEM
    Passphrase []byte `json:"passphrase,omitempty"`
}

type ConnectionTarget struct {
    Host          string            `json:"host"`
    Port          int               `json:"port"`
    BindInterface string            `json:"bind_interface,omitempty"` // §29 preferred interface
    BindAddress   string            `json:"bind_address,omitempty"`
    HostKeys      []string          `json:"host_keys,omitempty"`       // pinned authorized_keys-format lines
    Options       map[string]string `json:"options,omitempty"`        // kind-specific (term type, ciphers, telnet negotiation)
}

// OpenSessionRequest gains:
//   Connection  *ConnectionTarget   `json:"connection,omitempty"`
//   Credentials *SessionCredentials `json:"credentials,omitempty"`
```

Rules for the broker:
- It MUST NOT persist credentials.
- It MUST exclude the credentials field from every log and debug dump.
- It MUST zero the buffers when the session closes.
- On a dropped connection, reconnect inside the broker reuses the in-memory copy.

Host keys use trust on first use (TOFU):
- On the first connect the broker returns the key in an `EvSettings`-style session event. The app stores it
  on the profile as `host_key_fingerprint`.
- On a later mismatch the session fails with `conflict: host key changed`.

## Consequences

- `GET /broker/v1/sessions/{id}` never echoes credentials.
- When the app reconciles after a broker restart, it reopens the SSH/Telnet sessions marked `persistent`
  (doc 10, resume) and resolves their secrets again.

## Verification

- A test checks that the broker's request logger redacts `credentials` when `OpenSessionRequest` JSON passes
  through it.
- The wrapper type implements `slog.LogValuer` and returns `[REDACTED]`.
