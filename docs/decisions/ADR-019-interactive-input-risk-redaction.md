# ADR-019: Risk checks and redaction for byte-at-a-time interactive input

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §11, §21, §43, §44, §88 (1) |
| Related | ADR-002 TX pipeline in [`01-architecture.md`](../01-architecture.md) |
| Affects | broker TX pipeline, [`10`](../10-session-broker.md), [`04`](../04-threat-model.md), [`11`](../11-workflow-engine.md) |

## Context

§43 says risk rules are "checked regardless of source". §21 redacts secrets in input. ADR-002 places the
risk and redaction stages in the TX pipeline. The web terminal (xterm.js) sends keystrokes one at a time,
however, and the command text the device executes is often never present in the TX bytes:
- up-arrow history recall;
- tab completion and `?` help on network CLIs;
- backspace or Ctrl-U editing;
- pasted multi-line text.

A regex over raw TX bytes is therefore unreliable for interactive input. Holding every keystroke until
Enter would break interactivity (no echo, no tab completion), which conflicts with §88 (1), reliability of
console access.

## Decision (proposed)

1. **Line-oriented sources** (REST, MCP, MACRO, WORKFLOW, TRIGGER, and pasted blocks from WEB) submit whole
   lines. Each line (split on CR/LF) is checked **before** any byte of it is sent. These checks are
   **authoritative**.
2. **Interactive sources** (WEB keystrokes, TCP, RFC2217) pass bytes through immediately, with one
   exception: the **line terminator (CR, or LF) is gated**. The broker keeps a per-(session, client)
   *line assembler*:
   - It applies backspace, Ctrl-U and Ctrl-W to the bytes typed since the last terminator.
   - It also tracks the **echoed RX line**: the RX text after the last prompt match, using the vendor profile
     prompt regex. That covers history recall and completion, because the device echoes the full line.
   - At the terminator, the broker evaluates the risk rules against both candidates: the assembled TX line
     and the echoed line. If either matches `block`, the terminator is dropped and a Ctrl-U (or the
     vendor profile's `line_kill` sequence) is sent to clear the line. If either matches `approval`, the
     terminator is held, and is sent on approval or replaced by line-kill on denial or expiry. The client
     receives an in-band `risk` session event either way.
   - These checks are **best-effort**, and the UI labels them so. The residual risk is recorded in doc 04.
3. **Redaction of typed secrets.** While an RX *secret prompt* is active, the bytes up to the next terminator
   are marked secret, and the log copy stores `[REDACTED]` with the original length. A secret prompt is
   detected by a global or vendor regex such as `(?i)(password|passphrase|secret|pre-shared key)\s*:\s*$`.
   Regex redaction rules (§21) additionally apply to assembled lines and to line-oriented input.
4. **Live view.** Redaction applies to **persisted logs, exports, events and approvals**, and also to the
   **TX frames of the session ring** (amended 2026-11-28, see below). RX in the ring is unredacted: the
   device itself echoes or suppresses secrets, which is out of the broker's control. MCP `read_output`
   applies redaction to its returned text by default (`redact=true`).

   *Amendment (TX in the ring).* The ring is replayed to every newly attaching client (tail replay of a
   reloaded WEB page) and fanned out live to all attachments, so raw TX keystrokes there would show a
   password typed after `Password:` to every other viewer. The broker therefore writes TX into the ring
   as the **redacted line-level copy** (the same line granularity and rules as the log copy, produced by
   a second redactor instance with its own per-session state): nothing enters the ring while a line is
   being typed, a completed line enters as one TX frame, a secret line enters as `«redacted»`. The
   originating client sees the same view; its terminal shows the device's RX echo as before. The raw
   bytes still reach the device and the log writer (which redacts them itself).

## Consequences

- An operator typing interactively can still issue a risky command in a way the broker cannot see, for
  example a device-side alias, or a key binding the device expands without echo. Risk policies therefore
  protect primarily against automation and MCP, and assist humans.
- Gating the terminator adds at most one regex evaluation per line (< 50 µs for the default rule set on a Pi 3).

## Verification

Tests on a pty with a fake echoing device:
- a typed `execute factory-reset` followed by CR is held;
- an up-arrow recall of the same command, whose echo arrives in RX, is held;
- a password typed after `Password:` is never present in the `.csl` file;
- nor in TX frames delivered live to another client or replayed to a later attach (tail replay).
