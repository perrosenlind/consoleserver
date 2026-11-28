// Package redact masks secrets in logged TX/RX, exports and diagnostics (§21, §90).
//
// # Rules
//
// A RuleSet is compiled from built-in defaults (DefaultRules) plus user
// contracts.RedactionRule entries scoped "global", "vendor:<id>" or
// "profile:<id>". For a given Target (vendor id + profile id) the applicable
// rules are global ones plus those whose scope matches the target. Every
// matching rule contributes intervals to mask: capture group 1 when the
// pattern has one and it participated in the match, otherwise the whole
// match. Intervals from all rules are merged before replacement, so one rule
// never sees another rule's replacement text. The replacement defaults to
// "«redacted»".
//
// # Streaming TX redaction (line granularity)
//
// Interactive clients send secrets one keystroke per frame ("s","e","t",...).
// A per-keystroke regex can never see "password hunter2" as a whole, so when
// redaction is enabled, Stream assembles interactive TX into lines (bounded,
// default 4 KiB) and emits the logged copy only when the line is terminated
// (CR, LF, ^C, ^D, ^Z) or flushed. The emitted copy is the *edited* line:
// backspace/DEL, ^U and ^W are applied and ANSI escape sequences are removed
// before matching, so "passwo<BS><BS>word hunter2" is still caught.
//
// Trade-offs (documented contract with the broker/log writer):
//   - Timing in the log is per line, not per keystroke: the logged TX frame
//     carries the time the line was completed. Replay shows whole input lines.
//   - Raw editing keystrokes (BS, arrows, ^U) are not preserved in the log.
//   - A line longer than MaxLine is redacted and flushed in chunks; a secret
//     straddling a chunk boundary can be missed. Default 4 KiB is far above
//     any CLI line.
//   - TAB completion happens on the device ("set passw<TAB>"): the keyword is
//     abbreviated in TX. A dedicated default rule masks the token following
//     any TAB-completed prefix (>=3 chars) of a secret keyword. History recall
//     (arrow up, ^P) and in-line cursor editing cannot be reconstructed from
//     TX alone; the logged line is a best effort in those cases.
//   - Device echo puts typed secrets into the RX stream. TX redaction cannot
//     fix that; RXStream offers an opt-in line-buffered RX redactor with the
//     same timing trade-off.
//
// # Password prompts
//
// Stream.ObserveRX keeps a bounded tail of recent RX. When the tail matches a
// password prompt (e.g. `[Pp]assword:\s*$`, "Enter PIN", "New password:"),
// the next TX line is masked entirely, whatever it contains. The arming lasts
// until that line completes; RX that starts a new output line before any TX
// arrives disarms it (the prompt was abandoned).
//
// # PEM blocks
//
// Private keys span lines. Stream masks every line from a
// "-----BEGIN ... PRIVATE KEY-----" line through the matching END line,
// capped at MaxBlockLines so a missing END cannot mask forever.
package redact
