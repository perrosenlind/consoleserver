// Package risk is the TX/action policy engine, approval queue and broker TX
// filter (§43 risk rules, §44 approval queue, §45 maintenance windows).
//
// # Rules and scopes
//
// Rules (contracts.RiskRule wrapped in Rule) are regexes evaluated against
// either an assembled TX line (MatchLine) or an action name such as
// "config.apply" (MatchAction; a contract rule whose Pattern starts with
// "action:" is an action rule). Scopes, from least to most specific:
// global < vendor:<id> < profile:<id> < device:<id>. A rule applies when its
// scope matches the Target, it is Enabled, its Sources include the request
// source (empty = all), and — if MaintenanceWindow is set — that window is
// open now.
//
// # Unknown vendor
//
// A Target with an empty Vendor means the vendor is unknown (no linked
// device vendor, no persisted identification). Then vendor-scoped rules of
// ALL vendors apply if their action is approval, confirm or block; vendor
// allow rules (plain or window-gated) and vendor-scoped pre-authorizations
// do not. Such rules count as vendor level for precedence, which is
// otherwise unchanged (a device- or profile-scoped rule still wins).
// Decision.VendorUnknown marks decisions made this way. With a known
// vendor only that vendor's rules (plus global, profile and device rules)
// apply.
//
// # Actions
//
// Severity (Verdict.Rank): allow < approval < confirm < block.
//
//   - allow: send.
//   - approval: hold the request for a human decision (approval queue).
//   - confirm: interactive sources (WEB, RFC2217, TCP) hold the line as an
//     approval with Mode=ModeConfirm that the user who typed it may decide
//     in the terminal pane (rules marked Critical need ConfirmPhrase typed);
//     automation sources (MCP, REST, MACRO, WORKFLOW, TRIGGER, SYSTEM) and
//     ActionGuard get an ordinary approval (Mode=ModeApproval).
//   - block: never sent.
//
// # Precedence
//
//  1. Among matching rules, the most specific scope that has any match wins;
//     less specific scopes are ignored (a device-scoped allow can explicitly
//     allow automation for a command that is blocked globally).
//  2. Within that scope: block > confirm > approval > allow; ties go to the
//     rule listed first in the policy.
//  3. Window-gated allow rules (Action=allow with MaintenanceWindow set) are
//     pre-authorizations, not ordinary allows: while their window is open they
//     turn an *approval or confirm* decision into allow when their scope is the same as or
//     more specific than the deciding scope. They never override a block, and
//     outside the window they have no effect (the decision reverts).
//  4. PreAuthorization entries (e.g. "workflow nightly-* may run rule
//     fgt.reboot inside window W") turn approval/confirm into allow when all their
//     conditions hold; with OverrideBlock they also override block.
//  5. No match: Policy.Default (Allow unless configured).
//
// # Maintenance windows
//
// A Window is a set of recurring weekly spans ("Sat 22:00–Sun 06:00" is
// written Days=[Sat], Start=22:00, End=06:00: End<=Start means overnight)
// and one-off absolute spans, evaluated in the window's IANA time zone using
// wall-clock times. On DST days a span keeps its wall-clock bounds, so it is
// one hour shorter in spring and longer in autumn; a wall-clock bound that
// falls in a spring-forward gap is normalized by time.Date (02:30 → 03:30).
// The binary relies on system tzdata (Debian: tzdata package); tests import
// time/tzdata.
//
// # TX filtering and ordering semantics
//
// TXFilter implements the broker hook Check(ctx, session, req). It keeps one
// line assembler per session (not per client: the device has one input line,
// so WEB "rebo" + MCP "ot\r" is evaluated as "reboot"). Evaluation is
// transactional: bytes are fed to a copy of the assembler and committed only
// when the whole request is allowed, so a blocked/held request never desyncs
// the assembler from the device.
//
//   - Interactive sources (WEB, RFC2217, TCP): keystrokes without a line
//     terminator are forwarded immediately. The request that carries the
//     terminator (CR, LF, ^Z) is held until a decision: allow → forwarded;
//     block → nothing of the request is sent, Check returns ErrRiskBlocked
//     (the typed text stays on the device's line, and the assembler keeps it
//     too, so every further terminator is blocked — and reported — again until
//     the user sends ^U or ^C); approval/confirm → an Approval is created
//     (Context: mode, self_decidable, rule_name, consequence, critical,
//     confirm_phrase, adapter_id), Check returns ErrApprovalRequired with
//     details.approval_id and details.mode, and the session enters a
//     session-wide hold: every TX on the session from any source is refused
//     (ErrRiskBlocked, details.pending_approval_id) so nothing can be appended
//     to the held line. The holding client may send ^C or ^U to withdraw the
//     request (the approval is denied with decided_by "withdrawn:<client>").
//     On approval the held request is handed to Config.Resubmit exactly once;
//     the broker must enqueue it at the tail of the session's FIFO. While the
//     resend is outstanding the hold stays; the first request from the same
//     client with identical bytes clears it and is allowed. On deny/expiry
//     the hold is cleared and nothing is sent.
//
//   - Automation sources (MCP, REST, MACRO, WORKFLOW, TRIGGER, SYSTEM): the
//     payload is split into lines and every line is checked before any byte
//     is sent. If any line blocks, nothing is sent. If any line needs
//     approval, nothing is sent, one Approval covers the payload and that
//     client's subsequent sends on the session are refused until the approval
//     is decided. Automation payloads are not auto-sent: after approval the
//     caller (which may Store.Wait) resubmits the identical payload, which
//     consumes a one-shot grant valid for Config.GrantTTL.
//
//   - The first line a request completes is additionally evaluated against
//     what the device may really hold, and the most severe verdict wins: the
//     device's echoed display line tracked from RX (ObserveRX), whole and
//     with its prompt stripped (lineCandidates), so TAB completion, history
//     recall, cursor editing and text typed before a broker restart are
//     covered; a bare Enter with nothing assembled is checked against it
//     too. Erases (BS, DEL, ^U, ^W, ^C) are not trusted until RX echo
//     confirms them: many prompts ignore ^U (FortiOS, e.g. at login:), so
//     until RX received after the erase no longer shows the old text, the
//     line is also evaluated as old text + text typed since. There is no
//     timeout: unconfirmed means still on the line. A frame of erase bytes
//     only (the Cancel of any line erase mode, see EraseBytes) from the
//     holding client withdraws a held line like ^U/^C. Refusals report the
//     target's line erase mode and the line length (Decision.LineErase,
//     LineLength) so the client can erase the device line.
//
//   - A line longer than FilterConfig.MaxLine (default 4 KiB) cannot be
//     evaluated reliably and is blocked (rule id "builtin.line-too-long");
//     ^U clears it.
//
// Every block and every created approval emits an event (category risk,
// type risk.blocked / risk.approval_requested) with session, adapter
// (serial sessions), device, source, rule id/name and the redacted command;
// Decision.Audited reports that it was emitted.
//
// Grants are bound to (session, source, client, the assembler state before
// the request, request bytes): an approval for "reboot\r" cannot be reused
// for a different line. ActionGuard grants are bound to the action, principal,
// session, target, Summary and canonical-JSON Context.
package risk
