package risk

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Filter defaults.
const (
	DefaultGrantTTL       = 5 * time.Minute
	DefaultFilterSessions = 1024
	DefaultMaxLine        = 4096
	maxGrantsPerSession   = 64
)

// DefaultInteractive reports whether a source is keystroke-interactive.
func DefaultInteractive(s contracts.Source) bool {
	switch s {
	case contracts.SourceWeb, contracts.SourceRFC2217, contracts.SourceTCP:
		return true
	}
	return false
}

// FilterConfig configures a TXFilter.
type FilterConfig struct {
	Engine *Engine // required
	Store  Store   // required
	// Resolve maps a session to its scope Target. nil = Target{} (global
	// rules only). An error fails closed (request blocked, ErrUnavailable).
	Resolve func(ctx context.Context, s contracts.Session) (Target, error)
	// RedactCommand masks secrets in Approval.Command. nil = command omitted
	// from approvals (only its length is recorded).
	RedactCommand func(cmd string, t Target) string
	// Resubmit receives the held interactive request once its approval is
	// granted; the broker must enqueue it at the tail of the session FIFO.
	// nil = the user must press Enter again.
	Resubmit func(sessionID string, req contracts.TXRequest)
	// Interactive classifies sources (default DefaultInteractive).
	Interactive func(contracts.Source) bool
	ApprovalTTL time.Duration // default DefaultApprovalTTL
	GrantTTL    time.Duration // default DefaultGrantTTL
	MaxSessions int           // default DefaultFilterSessions
	MaxLine     int           // default DefaultMaxLine
	Events      EventSink     // optional audit sink (blocked / pre-authorized)
	// LineErase returns the target's line erase mode (EraseDel ...),
	// reported to clients in refusals so their Cancel / Clear line erases
	// what is left on the device line. nil or invalid = DefaultLineErase.
	LineErase func(Target) string
	// ConfirmMode returns the global critical-confirmation mode (ConfirmClick,
	// ConfirmPhraseRun, ConfirmPhraseDevice); nil or invalid = ConfirmPhraseRun.
	ConfirmMode func() string
	Clock       func() time.Time // default Engine clock
}

type clientKey struct {
	src    contracts.Source
	client string
}

type hold struct {
	approvalID string
	ck         clientKey
	req        contracts.TXRequest // copy of the held request
	key        string              // grant key
	approved   bool                // approved, awaiting resend (interactive)
	expires    time.Time
}

type grant struct {
	approvalID string
	expires    time.Time
}

type filterSession struct {
	mu      sync.Mutex
	ed      lineEditor
	contrib map[contracts.Source]bool // sources that typed the current line
	lastCR  bool
	disp    displayLine
	// stale is text that may still be on the device's input line: the line
	// as it was before the first erase (BS/DEL/^U/^W/^C) that RX echo has
	// not confirmed yet. Devices that ignore an erase (FortiOS ignores ^U)
	// keep it, so a later Enter is evaluated against stale + the text typed
	// since (ed.buf[staleKeep:]) as well. Cleared when RX received after the
	// erase confirms it (see confirmErase), or when a line is sent. No
	// timeout: unconfirmed means still there.
	stale     string
	staleKeep int
	staleNL   bool // RX after the erase contained a newline
	webHold   *hold
	holds     map[clientKey]*hold // automation holds
	grants    map[string]grant
	touched   uint64
}

// TXFilter is the broker TX filter hook (see package doc for semantics).
type TXFilter struct {
	cfg    FilterConfig
	cancel func()

	mu       sync.Mutex
	sessions map[string]*filterSession
	pending  map[string]string // approval id -> session id
	clock    uint64
}

// NewTXFilter returns a filter subscribed to cfg.Store. Call Close to
// unsubscribe.
func NewTXFilter(cfg FilterConfig) *TXFilter {
	if cfg.Engine == nil || cfg.Store == nil {
		panic("risk: NewTXFilter requires Engine and Store")
	}
	if cfg.Interactive == nil {
		cfg.Interactive = DefaultInteractive
	}
	if cfg.ApprovalTTL <= 0 {
		cfg.ApprovalTTL = DefaultApprovalTTL
	}
	if cfg.GrantTTL <= 0 {
		cfg.GrantTTL = DefaultGrantTTL
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = DefaultFilterSessions
	}
	if cfg.MaxLine <= 0 {
		cfg.MaxLine = DefaultMaxLine
	}
	if cfg.Clock == nil {
		cfg.Clock = cfg.Engine.Now
	}
	f := &TXFilter{cfg: cfg, sessions: map[string]*filterSession{}, pending: map[string]string{}}
	f.cancel = cfg.Store.Subscribe(f.onDecided)
	return f
}

// Close unsubscribes from the store.
func (f *TXFilter) Close() { f.cancel() }

func (f *TXFilter) session(id string, create bool) *filterSession {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clock++
	if s, ok := f.sessions[id]; ok {
		s.touched = f.clock
		return s
	}
	if !create {
		return nil
	}
	if len(f.sessions) >= f.cfg.MaxSessions {
		var oldID string
		old := ^uint64(0)
		for sid, s := range f.sessions {
			if s.touched < old {
				old, oldID = s.touched, sid
			}
		}
		delete(f.sessions, oldID)
	}
	s := &filterSession{
		ed:      lineEditor{max: f.cfg.MaxLine},
		disp:    displayLine{max: f.cfg.MaxLine},
		contrib: map[contracts.Source]bool{},
		holds:   map[clientKey]*hold{},
		grants:  map[string]grant{},
		touched: f.clock,
	}
	f.sessions[id] = s
	return s
}

// Forget drops a session's state (call on session close). Pending
// approvals for it stay in the store but no longer hold anything.
func (f *TXFilter) Forget(sessionID string) {
	f.mu.Lock()
	delete(f.sessions, sessionID)
	f.mu.Unlock()
}

// ObserveRX feeds equipment output (echo) for the display-line model used
// to double-check uncertain interactive lines.
func (f *TXFilter) ObserveRX(sessionID string, data []byte) {
	if len(data) == 0 {
		return
	}
	s := f.session(sessionID, true)
	s.mu.Lock()
	s.disp.feed(data)
	if s.stale != "" {
		if bytes.IndexByte(data, '\n') >= 0 {
			s.staleNL = true
		}
		if confirmErase(s.disp.text(), s.stale, s.staleNL) {
			s.stale, s.staleKeep, s.staleNL = "", 0, false
		}
	}
	s.mu.Unlock()
}

// confirmErase reports whether the device's display line shows that an
// erase of stale took effect. Without a newline since the erase the line
// was edited in place (BS echo, CSI K/P, CR redraw): it must no longer
// show the old text. After a newline the display line restarted, which an
// unrelated console message ("\r\nlink up\r\n") also does while the device
// still holds the text; only a fresh prompt (the line ends in a prompt
// marker, e.g. "^C\r\nR1# ") confirms that the line was abandoned.
func confirmErase(disp, stale string, sawNL bool) bool {
	disp = strings.TrimSpace(disp)
	if strings.Contains(disp, strings.TrimSpace(stale)) {
		return false
	}
	if !sawNL {
		return true
	}
	return disp != "" && strings.IndexByte(promptMarks, disp[len(disp)-1]) >= 0
}

type assembled struct {
	text      string
	uncertain bool
	overflow  bool
	first     bool // first line completed by this request (display applies)
	sources   []contracts.Source
	// extra are further texts the device line may hold (first line only):
	// stale + typed since an unconfirmed erase.
	extra []string
}

// isCancel reports whether a frame from the holding client withdraws its
// held line: it interrupts or erases (any Cancel line erase mode).
func isCancel(data []byte) bool {
	return bytes.IndexByte(data, cC) >= 0 || bytes.IndexByte(data, cU) >= 0 || isErase(data)
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }

func grantKey(ck clientKey, pre []byte, data []byte) string {
	h := sha256.New()
	h.Write([]byte(ck.src))
	h.Write([]byte{0})
	h.Write([]byte(ck.client))
	h.Write([]byte{0})
	h.Write(pre)
	h.Write([]byte{0})
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func (f *TXFilter) emit(typ, sev, msg string, sess contracts.Session, tgt Target, src contracts.Source, data map[string]any) {
	if f.cfg.Events == nil {
		return
	}
	ev := contracts.Event{
		ID: typ + ":" + sess.ID + ":" + f.cfg.Clock().UTC().Format(time.RFC3339Nano),
		TS: f.cfg.Clock().UTC(), Severity: sev, Category: "risk", Type: typ, Message: msg,
		SessionID: sess.ID, DeviceID: tgt.Device, Source: src, Data: data,
	}
	if sess.Kind == contracts.KindSerial {
		ev.AdapterID = sess.Target
	}
	f.cfg.Events.Emit(ev)
}

// decisionData is the event payload of a block/approval decision.
func decisionData(d Decision, ck clientKey, tgt Target) map[string]any {
	m := map[string]any{"rule_id": d.RuleID, "client_id": ck.client, "command": d.Command}
	for k, v := range map[string]string{"rule_name": d.RuleName, "scope": d.Scope, "vendor": tgt.Vendor,
		"approval_id": d.ApprovalID, "mode": d.Mode} {
		if v != "" {
			m[k] = v
		}
	}
	if d.VendorUnknown {
		m["vendor_unknown"] = true
	}
	return m
}

// ConfirmPhrase is what an interactive user types to confirm a critical
// rule: the device name when known, else "RUN".
func ConfirmPhrase(t Target) string {
	if n := strings.TrimSpace(t.DeviceName); n != "" {
		return n
	}
	return "RUN"
}

func (f *TXFilter) redact(cmd string, t Target) string {
	if f.cfg.RedactCommand == nil {
		return ""
	}
	return f.cfg.RedactCommand(cmd, t)
}

func blockedPending(h *hold, reason string) (Decision, error) {
	d := Decision{Verdict: Block, ApprovalID: h.approvalID, Reason: reason}
	return d, d.Err()
}

// Check implements the broker TX filter hook. err is nil for Allow and a
// *contracts.Error (risk_blocked, approval_required, resource_limit,
// unavailable) otherwise; nothing of a non-allowed request may be sent.
func (f *TXFilter) Check(ctx context.Context, sess contracts.Session, req contracts.TXRequest) (dec Decision, rerr error) {
	var tgt Target
	if f.cfg.Resolve != nil {
		t, err := f.cfg.Resolve(ctx, sess)
		if err != nil {
			d := Decision{Verdict: Block, Reason: "risk: cannot resolve session target: " + err.Error()}
			return d, contracts.Errf(contracts.ErrUnavailable, d.Reason)
		}
		tgt = t
	}
	now := f.cfg.Clock()
	src := req.Principal.Source
	ck := clientKey{src, req.Principal.ClientID}
	interactive := f.cfg.Interactive(src)

	s := f.session(sess.ID, true)
	s.mu.Lock()
	var post []func()
	var pc *pendingCreate
	defer func() {
		// Store calls happen outside s.mu: the store may notify
		// subscribers (onDecided locks s.mu) from inside Create/Deny.
		s.mu.Unlock()
		for _, fn := range post {
			fn()
		}
		if pc != nil {
			dec, rerr = f.finishCreate(ctx, s, pc)
		}
	}()

	// 1. Holds.
	if h := s.webHold; h != nil {
		switch {
		case !now.Before(h.expires):
			s.webHold = nil
		case h.approved && ck == h.ck && bytes.Equal(req.Data, h.req.Data):
			s.webHold = nil // the approved resend
		case !h.approved && ck == h.ck && isCancel(req.Data):
			s.webHold = nil
			f.untrack(h.approvalID)
			id, by := h.approvalID, "withdrawn:"+ck.client
			post = append(post, func() { _, _ = f.cfg.Store.Deny(context.WithoutCancel(ctx), id, by) })
		case h.approved:
			return blockedPending(h, "approved request awaiting resend on this session")
		default:
			return blockedPending(h, "approval "+h.approvalID+" pending on this session")
		}
	}
	if h := s.holds[ck]; h != nil {
		if !now.Before(h.expires) {
			delete(s.holds, ck)
		} else {
			return blockedPending(h, "approval "+h.approvalID+" pending for this client")
		}
	}

	// 2. Assemble on a copy.
	ed := s.ed.clone()
	contrib := make(map[contracts.Source]bool, len(s.contrib)+1)
	for k := range s.contrib {
		contrib[k] = true
	}
	lastCR := s.lastCR
	stale, staleKeep := s.stale, s.staleKeep
	// erase applies one erasing byte and records it as unconfirmed: the
	// line before the first such erase becomes stale (copied only then).
	erase := func(apply func()) {
		n0 := len(ed.buf)
		var pre string
		if stale == "" && n0 > 0 {
			pre = string(ed.buf)
		}
		apply()
		if len(ed.buf) >= n0 {
			return
		}
		if stale == "" {
			if strings.TrimSpace(pre) != "" {
				stale, staleKeep = pre, len(ed.buf)
			}
		} else if len(ed.buf) < staleKeep {
			staleKeep = len(ed.buf)
		}
	}
	var disp []string // device line candidates, computed at the first terminator
	dispDone := false
	var lines []assembled
	for _, c := range req.Data {
		switch {
		case c == '\n' && lastCR && len(ed.buf) == 0:
			lastCR = false // LF of CRLF
			continue
		case c == cC:
			erase(ed.reset) // interrupt abandons the line (if the device honours it)
			clear(contrib)
		case c == '\r' || c == '\n' || c == cZ:
			first := len(lines) == 0
			if first && !dispDone {
				disp, dispDone = lineCandidates(s.disp.text()), true
			}
			var extra []string
			if first && stale != "" {
				extra = append(extra, stale+string(ed.buf[min(staleKeep, len(ed.buf)):]))
			}
			// The first line is also checked against what the device shows
			// on its line (echo), even when nothing was assembled: the
			// device may hold text this filter never saw or saw erased.
			if len(ed.buf) > 0 || ed.uncertain || (first && (len(extra) > 0 || len(disp) > 0)) {
				contrib[src] = true
				lines = append(lines, assembled{text: string(ed.buf), uncertain: ed.uncertain, overflow: ed.overflow,
					first: first, sources: sortedSources(contrib), extra: extra})
			}
			ed.reset()
			clear(contrib)
			stale, staleKeep = "", 0 // the device consumes its whole line
		default:
			if c == cBS || c == cDEL || c == cU || c == cW {
				erase(func() { ed.feed(c) })
			} else {
				ed.feed(c)
			}
			if len(ed.buf) == 0 && !ed.uncertain {
				clear(contrib) // line erased (^U, BS): earlier typists no longer contribute
			} else {
				contrib[src] = true
			}
		}
		lastCR = c == '\r'
	}
	commit := func() {
		s.ed, s.contrib, s.lastCR = ed, contrib, lastCR
		if stale != s.stale {
			s.staleNL = false // a new (or no) unconfirmed erase
		}
		s.stale, s.staleKeep = stale, staleKeep
	}
	if len(lines) == 0 {
		commit()
		return Decision{Verdict: Allow, Reason: "no complete line"}, nil
	}

	// 3. Evaluate every line before anything is sent. A line longer than
	// MaxLine was truncated and cannot be evaluated: fail closed.
	for _, ln := range lines {
		if ln.overflow {
			d := Decision{Verdict: Block, RuleID: "builtin.line-too-long",
				Reason: "input line exceeds " + strconv.Itoa(f.cfg.MaxLine) + " bytes and cannot be risk-checked"}
			f.emit("risk.blocked", "warning", d.Reason, sess, tgt, src, map[string]any{"rule_id": d.RuleID, "client_id": ck.client})
			d.Audited = f.cfg.Events != nil
			return d, d.Err()
		}
	}
	// Every line is checked against what was assembled; the first one also
	// against what the device may really hold: the text an unconfirmed
	// erase left behind and the echoed display line (with and without its
	// prompt). The most severe verdict wins.
	var worst Decision
	var worstLine string
	var worstLen int
	var needing []string
	var ruleIDs []string
	for _, ln := range lines {
		texts := []string{ln.text}
		n := runeLen(ln.text)
		if ln.first {
			texts = append(texts, ln.extra...)
			texts = append(texts, disp...)
			for _, x := range ln.extra {
				n = max(n, runeLen(x))
			}
			n = max(n, runeLen(longestTail(disp)))
		}
		lineWorst := Decision{Verdict: Allow, Reason: "no risk rule matched"}
		lineText := ln.text
		first := true
		for _, txt := range texts {
			if txt == "" && len(texts) > 1 {
				continue
			}
			for _, ls := range ln.sources {
				p := req.Principal
				p.Source = ls
				d := f.cfg.Engine.Evaluate(Input{Kind: MatchLine, Text: txt, Principal: p, Target: tgt, At: now})
				if first || d.Verdict.Rank() > lineWorst.Verdict.Rank() {
					lineWorst, lineText, first = d, txt, false
				}
			}
		}
		if lineWorst.Verdict.Held() {
			needing = append(needing, lineText)
			ruleIDs = append(ruleIDs, lineWorst.RuleID)
		}
		if lineWorst.Verdict.Rank() > worst.Verdict.Rank() || worst.Reason == "" {
			worst, worstLine, worstLen = lineWorst, lineText, n
		}
	}
	worst.LineLength = min(worstLen, f.cfg.MaxLine)
	worst.LineErase = DefaultLineErase
	if f.cfg.LineErase != nil {
		worst.LineErase = NormLineErase(f.cfg.LineErase(tgt))
	}

	switch worst.Verdict {
	case Allow:
		commit()
		if worst.PreAuthID != "" {
			f.emit("risk.preauthorized", "notice", worst.Reason, sess, tgt, src,
				map[string]any{"rule_id": worst.RuleID, "pre_auth_id": worst.PreAuthID, "window": worst.Window, "command": f.redact(worstLine, tgt)})
		}
		return worst, nil
	case Block:
		worst.Command = f.redact(worstLine, tgt)
		worst.Vendor, worst.DeviceID, worst.DeviceName = tgt.Vendor, tgt.Device, tgt.DeviceName
		f.emit("risk.blocked", "warning", worst.Reason, sess, tgt, src, decisionData(worst, ck, tgt))
		worst.Audited = f.cfg.Events != nil
		return worst, worst.Err()
	}

	// Held (approval or confirm). Only the interactive user who typed the
	// line may confirm it in-pane; automation sources always need an
	// approval from a human.
	worst.Vendor, worst.DeviceID, worst.DeviceName = tgt.Vendor, tgt.Device, tgt.DeviceName
	worst.Mode = ModeApproval
	if worst.Verdict == NeedsConfirm {
		if interactive {
			worst.Mode = ModeConfirm
		} else {
			worst.Verdict = NeedsApproval
			worst.Reason += " (approval required for " + string(src) + ")"
		}
	}
	if worst.Critical && worst.Verdict.Held() {
		mode := ConfirmPhraseRun
		if f.cfg.ConfirmMode != nil {
			mode = NormalizeConfirmMode(f.cfg.ConfirmMode())
		}
		worst.ConfirmMode = mode
		worst.ConfirmPhrase = PhraseFor(mode, tgt)
	}

	// NeedsApproval: one-shot grant?
	key := grantKey(ck, s.ed.buf, req.Data)
	if g, ok := s.grants[key]; ok {
		delete(s.grants, key)
		if now.Before(g.expires) {
			commit()
			worst.Verdict = Allow
			worst.ApprovalID = g.approvalID
			worst.Reason = "approved (" + g.approvalID + ")"
			return worst, nil
		}
	}
	cmd := strings.Join(needing, "\n")
	worst.Command = f.redact(cmd, tgt)
	a := contracts.Approval{
		ExpiresAt: now.Add(f.cfg.ApprovalTTL),
		Source:    src,
		SessionID: sess.ID,
		DeviceID:  tgt.Device,
		Action:    "send",
		Command:   worst.Command,
		RuleID:    worst.RuleID,
		Context: map[string]any{
			"client_id":   ck.client,
			"principal":   req.Principal.Name,
			"interactive": interactive,
			"rule_ids":    ruleIDs,
			"rule_name":   worst.RuleName,
			"reason":      worst.Reason,
			"lines":       len(lines),
			"bytes":       len(cmd),
			"vendor":      tgt.Vendor,
			"profile":     tgt.Profile,
			"device_name": tgt.DeviceName,
			"session":     sess.Title,
			"mode":        worst.Mode,
			// The typing interactive client may decide it in-pane.
			"self_decidable": interactive,
			"consequence":    worst.Consequence,
			"critical":       worst.Critical,
			"confirm_phrase": worst.ConfirmPhrase,
			"confirm_mode":   worst.ConfirmMode,
			"vendor_unknown": worst.VendorUnknown,
			"line_erase":     worst.LineErase,
			"line_length":    worst.LineLength,
		},
	}
	if sess.Kind == contracts.KindSerial {
		a.Context["adapter_id"] = sess.Target
	}
	// Placeholder hold (no id yet) keeps the session/client held while the
	// approval is created outside the session lock.
	h := &hold{ck: ck, key: key, expires: now.Add(f.cfg.ApprovalTTL),
		req: contracts.TXRequest{Data: append([]byte(nil), req.Data...), Principal: req.Principal, BroadcastID: req.BroadcastID}}
	if interactive {
		s.webHold = h
	} else {
		s.holds[ck] = h
	}
	pc = &pendingCreate{a: a, h: h, sess: sess, tgt: tgt, ck: ck, d: worst}
	return worst, nil // replaced by finishCreate in the deferred function
}

type pendingCreate struct {
	a    contracts.Approval
	h    *hold
	sess contracts.Session
	tgt  Target
	ck   clientKey
	d    Decision
}

// finishCreate creates the approval for a placeholder hold. Called without
// s.mu held.
func (f *TXFilter) finishCreate(ctx context.Context, s *filterSession, pc *pendingCreate) (Decision, error) {
	h := pc.h
	stillHeld := func() bool { return s.webHold == h || s.holds[h.ck] == h }
	created, err := f.cfg.Store.Create(ctx, pc.a)
	if err != nil {
		s.mu.Lock()
		if s.webHold == h {
			s.webHold = nil
		}
		if s.holds[h.ck] == h {
			delete(s.holds, h.ck)
		}
		s.mu.Unlock()
		d := Decision{Verdict: Block, RuleID: pc.d.RuleID, Reason: "approval required but could not be queued: " + err.Error()}
		if ce, ok := err.(*contracts.Error); ok {
			return d, ce
		}
		return d, contracts.Errf(contracts.ErrInternal, d.Reason)
	}
	f.mu.Lock()
	f.pending[created.ID] = pc.sess.ID
	f.mu.Unlock()
	s.mu.Lock()
	h.approvalID = created.ID
	h.expires = created.ExpiresAt
	held := stillHeld()
	s.mu.Unlock()
	if !held {
		// withdrawn (or session state reset) while being created
		f.untrack(created.ID)
		_, _ = f.cfg.Store.Deny(context.WithoutCancel(ctx), created.ID, "withdrawn:"+h.ck.client)
	} else if cur, err := f.cfg.Store.Get(ctx, created.ID); err == nil && cur.State != contracts.ApprovalPending {
		f.onDecided(cur) // decided before we registered it
	}
	d := pc.d
	d.ApprovalID = created.ID
	f.emit("risk.approval_requested", "warning", d.Reason, pc.sess, pc.tgt, pc.ck.src, decisionData(d, pc.ck, pc.tgt))
	d.Audited = f.cfg.Events != nil
	return d, d.Err()
}

func (f *TXFilter) untrack(id string) {
	f.mu.Lock()
	delete(f.pending, id)
	f.mu.Unlock()
}

func sortedSources(m map[contracts.Source]bool) []contracts.Source {
	out := make([]contracts.Source, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// onDecided is the Store subscription callback.
func (f *TXFilter) onDecided(a contracts.Approval) {
	f.mu.Lock()
	sid, ok := f.pending[a.ID]
	delete(f.pending, a.ID)
	f.mu.Unlock()
	if !ok {
		return
	}
	s := f.session(sid, false)
	if s == nil {
		return
	}
	now := f.cfg.Clock()
	var resend *contracts.TXRequest
	s.mu.Lock()
	var h *hold
	if s.webHold != nil && s.webHold.approvalID == a.ID {
		h = s.webHold
	}
	for ck, x := range s.holds {
		if x.approvalID == a.ID {
			h = x
			delete(s.holds, ck)
		}
	}
	if h != nil {
		if a.State == contracts.ApprovalApproved {
			if len(s.grants) >= maxGrantsPerSession {
				var oldK string
				var oldT time.Time
				for k, g := range s.grants {
					if oldK == "" || g.expires.Before(oldT) {
						oldK, oldT = k, g.expires
					}
				}
				delete(s.grants, oldK)
			}
			s.grants[h.key] = grant{approvalID: a.ID, expires: now.Add(f.cfg.GrantTTL)}
			if s.webHold == h {
				h.approved = true
				h.expires = now.Add(f.cfg.GrantTTL)
				if f.cfg.Resubmit != nil {
					r := h.req
					r.Data = append([]byte(nil), h.req.Data...)
					resend = &r
				}
			}
		} else if s.webHold == h {
			s.webHold = nil
		}
	}
	s.mu.Unlock()
	if resend != nil {
		f.cfg.Resubmit(sid, *resend)
	}
}

// PendingHold returns the approval id holding a session (interactive hold)
// or "" — for UI/diagnostics.
func (f *TXFilter) PendingHold(sessionID string) string {
	s := f.session(sessionID, false)
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.webHold != nil {
		return s.webHold.approvalID
	}
	return ""
}

// ActionRequest is a non-TX operation subject to risk policy.
type ActionRequest struct {
	Action    string // e.g. "config.apply", "network.nat.enable"
	Principal contracts.Principal
	SessionID string
	Target    Target
	Summary   string // human description, already redacted
	Context   map[string]any
}

// ActionGuard checks actions against MatchAction rules and the approval
// queue. After approval the caller retries the identical request, which
// consumes a one-shot grant.
type ActionGuard struct {
	engine   *Engine
	store    Store
	ttl      time.Duration
	grantTTL time.Duration
	events   EventSink
	cancel   func()

	mu      sync.Mutex
	pending map[string]string // approval id -> grant key
	grants  map[string]grant
}

// MaxActionGrants bounds outstanding action grants.
const MaxActionGrants = 256

// NewActionGuard returns a guard subscribed to store.
func NewActionGuard(e *Engine, store Store, approvalTTL, grantTTL time.Duration, events EventSink) *ActionGuard {
	if approvalTTL <= 0 {
		approvalTTL = DefaultApprovalTTL
	}
	if grantTTL <= 0 {
		grantTTL = DefaultGrantTTL
	}
	g := &ActionGuard{engine: e, store: store, ttl: approvalTTL, grantTTL: grantTTL, events: events,
		pending: map[string]string{}, grants: map[string]grant{}}
	g.cancel = store.Subscribe(g.onDecided)
	return g
}

// Close unsubscribes from the store.
func (g *ActionGuard) Close() { g.cancel() }

// actionKey binds a grant to everything that was approved, including the
// summary and parameters (Context, canonical JSON with sorted keys). ok is
// false when Context cannot be encoded: no grant is issued then.
func actionKey(r ActionRequest) (string, bool) {
	cx, err := json.Marshal(r.Context)
	if err != nil {
		return "", false
	}
	h := sha256.New()
	for _, s := range []string{r.Action, string(r.Principal.Source), r.Principal.ClientID, r.SessionID, r.Target.Vendor, r.Target.Device, r.Target.Profile, r.Summary, string(cx)} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

// Check evaluates an action. Error semantics match TXFilter.Check.
func (g *ActionGuard) Check(ctx context.Context, r ActionRequest) (Decision, error) {
	now := g.engine.Now()
	d := g.engine.Evaluate(Input{Kind: MatchAction, Text: r.Action, Principal: r.Principal, Target: r.Target, At: now})
	if d.Verdict == NeedsConfirm {
		d.Verdict = NeedsApproval // actions have no in-pane confirmation
	}
	switch d.Verdict {
	case Allow:
		return d, nil
	case Block:
		if g.events != nil {
			g.events.Emit(contracts.Event{ID: "risk.blocked:" + r.Action + ":" + now.UTC().Format(time.RFC3339Nano), TS: now.UTC(),
				Severity: "warning", Category: "risk", Type: "risk.blocked", Message: d.Reason, SessionID: r.SessionID,
				DeviceID: r.Target.Device, Source: r.Principal.Source, Data: map[string]any{"rule_id": d.RuleID, "action": r.Action}})
		}
		return d, d.Err()
	}
	key, keyOK := actionKey(r)
	g.mu.Lock()
	if gr, ok := g.grants[key]; keyOK && ok {
		delete(g.grants, key)
		if now.Before(gr.expires) {
			g.mu.Unlock()
			d.Verdict, d.ApprovalID, d.Reason = Allow, gr.approvalID, "approved ("+gr.approvalID+")"
			return d, nil
		}
	}
	g.mu.Unlock()
	cx := map[string]any{"client_id": r.Principal.ClientID, "principal": r.Principal.Name, "reason": d.Reason}
	for k, v := range r.Context {
		cx[k] = v
	}
	a, err := g.store.Create(ctx, contracts.Approval{
		ExpiresAt: now.Add(g.ttl), Source: r.Principal.Source, SessionID: r.SessionID, DeviceID: r.Target.Device,
		Action: r.Action, Command: r.Summary, RuleID: d.RuleID, Context: cx,
	})
	if err != nil {
		bd := Decision{Verdict: Block, RuleID: d.RuleID, Reason: "approval required but could not be queued: " + err.Error()}
		if ce, ok := err.(*contracts.Error); ok {
			return bd, ce
		}
		return bd, contracts.Errf(contracts.ErrInternal, bd.Reason)
	}
	if keyOK {
		g.mu.Lock()
		g.pending[a.ID] = key
		g.mu.Unlock()
	}
	if cur, err := g.store.Get(ctx, a.ID); err == nil && cur.State != contracts.ApprovalPending {
		g.onDecided(cur) // decided before we registered it
	}
	d.ApprovalID = a.ID
	return d, d.Err()
}

func (g *ActionGuard) onDecided(a contracts.Approval) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key, ok := g.pending[a.ID]
	if !ok {
		return
	}
	delete(g.pending, a.ID)
	if a.State != contracts.ApprovalApproved {
		return
	}
	if len(g.grants) >= MaxActionGrants {
		var oldK string
		var oldT time.Time
		for k, gr := range g.grants {
			if oldK == "" || gr.expires.Before(oldT) {
				oldK, oldT = k, gr.expires
			}
		}
		delete(g.grants, oldK)
	}
	g.grants[key] = grant{approvalID: a.ID, expires: g.engine.Now().Add(g.grantTTL)}
}
