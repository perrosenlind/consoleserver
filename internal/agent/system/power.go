package system

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Power actions.
const (
	PowerReboot   = "reboot"
	PowerShutdown = "shutdown"
)

// Power bounds.
const (
	DefaultPowerDelay = 5 * time.Second
	MinPowerDelay     = time.Second
	MaxPowerDelay     = time.Hour
	MaxReasonLen      = 200
)

// PowerRequest asks for a reboot or shutdown. The first call (without
// confirm_token) returns a token; repeating the call with it executes.
type PowerRequest struct {
	Reason       string             `json:"reason"`
	Delay        contracts.Duration `json:"delay,omitempty"`
	ConfirmToken string             `json:"confirm_token,omitempty"`
	Force        bool               `json:"force,omitempty"`
}

// PowerResponse is returned by reboot/shutdown.
type PowerResponse struct {
	// State is confirm_required (token issued) or scheduled.
	State        string    `json:"state"`
	Action       string    `json:"action"`
	ConfirmToken string    `json:"confirm_token,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitzero"`
	At           time.Time `json:"at,omitzero"`
	Reason       string    `json:"reason"`
}

// PendingPower is a scheduled power action.
type PendingPower struct {
	Action string    `json:"action"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
	Error  string    `json:"error,omitempty"`
}

// PowerStatus is GET /agent/v1/system/power.
type PowerStatus struct {
	Pending     *PendingPower `json:"pending"`
	Maintenance bool          `json:"maintenance"`
	Busy        []string      `json:"busy"`
}

type confirmToken struct {
	token   string
	expires time.Time
}

type powerManager struct {
	s       *Service
	mu      sync.Mutex
	tokens  map[string]confirmToken // action -> outstanding token
	pending *PendingPower
	timer   sys.Timer
}

// HistoryEntry is one line of /var/lib/csd/watchdog/history.jsonl, field
// for field the format written by scripts/csd-escalate.sh.
type HistoryEntry struct {
	TS      string `json:"ts"`
	BootID  string `json:"boot_id"`
	UptimeS int64  `json:"uptime_s"`
	Unit    string `json:"unit"`
	Level   int    `json:"level"`
	Action  string `json:"action"`
	Result  string `json:"result"`
	Detail  string `json:"detail"`
}

// stripControl removes control characters (the script's tr -d '\000-\037').
func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 {
			return -1
		}
		return r
	}, s)
}

// MarshalHistory encodes e as one JSON line without HTML escaping.
func MarshalHistory(e HistoryEntry) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	e.BootID, e.Unit, e.Action, e.Result, e.Detail = stripControl(e.BootID), stripControl(e.Unit), stripControl(e.Action), stripControl(e.Result), stripControl(e.Detail)
	_ = enc.Encode(e)
	return buf.Bytes()
}

func (s *Service) uptime() int64 {
	b, err := s.deps.FS.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	whole, _, _ := strings.Cut(f[0], ".")
	n, _ := strconv.ParseInt(whole, 10, 64)
	return n
}

// appendHistory appends one entry (O_APPEND: the escalation script appends
// to the same file concurrently; trimming is left to the script).
func (s *Service) appendHistory(action, result, detail string) error {
	e := HistoryEntry{TS: s.deps.Clock.Now().UTC().Format("2006-01-02T15:04:05Z"), BootID: s.bootID(), UptimeS: s.uptime(),
		Unit: "-", Level: 0, Action: action, Result: result, Detail: detail}
	return s.deps.Tree.AppendFile(path.Join(s.watchdogDir(), "history.jsonl"), MarshalHistory(e), 0o644)
}

func validReason(r string) error {
	if strings.TrimSpace(r) == "" {
		return invalid("reason is required")
	}
	if len(r) > MaxReasonLen {
		return invalid("reason is too long")
	}
	for _, c := range r {
		if unicode.IsControl(c) {
			return invalid("reason must not contain control characters")
		}
	}
	return nil
}

// busyReasons lists what blocks a power action (docs/09 §11.1).
func (s *Service) busyReasons() []string {
	busy := []string{}
	if on, pid := s.maintenance(); on {
		busy = append(busy, "installer (pid "+pid+")")
	}
	if j := s.jobs.busy(); j != nil {
		busy = append(busy, "job "+j.ID+" ("+j.Kind+")")
	}
	return busy
}

// Request handles reboot/shutdown.
func (p *powerManager) Request(action string, req PowerRequest) (PowerResponse, error) {
	s := p.s
	if err := validReason(req.Reason); err != nil {
		return PowerResponse{}, err
	}
	delay := time.Duration(req.Delay)
	if delay == 0 {
		delay = DefaultPowerDelay
	}
	if delay < MinPowerDelay || delay > MaxPowerDelay {
		return PowerResponse{}, invalid("delay must be between " + MinPowerDelay.String() + " and " + MaxPowerDelay.String())
	}
	if !req.Force {
		if busy := s.busyReasons(); len(busy) > 0 {
			return PowerResponse{}, &contracts.Error{Code: contracts.ErrConflict, Message: action + " refused while busy (force to override)",
				Details: map[string]any{"active": busy}}
		}
	}
	now := s.deps.Clock.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pending != nil && p.pending.Error == "" {
		return PowerResponse{}, &contracts.Error{Code: contracts.ErrConflict, Message: "a " + p.pending.Action + " is already scheduled",
			Details: map[string]any{"active": []string{p.pending.Action + " at " + p.pending.At.Format(time.RFC3339)}}}
	}
	if req.ConfirmToken == "" {
		t := confirmToken{token: s.newID(16), expires: now.Add(s.cfg.ConfirmTTL)}
		p.tokens[action] = t
		return PowerResponse{State: "confirm_required", Action: action, ConfirmToken: t.token, ExpiresAt: t.expires, Reason: req.Reason}, nil
	}
	t, ok := p.tokens[action]
	if !ok || now.After(t.expires) || subtle.ConstantTimeCompare([]byte(t.token), []byte(req.ConfirmToken)) != 1 {
		return PowerResponse{}, &contracts.Error{Code: contracts.ErrForbidden, Message: "invalid or expired confirm token"}
	}
	delete(p.tokens, action)
	pend := &PendingPower{Action: action, Reason: req.Reason, At: now.Add(delay)}
	p.pending = pend
	p.timer = s.deps.Clock.AfterFunc(delay, func() { p.fire(pend) })
	s.log.Warn("power action scheduled", "action", action, "reason", req.Reason, "at", pend.At)
	return PowerResponse{State: "scheduled", Action: action, At: pend.At, Reason: req.Reason}, nil
}

// fire records the reason and asks systemd to reboot/power off.
func (p *powerManager) fire(pend *PendingPower) {
	s := p.s
	p.mu.Lock()
	if p.pending != pend {
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()
	verb := "reboot"
	if pend.Action == PowerShutdown {
		verb = "poweroff"
	}
	if err := s.appendHistory("manual_"+pend.Action, "issued", pend.Reason); err != nil {
		s.log.Error("record power reason in history", "err", err)
	}
	last, _ := json.Marshal(map[string]any{"at": s.deps.Clock.Now().UTC(), "action": pend.Action, "reason": pend.Reason, "boot_id": s.bootID()})
	if err := s.deps.FS.WriteFile(path.Join(s.cfg.StateDir, "run", "last-reboot.json"), append(last, '\n'), 0o644); err != nil {
		s.log.Warn("write last-reboot.json", "err", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := s.deps.Runner.Run(ctx, sys.Cmd{Name: "systemctl", Args: []string{verb}})
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil {
		s.log.Error("power action failed", "action", pend.Action, "err", err)
		pend.Error = err.Error()
		return
	}
	s.log.Warn("power action issued", "action", pend.Action)
}

// Cancel cancels a scheduled action.
func (p *powerManager) Cancel() (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pending == nil || p.pending.Error != "" {
		p.pending = nil
		return false, nil
	}
	if p.timer != nil && !p.timer.Stop() {
		return false, conflict("the " + p.pending.Action + " is already in progress")
	}
	act, reason := p.pending.Action, p.pending.Reason
	p.pending, p.timer = nil, nil
	if err := p.s.appendHistory("manual_"+act, "canceled", reason); err != nil {
		p.s.log.Warn("record power cancel in history", "err", err)
	}
	return true, nil
}

func (p *powerManager) cancel() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.timer != nil {
		p.timer.Stop()
	}
}

// Status reports the scheduled action and what is busy.
func (p *powerManager) Status() PowerStatus {
	st := PowerStatus{Busy: p.s.busyReasons()}
	st.Maintenance, _ = p.s.maintenance()
	p.mu.Lock()
	if p.pending != nil {
		c := *p.pending
		st.Pending = &c
	}
	p.mu.Unlock()
	return st
}

func (s *Service) registerPower(mux *http.ServeMux, az httpx.Authorizer) {
	handle := func(action string) http.HandlerFunc {
		return httpx.Guard(az, ActionPower, func(w http.ResponseWriter, r *http.Request) {
			var req PowerRequest
			if err := httpx.Decode(r, &req); err != nil {
				httpx.WriteError(w, err)
				return
			}
			resp, err := s.power.Request(action, req)
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			code := http.StatusOK
			if resp.State == "scheduled" {
				code = http.StatusAccepted
			}
			httpx.WriteJSON(w, code, resp)
		})
	}
	mux.HandleFunc("POST /agent/v1/system/reboot", handle(PowerReboot))
	mux.HandleFunc("POST /agent/v1/system/shutdown", handle(PowerShutdown))
	mux.HandleFunc("GET /agent/v1/system/power", httpx.Guard(az, ActionSystemRead, func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, s.power.Status(), nil)
	}))
	mux.HandleFunc("DELETE /agent/v1/system/power", httpx.Guard(az, ActionPower, func(w http.ResponseWriter, r *http.Request) {
		ok, err := s.power.Cancel()
		httpx.Reply(w, map[string]bool{"canceled": ok}, err)
	}))
}
