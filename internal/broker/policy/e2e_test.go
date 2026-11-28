package policy

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/broker/backend/fake"
	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

type e2e struct {
	d   *db.DB
	p   *Policy
	m   *session.Manager
	fb  *fake.Backend
	aid string
	sid string
	ev  *chanEvents
	rx  atomic.Int64 // RX bytes the policy observed
}

type chanEvents struct{ c chan contracts.Event }

func (c *chanEvents) Emit(e contracts.Event) {
	select {
	case c.c <- e:
	default:
	}
}

// newE2E: a serial session on an adapter with no linked device and no
// identification (vendor unknown), the real policy chain and a fake agent
// backend that records every byte written to the "device".
func newE2E(t *testing.T, rows ...riskRow) *e2e {
	t.Helper()
	x := &e2e{d: openDB(t), fb: fake.New(), ev: &chanEvents{c: make(chan contracts.Event, 64)}}
	a, _, err := x.d.Adapters().MarkPresent(ctxb, contracts.AdapterIdentity{Key: "usb-serial:0403:6001:FT000003"}, "/dev/ttyUSB2", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	x.aid = a.ID
	x.fb.AddPort(a.ID)
	reg, err := vendor.Load(vendor.Options{Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		doc(t, x.d, db.TableRiskRules, r.Name, r, true)
	}
	x.p = New(Config{DB: x.d, Vendors: reg, Logger: quiet(), Events: x.ev,
		Resubmit: func(id string, req contracts.TXRequest) {
			go func() { _ = x.m.Send(context.Background(), id, req) }()
		}})
	t.Cleanup(x.p.Close)
	if _, err := x.p.Reload(ctxb); err != nil {
		t.Fatal(err)
	}
	x.m = session.New(session.Config{Backend: x.fb, Filters: []session.TXFilter{x.p}, OnRX: func(id string, d []byte) { x.p.ObserveRX(id, d); x.rx.Add(int64(len(d))) }, OnClosed: x.p.Forget, Logger: quiet()})
	t.Cleanup(func() { _ = x.m.Shutdown(context.Background()) })
	s, err := x.m.EnsureSerial(ctxb, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	x.sid = s.ID
	return x
}

func (x *e2e) send(data string) error {
	return x.m.Send(ctxb, x.sid, contracts.TXRequest{Data: []byte(data), Principal: web})
}

func (x *e2e) typeKeys(t *testing.T, s string) error {
	t.Helper()
	for i := 0; i < len(s)-1; i++ {
		if err := x.send(s[i : i+1]); err != nil {
			t.Fatalf("key %q: %v", s[i], err)
		}
	}
	return x.send(s[len(s)-1:])
}

func (x *e2e) wantTX(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for string(x.fb.TX(x.aid)) != want {
		if time.Now().After(deadline) {
			t.Fatalf("device got %q, want %q", x.fb.TX(x.aid), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (x *e2e) event(t *testing.T, typ string) contracts.Event {
	t.Helper()
	timeout := time.After(2 * time.Second)
	for {
		select {
		case ev := <-x.ev.c:
			if ev.Type == typ {
				return ev
			}
		case <-timeout:
			t.Fatalf("no %s event", typ)
		}
	}
}

func code(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

// The exact reported scenario with an admin-configured hard block: WEB
// keystrokes reach the device, the terminator never does, the block is
// audited, every further Enter is blocked as well, and ^U recovers.
func TestE2EUnknownVendorWebBlock(t *testing.T) {
	var def contracts.RiskRule
	reg, _ := vendor.Load(vendor.Options{Logger: quiet()})
	for _, r := range reg.RiskRules("fortinet") {
		if r.ID == "vendor.fortinet.factory-reset" {
			def = r
		}
	}
	def.Action = contracts.RiskBlock // the user overrode confirm -> block
	x := newE2E(t, riskRow{RiskRule: def, Origin: "vendor"})
	err := x.typeKeys(t, "execute factoryreset full\r")
	if code(err) != contracts.ErrRiskBlocked {
		t.Fatalf("want risk_blocked, got %v", err)
	}
	x.wantTX(t, "execute factoryreset full") // nothing past the terminator
	ev := x.event(t, "risk.blocked")
	if ev.Category != "risk" || ev.SessionID != x.sid || ev.AdapterID != x.aid || ev.Source != contracts.SourceWeb ||
		ev.Data["rule_id"] != "vendor.fortinet.factory-reset" || ev.Data["command"] != "execute factoryreset full" {
		t.Fatalf("event %+v", ev)
	}
	if err := x.send("\r"); code(err) != contracts.ErrRiskBlocked {
		t.Fatalf("second Enter: %v", err)
	}
	x.event(t, "risk.blocked")
	if err := x.send("\x15"); err != nil {
		t.Fatalf("clear line: %v", err)
	}
	// Until the device's echo confirms the erase, the old text may still be
	// on its line (^U is ignored by some prompts): still refused.
	if err := x.send("\r"); code(err) != contracts.ErrRiskBlocked {
		t.Fatalf("Enter before echo: %v", err)
	}
	x.echo(t, "\r\x1b[KFGT # ")
	if err := x.typeKeys(t, "get system status\r"); err != nil {
		t.Fatalf("after ^U: %v", err)
	}
	x.wantTX(t, "execute factoryreset full\x15get system status\r")
	// Paste of the whole line: zero bytes reach the device.
	if err := x.send("execute factoryreset full\r"); code(err) != contracts.ErrRiskBlocked {
		t.Fatalf("paste: %v", err)
	}
	x.wantTX(t, "execute factoryreset full\x15get system status\r")
}

// Default (confirm) behaviour: the Enter is held, "Run anyway" (approve)
// releases it exactly once, Cancel (^U) discards it.
func TestE2EUnknownVendorWebConfirm(t *testing.T) {
	x := newE2E(t)
	err := x.typeKeys(t, "execute factoryreset full\r")
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrApprovalRequired || ce.Details["mode"] != risk.ModeConfirm || ce.Details["confirm_phrase"] != "RUN" {
		t.Fatalf("want confirm prompt, got %v", err)
	}
	id, _ := ce.Details["approval_id"].(string)
	x.wantTX(t, "execute factoryreset full")
	ev := x.event(t, "risk.approval_requested")
	if ev.Data["approval_id"] != id || ev.AdapterID != x.aid {
		t.Fatalf("event %+v", ev)
	}
	if _, err := x.p.Approvals().Approve(ctxb, id, "anonymous@WEB"); err != nil {
		t.Fatal(err)
	}
	x.wantTX(t, "execute factoryreset full\r")
	time.Sleep(50 * time.Millisecond)
	x.wantTX(t, "execute factoryreset full\r") // exactly once

	// Cancel path.
	err = x.typeKeys(t, "execute factoryreset\r")
	if !errors.As(err, &ce) || ce.Code != contracts.ErrApprovalRequired {
		t.Fatalf("second confirm: %v", err)
	}
	id2, _ := ce.Details["approval_id"].(string)
	if err := x.send("\x15"); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if a, _ := x.p.Approvals().Get(ctxb, id2); a.State != contracts.ApprovalDenied || !strings.HasPrefix(a.DecidedBy, "withdrawn:") {
		t.Fatalf("approval %+v", a)
	}
	// No echo confirms the erase: the next Enter asks again, nothing is sent.
	if err := x.send("\r"); code(err) != contracts.ErrApprovalRequired {
		t.Fatalf("Enter after unconfirmed cancel: %v", err)
	}
	if err := x.send("\x15"); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	x.echo(t, "\r\x1b[KFGT # ")
	if err := x.send("\r"); err != nil {
		t.Fatalf("Enter after echoed cancel: %v", err)
	}
	x.wantTX(t, "execute factoryreset full\rexecute factoryreset\x15\x15\r")
}

// echo injects device output and waits until the policy has observed it.
func (x *e2e) echo(t *testing.T, s string) {
	t.Helper()
	want := x.rx.Load() + int64(len(s))
	if err := x.fb.InjectRX(x.aid, []byte(s)); err != nil {
		t.Fatal(err)
	}
	x.waitRX(t, want)
}

func (x *e2e) waitRX(t *testing.T, want int64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for x.rx.Load() < want {
		if time.Now().After(deadline) {
			t.Fatalf("RX observed %d, want %d", x.rx.Load(), want)
		}
		time.Sleep(time.Millisecond)
	}
}
