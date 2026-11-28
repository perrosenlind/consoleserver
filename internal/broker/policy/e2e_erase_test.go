package policy

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// device emulates a console prompt behind the fake agent: it consumes the
// TX the session writes, keeps an input line, echoes like a terminal and
// records submitted lines. Like a FortiGate login prompt it IGNORES ^U
// (and ^C) and only honours DEL/BS.
type device struct {
	x      *e2e
	prompt string

	mu        sync.Mutex
	line      []byte
	submitted []string
	done      int // TX bytes consumed
	sent      int64
	stop      chan struct{}
	stopped   chan struct{}
}

func newDevice(t *testing.T, x *e2e, prompt string) *device {
	t.Helper()
	d := &device{x: x, prompt: prompt, stop: make(chan struct{}), stopped: make(chan struct{})}
	d.out(t, "\r\n"+prompt)
	go d.run()
	t.Cleanup(func() { close(d.stop); <-d.stopped })
	return d
}

func (d *device) out(t *testing.T, s string) {
	if t != nil {
		t.Helper()
	}
	d.mu.Lock()
	d.sent += int64(len(s))
	d.mu.Unlock()
	_ = d.x.fb.InjectRX(d.x.aid, []byte(s))
}

func (d *device) run() {
	defer close(d.stopped)
	for {
		select {
		case <-d.stop:
			return
		case <-time.After(time.Millisecond):
		}
		tx := d.x.fb.TX(d.x.aid)
		d.mu.Lock()
		next := tx[d.done:]
		d.done = len(tx)
		var echo strings.Builder
		for _, c := range next {
			switch {
			case c == 0x7f || c == 0x08:
				if len(d.line) > 0 {
					d.line = d.line[:len(d.line)-1]
					echo.WriteString("\b \b")
				}
			case c == '\r':
				d.submitted = append(d.submitted, string(d.line))
				d.line = d.line[:0]
				echo.WriteString("\r\n" + d.prompt)
			case c < 0x20: // ^U, ^C ...: ignored, no echo
			default:
				d.line = append(d.line, c)
				echo.WriteByte(c)
			}
		}
		d.mu.Unlock()
		if echo.Len() > 0 {
			d.out(nil, echo.String())
		}
	}
}

// settle waits until the device consumed every TX byte and the policy
// observed every byte of its echo.
func (d *device) settle(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		d.mu.Lock()
		ok := d.done == len(d.x.fb.TX(d.x.aid))
		sent := d.sent
		d.mu.Unlock()
		if ok && d.x.rx.Load() >= sent {
			time.Sleep(3 * time.Millisecond) // the emulator may be mid-echo
			d.mu.Lock()
			again := d.done == len(d.x.fb.TX(d.x.aid)) && d.x.rx.Load() >= d.sent
			d.mu.Unlock()
			if again {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("device did not settle")
		}
		time.Sleep(time.Millisecond)
	}
}

func (d *device) state() (string, []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return string(d.line), append([]string(nil), d.submitted...)
}

func (x *e2e) typeSettled(t *testing.T, d *device, s string) error {
	t.Helper()
	var err error
	for i := 0; i < len(s); i++ {
		err = x.send(s[i : i+1])
		d.settle(t)
		if err != nil && i < len(s)-1 {
			t.Fatalf("key %q: %v", s[i], err)
		}
	}
	return err
}

func details(t *testing.T, err error, want contracts.ErrorCode) map[string]any {
	t.Helper()
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != want {
		t.Fatalf("want %s, got %v", want, err)
	}
	return ce.Details
}

func noFactoryReset(t *testing.T, sub []string) {
	t.Helper()
	for _, l := range sub {
		if strings.Contains(l, "factoryreset") {
			t.Fatalf("device executed %q (submitted %q)", l, sub)
		}
	}
}

// The field bug: at a FortiGate login prompt (ignores ^U) the user types a
// risky line and Enter (confirm prompt), clicks Cancel, then Enter again.
// The device must never receive that Enter while it still holds the line.
func TestE2ECancelOnDeviceIgnoringCtrlU(t *testing.T) {
	x := newE2E(t)
	dev := newDevice(t, x, "FGT-LAB-A login: ")
	dev.settle(t)
	err := x.typeSettled(t, dev, "execute factoryreset\r")
	det := details(t, err, contracts.ErrApprovalRequired)
	if det["mode"] != risk.ModeConfirm || det["line_erase"] != risk.DefaultLineErase || det["line_length"] != 20 {
		t.Fatalf("details %+v", det)
	}
	id1, _ := det["approval_id"].(string)
	if line, sub := dev.state(); line != "execute factoryreset" || len(sub) != 0 {
		t.Fatalf("device line %q submitted %q", line, sub)
	}

	// 1. An old client's Cancel (^U only): withdrawn, but the device
	// ignored it and still holds the text -> the next Enter asks again.
	if err := x.send("\x15"); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	dev.settle(t)
	if a, _ := x.p.Approvals().Get(ctxb, id1); a.State != contracts.ApprovalDenied || !strings.HasPrefix(a.DecidedBy, "withdrawn:") {
		t.Fatalf("approval %+v", a)
	}
	err = x.send("\r")
	det = details(t, err, contracts.ErrApprovalRequired)
	if det["command"] != "execute factoryreset" {
		t.Fatalf("re-prompt details %+v", det)
	}
	id2, _ := det["approval_id"].(string)
	dev.settle(t)
	_, sub := dev.state()
	noFactoryReset(t, sub)

	// 2. The fixed Cancel: the erase bytes of the refusal (DEL per char,
	// then ^U). The device honours DEL and echoes it.
	erase := risk.EraseBytes(det["line_erase"].(string), det["line_length"].(int), 0)
	if err := x.m.Send(ctxb, x.sid, contracts.TXRequest{Data: erase, Principal: web}); err != nil {
		t.Fatalf("erase: %v", err)
	}
	dev.settle(t)
	if a, _ := x.p.Approvals().Get(ctxb, id2); a.State != contracts.ApprovalDenied {
		t.Fatalf("second approval %+v", a)
	}
	if line, _ := dev.state(); line != "" {
		t.Fatalf("device line after erase %q", line)
	}
	// The echo confirmed the line is empty: Enter passes harmlessly.
	if err := x.send("\r"); err != nil {
		t.Fatalf("Enter on empty line: %v", err)
	}
	dev.settle(t)
	_, sub = dev.state()
	if len(sub) != 1 || sub[0] != "" {
		t.Fatalf("submitted %q", sub)
	}
	noFactoryReset(t, sub)
	// Normal work continues.
	if err := x.typeSettled(t, dev, "admin\r"); err != nil {
		t.Fatal(err)
	}
	if _, sub = dev.state(); sub[len(sub)-1] != "admin" {
		t.Fatalf("submitted %q", sub)
	}
}

// Broker restart: the device line already holds a risky command typed
// before the restart; the new filter never saw those keystrokes, only the
// device's output. A bare Enter must be checked against the device line.
func TestE2EBareEnterCheckedAgainstDeviceLine(t *testing.T) {
	x := newE2E(t)
	dev := newDevice(t, x, "FGT-LAB-A login: ")
	dev.mu.Lock()
	dev.line = []byte("execute factoryreset") // typed before the restart
	dev.mu.Unlock()
	dev.out(t, "execute factoryreset") // its echo, as the ring replays it
	dev.settle(t)
	err := x.send("\r")
	det := details(t, err, contracts.ErrApprovalRequired)
	if det["command"] != "execute factoryreset" || det["line_length"] != 20 {
		t.Fatalf("details %+v", det)
	}
	dev.settle(t)
	_, sub := dev.state()
	noFactoryReset(t, sub)
	if string(x.fb.TX(x.aid)) != "" {
		t.Fatalf("TX %q", x.fb.TX(x.aid))
	}
}

// A device linked to a Fortinet inventory record reports the FortiOS erase
// mode (DEL only, from the vendor profile).
func TestLineEraseFromVendorProfile(t *testing.T) {
	f := newBare(t)
	f.linkDevice(t, "FGT-LAB-A", "fortinet")
	d := typeLine(t, f.p, f.info(), "execute factoryreset\r")
	if d.Action != session.NeedsApproval || d.Err == nil || d.Err.Details["line_erase"] != risk.EraseDel {
		t.Fatalf("%+v", d)
	}
	if got := f.p.lineErase(risk.Target{Vendor: "cisco"}); got != risk.EraseCtrlU {
		t.Fatal(got)
	}
	if got := f.p.lineErase(risk.Target{Vendor: "juniper"}); got != risk.DefaultLineErase {
		t.Fatal(got)
	}
	if got := f.p.lineErase(risk.Target{}); got != risk.DefaultLineErase {
		t.Fatal(got)
	}
	if got := (&Policy{}).lineErase(risk.Target{Vendor: "fortinet"}); got != risk.DefaultLineErase {
		t.Fatal(got)
	}
}
