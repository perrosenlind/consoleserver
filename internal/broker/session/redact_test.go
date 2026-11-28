package session

import (
	"bytes"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/redact"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const canary = "hunter2-CANARY"

func txText(fs []contracts.Frame) string {
	var b bytes.Buffer
	for _, f := range fs {
		if f.Dir == contracts.DirTX {
			b.Write(f.Data)
		}
	}
	return b.String()
}

func typeKeys(t *testing.T, e *env, id, client, s string) {
	t.Helper()
	for i := 0; i < len(s); i++ {
		if err := e.m.Send(ctxb, id, contracts.TXRequest{Data: []byte{s[i]}, Principal: web(client)}); err != nil {
			t.Fatal(err)
		}
	}
}

// Regression: a password typed after a device prompt must never be visible
// to other clients, neither live nor in the tail replay of a later attach,
// while the log writer still receives the raw TX (it redacts it itself).
func TestTXViewRedactsReplayAndFanOut(t *testing.T) {
	view := redact.NewRedactor(redact.Config{})
	e := newEnv(t, func(c *Config) { c.TXView = view })
	s := e.open(t)
	// A second, live WEB client attached before the secret is typed.
	other, err := e.m.Attach(ctxb, s.ID, web("other"), 0, true)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	_ = e.fb.InjectRX(adapter, []byte("\r\nrouter login: admin\r\nPassword: "))
	collect(t, other, func(f []contracts.Frame) bool { return strings.Contains(rxText(f), "Password: ") })

	typeKeys(t, e, s.ID, "typist", canary+"\r")
	live := collect(t, other, func(f []contracts.Frame) bool { return strings.Contains(txText(f), "\r") })
	if strings.Contains(txText(live), "hunter2") {
		t.Fatalf("live fan-out leaked the secret: %q", txText(live))
	}
	if !strings.Contains(txText(live), "«redacted»") {
		t.Fatalf("expected the redacted line, got %q", txText(live))
	}
	// Keystrokes of a non-secret line arrive as one completed line.
	typeKeys(t, e, s.ID, "typist", "show ver\r")
	collect(t, other, func(f []contracts.Frame) bool { return strings.Contains(txText(f), "show ver") })

	// A reloaded page (WEB, from_seq 0 → tail replay).
	replay, err := e.m.Attach(ctxb, s.ID, web("late"), 0, true)
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	got := collect(t, replay, func(f []contracts.Frame) bool { return strings.Contains(txText(f), "show ver") })
	if strings.Contains(txText(got), "hunter2") || !strings.Contains(txText(got), "«redacted»") {
		t.Fatalf("replay leaked or lost lines: %q", txText(got))
	}
	for _, f := range got {
		if f.Dir == contracts.DirTX && len(f.Data) == 1 {
			t.Fatalf("keystroke-level TX frame in the ring: %+v", f)
		}
	}
	// Explicit seq replay of the whole ring too.
	live2, _ := e.m.Session(s.ID)
	all, _, _ := live2.Ring().Read(0, 0)
	if strings.Contains(txText(all), "hunter2") {
		t.Fatal("ring holds the secret")
	}
	// The log sink got the raw bytes (logwriter applies its own redactor).
	sink := e.logs.last()
	sink.mu.Lock()
	raw := txText(sink.frames)
	sink.mu.Unlock()
	if !strings.Contains(raw, canary) {
		t.Fatalf("log sink must receive raw TX for its own redaction: %q", raw)
	}
}

// The pending partial line is flushed (redacted) into the ring on close and
// the view state is forgotten.
func TestTXViewFlushOnClose(t *testing.T) {
	view := redact.NewRedactor(redact.Config{})
	e := newEnv(t, func(c *Config) { c.TXView = view })
	s := e.open(t)
	sub, _ := e.m.Attach(ctxb, s.ID, web("watch"), 0, false)
	typeKeys(t, e, s.ID, "typist", "partial")
	if err := e.m.CloseSession(ctxb, s.ID, web("typist")); err != nil {
		t.Fatal(err)
	}
	got := collect(t, sub, func(f []contracts.Frame) bool { return hasEvent(f, contracts.EvClosed) != nil })
	if txText(got) != "partial" {
		t.Fatalf("flushed line: %q", txText(got))
	}
	if view.Sessions() != 0 {
		t.Fatal("view state not forgotten")
	}
}

// Without a TXView the ring keeps raw TX (development default).
func TestNoTXViewKeepsRawTX(t *testing.T) {
	e := newEnv(t, nil)
	s := e.open(t)
	sub, _ := e.m.Attach(ctxb, s.ID, web("watch"), 0, false)
	typeKeys(t, e, s.ID, "typist", "ab")
	got := collect(t, sub, func(f []contracts.Frame) bool { return txText(f) == "ab" })
	if len(got) < 2 {
		t.Fatal(got)
	}
}
