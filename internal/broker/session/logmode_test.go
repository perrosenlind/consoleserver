package session

import (
	"context"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func snapLog(t *testing.T, e *env, id string) (bool, contracts.LoggingMode, string) {
	t.Helper()
	s, err := e.m.GetSession(ctxb, id)
	if err != nil {
		t.Fatal(err)
	}
	return s.Logging, s.LoggingMode, s.LoggingReason
}

func loggingEvents(t *testing.T, e *env, id string) []string {
	t.Helper()
	sess, _ := e.m.Session(id)
	var out []string
	for _, ev := range ringEvents(sess, contracts.EvLoggingChanged) {
		out = append(out, ev.Data["reason"].(string))
	}
	return out
}

// Regression (found on the device): {"enabled":false} returned 200 but an
// attached interactive client kept logging on. Logging is now tri-state:
// explicit off overrides the interactive auto rule until re-enabled or set
// back to auto; adapter background_logging still forces it on.
func TestLoggingTriState(t *testing.T) {
	bg := false
	resolver := resolverFunc(func(ctx context.Context, id string) (AdapterInfo, error) {
		return AdapterInfo{ID: id, Key: id, Settings: contracts.DefaultSerialSettings(), BackgroundLogging: bg}, nil
	})
	e := newEnv(t, func(c *Config) { c.Adapters = resolver })
	s := e.open(t)
	if on, mode, reason := snapLog(t, e, s.ID); on || mode != contracts.LoggingAuto || reason != contracts.LogReasonOff {
		t.Fatal(on, mode, reason)
	}
	w, _ := e.m.Attach(ctxb, s.ID, web("w"), 0, true)
	defer w.Close()
	if on, _, reason := snapLog(t, e, s.ID); !on || reason != contracts.LogReasonInteractive {
		t.Fatal("auto + interactive", on, reason)
	}
	// The user stops logging from the terminal.
	if err := e.m.SetLogging(ctxb, s.ID, false, web("w")); err != nil {
		t.Fatal(err)
	}
	if on, mode, reason := snapLog(t, e, s.ID); on || mode != contracts.LoggingOff || reason != contracts.LogReasonOff {
		t.Fatal("explicit off must override the interactive client", on, mode, reason)
	}
	if !e.logs.last().closed {
		t.Fatal("log not closed")
	}
	// A second interactive client does not re-enable it.
	w2, _ := e.m.Attach(ctxb, s.ID, web("w2"), 0, true)
	if on, _, _ := snapLog(t, e, s.ID); on {
		t.Fatal("re-enabled by attach")
	}
	w2.Close()
	// Re-enable explicitly, then back to auto.
	_ = e.m.SetLogging(ctxb, s.ID, true, web("w"))
	if on, mode, reason := snapLog(t, e, s.ID); !on || mode != contracts.LoggingOn || reason != contracts.LogReasonExplicit {
		t.Fatal(on, mode, reason)
	}
	if err := e.m.SetLoggingMode(ctxb, s.ID, contracts.LoggingAuto, web("w")); err != nil {
		t.Fatal(err)
	}
	if on, _, reason := snapLog(t, e, s.ID); !on || reason != contracts.LogReasonInteractive {
		t.Fatal(on, reason)
	}
	if err := e.m.SetLoggingMode(ctxb, s.ID, "maybe", web("w")); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if err := e.m.SetLoggingMode(ctxb, "nope", contracts.LoggingOn, web("w")); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	// Background logging on the adapter forces logging even when off.
	_ = e.m.SetLoggingMode(ctxb, s.ID, "", web("w")) // "" = auto
	_ = e.m.SetLogging(ctxb, s.ID, false, web("w"))
	bg = true
	e.m.UpdateAdapter(AdapterInfo{ID: adapter, BackgroundLogging: true})
	if on, mode, reason := snapLog(t, e, s.ID); !on || mode != contracts.LoggingOff || reason != contracts.LogReasonBackground {
		t.Fatal("background must force on", on, mode, reason)
	}
	// Every change of the effective reason was announced in the ring.
	want := []string{contracts.LogReasonInteractive, contracts.LogReasonOff, contracts.LogReasonExplicit,
		contracts.LogReasonInteractive, contracts.LogReasonOff, contracts.LogReasonBackground}
	got := loggingEvents(t, e, s.ID)
	if len(got) != len(want) {
		t.Fatalf("events %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("events %v want %v", got, want)
		}
	}
}

// Without a log factory the mode and reason are still reported.
func TestLoggingModeWithoutLogs(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.Logs = nil })
	s := e.open(t)
	_ = e.m.SetLogging(ctxb, s.ID, true, web("w"))
	if on, mode, reason := snapLog(t, e, s.ID); on || mode != contracts.LoggingOn || reason != contracts.LogReasonExplicit {
		t.Fatal(on, mode, reason)
	}
	if len(loggingEvents(t, e, s.ID)) != 1 {
		t.Fatal("event")
	}
}
