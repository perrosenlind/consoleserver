package configmgmt

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// chanSub is a hand-fed subscription for terminal unit tests.
type chanSub struct{ ch chan contracts.Frame }

func (c chanSub) Frames() <-chan contracts.Frame { return c.ch }
func (c chanSub) Close() error                   { return nil }

func newTestTerm(t *testing.T) (*terminal, chan contracts.Frame) {
	ch := make(chan contracts.Frame, 16)
	return &terminal{sub: chanSub{ch}, proc: mustCompile(t, CiscoIOSProcedure()), pace: Pacing{}.withDefaults(contracts.KindSSH)}, ch
}

func TestTerminalIngest(t *testing.T) {
	term, _ := newTestTerm(t)
	if rx, err := term.ingest(contracts.Frame{Dir: contracts.DirRX}); rx || err != nil {
		t.Error("empty rx")
	}
	if rx, err := term.ingest(contracts.Frame{Dir: contracts.DirEvent}); rx || err != nil {
		t.Error("nil event")
	}
	if rx, _ := term.ingest(contracts.Frame{Dir: contracts.DirTX, Data: []byte("R1#")}); rx || len(term.tail) != 0 {
		t.Error("TX frames must be ignored")
	}
	if _, err := term.ingest(contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvClosed}}); err == nil || !term.closed {
		t.Error("closed")
	}
	if _, err := term.ingest(contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvGap, Count: 3}}); err != nil || !term.lost || !strings.Contains(term.lostMsg, "3") {
		t.Error("gap")
	}
	if _, err := term.ingest(contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvBookmark}}); err != nil {
		t.Error("other events ignored")
	}
	// Tail stays bounded and cut at a line boundary.
	line := strings.Repeat("x", 99) + "\n"
	for i := 0; i < 2*maxTail/len(line); i++ {
		term.ingest(contracts.Frame{Dir: contracts.DirRX, Data: []byte(line)})
	}
	if len(term.tail) > maxTail || term.tail[0] != 'x' || len(term.tail)%len(line) != 0 {
		t.Errorf("tail %d", len(term.tail))
	}
	// Sink write failure.
	term.sink, term.sinkMax = failWriter{}, 1<<20
	if _, err := term.ingest(contracts.Frame{Dir: contracts.DirRX, Data: []byte("a")}); errCode(err) != contracts.ErrInternal {
		t.Errorf("sink err %v", err)
	}
}

func TestTerminalWait(t *testing.T) {
	ctx := context.Background()
	term, ch := newTestTerm(t)
	// Stream ended.
	close(ch)
	if err := term.waitPrompt(ctx, time.Second); err == nil || !strings.Contains(err.Error(), "ended") {
		t.Errorf("%v", err)
	}
	term, ch = newTestTerm(t)
	// Idle timeout.
	err := term.wait(ctx, waitOpts{timeout: time.Second, idle: 30 * time.Millisecond, cond: func() bool { return false }, what: "x"})
	if err == nil || !strings.Contains(err.Error(), "no output") {
		t.Errorf("%v", err)
	}
	// Idle timer is reset by data; then the overall timeout fires.
	fed := make(chan struct{})
	go func(ch chan contracts.Frame) {
		defer close(fed)
		for i := 0; i < 6; i++ {
			ch <- contracts.Frame{Dir: contracts.DirRX, Data: []byte("x")}
			time.Sleep(15 * time.Millisecond)
		}
	}(ch)
	err = term.wait(ctx, waitOpts{timeout: 80 * time.Millisecond, idle: 40 * time.Millisecond, cond: func() bool { return false }, what: "x"})
	if err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Errorf("%v", err)
	}
	<-fed
	// Context cancelled.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := term.waitPrompt(cctx, time.Second); err != context.Canceled {
		t.Errorf("%v", err)
	}
	// Settle restarts when more data follows the condition.
	term, ch = newTestTerm(t)
	ch <- contracts.Frame{Dir: contracts.DirRX, Data: []byte("R1#")}
	ch <- contracts.Frame{Dir: contracts.DirRX, Data: []byte("\nmore\nR1#")}
	if err := term.wait(ctx, waitOpts{timeout: time.Second, settle: 20 * time.Millisecond, cond: term.atPrompt, what: "p"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(term.output(), "more") {
		t.Error("settle should have consumed trailing data")
	}
	if err := sleepCtx(cctx, time.Second); err == nil {
		t.Error("sleepCtx cancelled")
	}
	if err := sleepCtx(ctx, 0); err != nil {
		t.Error(err)
	}
}

func TestTerminalChunkedSendError(t *testing.T) {
	b := newFakeBroker()
	b.add("s", contracts.KindSerial, newCiscoTerm(newCiscoDev()))
	c := mustCompile(t, CiscoIOSProcedure())
	term, err := openTerminal(context.Background(), b, "s", rest, c, Pacing{ChunkSize: 2, CharDelay: contracts.Duration(time.Millisecond)})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	b.sendErr = func(string, string) error {
		n++
		if n == 2 {
			return contracts.Errf(contracts.ErrTXDenied, "x")
		}
		return nil
	}
	if err := term.sendLine(context.Background(), "hostname"); errCode(err) != contracts.ErrTXDenied {
		t.Errorf("%v", err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	b.sendErr = nil
	if err := term.sendLine(cctx, "hostname"); err == nil {
		t.Error("cancelled chunk delay")
	}
	if err := term.detectPrompt(cctx, time.Second); err == nil {
		t.Error("cancelled detect")
	}
}

func TestNetDialer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback listener:", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.Write([]byte("SSH-2.0-test\r\n"))
			time.Sleep(100 * time.Millisecond)
			c.Close()
		}
	}()
	h := newHarness(t)
	res := h.svc.verify(ctxT(t), nil, []Check{{Type: CheckSSH, Target: ln.Addr().String()}}, time.Millisecond)
	if !res.OK {
		t.Errorf("%+v", res)
	}
}

func TestStoreConstructorsFail(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	os.WriteFile(f, []byte("x"), 0o644)
	if _, err := NewFSConfigStore(f); err == nil {
		t.Error("fs store under a file")
	}
	if _, err := NewFileChangeStore(filepath.Join(f, "sub")); err == nil {
		t.Error("change store under a file")
	}
	if err := writeJSONAtomic(filepath.Join(f, "x.json"), 1); err == nil {
		t.Error("write under file")
	}
	if err := writeJSONAtomic(filepath.Join(t.TempDir(), "x.json"), func() {}); err == nil {
		t.Error("unencodable value")
	}
}

func TestListErrorsWhenStoresVanish(t *testing.T) {
	h := newHarness(t)
	os.RemoveAll(h.changes.dir)
	if _, err := h.svc.ListChanges(ctxT(t), "", "", 0); err == nil {
		t.Error("changes dir gone")
	}
	os.RemoveAll(h.configs.root)
	if _, err := h.configs.List(ctxT(t), "", "", 0); err == nil {
		t.Error("configs dir gone")
	}
	if _, err := h.configs.Put(ctxT(t), ConfigMeta{DeviceID: "r1", Reason: ReasonManual}, strings.NewReader("x")); err == nil {
		t.Error("put without temp dir")
	}
}

func TestEmitWithoutSink(t *testing.T) {
	h := newHarness(t, func(h *harness) { h.deps.Events = nil })
	h.svc.emit(context.Background(), "info", "x", "m", "d", "s", nil) // must not panic
	if rollbackStrategy(mustCompile(t, Procedure{Vendor: "x", Prompt: "#", Deploy: DeploySpec{DefaultStrategy: StrategyMerge, Strategies: []Strategy{StrategyMerge}}})) != StrategyMerge {
		t.Error("rollback strategy defaults to deploy default")
	}
}
