package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/store"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// The device bug: after a broker restart (agent restarted too) a web pane
// attaching to the restored session got an empty ring (only a count-less
// agent_restarted gap) and showed a blank terminal. With a ring snapshot the
// restored session replays the output from before the restart.
func TestRestoreReplaysRingSnapshotToWeb(t *testing.T) {
	dir := t.TempDir()
	e := newEnv(t, func(c *Config) { c.RingDir = dir })
	s := e.open(t)
	_ = e.fb.InjectRX(adapter, []byte("banner\r\nswitch login: "))
	sess, _ := e.m.Session(s.ID)
	eventually(t, "rx", func() bool { return strings.Contains(rxText(sess.Ring().Snapshot()), "login: ") })
	// A live web client must see the stream end without EvClosed (it is a
	// suspend, not a close) so it reconnects after the restart.
	live, err := e.m.Attach(ctxb, s.ID, web("live"), 0, true)
	if err != nil {
		t.Fatal(err)
	}
	head := sess.Ring().HeadSeq()
	if err := e.m.Shutdown(ctxb); err != nil {
		t.Fatal(err)
	}
	var lastLive uint64
	for f := range live.Frames() {
		if f.Dir == contracts.DirEvent && f.Event.Type == contracts.EvClosed {
			t.Fatal("suspend delivered EvClosed")
		}
		lastLive = f.Seq
	}
	if fi, err := os.Stat(ringSnapPath(dir, s.ID)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal(fi, err)
	}
	e.fb.Restart() // upgrade restarts the agent too: its ring is gone

	m2 := New(Config{Backend: e.fb, Store: e.st, Logs: e.logs.factory, Now: e.clock.Now, SweepInterval: time.Hour, RingDir: dir})
	defer m2.Shutdown(ctxb)
	if ids, err := m2.Restore(ctxb); err != nil || len(ids) != 1 {
		t.Fatal(ids, err)
	}
	if _, err := os.Stat(ringSnapPath(dir, s.ID)); !os.IsNotExist(err) {
		t.Fatal("snapshot not consumed", err)
	}
	// The agent_restarted gap arrives asynchronously on the port stream, so
	// wait for the head to move past the restored history.
	eventually(t, "restart gap appended", func() bool {
		got, _ := m2.GetSession(ctxb, s.ID)
		return got.HeadSeq > head
	})
	// New pane (first attach in the page): history, then the restart gap.
	sub, err := m2.Attach(ctxb, s.ID, web("w2"), 0, true)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	fs := collect(t, sub, func(fs []contracts.Frame) bool { return hasEvent(fs, contracts.EvAttach) != nil })
	if !strings.Contains(rxText(fs), "switch login: ") {
		t.Fatalf("history not replayed: %q", rxText(fs))
	}
	var prev uint64
	for _, f := range fs {
		if f.Seq <= prev {
			t.Fatalf("seq %d after %d", f.Seq, prev)
		}
		prev = f.Seq
		if f.Dir == contracts.DirEvent && f.Event.Type == contracts.EvGap {
			if f.Event.Data["reason"] != "agent_restarted" || f.Seq <= head {
				t.Fatalf("unexpected gap %+v at %d", f.Event, f.Seq)
			}
		}
	}
	// Reconnect of the live client with its last seq: no duplicates, no ring gap.
	re, err := m2.Attach(ctxb, s.ID, web("live"), lastLive, true)
	if err != nil {
		t.Fatal(err)
	}
	defer re.Close()
	rs := collect(t, re, func(fs []contracts.Frame) bool { return hasEvent(fs, contracts.EvAttach) != nil })
	if rs[0].Seq != lastLive+1 {
		t.Fatalf("resume started at %d, want %d", rs[0].Seq, lastLive+1)
	}
	for _, f := range rs {
		if f.Dir == contracts.DirEvent && f.Event.Type == contracts.EvGap && f.Event.Data["reason"] != "agent_restarted" {
			t.Fatalf("resume gap %+v", f.Event)
		}
	}
}

func TestRestoreCrashDropsStaleSnapshot(t *testing.T) {
	dir := t.TempDir()
	e := newEnv(t, func(c *Config) { c.RingDir = dir })
	s := e.open(t)
	rec, err := e.st.GetSession(ctxb, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	// A snapshot left over from an earlier clean stop, then a crash.
	if err := saveRingSnapshot(dir, s.ID, []contracts.Frame{{Seq: 1, Dir: contracts.DirRX, Data: []byte("old")}}); err != nil {
		t.Fatal(err)
	}
	rec.State = contracts.SessionActive
	m2store := store.NewMemory()
	_ = m2store.SaveSession(ctxb, rec)
	e.m.Shutdown(ctxb)
	m2 := New(Config{Backend: e.fb, Store: m2store, Logs: e.logs.factory, Now: e.clock.Now, SweepInterval: time.Hour, RingDir: dir})
	defer m2.Shutdown(ctxb)
	if ids, err := m2.Restore(ctxb); err != nil || len(ids) != 1 {
		t.Fatal(ids, err)
	}
	if _, err := os.Stat(ringSnapPath(dir, s.ID)); !os.IsNotExist(err) {
		t.Fatal("stale snapshot kept", err)
	}
	sess, _ := m2.Session(s.ID)
	if strings.Contains(rxText(sess.Ring().Snapshot()), "old") {
		t.Fatal("crash restore replayed a stale snapshot")
	}
}

func TestRingSnapshotFile(t *testing.T) {
	dir := t.TempDir()
	frames := []contracts.Frame{
		{Seq: 7, TS: 1, Dir: contracts.DirRX, Data: []byte("abc")},
		{Seq: 8, TS: 2, Dir: contracts.DirTX, Data: []byte("show «redacted»\n"), Source: contracts.SourceWeb, Client: "c1"},
		{Seq: 9, TS: 3, Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvAttach, Message: "m"}},
		{Seq: 10, Dir: "bogus"}, // unencodable: skipped
	}
	if err := saveRingSnapshot(dir, "s_1/../x", frames); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "s_1____x.ring")); err != nil {
		t.Fatal("id not sanitized", err)
	}
	got, err := loadRingSnapshot(dir, "s_1/../x", 0)
	if err != nil || len(got) != 3 || got[1].Client != "c1" || string(got[1].Data) != "show «redacted»\n" || got[2].Event.Type != contracts.EvAttach {
		t.Fatalf("%+v %v", got, err)
	}
	// Bounded: only the newest frames are kept.
	got, _ = loadRingSnapshot(dir, "s_1/../x", 1)
	if len(got) != 1 || got[0].Seq != 9 {
		t.Fatalf("%+v", got)
	}
	// Missing file.
	if got, err := loadRingSnapshot(dir, "nope", 0); got != nil || err != nil {
		t.Fatal(got, err)
	}
	// Bad header.
	_ = os.WriteFile(ringSnapPath(dir, "bad"), []byte("garbage"), 0o600)
	if _, err := loadRingSnapshot(dir, "bad", 0); err == nil {
		t.Fatal("bad header accepted")
	}
	// Truncated tail keeps the decoded prefix.
	p := ringSnapPath(dir, "s_1/../x")
	b, _ := os.ReadFile(p)
	_ = os.WriteFile(p, b[:len(b)-3], 0o600)
	if got, err := loadRingSnapshot(dir, "s_1/../x", 0); err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
	// Unreadable path (a directory) is an error, and remove is a no-op without a dir.
	_ = os.Mkdir(ringSnapPath(dir, "isdir"), 0o700)
	if _, err := loadRingSnapshot(dir, "isdir", 0); err == nil {
		t.Fatal("directory accepted")
	}
	removeRingSnapshot("", "x")
	removeRingSnapshot(dir, "s_1/../x")
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	// Save into an unwritable location fails.
	_ = os.WriteFile(p+"-file", nil, 0o600)
	if err := saveRingSnapshot(filepath.Join(p+"-file", "sub"), "x", nil); err == nil {
		t.Fatal("save under a file succeeded")
	}
}
