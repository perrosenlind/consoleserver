package pcap

import (
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestNormalizeRing(t *testing.T) {
	pre := contracts.Duration(time.Minute)
	cases := []struct {
		name string
		spec RingSpec
		code contracts.ErrorCode
	}{
		{"defaults", RingSpec{ID: "r", Interface: "eth0", PreWindow: pre}, ""},
		{"bad-id", RingSpec{ID: "", Interface: "eth0", PreWindow: pre}, contracts.ErrInvalid},
		{"bad-iface", RingSpec{ID: "r", Interface: "", PreWindow: pre}, contracts.ErrInvalid},
		{"bad-filter", RingSpec{ID: "r", Interface: "eth0", PreWindow: pre, Filter: "a\nb"}, contracts.ErrInvalid},
		{"no-pre", RingSpec{ID: "r", Interface: "eth0"}, contracts.ErrInvalid},
		{"neg-post", RingSpec{ID: "r", Interface: "eth0", PreWindow: pre, PostWindow: -1}, contracts.ErrInvalid},
		{"window-limit", RingSpec{ID: "r", Interface: "eth0", PreWindow: contracts.Duration(2 * time.Hour)}, contracts.ErrResourceLimit},
		{"file-mb", RingSpec{ID: "r", Interface: "eth0", PreWindow: pre, FileMB: 65}, contracts.ErrResourceLimit},
		{"file-count-low", RingSpec{ID: "r", Interface: "eth0", PreWindow: pre, FileCount: 1}, contracts.ErrResourceLimit},
		{"file-count-high", RingSpec{ID: "r", Interface: "eth0", PreWindow: pre, FileCount: 33}, contracts.ErrResourceLimit},
		{"snaplen", RingSpec{ID: "r", Interface: "eth0", PreWindow: pre, Snaplen: -1}, contracts.ErrInvalid},
	}
	e := newEnv(t, nil)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.spec
			_, err := e.m.normalizeRing(&s)
			if errCode(err) != tc.code {
				t.Fatalf("err %v want %q", err, tc.code)
			}
			if err == nil && (s.FileMB != 8 || s.FileCount != 8 || s.quotaBytes() != 64_000_000) {
				t.Fatalf("defaults %+v", s)
			}
		})
	}
}

func TestRingFiles(t *testing.T) {
	e := newEnv(t, nil)
	for _, n := range []string{"ring.pcap", "ring.pcap0", "ring.pcap01", "ring.pcapx", "other.pcap", "ring.pcap1.tmp"} {
		e.fs.Set("/ring/a/"+n, "x")
	}
	got := strings.Join(e.m.ringFiles("a"), ",")
	if got != "/ring/a/ring.pcap,/ring/a/ring.pcap0,/ring/a/ring.pcap01" {
		t.Fatalf("got %s", got)
	}
	if e.m.ringFiles("missing") != nil {
		t.Fatal("missing dir")
	}
}

// seedRing writes a wrapped ring: file 0 newest, file 1 oldest, file 2 middle,
// plus a partially written file.
func seedRing(e *env, id string) {
	le := binary.LittleEndian
	e.fs.Set("/ring/"+id+"/ring.pcap0", string(buildPcap(le, false, 1, tpkt{at(5000), "E"}, tpkt{at(6000), "F"})))
	e.fs.Set("/ring/"+id+"/ring.pcap1", string(buildPcap(binary.BigEndian, true, 1, tpkt{at(1000), "A"}, tpkt{at(2000), "B"})))
	trunc := buildPcap(le, true, 1, tpkt{at(3000), "C"}, tpkt{at(4000), "D"})
	e.fs.Set("/ring/"+id+"/ring.pcap2", string(trunc[:len(trunc)-1]))
}

func TestRingTriggerMerge(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, nil)
	e.fs.Set("/ring/r1/ring.pcap7", "stale")
	r, err := e.m.StartRing(ctx, RingSpec{ID: "r1", Interface: "eth0", Filter: "udp", PreWindow: contracts.Duration(4 * time.Second), PostWindow: contracts.Duration(30 * time.Second), FileMB: 2, FileCount: 4})
	if err != nil {
		t.Fatal(err)
	}
	if r.State != RingArmed || r.QuotaBytes != 8_000_000 {
		t.Fatalf("start %+v", r)
	}
	if sys.Exists(e.fs, "/ring/r1/ring.pcap7") {
		t.Fatal("stale ring file kept")
	}
	lines := e.run.CommandLines()
	if lines[len(lines)-1] != "tcpdump -i eth0 -n -U -Z root -C 2 -W 4 -w /ring/r1/ring.pcap -- udp" {
		t.Fatalf("argv %v", lines)
	}
	if _, ok := e.store.Get(KindRing, "r1"); !ok {
		t.Fatal("ring spec not stored")
	}
	if _, err := e.m.StartRing(ctx, RingSpec{ID: "r1", Interface: "eth0", PreWindow: contracts.Duration(time.Second)}); errCode(err) != contracts.ErrConflict {
		t.Fatalf("dup: %v", err)
	}
	seedRing(e, "r1")
	// Trigger at t0+5s: cutoff t0+1s keeps everything from A on; with the
	// clock at t0 + 5s the pre window of 4s drops nothing older than 1s.
	e.clock.Advance(at(5000).Sub(e.clock.Now()))
	tr, err := e.m.TriggerRing("r1")
	if err != nil || tr.State != RingTriggered || !tr.TriggeredAt.Equal(at(5000)) {
		t.Fatalf("trigger %+v %v", tr, err)
	}
	if _, err := e.m.TriggerRing("r1"); errCode(err) != contracts.ErrConflict {
		t.Fatalf("double trigger: %v", err)
	}
	eventually(t, "post timer", func() bool { return e.clock.Waiters() >= 1 })
	e.clock.Advance(30 * time.Second)
	eventually(t, "done", func() bool { g, _ := e.m.GetRing("r1"); return g.State == RingDone })
	g, _ := e.m.GetRing("r1")
	if len(g.Outputs) != 1 {
		t.Fatalf("outputs %+v", g)
	}
	out := g.Outputs[0]
	if out.File != "r1-20260102T030410Z.pcap" || out.Error != "" || out.Stats.Packets != 5 || out.Stats.Truncated != 1 || out.Stats.Files != 3 {
		t.Fatalf("output %+v", out)
	}
	data, ok := e.fs.Get("/files/pcap/" + out.File)
	if !ok {
		t.Fatal("merged file missing")
	}
	_, pk := readAll(t, []byte(data))
	if names(pk) != "ABCEF" {
		t.Fatalf("merged order %q", names(pk))
	}
	if len(e.m.ringFiles("r1")) != 0 {
		t.Fatal("ring files not removed")
	}
	if _, ok := e.store.Get(KindRing, "r1"); ok {
		t.Fatal("completed ring still stored")
	}
	if u := e.m.Limits().Usage; u.Running != 0 || u.RingBytes != 0 {
		t.Fatalf("usage after done %+v", u)
	}
	if _, err := e.m.TriggerRing("r1"); errCode(err) != contracts.ErrConflict {
		t.Fatalf("trigger done ring: %v", err)
	}
	// Restarting a finished ring id is allowed.
	if _, err := e.m.StartRing(ctx, RingSpec{ID: "r1", Interface: "eth0", PreWindow: contracts.Duration(time.Second)}); err != nil {
		t.Fatalf("restart: %v", err)
	}
}

func TestRingCutoffAndRearm(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, nil)
	if _, err := e.m.StartRing(ctx, RingSpec{ID: "r", Interface: "eth0", PreWindow: contracts.Duration(2500 * time.Millisecond), Rearm: true}); err != nil {
		t.Fatal(err)
	}
	seedRing(e, "r")
	e.fs.Set("/files/pcap/r-20260102T030410Z.pcap", "existing")
	e.clock.Advance(at(5000).Sub(e.clock.Now()))
	procs := len(e.run.Procs())
	if _, err := e.m.TriggerRing("r"); err != nil {
		t.Fatal(err)
	}
	// PostWindow 0: merges immediately, then re-arms with a new tcpdump.
	eventually(t, "rearmed", func() bool {
		g, _ := e.m.GetRing("r")
		return g.State == RingArmed && len(g.Outputs) == 1 && len(e.run.Procs()) == procs+1
	})
	g, _ := e.m.GetRing("r")
	out := g.Outputs[0]
	if out.File != "r-20260102T030410Z-1.pcap" || out.Stats.Dropped != 2 || out.Stats.Packets != 3 {
		t.Fatalf("output %+v", out)
	}
	if _, ok := e.store.Get(KindRing, "r"); !ok {
		t.Fatal("rearmed ring spec removed")
	}
	if _, err := e.m.TriggerRing("r"); err != nil {
		t.Fatalf("second trigger: %v", err)
	}
	eventually(t, "second output", func() bool { g, _ := e.m.GetRing("r"); return len(g.Outputs) == 2 && g.State == RingArmed })
}

func TestRingStopDuringPostWindow(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, nil)
	if _, err := e.m.StartRing(ctx, RingSpec{ID: "r", Interface: "eth0", PreWindow: contracts.Duration(time.Second), PostWindow: contracts.Duration(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	seedRing(e, "r")
	if _, err := e.m.TriggerRing("r"); err != nil {
		t.Fatal(err)
	}
	s, err := e.m.StopRing("r")
	if err != nil || s.State != RingStopped || len(s.Outputs) != 0 {
		t.Fatalf("stop %+v %v", s, err)
	}
	if len(e.m.ringFiles("r")) != 0 {
		t.Fatal("ring files kept")
	}
	if _, ok := e.store.Get(KindRing, "r"); ok {
		t.Fatal("stopped ring still stored")
	}
	if l := e.m.ListRings(); len(l) != 1 {
		t.Fatalf("list %+v", l)
	}
	if err := e.m.DeleteRing("r"); err != nil {
		t.Fatal(err)
	}
	for _, f := range []func() error{
		func() error { _, err := e.m.StopRing("r"); return err },
		func() error { _, err := e.m.GetRing("r"); return err },
		func() error { _, err := e.m.TriggerRing("r"); return err },
		func() error { return e.m.DeleteRing("r") },
	} {
		if errCode(f()) != contracts.ErrNotFound {
			t.Fatal("expected not found")
		}
	}
}

func TestRingTcpdumpExits(t *testing.T) {
	e := newEnv(t, nil)
	if _, err := e.m.StartRing(context.Background(), RingSpec{ID: "r", Interface: "eth0", PreWindow: contracts.Duration(time.Second)}); err != nil {
		t.Fatal(err)
	}
	e.run.LastProc().Exit(nil)
	eventually(t, "failed", func() bool { g, _ := e.m.GetRing("r"); return g.State == RingFailed })
	if g, _ := e.m.GetRing("r"); !strings.Contains(g.Error, "tcpdump exited") {
		t.Fatalf("error %q", g.Error)
	}
}

func TestRingStartErrors(t *testing.T) {
	ctx := context.Background()
	t.Run("filter", func(t *testing.T) {
		e := newEnv(t, nil)
		e.run.On("tcpdump", systest.Fail(1, "bad"))
		if _, err := e.m.StartRing(ctx, RingSpec{ID: "r", Interface: "eth0", Filter: "x", PreWindow: contracts.Duration(time.Second)}); errCode(err) != contracts.ErrInvalid {
			t.Fatalf("%v", err)
		}
	})
	t.Run("exec", func(t *testing.T) {
		e := newEnv(t, nil)
		e.run.StartHook = func(sys.Cmd, *systest.Process) error { return errors.New("nope") }
		if _, err := e.m.StartRing(ctx, RingSpec{ID: "r", Interface: "eth0", PreWindow: contracts.Duration(time.Second)}); errCode(err) != contracts.ErrUnavailable {
			t.Fatalf("%v", err)
		}
		if len(e.m.ListRings()) != 0 {
			t.Fatal("record kept")
		}
	})
	t.Run("id-clash", func(t *testing.T) {
		e := newEnv(t, nil)
		if _, err := e.m.StartCapture(ctx, CaptureSpec{ID: "x", Interface: "eth0"}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.m.StartRing(ctx, RingSpec{ID: "x", Interface: "eth0", PreWindow: contracts.Duration(time.Second)}); errCode(err) != contracts.ErrConflict {
			t.Fatalf("%v", err)
		}
	})
	t.Run("rearm-fails", func(t *testing.T) {
		e := newEnv(t, nil)
		if _, err := e.m.StartRing(ctx, RingSpec{ID: "r", Interface: "eth0", PreWindow: contracts.Duration(time.Second), Rearm: true}); err != nil {
			t.Fatal(err)
		}
		e.run.StartHook = func(sys.Cmd, *systest.Process) error { return errors.New("gone") }
		if _, err := e.m.TriggerRing("r"); err != nil {
			t.Fatal(err)
		}
		eventually(t, "failed", func() bool { g, _ := e.m.GetRing("r"); return g.State == RingFailed })
	})
}

func TestMergeRingErrors(t *testing.T) {
	t.Run("create-fails", func(t *testing.T) {
		e := newEnv(t, nil)
		e.m.cfg.Files = memFiles{fs: e.fs, failCreate: true}
		seedRing(e, "r")
		out := e.m.mergeRing("r", at(0), time.Time{})
		if out.Error == "" {
			t.Fatal("expected error")
		}
	})
	t.Run("open-fails-skips", func(t *testing.T) {
		e := newEnv(t, nil)
		seedRing(e, "r")
		e.m.cfg.Files = memFiles{fs: e.fs, failOpen: true}
		out := e.m.mergeRing("r", at(0), time.Time{})
		if out.Error != "" || out.Stats.Files != 0 {
			t.Fatalf("%+v", out)
		}
	})
	t.Run("merge-error-removes-output", func(t *testing.T) {
		e := newEnv(t, nil)
		e.fs.Set("/ring/r/ring.pcap0", "\x0a\x0d\x0d\x0a....................")
		out := e.m.mergeRing("r", at(0), time.Time{})
		if out.Error == "" || sys.Exists(e.fs, "/files/pcap/"+out.File) {
			t.Fatalf("%+v", out)
		}
	})
	t.Run("mkdir-fails", func(t *testing.T) {
		e := newEnv(t, nil)
		e.m.cfg.FS = errFS{e.fs}
		out := e.m.mergeRing("r", at(0), time.Time{})
		if out.Error == "" {
			t.Fatal("expected error")
		}
	})
}
