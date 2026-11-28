package pcap

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var update = flag.Bool("update", false, "rewrite golden files")

// memFiles adapts the in-memory systest.FS to Files.
type memFiles struct {
	fs         *systest.FS
	failOpen   bool
	failCreate bool
}

type memWriter struct {
	bytes.Buffer
	fs   *systest.FS
	path string
}

func (w *memWriter) Close() error { return w.fs.WriteFile(w.path, w.Bytes(), 0o640) }

func (f memFiles) Open(p string) (io.ReadCloser, error) {
	if f.failOpen {
		return nil, errors.New("open failed")
	}
	b, err := f.fs.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (f memFiles) Create(p string) (io.WriteCloser, error) {
	if f.failCreate {
		return nil, errors.New("create failed")
	}
	return &memWriter{fs: f.fs, path: p}, nil
}

type env struct {
	m     *Manager
	run   *systest.Runner
	fs    *systest.FS
	clock *systest.Clock
	store *persist.Store
}

func newEnv(t *testing.T, mod func(*Config)) *env {
	t.Helper()
	e := &env{run: systest.NewRunner(), fs: systest.NewFS(), clock: systest.NewClock()}
	st, err := persist.Open(e.fs, "/state/services.json", e.clock)
	if err != nil {
		t.Fatal(err)
	}
	e.store = st
	cfg := Config{Runner: e.run, FS: e.fs, Files: memFiles{fs: e.fs}, Clock: e.clock, Store: st,
		FilesDir: "/files/pcap", RingDir: "/ring"}
	if mod != nil {
		mod(&cfg)
	}
	e.m = New(cfg)
	t.Cleanup(e.m.Close)
	return e
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func errCode(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read golden (run with -update): %v", err)
	}
	if string(want) != got {
		t.Fatalf("golden %s mismatch:\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

func TestArgsGolden(t *testing.T) {
	var b strings.Builder
	caps := []struct {
		name string
		spec CaptureSpec
		f    []string
	}{
		{"minimal", CaptureSpec{ID: "c1", Interface: "eth0"}, nil},
		{"full", CaptureSpec{ID: "c2", Interface: "eth1.20", Snaplen: 128, Count: 500}, []string{"tcp", "port", "22"}},
		{"dash-filter", CaptureSpec{ID: "c3", Interface: "any"}, []string{"-w", "/etc/passwd"}},
	}
	for _, c := range caps {
		b.WriteString(c.name + ": tcpdump " + strings.Join(captureArgs(c.spec, "/files/pcap/"+c.spec.ID+".pcap", "root", c.f), " ") + "\n")
	}
	golden(t, "capture_args.golden", b.String())

	b.Reset()
	rings := []struct {
		name string
		spec RingSpec
		f    []string
	}{
		{"default", RingSpec{ID: "r1", Interface: "eth0", FileMB: 8, FileCount: 8}, nil},
		{"filter", RingSpec{ID: "r2", Interface: "usb0", FileMB: 2, FileCount: 12, Snaplen: 256}, []string{"udp", "port", "514"}},
	}
	for _, r := range rings {
		b.WriteString(r.name + ": tcpdump " + strings.Join(ringArgs(r.spec, "/ring/"+r.spec.ID, "root", r.f), " ") + "\n")
	}
	golden(t, "ring_args.golden", b.String())
}

func TestDefaultsAndLimits(t *testing.T) {
	m := New(Config{Runner: systest.NewRunner(), FS: systest.NewFS()})
	defer m.Close()
	if m.cfg.FilesDir != DefaultFilesDir || m.cfg.RingDir != DefaultRingDir || m.cfg.Tcpdump != "tcpdump" || m.cfg.RunAs != "root" {
		t.Fatalf("defaults %+v", m.cfg)
	}
	if _, ok := m.cfg.Files.(OSFiles); !ok {
		t.Fatal("Files default")
	}
	ls := m.Limits()
	if ls.Limits != DefaultLimits() || ls.Usage != (Usage{}) {
		t.Fatalf("limits %+v", ls)
	}
	l := Limits{MaxConcurrent: 7}.withDefaults()
	if l.MaxConcurrent != 7 || l.RingQuotaBytes != DefaultLimits().RingQuotaBytes {
		t.Fatalf("withDefaults %+v", l)
	}
}

func TestValidateFilter(t *testing.T) {
	cases := []struct {
		name     string
		iface    string
		filter   string
		handler  systest.Handler
		wantCode contracts.ErrorCode
		wantArgv string
	}{
		{"ok-no-iface", "", "tcp port 22", systest.Output("(000) ret #0\n"), "", "tcpdump -d -y EN10MB -- tcp port 22"},
		{"ok-iface", "eth0", "icmp", nil, "", "tcpdump -d -i eth0 -- icmp"},
		{"empty-filter", "", "", nil, "", "tcpdump -d -y EN10MB"},
		{"syntax-error", "", "tcp prot 22", systest.Fail(1, "tcpdump: syntax error"), contracts.ErrInvalid, "tcpdump -d -y EN10MB -- tcp prot 22"},
		{"exit-no-stderr", "", "x", systest.Fail(1, ""), contracts.ErrInvalid, "tcpdump -d -y EN10MB -- x"},
		{"exec-error", "", "tcp", func(sys.Cmd) (sys.Result, error) { return sys.Result{}, errors.New("not found") }, contracts.ErrUnavailable, "tcpdump -d -y EN10MB -- tcp"},
		{"too-long", "", strings.Repeat("a", MaxFilterLen+1), nil, contracts.ErrInvalid, ""},
		{"newline", "", "tcp\nport", nil, contracts.ErrInvalid, ""},
		{"non-ascii", "", "tcp ä", nil, contracts.ErrInvalid, ""},
		{"bad-iface", "eth0;rm", "tcp", nil, contracts.ErrInvalid, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nil)
			if tc.handler != nil {
				e.run.On("tcpdump", tc.handler)
			}
			prog, err := e.m.ValidateFilter(context.Background(), tc.iface, tc.filter)
			if errCode(err) != tc.wantCode {
				t.Fatalf("err %v, want %q", err, tc.wantCode)
			}
			lines := e.run.CommandLines()
			if tc.wantArgv == "" {
				if len(lines) != 0 {
					t.Fatalf("unexpected run %v", lines)
				}
				return
			}
			if len(lines) != 1 || lines[0] != tc.wantArgv {
				t.Fatalf("argv %v", lines)
			}
			if tc.name == "ok-no-iface" && prog != "(000) ret #0\n" {
				t.Fatalf("program %q", prog)
			}
		})
	}
}

func TestNormalizeCapture(t *testing.T) {
	cases := []struct {
		name string
		spec CaptureSpec
		code contracts.ErrorCode
		dur  time.Duration
	}{
		{"defaults-foreground", CaptureSpec{Interface: "eth0"}, "", 5 * time.Minute},
		{"background-unbounded", CaptureSpec{Interface: "eth0", Background: true}, "", 0},
		{"count-only", CaptureSpec{Interface: "eth0", Count: 10}, "", 0},
		{"bad-iface", CaptureSpec{Interface: "../x"}, contracts.ErrInvalid, 0},
		{"bad-id", CaptureSpec{ID: "a/b", Interface: "eth0"}, contracts.ErrInvalid, 0},
		{"bad-filter", CaptureSpec{Interface: "eth0", Filter: "a\x00"}, contracts.ErrInvalid, 0},
		{"negative", CaptureSpec{Interface: "eth0", Count: -1}, contracts.ErrInvalid, 0},
		{"snaplen", CaptureSpec{Interface: "eth0", Snaplen: MaxPacketLen + 1}, contracts.ErrInvalid, 0},
		{"duration-limit", CaptureSpec{Interface: "eth0", Duration: contracts.Duration(25 * time.Hour)}, contracts.ErrResourceLimit, 0},
		{"size-cap", CaptureSpec{Interface: "eth0", MaxBytes: 100_000_001}, contracts.ErrResourceLimit, 0},
		{"persistent-foreground", CaptureSpec{Interface: "eth0", Persistent: true}, contracts.ErrInvalid, 0},
	}
	e := newEnv(t, nil)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.spec
			_, err := e.m.normalizeCapture(&s)
			if errCode(err) != tc.code {
				t.Fatalf("err %v want %q", err, tc.code)
			}
			if err == nil {
				if time.Duration(s.Duration) != tc.dur || s.MaxBytes != DefaultLimits().MaxCaptureBytes {
					t.Fatalf("normalized %+v", s)
				}
			}
		})
	}
}

func TestCaptureDurationLimit(t *testing.T) {
	e := newEnv(t, nil)
	c, err := e.m.StartCapture(context.Background(), CaptureSpec{ID: "c1", Interface: "eth0", Filter: "tcp", Duration: contracts.Duration(10 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	if c.State != StateRunning || c.File != "c1.pcap" {
		t.Fatalf("start %+v", c)
	}
	lines := e.run.CommandLines()
	if lines[0] != "tcpdump -d -i eth0 -- tcp" || lines[1] != "tcpdump -i eth0 -n -U -Z root -w /files/pcap/c1.pcap -- tcp" {
		t.Fatalf("argv %v", lines)
	}
	if _, ok := e.store.Get(KindCapture, "c1"); !ok {
		t.Fatal("spec not stored")
	}
	if u := e.m.Limits().Usage; u.Running != 1 {
		t.Fatalf("usage %+v", u)
	}
	e.fs.Set("/files/pcap/c1.pcap", "1234")
	eventually(t, "timers", func() bool { return e.clock.Waiters() >= 2 })
	e.clock.Advance(10 * time.Second)
	eventually(t, "completed", func() bool { g, _ := e.m.GetCapture("c1"); return g.State == StateCompleted })
	g, _ := e.m.GetCapture("c1")
	if g.StopReason != "duration" || g.Bytes != 4 || g.EndedAt.IsZero() {
		t.Fatalf("final %+v", g)
	}
	if _, ok := e.store.Get(KindCapture, "c1"); ok {
		t.Fatal("finished capture still stored")
	}
}

func TestCaptureSizeLimit(t *testing.T) {
	e := newEnv(t, nil)
	if _, err := e.m.StartCapture(context.Background(), CaptureSpec{ID: "s1", Interface: "eth0", Background: true, MaxBytes: 100}); err != nil {
		t.Fatal(err)
	}
	e.fs.Set("/files/pcap/s1.pcap", strings.Repeat("x", 50))
	eventually(t, "poll", func() bool { return e.clock.Waiters() >= 1 })
	e.clock.Advance(time.Second)
	eventually(t, "bytes", func() bool { g, _ := e.m.GetCapture("s1"); return g.Bytes == 50 })
	e.fs.Set("/files/pcap/s1.pcap", strings.Repeat("x", 150))
	eventually(t, "stopped", func() bool {
		e.clock.Advance(time.Second)
		g, _ := e.m.GetCapture("s1")
		return g.State == StateCompleted
	})
	g, _ := e.m.GetCapture("s1")
	if g.StopReason != "size_limit" || g.Bytes != 150 {
		t.Fatalf("final %+v", g)
	}
}

func TestCaptureExitOutcomes(t *testing.T) {
	cases := []struct {
		name   string
		spec   CaptureSpec
		exit   error
		state  string
		reason string
	}{
		{"count", CaptureSpec{ID: "a", Interface: "eth0", Count: 5}, nil, StateCompleted, "count"},
		{"exited", CaptureSpec{ID: "b", Interface: "eth0", Duration: contracts.Duration(time.Minute)}, nil, StateCompleted, "exited"},
		{"failed", CaptureSpec{ID: "c", Interface: "eth0", Count: 5}, errors.New("exit status 1"), StateFailed, "error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nil)
			if _, err := e.m.StartCapture(context.Background(), tc.spec); err != nil {
				t.Fatal(err)
			}
			e.run.LastProc().Exit(tc.exit)
			eventually(t, "finish", func() bool { g, _ := e.m.GetCapture(tc.spec.ID); return g.State != StateRunning })
			g, _ := e.m.GetCapture(tc.spec.ID)
			if g.State != tc.state || g.StopReason != tc.reason {
				t.Fatalf("got %+v", g)
			}
			if tc.exit != nil && g.Error == "" {
				t.Fatal("missing error")
			}
		})
	}
}

func TestCaptureStopDeleteAndConflicts(t *testing.T) {
	e := newEnv(t, nil)
	ctx := context.Background()
	c, err := e.m.StartCapture(ctx, CaptureSpec{Interface: "eth0", Count: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(c.Spec.ID, "cap-") {
		t.Fatalf("generated id %q", c.Spec.ID)
	}
	if _, err := e.m.StartCapture(ctx, CaptureSpec{ID: c.Spec.ID, Interface: "eth0", Count: 1}); errCode(err) != contracts.ErrConflict {
		t.Fatalf("dup: %v", err)
	}
	if err := e.m.DeleteFile(c.File); errCode(err) != contracts.ErrConflict {
		t.Fatalf("delete active file: %v", err)
	}
	s, err := e.m.StopCapture(c.Spec.ID)
	if err != nil || s.State != StateStopped || s.StopReason != "stopped" {
		t.Fatalf("stop %+v %v", s, err)
	}
	// Stop again is a no-op.
	if s2, err := e.m.StopCapture(c.Spec.ID); err != nil || s2.State != StateStopped {
		t.Fatalf("stop again %+v %v", s2, err)
	}
	// Finished id can be reused.
	if _, err := e.m.StartCapture(ctx, CaptureSpec{ID: c.Spec.ID, Interface: "eth0", Count: 1}); err != nil {
		t.Fatalf("reuse: %v", err)
	}
	e.fs.Set("/files/pcap/"+c.File, "data")
	if err := e.m.DeleteCapture(c.Spec.ID, true); err != nil {
		t.Fatal(err)
	}
	if !sys.Exists(e.fs, "/files/pcap/"+c.File) {
		t.Fatal("keep_file removed the file")
	}
	if _, err := e.m.GetCapture(c.Spec.ID); errCode(err) != contracts.ErrNotFound {
		t.Fatalf("get deleted: %v", err)
	}
	if _, err := e.m.StartCapture(ctx, CaptureSpec{ID: "x2", Interface: "eth0", Count: 1}); err != nil {
		t.Fatal(err)
	}
	e.fs.Set("/files/pcap/x2.pcap", "data")
	if err := e.m.DeleteCapture("x2", false); err != nil {
		t.Fatal(err)
	}
	if sys.Exists(e.fs, "/files/pcap/x2.pcap") {
		t.Fatal("file not removed")
	}
	for _, f := range []func() error{
		func() error { _, err := e.m.StopCapture("nope"); return err },
		func() error { _, err := e.m.GetCapture("nope"); return err },
		func() error { return e.m.DeleteCapture("nope", false) },
	} {
		if errCode(f()) != contracts.ErrNotFound {
			t.Fatal("expected not found")
		}
	}
	// id used by a ring
	if _, err := e.m.StartRing(ctx, RingSpec{ID: "rr", Interface: "eth0", PreWindow: contracts.Duration(time.Second)}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.StartCapture(ctx, CaptureSpec{ID: "rr", Interface: "eth0", Count: 1}); errCode(err) != contracts.ErrConflict {
		t.Fatalf("ring id clash: %v", err)
	}
}

func TestCaptureStartFailures(t *testing.T) {
	ctx := context.Background()
	t.Run("filter-rejected", func(t *testing.T) {
		e := newEnv(t, nil)
		e.run.On("tcpdump", systest.Fail(1, "syntax error"))
		if _, err := e.m.StartCapture(ctx, CaptureSpec{Interface: "eth0", Filter: "bogus"}); errCode(err) != contracts.ErrInvalid {
			t.Fatalf("%v", err)
		}
	})
	t.Run("exec-fails-releases-slot", func(t *testing.T) {
		e := newEnv(t, func(c *Config) { c.Limits.MaxConcurrent = 1 })
		e.run.StartHook = func(sys.Cmd, *systest.Process) error { return errors.New("no tcpdump") }
		if _, err := e.m.StartCapture(ctx, CaptureSpec{ID: "a", Interface: "eth0"}); errCode(err) != contracts.ErrUnavailable {
			t.Fatalf("%v", err)
		}
		if n := len(e.m.ListCaptures()); n != 0 {
			t.Fatalf("records %d", n)
		}
		e.run.StartHook = nil
		if _, err := e.m.StartCapture(ctx, CaptureSpec{ID: "a", Interface: "eth0"}); err != nil {
			t.Fatalf("slot not released: %v", err)
		}
	})
	t.Run("closing", func(t *testing.T) {
		e := newEnv(t, nil)
		e.m.Close()
		if _, err := e.m.StartCapture(ctx, CaptureSpec{Interface: "eth0"}); errCode(err) != contracts.ErrUnavailable {
			t.Fatalf("%v", err)
		}
		if _, err := e.m.StartRing(ctx, RingSpec{ID: "r", Interface: "eth0", PreWindow: contracts.Duration(time.Second)}); errCode(err) != contracts.ErrUnavailable {
			t.Fatalf("%v", err)
		}
	})
}

func TestAdmissionControl(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, func(c *Config) { c.Limits = Limits{MaxConcurrent: 2, RingQuotaBytes: 50_000_000} })
	if _, err := e.m.StartRing(ctx, RingSpec{ID: "r1", Interface: "eth0", PreWindow: contracts.Duration(time.Minute), FileMB: 5, FileCount: 6}); err != nil {
		t.Fatal(err)
	}
	if u := e.m.Limits().Usage; u.Running != 1 || u.RingBytes != 30_000_000 {
		t.Fatalf("usage %+v", u)
	}
	_, err := e.m.StartRing(ctx, RingSpec{ID: "r2", Interface: "eth0", PreWindow: contracts.Duration(time.Minute), FileMB: 5, FileCount: 5})
	if errCode(err) != contracts.ErrResourceLimit || !strings.Contains(err.Error(), "quota 50000000") || !strings.Contains(err.Error(), "30000000 bytes in use") {
		t.Fatalf("quota: %v", err)
	}
	if _, err := e.m.StartCapture(ctx, CaptureSpec{ID: "c1", Interface: "eth0"}); err != nil {
		t.Fatal(err)
	}
	_, err = e.m.StartCapture(ctx, CaptureSpec{ID: "c2", Interface: "eth0"})
	if errCode(err) != contracts.ErrResourceLimit || !strings.Contains(err.Error(), "2 running, limit is 2") {
		t.Fatalf("concurrency: %v", err)
	}
	if _, err := e.m.StopCapture("c1"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.StartCapture(ctx, CaptureSpec{ID: "c2", Interface: "eth0"}); err != nil {
		t.Fatalf("after stop: %v", err)
	}
}

func TestEvictRecords(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, func(c *Config) { c.Limits.MaxConcurrent = MaxRecords + 5 })
	for i := 0; i < MaxRecords; i++ {
		c, err := e.m.StartCapture(ctx, CaptureSpec{Interface: "eth0", Count: 1})
		if err != nil {
			t.Fatal(err)
		}
		if i < 3 {
			e.clock.Advance(time.Second)
			if _, err := e.m.StopCapture(c.Spec.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Room is made by evicting finished records.
	if _, err := e.m.StartCapture(ctx, CaptureSpec{Interface: "eth0", Count: 1}); err != nil {
		t.Fatalf("evict: %v", err)
	}
	if n := len(e.m.ListCaptures()); n != MaxRecords {
		t.Fatalf("records %d", n)
	}
	// Drop the remaining finished ones and then all are active.
	e.m.mu.Lock()
	for id, c := range e.m.captures {
		if !c.active() {
			delete(e.m.captures, id)
		}
	}
	e.m.mu.Unlock()
	for len(e.m.ListCaptures()) < MaxRecords {
		if _, err := e.m.StartCapture(ctx, CaptureSpec{Interface: "eth0", Count: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.m.StartCapture(ctx, CaptureSpec{Interface: "eth0", Count: 1}); errCode(err) != contracts.ErrResourceLimit {
		t.Fatalf("full: %v", err)
	}
	if _, err := e.m.StartRing(ctx, RingSpec{ID: "r", Interface: "eth0", PreWindow: contracts.Duration(time.Second)}); errCode(err) != contracts.ErrResourceLimit {
		t.Fatalf("full ring: %v", err)
	}
	if l := e.m.ListCaptures(); !l[0].StartedAt.After(l[len(l)-1].StartedAt) && !l[0].StartedAt.Equal(l[len(l)-1].StartedAt) {
		t.Fatal("not sorted newest first")
	}
}

func TestFiles(t *testing.T) {
	e := newEnv(t, nil)
	if l, err := e.m.ListFiles(); err != nil || len(l) != 0 {
		t.Fatalf("empty: %v %v", l, err)
	}
	e.fs.Set("/files/pcap/a.pcap", "aaa")
	e.fs.Set("/files/pcap/b.pcap", "b")
	e.fs.Set("/files/pcap/notes.txt", "x")
	_ = e.fs.MkdirAll("/files/pcap/dir.pcap", 0o755)
	l, err := e.m.ListFiles()
	if err != nil || len(l) != 2 {
		t.Fatalf("list %+v %v", l, err)
	}
	rc, fi, err := e.m.OpenFile("a.pcap")
	if err != nil || fi.Size != 3 {
		t.Fatalf("open %+v %v", fi, err)
	}
	b, _ := io.ReadAll(rc)
	rc.Close()
	if string(b) != "aaa" {
		t.Fatalf("content %q", b)
	}
	for _, bad := range []string{"../x.pcap", "a.txt", ".pcap", "a..b.pcap", "a/b.pcap"} {
		if _, _, err := e.m.OpenFile(bad); errCode(err) != contracts.ErrInvalid {
			t.Fatalf("%s: %v", bad, err)
		}
		if err := e.m.DeleteFile(bad); errCode(err) != contracts.ErrInvalid {
			t.Fatalf("delete %s: %v", bad, err)
		}
	}
	if _, _, err := e.m.OpenFile("zz.pcap"); errCode(err) != contracts.ErrNotFound {
		t.Fatalf("missing: %v", err)
	}
	e2 := newEnv(t, func(c *Config) { c.Files = memFiles{failOpen: true} })
	e2.fs.Set("/files/pcap/a.pcap", "a")
	if _, _, err := e2.m.OpenFile("a.pcap"); errCode(err) != contracts.ErrNotFound {
		t.Fatalf("open fail: %v", err)
	}
	if err := e.m.DeleteFile("zz.pcap"); errCode(err) != contracts.ErrNotFound {
		t.Fatalf("delete missing: %v", err)
	}
	if err := e.m.DeleteFile("b.pcap"); err != nil || sys.Exists(e.fs, "/files/pcap/b.pcap") {
		t.Fatalf("delete: %v", err)
	}
}

type errFS struct{ *systest.FS }

func (errFS) ReadDir(string) ([]string, error)   { return nil, errors.New("io error") }
func (errFS) MkdirAll(string, os.FileMode) error { return errors.New("ro fs") }

func TestFSErrors(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.FS = errFS{systest.NewFS()} })
	if _, err := e.m.ListFiles(); err == nil {
		t.Fatal("expected ReadDir error")
	}
	if _, err := e.m.StartCapture(context.Background(), CaptureSpec{ID: "a", Interface: "eth0"}); err == nil {
		t.Fatal("expected mkdir error")
	}
	if _, err := e.m.StartRing(context.Background(), RingSpec{ID: "r", Interface: "eth0", PreWindow: contracts.Duration(time.Second)}); err == nil {
		t.Fatal("expected mkdir error")
	}
	if n := len(e.m.ListCaptures()) + len(e.m.ListRings()); n != 0 {
		t.Fatalf("records left: %d", n)
	}
}

func TestOSFiles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", "x.pcap")
	w, err := OSFiles{}.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("hi"))
	w.Close()
	r, err := OSFiles{}.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	r.Close()
	if string(b) != "hi" {
		t.Fatalf("%q", b)
	}
	if _, err := (OSFiles{}).Create(filepath.Join(p, "under-file", "y")); err == nil {
		t.Fatal("expected error")
	}
}

func TestRestorer(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, nil)
	rs := e.m.Restorer()
	mk := func(kind, id string, persistent bool, v any) persist.Spec {
		if err := e.store.Put(kind, id, persistent, v); err != nil {
			t.Fatal(err)
		}
		sp, _ := e.store.Get(kind, id)
		return sp
	}
	// Persistent background capture restored into a new timestamped file.
	sp := mk(KindCapture, "bg", true, CaptureSpec{ID: "bg", Interface: "eth0", Background: true, Persistent: true})
	if err := rs.Restore(ctx, sp); err != nil {
		t.Fatal(err)
	}
	c, err := e.m.GetCapture("bg")
	if err != nil || c.File != "bg-20260102T030405Z.pcap" {
		t.Fatalf("restored %+v %v", c, err)
	}
	// Not background / not persistent: skipped.
	sp = mk(KindCapture, "fg", true, CaptureSpec{ID: "fg", Interface: "eth0"})
	if err := rs.Restore(ctx, sp); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.GetCapture("fg"); err == nil {
		t.Fatal("foreground capture restored")
	}
	sp = mk(KindRing, "r1", true, RingSpec{ID: "r1", Interface: "eth0", PreWindow: contracts.Duration(time.Minute), Persistent: true})
	if err := rs.Restore(ctx, sp); err != nil {
		t.Fatal(err)
	}
	if r, err := e.m.GetRing("r1"); err != nil || r.State != RingArmed {
		t.Fatalf("ring %+v %v", r, err)
	}
	sp = mk(KindRing, "r2", true, RingSpec{ID: "r2", Interface: "eth0", PreWindow: contracts.Duration(time.Minute)})
	if err := rs.Restore(ctx, sp); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.GetRing("r2"); err == nil {
		t.Fatal("temporary ring restored")
	}
	if err := rs.Restore(ctx, persist.Spec{Kind: "bogus"}); err == nil {
		t.Fatal("unknown kind")
	}
	for _, k := range Kinds {
		if err := rs.Restore(ctx, persist.Spec{Kind: k, Persistent: true, Config: []byte("{bad")}); err == nil {
			t.Fatalf("%s: bad json accepted", k)
		}
	}
	// Cleanup removes stale ring files of temporary rings.
	e.fs.Set("/ring/old/ring.pcap0", "x")
	if err := rs.Cleanup(ctx, persist.Spec{Kind: KindRing, ID: "old"}); err != nil {
		t.Fatal(err)
	}
	if sys.Exists(e.fs, "/ring/old/ring.pcap0") {
		t.Fatal("ring file not cleaned")
	}
	if err := rs.Cleanup(ctx, persist.Spec{Kind: KindCapture, ID: "x"}); err != nil {
		t.Fatal(err)
	}
	// Close keeps persistent specs for the next start.
	e.m.Close()
	if _, ok := e.store.Get(KindCapture, "bg"); !ok {
		t.Fatal("Close dropped persistent capture spec")
	}
	if _, ok := e.store.Get(KindRing, "r1"); !ok {
		t.Fatal("Close dropped persistent ring spec")
	}
}

var _ sync.Locker = (*sync.Mutex)(nil)
var _ = binary.LittleEndian
