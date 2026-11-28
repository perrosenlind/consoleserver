package sys_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
)

func TestCmdArgv(t *testing.T) {
	c := sys.Cmd{Name: "nft", Args: []string{"-f", "-"}}
	if got := strings.Join(c.Argv(), " "); got != "nft -f -" {
		t.Fatalf("argv = %q", got)
	}
}

func TestExitErrorMessage(t *testing.T) {
	tests := []struct {
		e    sys.ExitError
		want string
	}{
		{sys.ExitError{Cmd: "x", ExitCode: 0}, "x: exit status 0"},
		{sys.ExitError{Cmd: "x", ExitCode: 2, Stderr: "boom"}, "x: exit status 2: boom"},
		{sys.ExitError{Cmd: "x", ExitCode: 127}, "x: exit status 127"},
		{sys.ExitError{Cmd: "x", ExitCode: -1}, "x: exit status -1"},
	}
	for _, tt := range tests {
		if got := tt.e.Error(); got != tt.want {
			t.Errorf("got %q want %q", got, tt.want)
		}
	}
}

func needSh(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs /bin/sh")
	}
}

func TestExecRunnerRun(t *testing.T) {
	needSh(t)
	r := sys.ExecRunner{MaxOutput: 4}
	res, err := r.Run(context.Background(), sys.Cmd{Name: "sh", Args: []string{"-c", "cat; echo err >&2"}, Stdin: []byte("hello")})
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "hell" {
		t.Fatalf("stdout not capped: %q", res.Stdout)
	}
	if string(res.Stderr) != "err\n" {
		t.Fatalf("stderr %q", res.Stderr)
	}
	_, err = sys.ExecRunner{}.Run(context.Background(), sys.Cmd{Name: "sh", Args: []string{"-c", "echo bad >&2; exit 3"}})
	var ee *sys.ExitError
	if !errors.As(err, &ee) || ee.ExitCode != 3 || ee.Stderr != "bad" {
		t.Fatalf("want ExitError 3, got %v", err)
	}
	if _, err := (sys.ExecRunner{}).Run(context.Background(), sys.Cmd{Name: "/nonexistent/binary"}); err == nil || errors.As(err, &ee) {
		t.Fatalf("want exec error, got %v", err)
	}
}

func TestExecRunnerStart(t *testing.T) {
	needSh(t)
	var out strings.Builder
	p, err := sys.ExecRunner{}.Start(context.Background(), sys.Cmd{Name: "sh", Args: []string{"-c", "cat"}, Stdin: []byte("abc"), Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	if p.Pid() <= 0 {
		t.Fatal("no pid")
	}
	if err := p.Wait(); err != nil {
		t.Fatal(err)
	}
	if out.String() != "abc" {
		t.Fatalf("out %q", out.String())
	}
	p, err = sys.ExecRunner{}.Start(context.Background(), sys.Cmd{Name: "sleep", Args: []string{"10"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Signal(os.Interrupt)
	_ = p.Kill()
	if err := p.Wait(); err == nil {
		t.Fatal("expected signal exit")
	}
	if _, err := (sys.ExecRunner{}).Start(context.Background(), sys.Cmd{Name: "/nonexistent/binary"}); err == nil {
		t.Fatal("want start error")
	}
}

func TestOSFS(t *testing.T) {
	dir := t.TempDir()
	fs := sys.OSFS{Root: dir}
	if err := fs.WriteFile("/a/b/c.txt", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := fs.ReadFile("/a/b/c.txt")
	if err != nil || string(b) != "x" {
		t.Fatalf("read %q %v", b, err)
	}
	fi, err := fs.Stat("/a/b/c.txt")
	if err != nil || fi.Size != 1 || fi.Mode.Perm() != 0o600 || fi.IsDir {
		t.Fatalf("stat %+v %v", fi, err)
	}
	if !sys.Exists(fs, "/a/b") || sys.Exists(fs, "/nope") {
		t.Fatal("exists")
	}
	names, err := fs.ReadDir("/a/b")
	if err != nil || len(names) != 1 || names[0] != "c.txt" {
		t.Fatalf("readdir %v %v", names, err)
	}
	if _, err := fs.ReadDir("/missing"); !sys.IsNotExist(err) {
		t.Fatalf("readdir missing: %v", err)
	}
	if err := os.Symlink("target", filepath.Join(dir, "l")); err != nil {
		t.Fatal(err)
	}
	if tgt, err := fs.Readlink("/l"); err != nil || tgt != "target" {
		t.Fatalf("readlink %q %v", tgt, err)
	}
	if err := fs.MkdirAll("/d/e", 0o755); err != nil || !sys.Exists(fs, "/d/e") {
		t.Fatal("mkdirall")
	}
	if err := fs.Remove("/a/b/c.txt"); err != nil {
		t.Fatal(err)
	}
	if err := fs.Remove("/a/b/c.txt"); err != nil {
		t.Fatalf("remove missing should be nil: %v", err)
	}
	if _, err := fs.ReadFile("/a/b/c.txt"); !sys.IsNotExist(err) {
		t.Fatal("still exists")
	}
	if _, err := fs.Stat("/zzz"); err == nil {
		t.Fatal("stat missing")
	}
	// Write into a path whose parent is a file fails.
	if err := fs.WriteFile("/d/e", []byte("f"), 0o600); err == nil {
		t.Fatal("write over dir should fail")
	}
	if err := fs.WriteFile("/a/b/c.txt/x", []byte("f"), 0o600); err != nil {
		// parent /a/b/c.txt was removed so this succeeds by creating dirs
		t.Fatal(err)
	}
	// Plain OSFS without root.
	p := filepath.Join(dir, "plain")
	if err := (sys.OSFS{}).WriteFile(p, []byte("y"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestJSONHelpers(t *testing.T) {
	fs := systest.NewFS()
	var v map[string]int
	found, err := sys.LoadJSON(fs, "/s.json", &v)
	if found || err != nil {
		t.Fatalf("missing: %v %v", found, err)
	}
	if err := sys.SaveJSON(fs, "/s.json", map[string]int{"a": 1}, 0o600); err != nil {
		t.Fatal(err)
	}
	found, err = sys.LoadJSON(fs, "/s.json", &v)
	if !found || err != nil || v["a"] != 1 {
		t.Fatalf("load %v %v %v", found, err, v)
	}
	if fs.Mode("/s.json") != 0o600 {
		t.Fatal("mode")
	}
	fs.Set("/bad.json", "{")
	if found, err := sys.LoadJSON(fs, "/bad.json", &v); !found || err == nil {
		t.Fatal("want decode error")
	}
	if err := sys.SaveJSON(fs, "/c.json", make(chan int), 0o600); err == nil {
		t.Fatal("want marshal error")
	}
	fs.FailWrite["/f.json"] = errors.New("disk full")
	if err := sys.SaveJSON(fs, "/f.json", 1, 0o600); err == nil {
		t.Fatal("want write error")
	}
	if _, err := sys.LoadJSON(failFS{fs}, "/x", &v); err == nil {
		t.Fatal("want read error")
	}
}

type failFS struct{ *systest.FS }

func (failFS) ReadFile(string) ([]byte, error) { return nil, errors.New("io") }

func TestManagementSet(t *testing.T) {
	m := sys.NewManagementSet("eth0", "eth0", "wlan0")
	if !m.IsManagement("eth0") || m.IsManagement("eth1") {
		t.Fatal("membership")
	}
	if got := m.Interfaces(); len(got) != 2 {
		t.Fatalf("dedupe: %v", got)
	}
	m.Set()
	if m.IsManagement("eth0") {
		t.Fatal("cleared")
	}
	var _ sys.Management = m
}

func TestValidators(t *testing.T) {
	for _, tt := range []struct {
		s  string
		ok bool
	}{
		{"eth0", true}, {"wlan0", true}, {"eth0.100", true}, {"enx020000000001", true},
		{"", false}, {"a/b", false}, {"eth 0", false}, {"0123456789abcdef", false}, {"-eth", false},
		{"eth0\n", false},
	} {
		if got := sys.ValidIfaceName(tt.s); got != tt.ok {
			t.Errorf("ValidIfaceName(%q)=%v", tt.s, got)
		}
	}
	for _, tt := range []struct {
		s  string
		ok bool
	}{
		{"lab1", true}, {"a_b-c", true}, {"", false}, {"../x", false}, {"a.b", false}, {strings.Repeat("a", 65), false},
	} {
		if got := sys.ValidID(tt.s); got != tt.ok {
			t.Errorf("ValidID(%q)=%v", tt.s, got)
		}
	}
}

func TestRealClock(t *testing.T) {
	c := sys.RealClock{}
	if c.Now().Location() != time.UTC {
		t.Fatal("not UTC")
	}
	select {
	case <-c.After(time.Millisecond):
	case <-time.After(time.Second):
		t.Fatal("After did not fire")
	}
	done := make(chan struct{})
	c.AfterFunc(time.Millisecond, func() { close(done) })
	<-done
	tm := c.AfterFunc(time.Hour, func() {})
	if !tm.Stop() {
		t.Fatal("stop")
	}
}

func TestNewNetlinkPlatform(t *testing.T) {
	nl := sys.NewNetlink()
	if nl == nil {
		t.Fatal("nil")
	}
	if runtime.GOOS == "linux" {
		t.Skip("real netlink on linux is exercised in integration tests")
	}
	if _, err := nl.Links(); !errors.Is(err, sys.ErrUnsupported) {
		t.Fatalf("want unsupported: %v", err)
	}
	if _, err := nl.LinkByName("x"); err == nil {
		t.Fatal()
	}
	for _, err := range []error{
		nl.AddrAdd("x", mustPrefix("192.0.2.1/24")), nl.AddrDel("x", mustPrefix("192.0.2.1/24")),
		nl.SetLinkUp("x", true), nl.AddVLAN("x", 1, "y"), nl.DelLink("x"),
		nl.RouteReplace(sys.Route{}), nl.RouteDel(sys.Route{}),
	} {
		if !errors.Is(err, sys.ErrUnsupported) {
			t.Fatalf("want unsupported: %v", err)
		}
	}
	if _, err := nl.Routes(); err == nil {
		t.Fatal()
	}
	if _, err := nl.Neighbors(); err == nil {
		t.Fatal()
	}
}
