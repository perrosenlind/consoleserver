package systest

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
)

func TestRunnerFake(t *testing.T) {
	r := NewRunner()
	r.On("ok", Output("hi"))
	r.On("bad", Fail(2, "nope"))
	ctx := context.Background()
	res, err := r.Run(ctx, sys.Cmd{Name: "ok", Args: []string{"a"}})
	if err != nil || string(res.Stdout) != "hi" {
		t.Fatal(res, err)
	}
	if _, err := r.Run(ctx, sys.Cmd{Name: "bad"}); err == nil {
		t.Fatal("want fail")
	}
	if _, err := r.Run(ctx, sys.Cmd{Name: "other"}); err != nil {
		t.Fatal(err)
	}
	r.Default = Output("d")
	if res, _ := r.Run(ctx, sys.Cmd{Name: "other"}); string(res.Stdout) != "d" {
		t.Fatal("default")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := r.Run(cctx, sys.Cmd{Name: "ok"}); err == nil {
		t.Fatal("canceled")
	}
	if got := strings.Join(r.CommandLines(), "|"); got != "ok a|bad|other|other" {
		t.Fatal(got)
	}
	var sb strings.Builder
	p, _ := r.Start(ctx, sys.Cmd{Name: "d", Stdout: &sb})
	p.(*Process).WriteStdout("x")
	if sb.String() != "x" || r.LastProc() != p || len(r.Procs()) != 1 || p.Pid() == 0 {
		t.Fatal("proc")
	}
	_ = p.Signal(syscall.SIGHUP)
	_ = p.Kill()
	if err := p.Wait(); err == nil || len(p.(*Process).Signals()) != 2 {
		t.Fatal("kill")
	}
	r.StartHook = func(sys.Cmd, *Process) error { return errors.New("x") }
	if _, err := r.Start(ctx, sys.Cmd{Name: "d"}); err == nil {
		t.Fatal("hook")
	}
	r.Reset()
	if len(r.Calls()) != 0 || r.LastProc() != nil {
		t.Fatal("reset")
	}
	var nilMap Runner
	nilMap.On("x", Output(""))
	(&Process{}).WriteStdout("ignored")
}

func TestFSFake(t *testing.T) {
	f := NewFS()
	f.Set("/a/b/c", "x")
	f.Symlink("/a/l", "target")
	if v, ok := f.Get("/a/b/c"); !ok || v != "x" {
		t.Fatal("get")
	}
	if names, _ := f.ReadDir("/a"); strings.Join(names, ",") != "b,l" {
		t.Fatal(names)
	}
	if _, err := f.ReadDir("/zz"); !os.IsNotExist(err) {
		t.Fatal("readdir missing")
	}
	if fi, err := f.Stat("/a/b/c"); err != nil || fi.Size != 1 {
		t.Fatal(fi, err)
	}
	if fi, _ := f.Stat("/a/l"); fi.Mode&os.ModeSymlink == 0 {
		t.Fatal("symlink stat")
	}
	if fi, _ := f.Stat("/a"); !fi.IsDir {
		t.Fatal("dir stat")
	}
	if _, err := f.Stat("/nope"); err == nil {
		t.Fatal()
	}
	if l, err := f.Readlink("/a/l"); err != nil || l != "target" {
		t.Fatal(l, err)
	}
	if _, err := f.Readlink("/a/b/c"); err == nil {
		t.Fatal()
	}
	_ = f.MkdirAll("/m/n", 0o755)
	if !sys.Exists(f, "/m") {
		t.Fatal("mkdir")
	}
	_ = f.Remove("/a/b/c")
	if _, err := f.ReadFile("/a/b/c"); err == nil {
		t.Fatal("removed")
	}
	if len(f.Paths()) != 0 || f.Mode("/x") != 0 {
		t.Fatal(f.Paths())
	}
	f.FailWrite["/w"] = errors.New("ro")
	if f.WriteFile("/w", nil, 0) == nil {
		t.Fatal("fail write")
	}
}

func TestClockFake(t *testing.T) {
	c := NewClock()
	t0 := c.Now()
	ch := c.After(time.Second)
	fired := false
	c.AfterFunc(2*time.Second, func() { fired = true })
	tm := c.AfterFunc(3*time.Second, func() { t.Fatal("stopped timer fired") })
	if c.Waiters() != 3 {
		t.Fatal(c.Waiters())
	}
	if !tm.Stop() || tm.Stop() {
		t.Fatal("stop semantics")
	}
	c.Advance(time.Second)
	if (<-ch).Sub(t0) != time.Second {
		t.Fatal("after")
	}
	c.Advance(5 * time.Second)
	if !fired || !c.WaitForWaiters(0) {
		t.Fatal("afterfunc")
	}
	if c.WaitForWaiters(1) {
		t.Fatal("no waiters expected")
	}
}

func TestNetlinkFake(t *testing.T) {
	n := NewNetlink(sys.Link{Name: "eth0"}, sys.Link{Name: "eth1", Index: 7})
	p := netip.MustParsePrefix("192.0.2.1/24")
	if err := n.AddrAdd("eth0", p); err != nil {
		t.Fatal(err)
	}
	_ = n.AddrAdd("eth0", p)
	l, _ := n.LinkByName("eth0")
	if len(l.Addrs) != 1 || l.Index != 1 {
		t.Fatal(l)
	}
	_ = n.AddrDel("eth0", p)
	_ = n.SetLinkUp("eth0", true)
	_ = n.SetLinkUp("eth0", false)
	if err := n.AddVLAN("eth0", 10, "eth0.10"); err != nil {
		t.Fatal(err)
	}
	if n.AddVLAN("eth0", 10, "eth0.10") == nil || n.AddVLAN("nope", 1, "x") == nil {
		t.Fatal("vlan errors")
	}
	if n.DelLink("eth0.10") != nil || n.DelLink("eth0.10") == nil {
		t.Fatal("del")
	}
	for _, err := range []error{n.AddrAdd("x", p), n.AddrDel("x", p), n.SetLinkUp("x", true)} {
		if err == nil {
			t.Fatal("missing link")
		}
	}
	if _, err := n.LinkByName("x"); err == nil {
		t.Fatal()
	}
	r := sys.Route{Link: "eth0", Dst: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("192.0.2.254")}
	_ = n.RouteReplace(r)
	_ = n.RouteReplace(r)
	if rs, _ := n.Routes(); len(rs) != 1 {
		t.Fatal(rs)
	}
	_ = n.RouteDel(r)
	n.SetRoutes(r)
	n.SetNeighbors(sys.Neighbor{Link: "eth0"})
	if nb, _ := n.Neighbors(); len(nb) != 1 {
		t.Fatal()
	}
	n.Fail["route"] = errors.New("x")
	n.Fail["links"] = errors.New("x")
	n.Fail["link set"] = errors.New("x")
	n.Fail["addr"] = errors.New("x")
	if n.RouteReplace(r) == nil || n.RouteDel(r) == nil || n.SetLinkUp("eth0", true) == nil || n.AddrAdd("eth0", p) == nil || n.AddrDel("eth0", p) == nil {
		t.Fatal("fail injection")
	}
	if _, err := n.Links(); err == nil {
		t.Fatal()
	}
	n.Fail["link add"] = errors.New("x")
	n.Fail["link del"] = errors.New("x")
	if n.AddVLAN("eth0", 2, "v") == nil || n.DelLink("eth1") == nil {
		t.Fatal()
	}
	if len(n.Ops()) == 0 {
		t.Fatal("ops")
	}
	delete(n.Fail, "links")
	if ls, _ := n.Links(); len(ls) != 2 {
		t.Fatal(ls)
	}
}
