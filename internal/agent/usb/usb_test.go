package usb

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// buildSysfs materialises testdata/<spec> into a temp dir and returns it.
func buildSysfs(t *testing.T, spec string) string {
	t.Helper()
	root := t.TempDir()
	f, err := os.Open(filepath.Join("testdata", spec))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		op, rest, _ := strings.Cut(line, " ")
		path, arg, _ := strings.Cut(rest, " ")
		full := filepath.Join(root, path)
		switch op {
		case "d":
			must(t, os.MkdirAll(full, 0o755))
		case "f":
			must(t, os.MkdirAll(filepath.Dir(full), 0o755))
			must(t, os.WriteFile(full, []byte(arg+"\n"), 0o644))
		case "l":
			must(t, os.MkdirAll(filepath.Dir(full), 0o755))
			rel, err := filepath.Rel(filepath.Dir(full), filepath.Join(root, arg))
			must(t, err)
			must(t, os.Symlink(rel, full))
		default:
			t.Fatalf("bad spec line %q", line)
		}
	}
	return root
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestUsableSerialAndKeys(t *testing.T) {
	cases := map[string]bool{
		"FT000001": true, "A50285BI": true, "": false, "0": false, "0000": false, "00000000": false,
		"FFFFFFFF": false, "0123456789": false, "0123456789abcdef": false, "  ": false, "ab": true,
		"none": false,
	}
	for s, want := range cases {
		if got := usableSerial(s); got != want {
			t.Errorf("usableSerial(%q)=%v", s, got)
		}
	}
	keys := []struct {
		vid, pid, serial, path string
		iface                  int
		use                    bool
		want                   string
	}{
		{"0403", "6001", "FT000001", "1-1.4", 0, true, "usb-serial:0403:6001:FT000001"},
		{"0403", "6010", "FT000002", "1-1.4", 1, true, "usb-serial:0403:6010:FT000002:1"},
		{"067B", "2303", "", "1-1.4", 0, false, "usb-path:067b:2303:1-1.4"},
		{"2e8a", "000a", "0000", "1-1.3", 2, false, "usb-path:2e8a:000a:1-1.3:2"},
		{"0403", "6001", "FT 00/1", "1-1", 0, true, "usb-serial:0403:6001:FT_00_1"},
	}
	for _, k := range keys {
		if got := USBKey(k.vid, k.pid, k.serial, k.path, k.iface, k.use); got != k.want {
			t.Errorf("got %s want %s", got, k.want)
		}
	}
	if PlatformKey("3f201000.serial") != "platform:3f201000.serial" {
		t.Fatal("platform key")
	}
}

func TestAdaptersFromFakeSysfs(t *testing.T) {
	root := buildSysfs(t, "sysfs-pi3.txt")
	s := &Scanner{SysRoot: root, DevRoot: "/dev"}
	as, err := s.Adapters()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		tty, driver, path string
		iface             int
	}{
		"usb-serial:0403:6001:FT000001":   {"ttyUSB0", "ftdi_sio", "1-1.2.1", 0},
		"usb-serial:0403:6010:FT000002":   {"ttyUSB1", "ftdi_sio", "1-1.2.2", 0},
		"usb-serial:0403:6010:FT000002:1": {"ttyUSB2", "ftdi_sio", "1-1.2.2", 1},
		"usb-path:2e8a:000a:1-1.3":        {"ttyACM0", "cdc_acm", "1-1.3", 0},
		"usb-path:067b:2303:1-1.4":        {"ttyUSB3", "pl2303", "1-1.4", 0},
		"platform:3f201a00.serial":        {"ttyAMA1", "uart-pl011", "", 0},
	}
	if len(as) != len(want) {
		for _, a := range as {
			t.Log(a.Identity.Key, a.TTY)
		}
		t.Fatalf("got %d adapters want %d", len(as), len(want))
	}
	for _, a := range as {
		w, ok := want[a.Identity.Key]
		if !ok {
			t.Fatalf("unexpected %s", a.Identity.Key)
		}
		if a.TTY != w.tty || a.Identity.Driver != w.driver || a.Identity.USBPath != w.path || a.Identity.Interface != w.iface {
			t.Fatalf("%s: %+v", a.Identity.Key, a)
		}
		if a.DevNode != "/dev/"+w.tty {
			t.Fatal(a.DevNode)
		}
	}
	ft := as[0]
	for _, a := range as {
		if a.TTY == "ttyUSB0" {
			ft = a
		}
	}
	if ft.Identity.Manufacturer != "FTDI" || ft.Identity.Product != "FT232R USB UART" || ft.Identity.SerialNumber != "FT000001" {
		t.Fatalf("%+v", ft.Identity)
	}

	// Explicitly included platform UARTs are exposed despite console/bt use.
	s.IncludePlatform = []string{"ttyAMA0", "ttyS0"}
	as, _ = s.Adapters()
	got := map[string]bool{}
	for _, a := range as {
		got[a.Identity.Key] = true
	}
	if !got["platform:3f201000.serial"] || !got["platform:3f215040.serial"] || got["platform:serial8250"] {
		t.Fatalf("include: %v", got)
	}
}

func TestDuplicateSerialFallsBackToPath(t *testing.T) {
	as := []Adapter{
		{Identity: contracts.AdapterIdentity{VendorID: "0403", ProductID: "6001", SerialNumber: "FT000009", USBPath: "1-1.2"}},
		{Identity: contracts.AdapterIdentity{VendorID: "0403", ProductID: "6001", SerialNumber: "FT000009", USBPath: "1-1.3"}},
		{Identity: contracts.AdapterIdentity{VendorID: "0403", ProductID: "6010", SerialNumber: "FT000010", USBPath: "1-1.4", Interface: 1}},
		{Identity: contracts.AdapterIdentity{VendorID: "0403", ProductID: "6010", SerialNumber: "FT000010", USBPath: "1-1.4"}},
		{Platform: true, Identity: contracts.AdapterIdentity{Key: "platform:x"}},
	}
	assignKeys(as)
	want := []string{"usb-path:0403:6001:1-1.2", "usb-path:0403:6001:1-1.3",
		"usb-serial:0403:6010:FT000010:1", "usb-serial:0403:6010:FT000010", "platform:x"}
	for i, w := range want {
		if as[i].Identity.Key != w {
			t.Errorf("%d: %s want %s", i, as[i].Identity.Key, w)
		}
	}
}

func TestAdaptersMissingSysfs(t *testing.T) {
	if _, err := (&Scanner{SysRoot: t.TempDir()}).Adapters(); err == nil {
		t.Fatal("expected error")
	}
}

func TestParentAndPort(t *testing.T) {
	cases := []struct {
		in, parent string
		port       int
		ok         bool
	}{
		{"1-1.4", "1-1", 4, true},
		{"1-1", "usb1", 1, true},
		{"2-1.2.3", "2-1.2", 3, true},
		{"usb1", "", 0, false},
		{"1-", "", 0, false},
		{"1-x", "usb1", 0, false},
	}
	for _, c := range cases {
		p, n, ok := parentAndPort(c.in)
		if ok != c.ok || (ok && (p != c.parent || n != c.port)) {
			t.Errorf("%s: %s %d %v", c.in, p, n, ok)
		}
	}
	if childName("usb1", 1) != "1-1" || childName("1-1", 4) != "1-1.4" {
		t.Fatal("childName")
	}
}

func find(n contracts.USBNode, path, kind string) *contracts.USBNode {
	if n.Path == path && n.Kind == kind {
		return &n
	}
	for _, c := range n.Children {
		if r := find(c, path, kind); r != nil {
			return r
		}
	}
	return nil
}

func TestTopology(t *testing.T) {
	root := buildSysfs(t, "sysfs-pi3.txt")
	s := &Scanner{SysRoot: root}
	as, _ := s.Adapters()
	tree := s.Topology(TopologyOptions{Adapters: as,
		UnstablePort: func(p string) bool { return p == "1-1.4" },
		UnstableKey:  func(k string) bool { return k == "usb-serial:0403:6001:FT000001" }})
	if tree.Kind != "root" || len(tree.Children) != 1 {
		t.Fatalf("root %+v", tree)
	}
	rh := tree.Children[0]
	if rh.Kind != "hub" || rh.Path != "usb1" || rh.Bus != 1 || len(rh.Children) != 1 {
		t.Fatalf("root hub %+v", rh)
	}
	hub := find(tree, "1-1", "hub")
	if hub == nil || len(hub.Children) != 5 {
		t.Fatal("on-board hub with 5 ports")
	}
	for i, p := range hub.Children {
		if p.Kind != "port" || p.Port != i+1 {
			t.Fatalf("port %+v", p)
		}
	}
	if len(hub.Children[4].Children) != 0 {
		t.Fatal("port 5 should be empty")
	}
	eth := find(tree, "1-1.1", "device")
	if eth == nil || eth.AdapterKey != "" || eth.Identifiable {
		t.Fatalf("ethernet must not be an adapter/identifiable: %+v", eth)
	}
	ext := find(tree, "1-1.2", "hub")
	if ext == nil || len(ext.Children) != 4 || ext.Product != "USB2.0 Hub" {
		t.Fatalf("ext hub %+v", ext)
	}
	ft := find(tree, "1-1.2.1", "device")
	if ft == nil || ft.AdapterKey != "usb-serial:0403:6001:FT000001" || !ft.Identifiable || !ft.Unstable || ft.Serial != "FT000001" || ft.Speed != "12" || ft.Port != 1 {
		t.Fatalf("ftdi %+v", ft)
	}
	port := find(tree, "1-1.2.1", "port")
	if port == nil || !port.Identifiable {
		t.Fatal("port identifiable")
	}
	dual := find(tree, "1-1.2.2", "device")
	if dual == nil || len(dual.Children) != 2 || dual.Children[1].AdapterKey != "usb-serial:0403:6010:FT000002:1" {
		t.Fatalf("dual %+v", dual)
	}
	if p := find(tree, "1-1.4", "port"); p == nil || !p.Unstable {
		t.Fatal("unstable port")
	}
	// defaults for nil callbacks
	_ = s.Topology(TopologyOptions{Adapters: as})
}

func TestInstability(t *testing.T) {
	d := &Instability{Window: 10 * time.Minute, Threshold: 3}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if n := d.Record("A", "1-1.2", t0); len(n) != 0 {
		t.Fatal(n)
	}
	d.Record("B", "1-1.2", t0.Add(time.Minute)) // other adapter, same port
	n := d.Record("A", "1-1.2", t0.Add(2*time.Minute))
	if len(n) != 1 || n[0] != "port:1-1.2" {
		t.Fatalf("port should flag first: %v", n)
	}
	if !d.UnstablePort("1-1.2") || d.UnstableAdapter("A") {
		t.Fatal("flags")
	}
	n = d.Record("A", "", t0.Add(3*time.Minute))
	if len(n) != 1 || n[0] != "adapter:A" {
		t.Fatalf("adapter: %v", n)
	}
	// already unstable: no repeat event
	if n := d.Record("A", "1-1.2", t0.Add(4*time.Minute)); len(n) != 0 {
		t.Fatal(n)
	}
	// outside window: old disconnects expire
	if s := d.Sweep(t0.Add(5 * time.Minute)); len(s) != 0 {
		t.Fatal(s)
	}
	st := d.Sweep(t0.Add(30 * time.Minute))
	if len(st) != 2 || d.UnstableAdapter("A") || d.UnstablePort("1-1.2") {
		t.Fatalf("sweep %v", st)
	}
	// sparse disconnects never flag
	d2 := &Instability{}
	for i := 0; i < 10; i++ {
		if n := d2.Record("C", "", t0.Add(time.Duration(i)*11*time.Minute)); len(n) != 0 {
			t.Fatal("sparse flagged")
		}
	}
	// bounded tracking
	d3 := &Instability{MaxTracked: 2, Threshold: 1}
	d3.Record("x", "", t0)
	d3.Record("y", "", t0)
	if n := d3.Record("z", "", t0); len(n) != 0 {
		t.Fatal("over capacity tracked")
	}
	if n := d3.Record("z", "", t0.Add(time.Hour)); len(n) != 1 {
		t.Fatal("prune should make room")
	}
}

type recWriter struct {
	mu     sync.Mutex
	writes []string
	fail   bool
}

func (w *recWriter) write(p string, b []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.writes = append(w.writes, filepath.Base(filepath.Dir(p))+"="+string(b))
	if w.fail {
		return errors.New("boom")
	}
	return nil
}

func TestIdentify(t *testing.T) {
	root := buildSysfs(t, "sysfs-pi3.txt")
	s := &Scanner{SysRoot: root}
	as, _ := s.Adapters()
	w := &recWriter{}
	var started, ended []string
	id := &Identifier{Scanner: s, Adapters: func() []Adapter { return as }, Period: 5 * time.Millisecond,
		WriteFile: w.write,
		OnStart:   func(p string) { started = append(started, p) },
		OnEnd:     func(p string) { ended = append(ended, p) }}

	if _, err := id.Check("1-1.1"); !errors.Is(err, ErrNotAdapter) {
		t.Fatalf("ethernet must be refused: %v", err)
	}
	if _, err := id.Check("1-1.2"); !errors.Is(err, ErrNotAdapter) {
		t.Fatalf("hub must be refused: %v", err)
	}
	if err := id.Identify(context.Background(), "1-1.2.1", 30*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if len(w.writes) < 3 || w.writes[0] != "1-1.2-port1=1" || w.writes[len(w.writes)-1] != "1-1.2-port1=0" {
		t.Fatalf("writes %v", w.writes)
	}
	if len(started) != 1 || len(ended) != 1 {
		t.Fatal("hooks")
	}
	// adapter on a hub without the disable attribute
	must(t, os.Remove(filepath.Join(root, "devices/platform/soc/3f980000.usb/usb1/1-1/1-1:1.0/1-1-port3/disable")))
	if err := id.Identify(context.Background(), "1-1.3", time.Second); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected unavailable: %v", err)
	}
	// write failure still re-enables
	w2 := &recWriter{fail: true}
	id.WriteFile = w2.write
	if err := id.Identify(context.Background(), "1-1.4", time.Second); err == nil {
		t.Fatal("expected write error")
	}
	if w2.writes[len(w2.writes)-1] != "1-1-port4=0" {
		t.Fatalf("not re-enabled: %v", w2.writes)
	}
	// cancellation + busy
	id.WriteFile = (&recWriter{}).write
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- id.Identify(ctx, "1-1.2.2", 10*time.Second) }()
	time.Sleep(20 * time.Millisecond)
	if err := id.Identify(context.Background(), "1-1.2.2", time.Second); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected busy: %v", err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

type evRec struct {
	mu  sync.Mutex
	evs []string
}

func (r *evRec) emit(typ, key string, _ map[string]any) {
	r.mu.Lock()
	r.evs = append(r.evs, typ+" "+key)
	r.mu.Unlock()
}

func (r *evRec) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.evs
	r.evs = nil
	return e
}

func TestMonitorHotplug(t *testing.T) {
	root := buildSysfs(t, "sysfs-pi3.txt")
	rec := &evRec{}
	var changed int
	m := &Monitor{Scanner: &Scanner{SysRoot: root}, Emit: rec.emit,
		Instability: &Instability{Threshold: 2, Window: time.Hour},
		OnChange:    func(a []Adapter) { changed += len(a) }}
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return clock }
	must(t, m.Scan())
	if evs := rec.take(); len(evs) != 6 || !strings.HasPrefix(evs[0], EvAdapterAdded) {
		t.Fatalf("initial %v", evs)
	}
	if changed != 6 {
		t.Fatal("onchange")
	}
	key := "usb-serial:0403:6001:FT000001"
	dev, id, ok := m.Resolve(key)
	if !ok || dev != "/dev/ttyUSB0" || id.USBPath != "1-1.2.1" {
		t.Fatal("resolve")
	}
	if len(m.PortInfos()) != 6 {
		t.Fatal("portinfos")
	}
	ttyLink := filepath.Join(root, "class/tty/ttyUSB0")
	target, _ := os.Readlink(ttyLink)
	unplug := func() { must(t, os.Remove(ttyLink)) }
	plug := func() { must(t, os.Symlink(target, ttyLink)) }

	unplug()
	must(t, m.Scan())
	if evs := rec.take(); len(evs) != 1 || evs[0] != EvAdapterRemoved+" "+key {
		t.Fatalf("removed %v", evs)
	}
	if _, _, ok := m.Resolve(key); ok {
		t.Fatal("still resolvable")
	}
	plug()
	must(t, m.Scan())
	if evs := rec.take(); len(evs) != 1 || evs[0] != EvAdapterReconnected+" "+key {
		t.Fatalf("reconnected %v", evs)
	}
	unplug()
	clock = clock.Add(time.Minute)
	must(t, m.Scan())
	evs := rec.take()
	if len(evs) != 3 { // removed + unstable(adapter) + unstable(port)
		t.Fatalf("unstable %v", evs)
	}
	if !m.Instability.UnstableAdapter(key) || !m.Instability.UnstablePort("1-1.2.1") {
		t.Fatal("not flagged")
	}
	plug()
	must(t, m.Scan())
	rec.take()
	if n := find(m.Topology(), "1-1.2.1", "device"); n == nil || !n.Unstable {
		t.Fatal("topology unstable flag")
	}
	// becomes stable after window
	clock = clock.Add(2 * time.Hour)
	must(t, m.Scan())
	if evs := rec.take(); len(evs) != 2 || !strings.HasPrefix(evs[0], EvStable) {
		t.Fatalf("stable %v", evs)
	}

	// Identify suppresses instability accounting.
	m.IdentifyStart("1-1.2.1")
	for i := 0; i < 3; i++ {
		unplug()
		must(t, m.Scan())
		plug()
		must(t, m.Scan())
	}
	m.IdentifyEnd("1-1.2.1")
	if m.Instability.UnstableAdapter(key) {
		t.Fatal("identify disconnects counted")
	}
	clock = clock.Add(time.Minute) // past grace
	unplug()
	must(t, m.Scan())
	m.mu.Lock()
	_, still := m.identifying["1-1.2.1"]
	m.mu.Unlock()
	if still {
		t.Fatal("grace entry not cleared")
	}
	if len(m.Adapters()) != 5 {
		t.Fatal("adapters")
	}
}

func TestMonitorRunDebounce(t *testing.T) {
	root := buildSysfs(t, "sysfs-pi3.txt")
	rec := &evRec{}
	uev := make(chan struct{}, 8)
	m := &Monitor{Scanner: &Scanner{SysRoot: root}, Emit: rec.emit, Debounce: 20 * time.Millisecond, Rescan: time.Hour,
		Uevents: func(context.Context) (<-chan struct{}, error) { return uev, nil }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()
	waitFor(t, func() bool { return len(m.Adapters()) == 6 })
	rec.take()
	must(t, os.Remove(filepath.Join(root, "class/tty/ttyACM0")))
	for i := 0; i < 5; i++ {
		uev <- struct{}{}
	}
	waitFor(t, func() bool { return len(m.Adapters()) == 5 })
	time.Sleep(50 * time.Millisecond)
	if evs := rec.take(); len(evs) != 1 {
		t.Fatalf("debounce: %v", evs)
	}
	close(uev)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestMonitorRunFallbackRescan(t *testing.T) {
	root := buildSysfs(t, "sysfs-pi3.txt")
	m := &Monitor{Scanner: &Scanner{SysRoot: root}, Rescan: 10 * time.Millisecond,
		Uevents: func(context.Context) (<-chan struct{}, error) { return nil, errors.New("no netlink") }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	waitFor(t, func() bool { return len(m.Adapters()) == 6 })
	must(t, os.Remove(filepath.Join(root, "class/tty/ttyACM0")))
	waitFor(t, func() bool { return len(m.Adapters()) == 5 })
	// broken sysfs: scan error is logged, loop continues
	bad := &Monitor{Scanner: &Scanner{SysRoot: t.TempDir()}, Rescan: 5 * time.Millisecond,
		Uevents: func(context.Context) (<-chan struct{}, error) { return nil, nil }}
	c2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	if err := bad.Run(c2); err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timeout")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A device node reused by another adapter before the next scan must not be
// resolved for the old adapter's key.
func TestResolveRejectsReusedNode(t *testing.T) {
	root := buildSysfs(t, "sysfs-pi3.txt")
	m := &Monitor{Scanner: &Scanner{SysRoot: root}}
	must(t, m.Scan())
	key := "usb-serial:0403:6001:FT000001"
	if _, _, ok := m.Resolve(key); !ok {
		t.Fatal("should resolve")
	}
	// Unplug FT000001; the PL2303's tty now appears as ttyUSB0 (no rescan yet).
	link := filepath.Join(root, "class/tty/ttyUSB0")
	must(t, os.Remove(link))
	pl, _ := os.Readlink(filepath.Join(root, "class/tty/ttyUSB3"))
	must(t, os.Symlink(pl, link))
	if dev, _, ok := m.Resolve(key); ok {
		t.Fatalf("resolved %s to another adapter's node", dev)
	}
	// Gone entirely.
	must(t, os.Remove(link))
	if _, _, ok := m.Resolve(key); ok {
		t.Fatal("resolved a missing tty")
	}
	// Platform UART verification by device identity.
	s := m.Scanner
	if !s.Verify(Adapter{TTY: "ttyAMA1", Platform: true, Identity: contracts.AdapterIdentity{Key: "platform:3f201a00.serial"}}) {
		t.Fatal("platform verify")
	}
	if s.Verify(Adapter{TTY: "ttyAMA1", Platform: true, Identity: contracts.AdapterIdentity{Key: "platform:other"}}) {
		t.Fatal("platform mismatch")
	}
	if s.Verify(Adapter{TTY: "ttyAMA1", Platform: false}) {
		t.Fatal("kind mismatch")
	}
}

func TestParseUevent(t *testing.T) {
	msg := []byte("add@/devices/platform/soc/usb1/1-1/1-1.4\x00ACTION=add\x00SUBSYSTEM=usb\x00DEVTYPE=usb_device\x00\x00")
	kv := parseUevent(msg)
	if kv["HEADER"] != "add@/devices/platform/soc/usb1/1-1/1-1.4" || kv["ACTION"] != "add" || !relevantUevent(kv) {
		t.Fatalf("%v", kv)
	}
	for sub, want := range map[string]bool{"tty": true, "usb-serial": true, "net": false, "": false} {
		if relevantUevent(map[string]string{"SUBSYSTEM": sub}) != want {
			t.Errorf("%s", sub)
		}
	}
	// libudev messages (start with "libudev") are parsed without crashing
	_ = parseUevent([]byte("libudev\x00\xfe\xed"))
}
