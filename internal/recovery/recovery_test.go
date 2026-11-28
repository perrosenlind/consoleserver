package recovery

import (
	"archive/tar"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCapWriter(t *testing.T) {
	var c capWriter
	c.Write([]byte("hello "))
	c.Write([]byte("world"))
	if string(c.Bytes()) != "hello world" {
		t.Fatal(string(c.Bytes()))
	}
	big := strings.Repeat("a", MaxOutput+10)
	c.Write([]byte(big))
	if !strings.HasPrefix(string(c.Bytes()), "[... output truncated") || c.buf.Len() != MaxOutput {
		t.Fatal("truncate big")
	}
	var d capWriter
	d.Write([]byte(strings.Repeat("x", MaxOutput-2)))
	d.Write([]byte("yyyy"))
	if d.buf.Len() != MaxOutput || !strings.HasSuffix(d.buf.String(), "yyyy") || !d.truncated {
		t.Fatal("truncate tail")
	}
}

func TestExecRunner(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "ok.sh")
	os.WriteFile(ok, []byte("#!/bin/sh\necho out; echo err >&2\n"), 0o755)
	slow := filepath.Join(dir, "slow.sh")
	os.WriteFile(slow, []byte("#!/bin/sh\nexec sleep 5\n"), 0o755)
	r := ExecRunner{Timeout: 200 * time.Millisecond}
	out, err := r.Run(context.Background(), ok)
	if err != nil || !strings.Contains(string(out), "out") || !strings.Contains(string(out), "err") {
		t.Fatalf("%v %q", err, out)
	}
	if _, err := r.Run(context.Background(), slow); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err = %v", err)
	}
	if !r.LookPath(ok) || r.LookPath(filepath.Join(dir, "none")) {
		t.Fatal("LookPath")
	}
	if _, err := (ExecRunner{}).Run(context.Background(), filepath.Join(dir, "none")); err == nil {
		t.Fatal("want error")
	}
}

func TestOptions(t *testing.T) {
	var o Options
	o.FromEnv(func(k string) string {
		return map[string]string{"CSD_RECOVERY_LISTEN": "192.0.2.10:8080", "CSD_RECOVERY_MODE": "1", "CSD_RECOVERY_ALLOWED_HOSTS": "csd.example.org, ,x"}[k]
	})
	if o.Listen != "192.0.2.10:8080" || !o.Mode || len(o.AllowedHosts) != 2 {
		t.Fatalf("%+v", o)
	}
	o.defaults()
	if o.InstallCmd != DefaultInstallCmd || o.path("/x") != "/x" {
		t.Fatal("defaults")
	}
	o.Root = "/r"
	if o.path("/x") != "/r/x" {
		t.Fatal("root path")
	}
	o.After(time.Millisecond, func() {})

	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "c.yaml")
		os.WriteFile(p, []byte(s), 0o644)
		return p
	}
	if h, err := MgmtHost(write("app:\n  listeners:\n    - {address: \"127.0.0.1:443\"}\n    - {address: bad}\n    - {address: \"0.0.0.0:443\"}\n    - {address: \"192.0.2.10:443\"}\nunknown: [1\n")); err == nil {
		t.Fatalf("broken yaml accepted: %s", h)
	}
	if h, err := MgmtHost(write("app:\n  listeners:\n    - {address: \"127.0.0.1:443\"}\n    - {address: bad}\n    - {address: \"0.0.0.0:443\"}\n    - {address: \"192.0.2.10:443\"}\nbroker: {lock_ttl: notaduration}\n")); err != nil || h != "192.0.2.10" {
		t.Fatalf("%s %v", h, err)
	}
	if _, err := MgmtHost(write("app: {}\n")); err == nil {
		t.Fatal("want no listener error")
	}
	if _, err := MgmtHost(filepath.Join(dir, "none")); err == nil {
		t.Fatal("want missing error")
	}
}

func TestListenAddrs(t *testing.T) {
	ls := ListenAddrs("127.0.0.1:8080", false, "192.0.2.10")
	if len(ls) != 1 || ls[0].TLS {
		t.Fatalf("%+v", ls)
	}
	ls = ListenAddrs("127.0.0.1:8080", true, "192.0.2.10")
	if len(ls) != 2 || !ls[1].TLS || ls[1].Addr != "192.0.2.10:8080" {
		t.Fatalf("%+v", ls)
	}
	// recovery.env sets LISTEN to the mgmt address itself: served over TLS, plus loopback.
	ls = ListenAddrs("192.0.2.10:8080", true, "192.0.2.10")
	if len(ls) != 2 || !ls[0].TLS || ls[1].Addr != "127.0.0.1:8080" || ls[1].TLS {
		t.Fatalf("%+v", ls)
	}
	ls = ListenAddrs("bad", true, "")
	if len(ls) != 1 || ls[0].Addr != "127.0.0.1:8080" {
		t.Fatalf("%+v", ls)
	}
	if ls := ListenAddrs("localhost:x", false, ""); len(ls) != 0 {
		t.Fatalf("%+v", ls)
	}
	if !isLoopback("localhost") || !isLoopback("::1") || isLoopback("192.0.2.1") || isLoopback("name") {
		t.Fatal("isLoopback")
	}
	if h := Hosts([]Listener{{Addr: "192.0.2.10:8080"}, {Addr: "bad"}}); len(h) != 1 || h[0] != "192.0.2.10" {
		t.Fatal(h)
	}
}

func TestParseShowAndFiles(t *testing.T) {
	us := parseShow("Id=csd-agent.service\nActiveState=active\nSubState=running\nNRestarts=0\n\nId=csd-app.service\nActiveState=failed\nSubState=failed\nResult=exit-code\njunk\n")
	if len(us) != 2 || !us[0].OK() || us[1].OK() || us[1].Result != "exit-code" {
		t.Fatalf("%+v", us)
	}
	dir := t.TempDir()
	h := filepath.Join(dir, "history.jsonl")
	var lines []string
	for i := range 60 {
		lines = append(lines, `{"ts":"2026-11-28T10:00:`+twoDigits(i)+`Z","unit":"csd-app.service","level":1,"action":"restart","result":"ok"}`)
	}
	lines = append(lines, "garbage", `{"unit":"no ts"}`)
	os.WriteFile(h, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
	es := readHistory(h, 50)
	if len(es) != 50 || es[0].TS != "2026-11-28T10:00:59Z" {
		t.Fatalf("history %d %+v", len(es), es[0])
	}
	if readHistory(filepath.Join(dir, "none"), 5) != nil {
		t.Fatal("missing history")
	}
	// Large file: only the tail is read.
	big := filepath.Join(dir, "big.jsonl")
	f, _ := os.Create(big)
	for range 5000 {
		f.WriteString(`{"ts":"t","unit":"u","detail":"` + strings.Repeat("x", 100) + `"}` + "\n")
	}
	f.Close()
	if es := readHistory(big, 10); len(es) != 10 {
		t.Fatalf("big history %d", len(es))
	}
	if readSmall(filepath.Join(dir, "none")) != "" {
		t.Fatal("readSmall missing")
	}
	if tot, av := readMeminfo(filepath.Join(dir, "none")); tot != 0 || av != 0 {
		t.Fatal("meminfo missing")
	}
	if (DiskUsage{}).UsedPct() != 0 || (DiskUsage{Total: 100, Free: 25}).UsedPct() != 75 {
		t.Fatal("UsedPct")
	}
	if humanBytes(uint64(512)) != "512 B" || humanBytes(int64(3<<20)) != "3.0 MiB" {
		t.Fatal(humanBytes(int64(3 << 20)))
	}
}

func twoDigits(i int) string { return string(rune('0'+i/10)) + string(rune('0'+i%10)) }

func TestStatusPage(t *testing.T) {
	e := newTestEnv(t, true)
	e.runner.on("systemctl show", "Id=csd-agent.service\nActiveState=active\nSubState=running\n\nId=csd-app.service\nActiveState=failed\nSubState=failed\n", nil)
	e.runner.on("journalctl", "2026-11-28T10:00:00+0000 host csd-app[1]: database locked\n", nil)
	os.WriteFile(filepath.Join(e.root, "var/lib/csd/watchdog/recovery-mode"), []byte(`{"reason":"reboot limit reached"}`), 0o644)
	os.WriteFile(filepath.Join(e.root, "var/lib/csd/watchdog/history.jsonl"), []byte(`{"ts":"2026-11-28T09:00:00Z","unit":"csd-app.service","level":4,"action":"reboot","result":"suppressed","detail":"limit"}`+"\n"), 0o644)
	os.WriteFile(filepath.Join(e.root, "var/lib/csd/watchdog/maintenance"), []byte("123 boot"), 0o644)
	rec := e.get("/")
	body := rec.Body.String()
	for _, want := range []string{"RECOVERY MODE", "reboot limit reached", "database locked", "csd-app.service", "suppressed", "Installer running", "1.1.0", "previous 1.0.0", "not reachable"} {
		if !strings.Contains(body, want) {
			t.Errorf("status page lacks %q", want)
		}
	}
	if rec.Code != 200 || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("headers")
	}
	if !e.runner.called("journalctl -u csd-agent.service -u csd-broker.service -u csd-app.service -p warning -n 50 --no-pager -o short-iso") {
		t.Fatalf("journal call: %v", e.runner.Calls())
	}
	// systemctl failing.
	e2 := newTestEnv(t, false)
	e2.runner.on("systemctl", "Failed to connect to bus", errFake)
	e2.runner.on("journalctl", "", errFake)
	body = e2.get("/").Body.String()
	if !strings.Contains(body, "Failed to connect to bus") || !strings.Contains(body, "journalctl: exit status 1") {
		t.Fatal(body)
	}
	// Agent port reachable.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	e2.srv.opt.AgentAddr = ln.Addr().String()
	if !e2.srv.collectStatus(context.Background()).AgentPort {
		t.Fatal("agent port")
	}
}

func TestPagesAndGuards(t *testing.T) {
	e := newTestEnv(t, false)
	e.runner.on("ip -br addr", "lo UNKNOWN 127.0.0.1/8\neth0 UP 192.0.2.10/24\neth0.30@eth0 UP\n", nil)
	e.runner.on("journalctl", "log line", nil)
	for path, want := range map[string]string{
		"/healthz": "ok", "/style.css": "--fg", "/logs": "log line", "/logs?unit=csd-recovery-rollback-x.service": "log line",
		"/backups": "No backups", "/update": "Roll back to previous", "/network": "eth0.30", "/power": "Not in recovery mode",
	} {
		rec := e.get(path)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s: %d lacks %q", path, rec.Code, want)
		}
	}
	if rec := e.get("/logs?unit=sshd.service"); rec.Code != 400 {
		t.Fatal("arbitrary unit accepted")
	}
	if rec := e.get("/nope"); rec.Code != 404 {
		t.Fatal("404")
	}
	// Host check.
	req := httptest.NewRequest("GET", "http://evil.example.net/", nil)
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 421 {
		t.Fatalf("host check %d", rec.Code)
	}
	// IPv6 loopback and mixed case accepted.
	req = httptest.NewRequest("GET", "http://[::1]:9999/healthz", nil)
	rec = httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("::1 %d", rec.Code)
	}
	// Origin check.
	req = httptest.NewRequest("POST", "http://127.0.0.1:8080/action", nil)
	req.Header.Set("Origin", "http://evil.example.net")
	rec = httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("origin %d", rec.Code)
	}
	req = httptest.NewRequest("POST", "http://127.0.0.1:8080/action", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("sec-fetch-site %d", rec.Code)
	}
	// CSRF.
	if rec := e.post(url.Values{"csrf": {"wrong"}, "action": {"reboot"}}); rec.Code != 403 {
		t.Fatalf("csrf %d", rec.Code)
	}
	if rec := e.post(url.Values{"action": {"nope"}}); rec.Code != 400 {
		t.Fatalf("unknown action %d", rec.Code)
	}
	req = httptest.NewRequest("POST", "http://127.0.0.1:8080/action", strings.NewReader("%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("bad form %d", rec.Code)
	}
	// Extra allowed host from options.
	e.srv.allowed["csd.example.org"] = true
	if !e.srv.hostAllowed("CSD.example.org:8080") {
		t.Fatal("allowed host")
	}
}

func TestActions(t *testing.T) {
	e := newTestEnv(t, true)
	// Confirmation page first, no command executed.
	rec := e.post(url.Values{"action": {"restart"}, "unit": {"csd-app.service"}})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `name="confirm" value="yes"`) || len(e.runner.Calls()) != 0 {
		t.Fatalf("confirm page: %d %v", rec.Code, e.runner.Calls())
	}
	rec = e.post(url.Values{"action": {"restart"}, "unit": {"csd-app.service"}, "confirm": {"yes"}})
	if rec.Code != 200 || !e.runner.called("systemctl --no-block restart csd-app.service") {
		t.Fatalf("restart: %d %v", rec.Code, e.runner.Calls())
	}
	if rec := e.post(url.Values{"action": {"restart"}, "unit": {"sshd.service"}, "confirm": {"yes"}}); rec.Code != 500 {
		t.Fatal("restart of foreign unit accepted")
	}
	e.runner.on("systemctl --no-block restart csd-broker.service", "denied", errFake)
	if rec := e.post(url.Values{"action": {"restart"}, "unit": {"csd-broker.service"}, "confirm": {"yes"}}); rec.Code != 500 {
		t.Fatal("restart error not reported")
	}
	// Rollback runs the installer as a transient unit.
	rec = e.post(url.Values{"action": {"rollback"}, "confirm": {"yes"}})
	if rec.Code != 200 || !e.runner.called("systemd-run --unit=csd-recovery-rollback-20261128t100000 --collect --quiet -- /usr/local/sbin/csd-install --rollback") {
		t.Fatalf("rollback: %d %s %v", rec.Code, rec.Body.String(), e.runner.Calls())
	}
	e.runner.on("systemd-run", "no bus", errFake)
	if rec := e.post(url.Values{"action": {"rollback"}, "confirm": {"yes"}}); rec.Code != 500 {
		t.Fatal("systemd-run error")
	}
	os.Remove(filepath.Join(e.root, "usr/lib/csd/previous"))
	if rec := e.post(url.Values{"action": {"rollback"}, "confirm": {"yes"}}); rec.Code != 500 || !strings.Contains(rec.Body.String(), "no previous") {
		t.Fatal("rollback without previous")
	}
	delete(e.runner.resp, "systemd-run")
	// Clear recovery mode, reboot and shutdown are deferred.
	for action, want := range map[string]string{"clear-recovery": "systemd-run --unit=csd-recovery-clear", "reboot": "systemctl reboot", "shutdown": "systemctl poweroff"} {
		if rec := e.post(url.Values{"action": {action}, "confirm": {"yes"}}); rec.Code != 200 {
			t.Fatalf("%s: %d", action, rec.Code)
		}
		if e.runner.called(want) {
			t.Fatalf("%s ran before the response", action)
		}
		e.runAfter()
		if !e.runner.called(want) {
			t.Fatalf("%s did not run: %v", action, e.runner.Calls())
		}
	}
	// Deferred failures are only logged.
	e.runner.on("systemctl reboot", "", errFake)
	e.runner.on("systemd-run", "", errFake)
	e.post(url.Values{"action": {"reboot"}, "confirm": {"yes"}})
	e.post(url.Values{"action": {"clear-recovery"}, "confirm": {"yes"}})
	e.runAfter()
	// Audit log.
	b, err := os.ReadFile(filepath.Join(e.root, "var/lib/csd/recovery/audit.log"))
	if err != nil || !strings.Contains(string(b), `"action":"restart"`) || !strings.Contains(string(b), `"error"`) {
		t.Fatalf("audit: %v %s", err, b)
	}
	// Rotation.
	os.WriteFile(filepath.Join(e.root, "var/lib/csd/recovery/audit.log"), make([]byte, maxAuditBytes+1), 0o600)
	e.srv.audit("x", nil, "y", nil)
	if _, err := os.Stat(filepath.Join(e.root, "var/lib/csd/recovery/audit.log.1")); err != nil {
		t.Fatal("not rotated")
	}
	// Unwritable audit dir is ignored.
	e.srv.opt.Root = filepath.Join(e.root, "etc/csd/csd.yaml")
	e.srv.audit("x", nil, "y", nil)
}

func TestNetwork(t *testing.T) {
	e := newTestEnv(t, false)
	r := e.runner
	r.on("ip -br addr", "lo UNKNOWN 127.0.0.1/8\neth0 UP 192.0.2.10/24\n", nil)
	r.on("ip -4 -o addr show dev eth0", "2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\\       valid_lft forever\n", nil)
	r.on("ip -4 route show default dev eth0", "default via 192.0.2.1 proto static\n", nil)
	var fire func()
	e.srv.net.afterFunc = func(d time.Duration, f func()) interface{ Stop() bool } {
		fire = f
		return time.AfterFunc(time.Hour, func() {})
	}
	rec := e.post(url.Values{"action": {"net-apply"}, "iface": {"eth0"}, "mode": {"static"}, "address": {"198.51.100.5/24"}, "gateway": {"198.51.100.1"}, "confirm": {"yes"}})
	if rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body.String())
	}
	for _, c := range []string{"ip -4 addr flush dev eth0", "ip link set eth0 up", "ip addr add 198.51.100.5/24 dev eth0", "ip route replace default via 198.51.100.1 dev eth0"} {
		if !r.called(c) {
			t.Fatalf("missing %q in %v", c, r.Calls())
		}
	}
	if !strings.Contains(e.get("/network").Body.String(), "Pending change on eth0") {
		t.Fatal("pending not shown")
	}
	if _, err := e.srv.net.Apply(context.Background(), NetRequest{Iface: "eth0", Mode: "dhcp"}); err == nil {
		t.Fatal("second change accepted while pending")
	}
	// Timer fires: revert to the snapshot.
	fire()
	if !r.called("ip addr add 192.0.2.10/24 dev eth0") || !r.called("ip route replace default via 192.0.2.1 dev eth0") {
		t.Fatalf("revert: %v", r.Calls())
	}
	if p, last := e.srv.net.Pending(); p != nil || !strings.Contains(last, "not confirmed") {
		t.Fatalf("after revert: %v %s", p, last)
	}
	// Apply + confirm.
	if rec := e.post(url.Values{"action": {"net-apply"}, "iface": {"eth0"}, "mode": {"static"}, "address": {"198.51.100.5/24"}, "confirm": {"yes"}}); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	if rec := e.post(url.Values{"action": {"net-confirm"}}); rec.Code != 200 {
		t.Fatal("confirm")
	}
	if err := e.srv.net.Confirm(); err == nil {
		t.Fatal("confirm without pending")
	}
	if err := e.srv.net.Revert(context.Background(), "x"); err == nil {
		t.Fatal("revert without pending")
	}
	// Apply DHCP + manual revert; previous dynamic -> revert via DHCP client.
	r.on("ip -4 -o addr show dev eth0", "2: eth0    inet 192.0.2.10/24 scope global dynamic eth0\n", nil)
	r.paths["dhclient"] = true
	if rec := e.post(url.Values{"action": {"net-apply"}, "iface": {"eth0"}, "mode": {"dhcp"}, "confirm": {"yes"}}); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	if !r.called("dhclient -1 -4 eth0") {
		t.Fatal("dhcp client not run")
	}
	if rec := e.post(url.Values{"action": {"net-revert"}}); rec.Code != 200 {
		t.Fatal("revert")
	}
	// Validation errors.
	bad := []NetRequest{
		{Iface: "wlan9", Mode: "dhcp"},
		{Iface: "eth0", Mode: "bridge"},
		{Iface: "eth0", Mode: "static", Address: "2001:db8::1/64"},
		{Iface: "eth0", Mode: "static", Address: "198.51.100.5"},
		{Iface: "eth0", Mode: "static", Address: "198.51.100.5/24", Gateway: "203.0.113.1"},
		{Iface: "eth0", Mode: "static", Address: "198.51.100.5/24", Gateway: "198.51.100.5"},
	}
	for _, b := range bad {
		if _, err := e.srv.net.Apply(context.Background(), b); err == nil {
			t.Errorf("%+v accepted", b)
		}
	}
	// No DHCP client.
	r.paths = map[string]bool{}
	if _, err := e.srv.net.Apply(context.Background(), NetRequest{Iface: "eth0", Mode: "dhcp"}); err == nil || !strings.Contains(err.Error(), "no DHCP client") {
		t.Fatalf("err = %v", err)
	}
	// Apply failure is rolled back immediately.
	r.on("ip addr add 198.51.100.5/24", "RTNETLINK answers: File exists", errFake)
	if _, err := e.srv.net.Apply(context.Background(), NetRequest{Iface: "eth0", Mode: "static", Address: "198.51.100.5/24"}); err == nil || !strings.Contains(err.Error(), "restor") {
		t.Fatalf("err = %v", err)
	}
	if p, _ := e.srv.net.Pending(); p != nil {
		t.Fatal("pending after failed apply")
	}
	// Snapshot and listing errors.
	r.on("ip -4 route show default dev eth0", "", errFake)
	if _, err := e.srv.net.Apply(context.Background(), NetRequest{Iface: "eth0", Mode: "static", Address: "198.51.100.6/24"}); err == nil {
		t.Fatal("want route error")
	}
	r.on("ip -4 -o addr show dev eth0", "", errFake)
	if _, err := e.srv.net.Apply(context.Background(), NetRequest{Iface: "eth0", Mode: "static", Address: "198.51.100.6/24"}); err == nil {
		t.Fatal("want addr error")
	}
	r.on("ip -br addr", "", errFake)
	if _, err := e.srv.net.Apply(context.Background(), NetRequest{Iface: "eth0", Mode: "dhcp"}); err == nil {
		t.Fatal("want list error")
	}
	if !strings.Contains(e.get("/network").Body.String(), "ip: exit status 1") {
		t.Fatal("list error not shown")
	}
	// DHCP client error.
	r2 := newFakeRunner()
	r2.paths["networkctl"] = true
	r2.on("networkctl", "fail", errFake)
	n := &NetManager{r: r2}
	if err := n.dhcp(context.Background(), "eth0"); err == nil {
		t.Fatal("want dhcp error")
	}
	// Restore with both errors joined.
	r2.on("ip", "x", errFake)
	if err := n.restore(context.Background(), "eth0", netSnapshot{Addrs: []string{"192.0.2.10/24"}, Gateway: "192.0.2.1"}); err == nil {
		t.Fatal("want restore error")
	}
	if err := n.restore(context.Background(), "eth0", netSnapshot{Dynamic: true}); err == nil {
		t.Fatal("want restore error")
	}
}

func TestBackupsAndRestore(t *testing.T) {
	e := newTestEnv(t, false)
	e.makeBackup("pre-upgrade-20261127T100000Z.tar.gz", []tar.Header{
		{Name: "etc/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "etc/csd/", Typeflag: tar.TypeDir, Mode: 0o750},
		{Name: "etc/csd/csd.yaml", Typeflag: tar.TypeReg, Mode: 0o640},
		{Name: "var/lib/csd/db/", Typeflag: tar.TypeDir, Mode: 0o750},
		{Name: "var/lib/csd/db/csd.db", Typeflag: tar.TypeReg},
	}, map[string]string{"etc/csd/csd.yaml": "restored: true\n", "var/lib/csd/db/csd.db": "old-db"})
	os.WriteFile(filepath.Join(e.root, "var/lib/csd/db/csd.db-wal"), []byte("wal"), 0o640)
	os.WriteFile(filepath.Join(e.root, "var/lib/csd/backups/not-a-backup.txt"), nil, 0o600)
	bs, err := e.srv.ListBackups()
	if err != nil || len(bs) != 1 {
		t.Fatalf("%v %+v", err, bs)
	}
	if !strings.Contains(e.get("/backups").Body.String(), "pre-upgrade-20261127T100000Z.tar.gz") {
		t.Fatal("backup not listed")
	}
	rec := e.post(url.Values{"action": {"restore"}, "backup": {bs[0].Name}, "confirm": {"yes"}})
	if rec.Code != 200 {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body.String())
	}
	if b, _ := os.ReadFile(filepath.Join(e.root, "var/lib/csd/db/csd.db")); string(b) != "old-db" {
		t.Fatalf("db = %q", b)
	}
	if _, err := os.Stat(filepath.Join(e.root, "var/lib/csd/db/csd.db-wal")); !os.IsNotExist(err) {
		t.Fatal("stale WAL kept")
	}
	if b, _ := os.ReadFile(filepath.Join(e.root, "etc/csd/csd.yaml")); string(b) != "restored: true\n" {
		t.Fatalf("config = %q", b)
	}
	if !e.runner.called("systemctl stop csd-app.service csd-broker.service") || !e.runner.called("systemctl --no-block start csd.target") {
		t.Fatalf("calls %v", e.runner.Calls())
	}
	// The pre-restore backup holds the previous state and is itself restorable.
	bs, _ = e.srv.ListBackups()
	var pre string
	for _, b := range bs {
		if strings.HasPrefix(b.Name, "pre-restore-") {
			pre = b.Name
		}
	}
	if pre == "" {
		t.Fatal("no pre-restore backup")
	}
	if _, err := e.srv.walkBackup(filepath.Join(e.root, "var/lib/csd/backups", pre), false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.Restore(context.Background(), pre); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(e.root, "var/lib/csd/db/csd.db")); string(b) != "current-db" {
		t.Fatalf("db after second restore = %q", b)
	}
	// Start failure is reported in the message, stop failure aborts.
	e.runner.on("systemctl --no-block start", "x", errFake)
	if msg, err := e.srv.Restore(context.Background(), pre); err != nil || !strings.Contains(msg, "starting csd.target failed") {
		t.Fatalf("%s %v", msg, err)
	}
	e.runner.on("systemctl stop", "x", errFake)
	if _, err := e.srv.Restore(context.Background(), pre); err == nil {
		t.Fatal("stop failure ignored")
	}
}

func TestRestoreRejects(t *testing.T) {
	e := newTestEnv(t, false)
	cases := map[string][]tar.Header{
		"evil-path.tar.gz":     {{Name: "etc/passwd", Typeflag: tar.TypeReg}},
		"dotdot.tar.gz":        {{Name: "../x", Typeflag: tar.TypeReg}},
		"abs.tar.gz":           {{Name: "/etc/csd/x", Typeflag: tar.TypeReg}},
		"symlink.tar.gz":       {{Name: "etc/csd/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"}},
		"ancestor-file.tar.gz": {{Name: "var", Typeflag: tar.TypeReg}},
	}
	for name, hs := range cases {
		e.makeBackup(name, hs, map[string]string{})
		if _, err := e.srv.Restore(context.Background(), name); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	os.WriteFile(filepath.Join(e.root, "var/lib/csd/backups/plain.tar.gz"), []byte("not gzip"), 0o600)
	for _, n := range []string{"plain.tar.gz", "missing.tar.gz", "../x.tar.gz", "x.zip"} {
		if _, err := e.srv.Restore(context.Background(), n); err == nil {
			t.Errorf("%s accepted", n)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(e.root, "var/lib/csd/db/csd.db")); string(b) != "current-db" {
		t.Fatal("rejected backup modified the db")
	}
	if len(e.runner.Calls()) != 0 {
		t.Fatalf("commands ran for rejected backups: %v", e.runner.Calls())
	}
	// Missing backups dir.
	os.RemoveAll(filepath.Join(e.root, "var/lib/csd/backups"))
	if bs, err := e.srv.ListBackups(); err != nil || bs != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(e.root, "var/lib/csd/backups"), nil, 0o600)
	if _, err := e.srv.ListBackups(); err == nil {
		t.Fatal("want error")
	}
	if !strings.Contains(e.get("/backups").Body.String(), "msg bad") {
		t.Fatal("error not rendered")
	}
	if _, err := e.srv.createBackup("x"); err == nil {
		t.Fatal("want createBackup error")
	}
}

func TestSelfSignedCert(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	now := time.Now()
	c1, err := SelfSignedCert(dir, []string{"192.0.2.10", "127.0.0.1", "csd.example.org"}, now)
	if err != nil {
		t.Fatal(err)
	}
	c2, _ := SelfSignedCert(dir, []string{"192.0.2.10"}, now)
	if string(c1.Certificate[0]) != string(c2.Certificate[0]) {
		t.Fatal("not reused")
	}
	c3, _ := SelfSignedCert(dir, []string{"198.51.100.7"}, now)
	if string(c3.Certificate[0]) == string(c1.Certificate[0]) {
		t.Fatal("not regenerated for new host")
	}
	c4, _ := SelfSignedCert(dir, []string{"198.51.100.7"}, now.Add(3*365*24*time.Hour))
	if string(c4.Certificate[0]) == string(c3.Certificate[0]) {
		t.Fatal("not regenerated near expiry")
	}
	if fi, err := os.Stat(filepath.Join(dir, "key.pem")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal("key mode")
	}
	// Unwritable dir: still returns a certificate.
	file := filepath.Join(t.TempDir(), "f")
	os.WriteFile(file, nil, 0o644)
	if _, err := SelfSignedCert(filepath.Join(file, "tls"), []string{"127.0.0.1"}, now); err != nil {
		t.Fatal(err)
	}
}

func TestServeAndHealthcheck(t *testing.T) {
	e := newTestEnv(t, true)
	cert, _ := SelfSignedCert(t.TempDir(), []string{"127.0.0.1"}, time.Now())
	var mu sync.Mutex
	addrs := map[string]string{}
	fails := 1
	listen := func(network, addr string) (net.Listener, error) {
		mu.Lock()
		defer mu.Unlock()
		if addr == "192.0.2.10:8080" && fails > 0 {
			fails--
			return nil, errors.New("cannot assign requested address")
		}
		ln, err := net.Listen(network, "127.0.0.1:0")
		if err == nil {
			addrs[addr] = ln.Addr().String()
		}
		return ln, err
	}
	e.srv.bindRetry = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	ls := []Listener{{Addr: "127.0.0.1:8080"}, {Addr: "192.0.2.10:8080", TLS: true}}
	done := make(chan error, 1)
	go func() { done <- e.srv.Serve(ctx, ls, &cert, listen) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		mu.Lock()
		plain := addrs["127.0.0.1:8080"]
		mu.Unlock()
		if plain != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not listening")
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	plain := addrs["127.0.0.1:8080"]
	mu.Unlock()
	if err := Healthcheck(context.Background(), []Listener{{Addr: plain}}); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := Healthcheck(context.Background(), nil); err == nil {
		t.Fatal("no listeners")
	}
	if err := Healthcheck(context.Background(), []Listener{{Addr: "127.0.0.1:1", TLS: true}}); err == nil {
		t.Fatal("want connect error")
	}
	if err := e.srv.Serve(context.Background(), []Listener{{Addr: "x", TLS: true}}, nil, nil); err == nil {
		t.Fatal("TLS without cert")
	}
	// TLS healthcheck against a TLS server.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	tctx, tcancel := context.WithCancel(context.Background())
	tdone := make(chan error, 1)
	go func() {
		tdone <- e.srv.Serve(tctx, []Listener{{Addr: "tls", TLS: true}}, &cert, func(string, string) (net.Listener, error) { return ln, nil })
	}()
	if err := waitHealthy([]Listener{{Addr: ln.Addr().String(), TLS: true}}); err != nil {
		t.Fatal(err)
	}
	tcancel()
	<-tdone
	// Non-200 healthz.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	if err := Healthcheck(context.Background(), []Listener{{Addr: strings.TrimPrefix(srv.URL, "http://")}}); err == nil {
		t.Fatal("want 500 error")
	}
	if err := Healthcheck(context.Background(), []Listener{{Addr: "bad host:%%"}}); err == nil {
		t.Fatal("want request error")
	}
}

func waitHealthy(ls []Listener) error {
	var err error
	for range 200 {
		if err = Healthcheck(context.Background(), ls); err == nil {
			return nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	return err
}

var _ = tls.VersionTLS12
