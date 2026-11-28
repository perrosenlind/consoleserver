package transfer

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jlaffaye/ftp"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestHTTPServers(t *testing.T) {
	for _, proto := range []ServerProtocol{SrvHTTP, SrvHTTPS} {
		t.Run(string(proto), func(t *testing.T) {
			e := newEnv(t)
			st := e.start(ServerConfig{Name: "web", Protocol: proto, Bind: []string{"127.0.0.1:0"}, Root: "firmware",
				Users:     []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}, {Username: "ro", PasswordRef: "vault:alice", ReadOnly: true}},
				Anonymous: true, AllowUpload: true, MaxFileSize: 100, Listing: true, Persistent: true})
			e.writeSrv("firmware/fw.bin", []byte("0123456789"))
			outside := t.TempDir()
			os.WriteFile(filepath.Join(outside, "s"), []byte("secret"), 0o600)
			os.Symlink(outside, e.srvFile("firmware/esc"))
			scheme := "http"
			if proto == SrvHTTPS {
				scheme = "https"
			}
			base := scheme + "://" + st.Listening[0]
			cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 10 * time.Second}
			do := func(method, path string, body io.Reader, user string) (*http.Response, string) {
				req, _ := http.NewRequest(method, base+path, body)
				if user != "" {
					req.SetBasicAuth(user, "s3cret-pw")
				}
				resp, err := cl.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				return resp, string(b)
			}
			resp, body := do("GET", "/fw.bin", nil, "")
			if resp.StatusCode != 200 || body != "0123456789" {
				t.Fatalf("anon get %d %q", resp.StatusCode, body)
			}
			req, _ := http.NewRequest("GET", base+"/fw.bin", nil)
			req.Header.Set("Range", "bytes=3-5")
			rr, _ := cl.Do(req)
			b, _ := io.ReadAll(rr.Body)
			rr.Body.Close()
			if rr.StatusCode != 206 || string(b) != "345" {
				t.Errorf("range %d %q", rr.StatusCode, b)
			}
			if resp, _ := do("GET", "/esc/s", nil, ""); resp.StatusCode != 404 {
				t.Errorf("symlink escape %d", resp.StatusCode)
			}
			if resp, _ := do("GET", "/../configs/x", nil, ""); resp.StatusCode != 404 {
				t.Errorf("traversal %d", resp.StatusCode)
			}
			if resp, _ := do("GET", "/nope", nil, ""); resp.StatusCode != 404 {
				t.Errorf("missing %d", resp.StatusCode)
			}
			if resp, body := do("GET", "/", nil, ""); resp.StatusCode != 200 || !strings.Contains(body, "fw.bin") {
				t.Errorf("listing %d %q", resp.StatusCode, body)
			}
			if resp, _ := do("PUT", "/new.bin", strings.NewReader("x"), ""); resp.StatusCode != 403 {
				t.Errorf("anon put %d", resp.StatusCode)
			}
			if resp, _ := do("PUT", "/new.bin", strings.NewReader("x"), "ro"); resp.StatusCode != 403 {
				t.Errorf("read-only put %d", resp.StatusCode)
			}
			req, _ = http.NewRequest("GET", base+"/fw.bin", nil)
			req.SetBasicAuth("alice", "wrong")
			if r, _ := cl.Do(req); r.StatusCode != 401 {
				t.Errorf("bad password %d", r.StatusCode)
			}
			if resp, _ := do("PUT", "/new.bin", strings.NewReader("uploaded"), "alice"); resp.StatusCode != 201 {
				t.Errorf("put %d", resp.StatusCode)
			}
			if b, _ := os.ReadFile(e.srvFile("firmware/new.bin")); string(b) != "uploaded" {
				t.Errorf("put content %q", b)
			}
			if resp, _ := do("PUT", "/big.bin", bytes.NewReader(make([]byte, 101)), "alice"); resp.StatusCode != 413 {
				t.Errorf("too large %d", resp.StatusCode)
			}
			// Chunked body without Content-Length hits the streaming limit.
			pr, pw := io.Pipe()
			go func() { pw.Write(make([]byte, 150)); pw.Close() }()
			if resp, _ := do("PUT", "/big2.bin", pr, "alice"); resp.StatusCode != 413 {
				t.Errorf("chunked too large %d", resp.StatusCode)
			}
			if resp, _ := do("PUT", "/nodir/x.bin", strings.NewReader("x"), "alice"); resp.StatusCode != 404 {
				t.Errorf("missing parent %d", resp.StatusCode)
			}
			if resp, _ := do("DELETE", "/fw.bin", nil, "alice"); resp.StatusCode != 405 {
				t.Errorf("delete %d", resp.StatusCode)
			}
			if n := tempEntries(t, e.srvFile("firmware")); n != 0 {
				t.Errorf("temp files %d", n)
			}
		})
	}
}

func TestHTTPNoAuthNoListing(t *testing.T) {
	e := newEnv(t)
	st := e.start(ServerConfig{Name: "plain", Protocol: SrvHTTP, Bind: []string{"127.0.0.1:0"}, Persistent: true})
	resp, err := http.Get("http://" + st.Listening[0] + "/firmware/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("listing disabled: %d", resp.StatusCode)
	}
	e2 := newEnv(t)
	st = e2.start(ServerConfig{Name: "auth", Protocol: SrvHTTP, Bind: []string{"127.0.0.1:0"}, Persistent: true,
		Users: []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}})
	resp, _ = http.Get("http://" + st.Listening[0] + "/firmware/")
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Errorf("auth required: %d", resp.StatusCode)
	}
}

func TestHTTPSConfiguredCert(t *testing.T) {
	e := newEnv(t)
	// Generate a self-signed pair via the helper, then load it as "configured".
	cfg := ServerConfig{Name: "gen", Bind: []string{"127.0.0.1:0"}}
	if _, err := loadOrCreateCert(cfg, e.sm.deps.stateDir); err != nil {
		t.Fatal(err)
	}
	crt := filepath.Join(e.sm.deps.stateDir, "tls", "gen.crt")
	key := filepath.Join(e.sm.deps.stateDir, "tls", "gen.key")
	if _, err := loadOrCreateCert(ServerConfig{Name: "x", TLSCertFile: crt, TLSKeyFile: key}, ""); err != nil {
		t.Errorf("configured cert: %v", err)
	}
	if _, err := loadOrCreateCert(ServerConfig{Name: "x", TLSCertFile: key, TLSKeyFile: crt}, ""); err == nil {
		t.Error("swapped cert/key accepted")
	}
	// Self-signed cert is reused across loads.
	c1, _ := loadOrCreateCert(cfg, e.sm.deps.stateDir)
	c2, _ := loadOrCreateCert(cfg, e.sm.deps.stateDir)
	if !bytes.Equal(c1.Certificate[0], c2.Certificate[0]) {
		t.Error("self-signed cert regenerated")
	}
}

func TestFTPCommands(t *testing.T) {
	e := newEnv(t)
	st := e.start(ServerConfig{Name: "ftp", Protocol: SrvFTP, Bind: []string{"127.0.0.1:0"}, Root: "misc", AllowUpload: true,
		Persistent: true, PassivePorts: [2]int{40000, 40100},
		Users: []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}})
	e.writeSrv("misc/a.txt", []byte("hello"))
	c, err := ftp.Dial(st.Listening[0], ftp.DialWithTimeout(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Quit()
	if err := c.Login("alice", "s3cret-pw"); err != nil {
		t.Fatal(err)
	}
	must := func(err error, what string) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	must(c.MakeDir("sub"), "mkdir")
	if err := c.MakeDir("sub"); err == nil {
		t.Error("mkdir existing")
	}
	must(c.ChangeDir("sub"), "cwd")
	if d, _ := c.CurrentDir(); d != "/sub" {
		t.Errorf("pwd %s", d)
	}
	must(c.Stor("b.txt", strings.NewReader("bee")), "stor")
	must(c.ChangeDirToParent(), "cdup")
	if err := c.ChangeDir("nope"); err == nil {
		t.Error("cwd missing")
	}
	if err := c.ChangeDir("a.txt"); err == nil {
		t.Error("cwd file")
	}
	ents, err := c.List("")
	must(err, "list")
	names := map[string]ftp.EntryType{}
	for _, en := range ents {
		names[en.Name] = en.Type
	}
	if names["a.txt"] != ftp.EntryTypeFile || names["sub"] != ftp.EntryTypeFolder {
		t.Errorf("mlsd entries %v", names)
	}
	nl, err := c.NameList("sub")
	must(err, "nlst")
	if len(nl) != 1 || nl[0] != "b.txt" {
		t.Errorf("nlst %v", nl)
	}
	if sz, err := c.FileSize("sub/b.txt"); err != nil || sz != 3 {
		t.Errorf("size %d %v", sz, err)
	}
	if _, err := c.FileSize("sub"); err == nil {
		t.Error("size of dir")
	}
	if tm, err := c.GetTime("a.txt"); err != nil || tm.IsZero() {
		t.Errorf("mdtm %v %v", tm, err)
	}
	if en, err := c.GetEntry("a.txt"); err != nil || en.Size != 5 {
		t.Errorf("mlst %+v %v", en, err)
	}
	if _, err := c.GetEntry("nope"); err == nil {
		t.Error("mlst missing")
	}
	must(c.Rename("sub/b.txt", "sub/c.txt"), "rename")
	if err := c.Rename("a.txt", "sub/c.txt"); err == nil {
		t.Error("rename onto existing")
	}
	if err := c.Rename("nope", "x"); err == nil {
		t.Error("rename missing")
	}
	if err := c.Delete("sub"); err == nil {
		t.Error("DELE dir")
	}
	if err := c.RemoveDir("sub"); err == nil {
		t.Error("rmdir non-empty")
	}
	must(c.Delete("sub/c.txt"), "dele")
	must(c.RemoveDir("sub"), "rmd")
	must(c.NoOp(), "noop")
	r, err := c.Retr("a.txt")
	must(err, "retr")
	b, _ := io.ReadAll(r)
	r.Close()
	if string(b) != "hello" {
		t.Errorf("retr %q", b)
	}
	if _, err := c.Retr("nope"); err == nil {
		t.Error("retr missing")
	}
	if err := c.Stor("/", strings.NewReader("x")); err == nil {
		t.Error("stor root")
	}
	if _, err := c.RetrFrom("a.txt", 2); err == nil {
		t.Error("REST non-zero should be refused")
	}
}

// rawFTP drives the control channel manually for edge cases.
func rawFTP(t *testing.T, addr string) (net.Conn, func(string) string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 4096)
	read := func() string {
		var sb strings.Builder
		for {
			n, err := conn.Read(buf)
			sb.Write(buf[:n])
			s := sb.String()
			lines := strings.Split(strings.TrimRight(s, "\r\n"), "\r\n")
			last := lines[len(lines)-1]
			if err != nil || (len(last) >= 4 && last[3] == ' ') {
				return s
			}
		}
	}
	read() // banner
	return conn, func(cmd string) string {
		conn.Write([]byte(cmd + "\r\n"))
		return read()
	}
}

func TestFTPRawEdgeCases(t *testing.T) {
	e := newEnv(t)
	st := e.start(ServerConfig{Name: "ftp", Protocol: SrvFTP, Bind: []string{"127.0.0.1:0"}, Root: "misc", Persistent: true,
		Users: []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}})
	conn, cmd := rawFTP(t, st.Listening[0])
	defer conn.Close()
	expect := func(c, prefix string) {
		t.Helper()
		if got := cmd(c); !strings.HasPrefix(got, prefix) {
			t.Errorf("%s -> %q, want %s", c, got, prefix)
		}
	}
	expect("PWD", "530")
	expect("PASS x", "503")
	expect("SYST", "215")
	expect("FEAT", "211")
	expect("AUTH TLS", "502") // no cert on plain ftp
	expect("PBSZ 0", "503")
	expect("PROT P", "503")
	expect("OPTS UTF8 ON", "200")
	expect("OPTS FOO", "501")
	expect("USER alice", "331")
	expect("PASS wrong", "530")
	expect("USER alice", "331")
	expect("PASS s3cret-pw", "230")
	expect("TYPE I", "200")
	expect("TYPE E", "504")
	expect("MODE S", "200")
	expect("MODE B", "504")
	expect("STRU F", "200")
	expect("STRU R", "504")
	expect("PORT 127,0,0,1,4,1", "502")
	expect("EPRT |1|127.0.0.1|1025|", "502")
	expect("EPSV ALL", "200")
	expect("REST 0", "350")
	expect("ALLO 10", "202")
	expect("XYZZY", "502")
	expect("STOR x", "550") // uploads disabled
	expect("MKD d", "550")
	expect("RNFR x", "550")
	expect("RNTO y", "503")
	expect("LIST", "425") // no PASV first
	got := cmd("PASV")
	if !strings.HasPrefix(got, "227") || !strings.Contains(got, "(127,0,0,1,") {
		t.Errorf("PASV %q", got)
	}
	expect("MLSD nope", "550")
	expect("NOOP", "200")
	expect("QUIT", "221")
}

func TestFTPSRequiresTLS(t *testing.T) {
	e := newEnv(t)
	st := e.start(ServerConfig{Name: "ftps", Protocol: SrvFTPS, Bind: []string{"127.0.0.1:0"}, Persistent: true,
		Users: []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}})
	conn, cmd := rawFTP(t, st.Listening[0])
	defer conn.Close()
	if got := cmd("USER alice"); !strings.HasPrefix(got, "530") {
		t.Errorf("USER before AUTH: %q", got)
	}
	if got := cmd("AUTH KERBEROS"); !strings.HasPrefix(got, "504") {
		t.Errorf("AUTH bad: %q", got)
	}
	// A proper explicit-TLS client logs in fine.
	c, err := ftp.Dial(st.Listening[0], ftp.DialWithExplicitTLS(&tls.Config{InsecureSkipVerify: true}), ftp.DialWithTimeout(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Quit()
	if err := c.Login("alice", "s3cret-pw"); err != nil {
		t.Fatal(err)
	}
}

func TestBindEnforcement(t *testing.T) {
	e := newEnv(t)
	// Wildcard refused without the explicit flag.
	if _, err := e.sm.Create(e.ctx, ServerConfig{Name: "wild", Protocol: SrvTFTP, Bind: []string{"0.0.0.0:0"}}, true); errCode(err) != contracts.ErrInvalid {
		t.Errorf("wildcard: %v", err)
	}
	// Explicit bind is honoured exactly for every protocol.
	for _, p := range []ServerProtocol{SrvTFTP, SrvHTTP, SrvFTP, SrvSFTP} {
		cfg := ServerConfig{Name: "b" + string(p), Protocol: p, Bind: []string{"127.0.0.1:0"}, Persistent: true}
		if p == SrvSFTP {
			cfg.Users = []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}
		}
		st := e.start(cfg)
		for _, l := range st.Listening {
			if !strings.HasPrefix(l, "127.0.0.1:") {
				t.Errorf("%s listening on %s", p, l)
			}
		}
	}
	// Interface-based binding resolves via the injected lookup.
	e.sm.deps.interfaces = func(name string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	probe, _ := net.Listen("tcp", "127.0.0.1:0")
	freePort := probe.Addr().(*net.TCPAddr).Port
	probe.Close()
	st := e.start(ServerConfig{Name: "iface", Protocol: SrvHTTP, Interfaces: []string{"lo-test"}, Port: freePort, Persistent: true})
	if !strings.HasPrefix(st.Listening[0], "127.0.0.1:") {
		t.Errorf("iface bind %v", st.Listening)
	}
	// Bind failure (port in use) surfaces and leaves the service failed.
	used := e.start(ServerConfig{Name: "used", Protocol: SrvHTTP, Bind: []string{"127.0.0.1:0"}, Persistent: true})
	st2, err := e.sm.Create(e.ctx, ServerConfig{Name: "clash", Protocol: SrvHTTP, Bind: []string{used.Listening[0]}, Persistent: true}, true)
	if err == nil || st2.State != StateFailed || st2.Error == "" {
		t.Errorf("clash: %+v %v", st2, err)
	}
	// Non-local address cannot be bound.
	if _, err := e.sm.Create(e.ctx, ServerConfig{Name: "foreign", Protocol: SrvFTP, Bind: []string{"192.0.2.200:2121"}, Persistent: true}, true); err == nil {
		t.Error("bound a non-local address")
	}
}

func TestFTPPassiveRejectsForeignPeer(t *testing.T) {
	// dataConn must only accept the control connection's peer IP. Exercise
	// it directly with a control conn whose peer is 192.0.2.1.
	e := newEnv(t)
	st := e.start(ServerConfig{Name: "ftp", Protocol: SrvFTP, Bind: []string{"127.0.0.1:0"}, Persistent: true, Anonymous: true})
	_ = st
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	sess := &ftpSession{s: &ftpServer{b: e.sm.svcs["ftp"].(*base)}, ctrl: fakeConn{local: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}, remote: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1)}}}
	sess.pasv = ln
	go func() {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err == nil {
			time.Sleep(200 * time.Millisecond)
			c.Close()
		}
	}()
	old := ftpDataTimeout
	ftpDataTimeout = time.Second
	defer func() { ftpDataTimeout = old }()
	done := make(chan error, 1)
	go func() { _, err := sess.dataConn(); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("foreign peer accepted")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("dataConn did not time out")
	}
}

type fakeConn struct {
	net.Conn
	local, remote net.Addr
}

func (f fakeConn) LocalAddr() net.Addr  { return f.local }
func (f fakeConn) RemoteAddr() net.Addr { return f.remote }

func TestServiceManagerLifecycle(t *testing.T) {
	base := t.TempDir()
	os.MkdirAll(filepath.Join(base, "files", "misc"), 0o750)
	store := FileConfigStore{Path: filepath.Join(base, "state", "servers.json")}
	sm, err := NewServiceManager(ManagerConfig{FilesRoot: filepath.Join(base, "files"), StateDir: filepath.Join(base, "state"),
		Store: store, MaxServices: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer sm.Close(context.Background())
	ctx := context.Background()
	if _, err := NewServiceManager(ManagerConfig{}); err == nil {
		t.Error("empty config accepted")
	}
	// Persistent service is saved; temporary is not.
	if _, err := sm.Create(ctx, ServerConfig{Name: "keep", Protocol: SrvHTTP, Bind: []string{"127.0.0.1:0"}, Persistent: true}, false); err != nil {
		t.Fatal(err)
	}
	tmp, err := sm.Create(ctx, ServerConfig{Name: "temp", Protocol: SrvHTTP, Bind: []string{"127.0.0.1:0"},
		Duration: contracts.Duration(300 * time.Millisecond)}, true)
	if err != nil || tmp.ExpiresAt == nil || tmp.Persistent {
		t.Fatalf("temp: %+v %v", tmp, err)
	}
	if _, err := sm.Create(ctx, ServerConfig{Name: "keep", Protocol: SrvHTTP, Bind: []string{"127.0.0.1:0"}}, false); errCode(err) != contracts.ErrConflict {
		t.Errorf("duplicate: %v", err)
	}
	if _, err := sm.Create(ctx, ServerConfig{Name: "bad", Protocol: SrvHTTP}, false); errCode(err) != contracts.ErrInvalid {
		t.Errorf("invalid: %v", err)
	}
	if _, err := sm.Create(ctx, ServerConfig{Name: "noroot", Protocol: SrvHTTP, Bind: []string{"127.0.0.1:0"}, Root: "missing"}, true); errCode(err) != contracts.ErrNotFound {
		t.Errorf("missing root: %v", err)
	}
	if _, err := sm.Create(ctx, ServerConfig{Name: "four", Protocol: SrvHTTP, Bind: []string{"127.0.0.1:0"}}, false); errCode(err) != contracts.ErrResourceLimit {
		t.Errorf("max services: %v", err)
	}
	saved, err := store.LoadServers()
	if err != nil || len(saved) != 1 || saved[0].Name != "keep" {
		t.Fatalf("saved %+v %v", saved, err)
	}
	// Temporary service stops itself.
	deadline := time.Now().Add(5 * time.Second)
	for {
		st, _ := sm.Get("temp")
		if st.State == StateStopped {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("temporary service did not expire")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st, err := sm.Start(ctx, "keep"); err != nil || st.State != StateRunning {
		t.Fatalf("start: %+v %v", st, err)
	}
	if st, err := sm.Start(ctx, "keep"); err != nil || st.State != StateRunning {
		t.Errorf("double start: %v", err)
	}
	if st, err := sm.Stop(ctx, "keep"); err != nil || st.State != StateStopped {
		t.Errorf("stop: %+v %v", st, err)
	}
	if _, err := sm.Stop(ctx, "keep"); err != nil {
		t.Errorf("double stop: %v", err)
	}
	if len(sm.List()) != 3 || len(sm.PersistentConfigs()) != 1 {
		t.Errorf("list %d persistent %d", len(sm.List()), len(sm.PersistentConfigs()))
	}
	for _, f := range []func() error{
		func() error { _, err := sm.Start(ctx, "nope"); return err },
		func() error { _, err := sm.Stop(ctx, "nope"); return err },
		func() error { _, err := sm.Get("nope"); return err },
		func() error { return sm.Delete(ctx, "nope") },
	} {
		if errCode(f()) != contracts.ErrNotFound {
			t.Error("expected not_found")
		}
	}
	if err := sm.Delete(ctx, "keep"); err != nil {
		t.Fatal(err)
	}
	if saved, _ := store.LoadServers(); len(saved) != 0 {
		t.Errorf("delete not persisted: %v", saved)
	}
	// Restore at boot.
	store.SaveServers([]ServerConfig{{Name: "boot", Protocol: SrvHTTP, Bind: []string{"127.0.0.1:0"}},
		{Name: "broken", Protocol: SrvHTTP}})
	sm2, _ := NewServiceManager(ManagerConfig{FilesRoot: filepath.Join(base, "files"), StateDir: filepath.Join(base, "state"), Store: store})
	defer sm2.Close(ctx)
	if err := sm2.Restore(ctx); err == nil {
		t.Error("restore should report the broken entry")
	}
	if st, err := sm2.Get("boot"); err != nil || st.State != StateRunning || !st.Persistent {
		t.Errorf("restored %+v %v", st, err)
	}
	// Store errors.
	os.WriteFile(store.Path, []byte("{bad"), 0o600)
	if _, err := store.LoadServers(); err == nil {
		t.Error("bad json")
	}
	if err := sm2.Restore(ctx); err == nil {
		t.Error("restore with bad store")
	}
	if cfgs, err := (FileConfigStore{Path: filepath.Join(base, "none.json")}).LoadServers(); err != nil || cfgs != nil {
		t.Error("missing store")
	}
	if err := (FileConfigStore{Path: filepath.Join(store.Path, "x")}).SaveServers(nil); err == nil {
		t.Error("save under file")
	}
	if (&ServiceManager{}).Restore(ctx) != nil {
		t.Error("restore without store")
	}
}

func TestJobManager(t *testing.T) {
	e := newEnv(t)
	st := e.start(ServerConfig{Name: "ftp", Protocol: SrvFTP, Bind: []string{"127.0.0.1:0"}, Persistent: true, Anonymous: true, Root: "misc"})
	e.writeSrv("misc/a.bin", payload(5000))
	h, p := hostPort(t, st.Listening[0])
	n := 0
	jm := NewJobManager(e.client, JobManagerConfig{MaxConcurrent: 1, MaxQueued: 3, MaxHistory: 2,
		NewID: func() string { n++; return fmt.Sprintf("job-%02d", n) }})
	defer jm.Close()
	req := func(local string) Request {
		return Request{Protocol: ProtoFTP, Direction: Get, Host: h, Port: p, RemotePath: "a.bin", LocalPath: local}
	}
	if _, err := jm.Submit(Request{}, contracts.SourceREST); errCode(err) != contracts.ErrInvalid {
		t.Errorf("invalid submit: %v", err)
	}
	j, err := jm.Submit(req("misc/1.bin"), contracts.SourceMCP)
	if err != nil {
		t.Fatal(err)
	}
	done, err := jm.Wait(e.ctx, j.ID)
	if err != nil || done.State != JobSucceeded || done.Bytes != 5000 || done.Total != 5000 || done.Source != contracts.SourceMCP || done.FinishedAt == nil || done.StartedAt == nil {
		t.Fatalf("job %+v %v", done, err)
	}
	failed, _ := jm.Submit(Request{Protocol: ProtoFTP, Direction: Get, Host: h, Port: p, RemotePath: "missing", LocalPath: "misc/2.bin"}, "")
	fj, _ := jm.Wait(e.ctx, failed.ID)
	if fj.State != JobFailed || fj.Error == nil {
		t.Errorf("failed job %+v", fj)
	}
	// Cancel a queued job behind a slow one.
	slow := req("misc/3.bin")
	slow.RateLimit = 1000
	sj, _ := jm.Submit(slow, "")
	qj, _ := jm.Submit(req("misc/4.bin"), "")
	if _, err := jm.Submit(req("misc/5.bin"), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := jm.Submit(req("misc/6.bin"), ""); errCode(err) != contracts.ErrResourceLimit {
		t.Errorf("queue bound: %v", err)
	}
	if err := jm.Cancel(qj.ID); err != nil {
		t.Fatal(err)
	}
	if err := jm.Cancel(sj.ID); err != nil {
		t.Fatal(err)
	}
	if j, _ := jm.Wait(e.ctx, qj.ID); j.State != JobCanceled {
		t.Errorf("queued cancel %s", j.State)
	}
	if j, _ := jm.Wait(e.ctx, sj.ID); j.State != JobCanceled {
		t.Errorf("running cancel %s", j.State)
	}
	if errCode(jm.Cancel("nope")) != contracts.ErrNotFound {
		t.Error("cancel missing")
	}
	if _, err := jm.Get("nope"); errCode(err) != contracts.ErrNotFound {
		t.Error("get missing")
	}
	if _, err := jm.Wait(e.ctx, "nope"); errCode(err) != contracts.ErrNotFound {
		t.Error("wait missing")
	}
	wctx, cancel := context.WithCancel(e.ctx)
	cancel()
	last, _ := jm.Submit(req("misc/7.bin"), "")
	if _, err := jm.Wait(wctx, last.ID); err == nil {
		// may already be done; only checks the cancelled-context branch doesn't hang
		_ = err
	}
	jm.Wait(e.ctx, last.ID)
	list := jm.List()
	fin := 0
	for _, j := range list {
		if j.Finished() {
			fin++
		}
	}
	if fin > 2 {
		t.Errorf("history not bounded: %d finished", fin)
	}
	for i := 1; i < len(list); i++ {
		if list[i-1].CreatedAt.Before(list[i].CreatedAt) {
			t.Error("list not newest first")
		}
	}
	jm.Close()
	if _, err := jm.Submit(req("misc/8.bin"), ""); errCode(err) != contracts.ErrUnavailable {
		t.Errorf("submit after close: %v", err)
	}
}

func TestRESTHandlers(t *testing.T) {
	e := newEnv(t)
	jm := NewJobManager(e.client, JobManagerConfig{})
	defer jm.Close()
	mux := http.NewServeMux()
	(&Handler{Jobs: jm, Services: e.sm}).Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	do := func(method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("X-CSD-Client", "web")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	code, body := do("POST", "/api/v1/transfer/services", `{"name":"web","protocol":"http","bind":["127.0.0.1:0"],"persistent":true,"anonymous":true}`)
	if code != 201 || !strings.Contains(body, `"state":"running"`) {
		t.Fatalf("create %d %s", code, body)
	}
	var st ServiceStatus
	json.Unmarshal([]byte(body), &st)
	if code, _ := do("POST", "/api/v1/transfer/services", `{"name":"web2","protocol":"http","bind":["0.0.0.0:80"]}`); code != 400 {
		t.Errorf("wildcard via REST %d", code)
	}
	if code, _ := do("POST", "/api/v1/transfer/services", `{"bogus":true}`); code != 400 {
		t.Errorf("bad json %d", code)
	}
	if code, body := do("GET", "/api/v1/transfer/services", ""); code != 200 || !strings.Contains(body, `"web"`) {
		t.Errorf("list %d", code)
	}
	if code, _ := do("GET", "/api/v1/transfer/services/web", ""); code != 200 {
		t.Errorf("get %d", code)
	}
	if code, _ := do("GET", "/api/v1/transfer/services/nope", ""); code != 404 {
		t.Errorf("get missing %d", code)
	}
	if code, body := do("POST", "/api/v1/transfer/services/web/stop", ""); code != 200 || !strings.Contains(body, "stopped") {
		t.Errorf("stop %d", code)
	}
	if code, _ := do("POST", "/api/v1/transfer/services/web/start", ""); code != 200 {
		t.Errorf("start %d", code)
	}
	if code, _ := do("POST", "/api/v1/transfer/services/nope/start", ""); code != 404 {
		t.Errorf("start missing %d", code)
	}
	if code, _ := do("POST", "/api/v1/transfer/services/nope/stop", ""); code != 404 {
		t.Errorf("stop missing %d", code)
	}
	st, _ = e.sm.Get("web")
	e.writeSrv("misc/r.txt", []byte("rest"))
	h, p := hostPort(t, st.Listening[0])
	_ = h
	// Jobs: submit an FTP get against a dedicated FTP service.
	fst := e.start(ServerConfig{Name: "ftp", Protocol: SrvFTP, Bind: []string{"127.0.0.1:0"}, Persistent: true, Anonymous: true})
	fh, fp := hostPort(t, fst.Listening[0])
	_ = p
	code, body = do("POST", "/api/v1/transfers", fmt.Sprintf(`{"protocol":"ftp","direction":"get","host":%q,"port":%d,"remote_path":"misc/r.txt","local_path":"misc/r.txt"}`, fh, fp))
	if code != 202 {
		t.Fatalf("submit %d %s", code, body)
	}
	var j Job
	json.Unmarshal([]byte(body), &j)
	if j.Source != contracts.SourceWeb {
		t.Errorf("source %s", j.Source)
	}
	jm.Wait(e.ctx, j.ID)
	if code, body := do("GET", "/api/v1/transfers/"+j.ID, ""); code != 200 || !strings.Contains(body, "succeeded") {
		t.Errorf("job %d %s", code, body)
	}
	if code, _ := do("GET", "/api/v1/transfers", ""); code != 200 {
		t.Errorf("list jobs %d", code)
	}
	if code, _ := do("DELETE", "/api/v1/transfers/"+j.ID, ""); code != 204 {
		t.Errorf("cancel %d", code)
	}
	if code, _ := do("DELETE", "/api/v1/transfers/nope", ""); code != 404 {
		t.Errorf("cancel missing %d", code)
	}
	if code, _ := do("GET", "/api/v1/transfers/nope", ""); code != 404 {
		t.Errorf("get missing job %d", code)
	}
	if code, _ := do("POST", "/api/v1/transfers", `{"protocol":"gopher"}`); code != 400 {
		t.Errorf("bad job %d", code)
	}
	if code, _ := do("POST", "/api/v1/transfers", `nope`); code != 400 {
		t.Errorf("bad job json %d", code)
	}
	if code, _ := do("DELETE", "/api/v1/transfer/services/web", ""); code != 204 {
		t.Errorf("delete %d", code)
	}
	if code, _ := do("DELETE", "/api/v1/transfer/services/web", ""); code != 404 {
		t.Errorf("delete again %d", code)
	}
	if code, _ := do("POST", "/api/v1/transfer/services?start=0", `{"name":"idle","protocol":"http","bind":["127.0.0.1:0"]}`); code != 201 {
		t.Errorf("create stopped %d", code)
	}
	if s, _ := e.sm.Get("idle"); s.State != StateStopped {
		t.Errorf("start=0 started the service")
	}
}
