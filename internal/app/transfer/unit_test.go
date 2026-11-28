package transfer

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func errCode(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func TestRequestValidate(t *testing.T) {
	ok := func() Request {
		return Request{Protocol: ProtoFTP, Direction: Get, Host: "192.0.2.10", RemotePath: "/a", LocalPath: "firmware/a"}
	}
	tests := []struct {
		name string
		mut  func(*Request)
		ok   bool
	}{
		{"ok", func(r *Request) {}, true},
		{"bad proto", func(r *Request) { r.Protocol = "gopher" }, false},
		{"bad dir", func(r *Request) { r.Direction = "sideways" }, false},
		{"no host", func(r *Request) { r.Host = "" }, false},
		{"host with slash", func(r *Request) { r.Host = "a/b" }, false},
		{"bad port", func(r *Request) { r.Port = 70000 }, false},
		{"no remote", func(r *Request) { r.RemotePath = "" }, false},
		{"remote newline", func(r *Request) { r.RemotePath = "a\r\nDELE x" }, false},
		{"local traversal", func(r *Request) { r.LocalPath = "../etc/passwd" }, false},
		{"local abs", func(r *Request) { r.LocalPath = "/etc/passwd" }, false},
		{"local root", func(r *Request) { r.LocalPath = "" }, false},
		{"bad source", func(r *Request) { r.SourceAddress = "eth0" }, false},
		{"source and iface", func(r *Request) { r.SourceAddress = "192.0.2.1"; r.Interface = "eth0" }, false},
		{"neg rate", func(r *Request) { r.RateLimit = -1 }, false},
		{"bad blksize", func(r *Request) { r.Protocol = ProtoTFTP; r.BlockSize = 4 }, false},
		{"sftp no hostkey", func(r *Request) { r.Protocol = ProtoSFTP }, false},
		{"sftp pinned", func(r *Request) { r.Protocol = ProtoSFTP; r.HostKeyFingerprint = "SHA256:x" }, true},
		{"scp insecure", func(r *Request) { r.Protocol = ProtoSCP; r.InsecureIgnoreHostKey = true }, true},
	}
	for _, tt := range tests {
		r := ok()
		tt.mut(&r)
		err := r.Validate()
		if (err == nil) != tt.ok {
			t.Errorf("%s: err=%v", tt.name, err)
		}
		if err == nil && (r.Port == 0 || r.Timeout == 0 || r.ConnectTimeout == 0 || r.IdleTimeout == 0) {
			t.Errorf("%s: defaults not filled: %+v", tt.name, r)
		}
	}
}

func TestDefaultPorts(t *testing.T) {
	for p, want := range map[Protocol]int{ProtoTFTP: 69, ProtoFTP: 21, ProtoFTPS: 21, ProtoFTPSImplicit: 990, ProtoSFTP: 22, ProtoSCP: 22, "x": 0} {
		if got := DefaultPort(p); got != want {
			t.Errorf("DefaultPort(%s)=%d", p, got)
		}
	}
	for p, want := range map[ServerProtocol]int{SrvTFTP: 69, SrvHTTP: 80, SrvHTTPS: 443, SrvFTP: 21, SrvFTPS: 21, SrvFTPSImplicit: 990, SrvSFTP: 22, "x": 0} {
		if got := DefaultServerPort(p); got != want {
			t.Errorf("DefaultServerPort(%s)=%d", p, got)
		}
	}
}

func TestValidateBind(t *testing.T) {
	tests := []struct {
		addr     string
		allowAll bool
		ok       bool
	}{
		{"192.0.2.10:69", false, true},
		{"[2001:db8::1]:21", false, true},
		{"127.0.0.1:0", false, true},
		{"0.0.0.0:69", false, false},
		{"0.0.0.0:69", true, true},
		{"[::]:21", false, false},
		{"[::]:21", true, true},
		{":21", false, false},
		{":21", true, true},
		{"localhost:21", false, false},
		{"192.0.2.10", false, false},
		{"192.0.2.10:x", false, false},
		{"192.0.2.10:70000", false, false},
	}
	for _, tt := range tests {
		if err := ValidateBind(tt.addr, tt.allowAll); (err == nil) != tt.ok {
			t.Errorf("ValidateBind(%q,%v)=%v", tt.addr, tt.allowAll, err)
		}
	}
}

func TestServerConfigValidate(t *testing.T) {
	ok := func() ServerConfig {
		return ServerConfig{Name: "tftp1", Protocol: SrvTFTP, Bind: []string{"192.0.2.10:69"}}
	}
	users := []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}
	tests := []struct {
		name string
		mut  func(*ServerConfig)
		ok   bool
	}{
		{"ok", func(c *ServerConfig) {}, true},
		{"bad name", func(c *ServerConfig) { c.Name = "Bad Name" }, false},
		{"bad proto", func(c *ServerConfig) { c.Protocol = "nfs" }, false},
		{"no bind", func(c *ServerConfig) { c.Bind = nil }, false},
		{"wildcard", func(c *ServerConfig) { c.Bind = []string{"0.0.0.0:69"} }, false},
		{"wildcard allowed", func(c *ServerConfig) { c.Bind = []string{"0.0.0.0:69"}; c.AllowAllInterfaces = true }, true},
		{"too many binds", func(c *ServerConfig) { c.Bind = make([]string, 9) }, false},
		{"iface default port", func(c *ServerConfig) { c.Bind = nil; c.Interfaces = []string{"eth0"} }, true},
		{"iface bad port", func(c *ServerConfig) { c.Bind = nil; c.Interfaces = []string{"eth0"}; c.Port = -1 }, false},
		{"root traversal", func(c *ServerConfig) { c.Root = "../etc" }, false},
		{"neg quota", func(c *ServerConfig) { c.UploadQuota = -1 }, false},
		{"neg duration", func(c *ServerConfig) { c.Duration = -1 }, false},
		{"cert w/o key", func(c *ServerConfig) { c.TLSCertFile = "/x" }, false},
		{"bad pasv", func(c *ServerConfig) { c.PassivePorts = [2]int{60000, 50000} }, false},
		{"low pasv", func(c *ServerConfig) { c.PassivePorts = [2]int{20, 50000} }, false},
		{"tftp users", func(c *ServerConfig) { c.Users = users }, false},
		{"ftp users", func(c *ServerConfig) { c.Protocol = SrvFTP; c.Users = users }, true},
		{"dup user", func(c *ServerConfig) { c.Protocol = SrvFTP; c.Users = append(users, users[0]) }, false},
		{"user no secret", func(c *ServerConfig) { c.Protocol = SrvFTP; c.Users = []ServerUser{{Username: "bob"}} }, false},
		{"user bad name", func(c *ServerConfig) {
			c.Protocol = SrvFTP
			c.Users = []ServerUser{{Username: "a b", PasswordRef: "x"}}
		}, false},
		{"keys on ftp", func(c *ServerConfig) {
			c.Protocol = SrvFTP
			c.Users = []ServerUser{{Username: "bob", AuthorizedKeys: []string{"x"}}}
		}, false},
		{"sftp no users", func(c *ServerConfig) { c.Protocol = SrvSFTP }, false},
		{"sftp users", func(c *ServerConfig) { c.Protocol = SrvSFTP; c.Users = users }, true},
	}
	for _, tt := range tests {
		c := ok()
		tt.mut(&c)
		err := c.Validate()
		if (err == nil) != tt.ok {
			t.Errorf("%s: %v", tt.name, err)
		}
		if err == nil && !c.Persistent && c.Duration != contracts.Duration(time.Hour) {
			t.Errorf("%s: temporary default duration %v", tt.name, c.Duration)
		}
	}
}

func TestResolveBinds(t *testing.T) {
	lookup := func(name string) ([]net.IP, error) {
		switch name {
		case "lab0":
			return []net.IP{net.ParseIP("198.51.100.1"), net.ParseIP("fe80::1"), net.ParseIP("2001:db8::5")}, nil
		case "ll":
			return []net.IP{net.ParseIP("fe80::2")}, nil
		}
		return nil, contracts.Errf(contracts.ErrNotFound, "no such interface")
	}
	got, err := resolveBinds(ServerConfig{Bind: []string{"192.0.2.1:69"}, Interfaces: []string{"lab0"}, Port: 6969}, lookup)
	if err != nil || strings.Join(got, ",") != "192.0.2.1:69,198.51.100.1:6969,[2001:db8::5]:6969" {
		t.Errorf("got %v %v", got, err)
	}
	if _, err := resolveBinds(ServerConfig{Interfaces: []string{"ll"}, Port: 1}, lookup); err == nil {
		t.Error("link-local only interface accepted")
	}
	if _, err := resolveBinds(ServerConfig{Interfaces: []string{"nope"}, Port: 1}, lookup); err == nil {
		t.Error("missing interface accepted")
	}
}

func TestSourceIP(t *testing.T) {
	c := &Client{Interfaces: func(name string) ([]net.IP, error) {
		if name == "mgmt" {
			return []net.IP{net.ParseIP("fe80::1"), net.ParseIP("2001:db8::7"), net.ParseIP("192.0.2.7")}, nil
		}
		return nil, errors.New("no iface")
	}}
	ctx := context.Background()
	tests := []struct {
		req  Request
		want string
		err  bool
	}{
		{Request{}, "<nil>", false},
		{Request{SourceAddress: "192.0.2.9"}, "192.0.2.9", false},
		{Request{Interface: "mgmt", Host: "198.51.100.1"}, "192.0.2.7", false},
		{Request{Interface: "mgmt", Host: "2001:db8::99"}, "2001:db8::7", false},
		{Request{Interface: "nope", Host: "198.51.100.1"}, "", true},
	}
	for _, tt := range tests {
		ip, err := c.sourceIP(ctx, &tt.req)
		if (err != nil) != tt.err || (err == nil && fmt.Sprint(ip) != tt.want) {
			t.Errorf("%+v: %v %v", tt.req, ip, err)
		}
	}
	c.Interfaces = func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("192.0.2.7")}, nil }
	if _, err := c.sourceIP(ctx, &Request{Interface: "x", Host: "2001:db8::1"}); err == nil {
		t.Error("family mismatch accepted")
	}
	if ips, err := SystemInterfaces("csd-no-such-if0"); err == nil || ips != nil {
		t.Error("SystemInterfaces on missing iface")
	}
	if ifs, _ := net.Interfaces(); len(ifs) > 0 {
		if _, err := SystemInterfaces(ifs[0].Name); err != nil {
			t.Errorf("SystemInterfaces(%s): %v", ifs[0].Name, err)
		}
	}
}

func TestSourceBindingEnforced(t *testing.T) {
	// Binding to an address that is not local must fail before any traffic.
	e := newEnv(t)
	e.writeLocal("misc/a", []byte("a"))
	_, err := e.client.Run(e.ctx, Request{Protocol: ProtoFTP, Direction: Put, Host: "127.0.0.1", Port: 1,
		RemotePath: "a", LocalPath: "misc/a", SourceAddress: "192.0.2.123", ConnectTimeout: contracts.Duration(time.Second)}, nil)
	if err == nil {
		t.Fatal("non-local source address accepted")
	}
}

func TestCredentialRedaction(t *testing.T) {
	c := Credential{Username: "u", Password: "hunter2", PrivateKey: []byte("KEY")}
	for _, s := range []string{fmt.Sprint(c), fmt.Sprintf("%v %+v %#v", c, c, c)} {
		if strings.Contains(s, "hunter2") || strings.Contains(s, "KEY") {
			t.Errorf("credential leaked: %s", s)
		}
	}
	f := CredentialFunc(func(_ context.Context, ref string) (Credential, error) { return Credential{Username: ref}, nil })
	if got, _ := f.Credential(context.Background(), "x"); got.Username != "x" {
		t.Error("CredentialFunc")
	}
	cl := &Client{Creds: CredentialFunc(func(context.Context, string) (Credential, error) {
		return Credential{}, errors.New("vault says password=hunter2 is locked")
	})}
	_, err := cl.credential(context.Background(), &Request{CredentialRef: "r"})
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("provider error leaked: %v", err)
	}
	if _, err := (&Client{}).credential(context.Background(), &Request{CredentialRef: "r"}); errCode(err) != contracts.ErrUnavailable {
		t.Errorf("no provider: %v", err)
	}
	got, _ := (&Client{}).credential(context.Background(), &Request{Username: "override"})
	if got.Username != "override" {
		t.Error("username override")
	}
}

func TestProgressAndLimiter(t *testing.T) {
	p := NewProgress()
	if p.Total() != -1 {
		t.Error("initial total")
	}
	p.SetTotal(10)
	p.Add(4)
	if d, tot := p.Snapshot(); d != 4 || tot != 10 {
		t.Errorf("snapshot %d/%d", d, tot)
	}
	if NewLimiter(0) != nil {
		t.Error("zero rate must be nil")
	}
	var nilLim *Limiter
	if err := nilLim.Wait(context.Background(), 1<<20); err != nil {
		t.Error("nil limiter waits")
	}
	// Fake clock: sleeping advances time.
	now := time.Unix(0, 0)
	var slept time.Duration
	l := NewLimiter(10_000)
	l.now = func() time.Time { return now }
	l.sleep = func(_ context.Context, d time.Duration) error { slept += d; now = now.Add(d); return nil }
	if err := l.Wait(context.Background(), 50_000); err != nil {
		t.Fatal(err)
	}
	// burst 2500 free, 47500 at 10000/s ~ 4.75s
	if slept < 4500*time.Millisecond || slept > 5*time.Second {
		t.Errorf("slept %v", slept)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	l2 := NewLimiter(1)
	l2.tokens = 0
	l2.last = time.Now()
	if err := l2.Wait(ctx, 10); err == nil {
		t.Error("cancelled wait")
	}
	if err := sleepCtx(ctx, time.Hour); err == nil {
		t.Error("sleepCtx cancelled")
	}
	if err := sleepCtx(context.Background(), time.Millisecond); err != nil {
		t.Error(err)
	}
}

func TestMeterWriterAndQuota(t *testing.T) {
	var buf bytes.Buffer
	p := NewProgress()
	mw := &meterWriter{ctx: context.Background(), w: &buf, prog: p}
	mw.Write([]byte("hello"))
	if p.Done() != 5 || buf.String() != "hello" {
		t.Error("meterWriter")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (&meterWriter{ctx: ctx, w: &buf}).Write([]byte("x")); err == nil {
		t.Error("cancelled write")
	}
	if _, err := (&meterReader{ctx: ctx, r: strings.NewReader("x")}).Read(make([]byte, 1)); err == nil {
		t.Error("cancelled read")
	}
	q := NewQuota(10)
	if q.Reserve(6) != nil || q.Reserve(5) == nil || q.Used() != 6 {
		t.Errorf("quota used %d", q.Used())
	}
	var nq *Quota
	if nq.Reserve(5) != nil || nq.Used() != 0 {
		t.Error("nil quota")
	}
	unl := NewQuota(0)
	unl.Reserve(1 << 40)
	if unl.Used() != 1<<40 {
		t.Error("unlimited quota should still count")
	}
	qw := &quotaWriter{w: io.Discard, q: NewQuota(0), max: 4}
	if _, err := qw.Write([]byte("12345")); !errors.Is(err, errFileTooLarge) {
		t.Errorf("max size: %v", err)
	}
}

func TestBindHint(t *testing.T) {
	if bindHint("x", nil) != nil {
		t.Error("nil")
	}
	err := bindHint("192.0.2.1:69", &net.OpError{Op: "listen", Err: os.NewSyscallError("bind", syscall.EACCES)})
	if errCode(err) != contracts.ErrForbidden || !strings.Contains(err.Error(), "CAP_NET_BIND_SERVICE") {
		t.Errorf("privileged hint: %v", err)
	}
	err = bindHint("192.0.2.1:6969", &net.OpError{Op: "listen", Err: os.NewSyscallError("bind", syscall.EACCES)})
	if errCode(err) != contracts.ErrUnavailable {
		t.Errorf("unprivileged: %v", err)
	}
	if errCode(bindHint("192.0.2.1:69", errors.New("in use"))) != contracts.ErrUnavailable {
		t.Error("generic")
	}
}

func TestChrootRel(t *testing.T) {
	c := &chroot{}
	tests := map[string]string{
		"":                 ".",
		"/":                ".",
		"a/b":              "a/b",
		"/a/../b":          "b",
		"../../etc/passwd": "etc/passwd",
		"\\a\\b":           "a/b",
	}
	for in, want := range tests {
		if got, err := c.rel(in); err != nil || got != want {
			t.Errorf("rel(%q)=%q,%v want %q", in, got, err, want)
		}
	}
	if _, err := c.rel("a\x00b"); err == nil {
		t.Error("NUL accepted")
	}
	if _, err := c.rel("dir/" + partPrefix + "x"); err == nil {
		t.Error("temp file addressable")
	}
	for _, n := range []string{partPrefix + "1", ".csd-tmp", ".csd-trash"} {
		if !hidden(n) {
			t.Errorf("%s not hidden", n)
		}
	}
	if hidden("fw.bin") {
		t.Error("fw.bin hidden")
	}
}

func TestShellSplitAndSCPCommand(t *testing.T) {
	split := []struct {
		in   string
		want []string
		err  bool
	}{
		{"scp -t /a", []string{"scp", "-t", "/a"}, false},
		{`scp -f 'it'\''s here'`, []string{"scp", "-f", "it's here"}, false},
		{`scp -t "a \"b\""`, []string{"scp", "-t", `a "b"`}, false},
		{`scp -t a\ b`, []string{"scp", "-t", "a b"}, false},
		{"scp  -t\tx ", []string{"scp", "-t", "x"}, false},
		{"scp -t 'open", nil, true},
		{`scp -t "open`, nil, true},
	}
	for _, tt := range split {
		got, err := shellSplit(tt.in)
		if (err != nil) != tt.err || strings.Join(got, "|") != strings.Join(tt.want, "|") {
			t.Errorf("shellSplit(%q)=%q,%v", tt.in, got, err)
		}
	}
	cmds := []struct {
		in     string
		mode   byte
		target string
		err    bool
	}{
		{"scp -t /up/fw.bin", 't', "/up/fw.bin", false},
		{"scp -v -p -f fw.bin", 'f', "fw.bin", false},
		{"scp -qd -t -- -weird", 't', "-weird", false},
		{"scp -r -t dir", 0, "", true},
		{"scp -t -f x", 0, "", true},
		{"scp -x -t x", 0, "", true},
		{"scp -t", 0, "", true},
		{"rm -rf /", 0, "", true},
		{"scp x y", 0, "", true},
	}
	for _, tt := range cmds {
		m, tg, err := parseSCPCommand(tt.in)
		if (err != nil) != tt.err || m != tt.mode || tg != tt.target {
			t.Errorf("parseSCPCommand(%q)=%c,%q,%v", tt.in, m, tg, err)
		}
	}
	if q := shellQuote("it's"); q != `'it'\''s'` {
		t.Errorf("shellQuote %s", q)
	}
}

func TestParseSCPHeader(t *testing.T) {
	tests := []struct {
		in   string
		size int64
		name string
		err  bool
	}{
		{"C0644 12 fw.bin\n", 12, "fw.bin", false},
		{"C0600 0 a b", 0, "a b", false},
		{"D0755 0 dir", 0, "", true},
		{"C0644 12", 0, "", true},
		{"C9999 1 x", 0, "", true},
		{"C0644 -1 x", 0, "", true},
		{"C0644 1 ../x", 0, "", true},
		{"C0644 1 ..", 0, "", true},
		{"C0644 1 a/b", 0, "", true},
	}
	for _, tt := range tests {
		size, name, err := parseSCPHeader(tt.in)
		if (err != nil) != tt.err || size != tt.size || name != tt.name {
			t.Errorf("parseSCPHeader(%q)=%d,%q,%v", tt.in, size, name, err)
		}
	}
	br := bufio.NewReader(strings.NewReader("\x00\x02scp: no such file\n"))
	if scpAck(br) != nil {
		t.Error("ok ack")
	}
	if err := scpAck(br); err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Errorf("fatal ack %v", err)
	}
	if scpAck(br) == nil {
		t.Error("EOF ack")
	}
}

func TestSSHAuthMethods(t *testing.T) {
	key, _ := sshKeyPair(t)
	if m, err := sshAuth(Credential{Password: "p"}); err != nil || len(m) != 2 {
		t.Errorf("password: %d %v", len(m), err)
	}
	if m, err := sshAuth(Credential{PrivateKey: key}); err != nil || len(m) != 1 {
		t.Errorf("key: %v", err)
	}
	if _, err := sshAuth(Credential{PrivateKey: []byte("junk")}); err == nil {
		t.Error("junk key")
	}
	if _, err := sshAuth(Credential{PrivateKey: key, Passphrase: "x"}); err == nil {
		t.Error("passphrase on unencrypted key should fail")
	}
	if m, _ := sshAuth(Credential{}); len(m) != 0 {
		t.Error("no methods expected")
	}
}

func TestHostKeyPersistence(t *testing.T) {
	dir := t.TempDir()
	p := HostKeyPath(dir, "svc")
	k1, err := LoadOrCreateHostKey(p)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("perm %v", fi.Mode().Perm())
	}
	k2, err := LoadOrCreateHostKey(p)
	if err != nil || !bytes.Equal(k1.PublicKey().Marshal(), k2.PublicKey().Marshal()) {
		t.Error("host key not persisted")
	}
	os.WriteFile(p, []byte("garbage"), 0o600)
	if _, err := LoadOrCreateHostKey(p); err == nil {
		t.Error("garbage key accepted")
	}
	if _, err := LoadOrCreateHostKey(filepath.Join(p, "sub")); err == nil {
		t.Error("key under file accepted")
	}
}

func TestOnceCloser(t *testing.T) {
	n := 0
	oc := &onceCloser{Reader: strings.NewReader(""), close: func() error { n++; return errors.New("x") }}
	if oc.Close() == nil || oc.Close() == nil || n != 1 {
		t.Errorf("close called %d times", n)
	}
}

func TestWrapErr(t *testing.T) {
	ctx := context.Background()
	if errCode(wrapErr(ctx, contracts.Errf(contracts.ErrLocked, "x"))) != contracts.ErrLocked {
		t.Error("passthrough")
	}
	if errCode(wrapErr(ctx, errors.New("x"))) != contracts.ErrUnavailable {
		t.Error("generic")
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if !errors.Is(wrapErr(c, errors.New("x")), context.Canceled) {
		t.Error("canceled")
	}
	d, cancel2 := context.WithTimeout(ctx, 0)
	defer cancel2()
	<-d.Done()
	if err := wrapErr(d, errors.New("x")); !strings.Contains(err.Error(), "timed out") {
		t.Errorf("deadline %v", err)
	}
}

func TestClientRunErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := (&Client{}).Run(ctx, Request{}, nil); errCode(err) != contracts.ErrInvalid {
		t.Errorf("invalid: %v", err)
	}
	r := Request{Protocol: ProtoFTP, Direction: Get, Host: "127.0.0.1", Port: 1, RemotePath: "a", LocalPath: "misc/a"}
	if _, err := (&Client{}).Run(ctx, r, nil); errCode(err) != contracts.ErrUnavailable {
		t.Errorf("no store: %v", err)
	}
	e := newEnv(t)
	r.CredentialRef = "vault:none"
	if _, err := e.client.Run(ctx, r, nil); errCode(err) != contracts.ErrNotFound {
		t.Errorf("missing credential: %v", err)
	}
	r.CredentialRef = ""
	r.Interface = "csd-no-such-if0"
	if _, err := e.client.Run(ctx, r, nil); err == nil {
		t.Error("missing interface")
	}
	// Put of a missing local file.
	p := Request{Protocol: ProtoTFTP, Direction: Put, Host: "127.0.0.1", Port: 1, RemotePath: "a", LocalPath: "misc/none"}
	if _, err := e.client.Run(ctx, p, nil); errCode(err) != contracts.ErrNotFound {
		t.Errorf("missing local: %v", err)
	}
	// SSH without username.
	s := Request{Protocol: ProtoSFTP, Direction: Get, Host: "127.0.0.1", Port: 1, RemotePath: "a", LocalPath: "misc/a",
		InsecureIgnoreHostKey: true}
	if _, err := e.client.Run(ctx, s, nil); errCode(err) != contracts.ErrInvalid {
		t.Errorf("ssh no user: %v", err)
	}
}
