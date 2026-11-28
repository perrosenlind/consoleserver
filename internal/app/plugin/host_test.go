package plugin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ks loads the kitchensink guest with grants.
func (env *testEnv) ks(t *testing.T, id string, grants Capabilities, data ...string) *Loaded {
	t.Helper()
	needGuests(t)
	m := testManifest(id)
	m.Data = data
	return env.load(t, ksWasm, m, grants)
}

func runOp(t *testing.T, l *Loaded, args map[string]any, sessions ...string) opResult {
	t.Helper()
	var out opResult
	if err := l.Call(context.Background(), "op", args, &out, CallOptions{Sessions: sessions}); err != nil {
		t.Fatalf("op %v: %v", args["op"], err)
	}
	return out
}

func TestCapabilityEnforcement(t *testing.T) {
	needGuests(t)
	env := newTestEnv(t, EngineConfig{})
	none := env.ks(t, "ks.none", Capabilities{})
	cases := []struct {
		args map[string]any
		cap  string
	}{
		{map[string]any{"op": "serial_read", "session": "s1"}, "serial.read"},
		{map[string]any{"op": "serial_send", "session": "s1", "text": "x"}, "serial.write"},
		{map[string]any{"op": "secret_use", "name": "tacacs"}, "secrets:tacacs"},
		{map[string]any{"op": "secret_read", "name": "tacacs"}, "secrets:tacacs"},
		{map[string]any{"op": "fs_read", "path": "configs/a"}, "filesystem:configs/a"},
		{map[string]any{"op": "fs_write", "path": "configs/a", "data": "x"}, "filesystem:configs/a:rw"},
		{map[string]any{"op": "http", "url": "http://192.0.2.1/"}, "http.outbound"},
	}
	for _, c := range cases {
		out := runOp(t, none, c.args, "s1")
		if out.OK || out.Code != StatusDenied || out.Name != "capability_denied" {
			t.Errorf("%v: want denied, got %+v", c.args["op"], out)
		}
		found := false
		for _, ev := range env.events.ByType("plugin.capability_denied") {
			if ev.Data["capability"] == c.cap && ev.Source == contracts.SourcePlugin && ev.Category == "audit" {
				found = true
			}
		}
		if !found {
			t.Errorf("%v: no audit event for %s", c.args["op"], c.cap)
		}
	}
	// WASI has no preopens without grants.
	if out := runOp(t, none, map[string]any{"op": "wasi_read", "path": "/etc/passwd"}); out.OK {
		t.Fatal("WASI file access without grant")
	}
	// Always-allowed functions.
	for _, a := range []map[string]any{{"op": "log", "text": "hi"}, {"op": "kv_set", "key": "k", "data": "v"}, {"op": "kv_get", "key": "k"}} {
		if out := runOp(t, none, a); !out.OK {
			t.Errorf("%v: %+v", a["op"], out)
		}
	}
	if out := runOp(t, none, map[string]any{"op": "data_read", "name": "x"}); out.Name != "not_found" {
		t.Errorf("undeclared data file: %+v", out)
	}
}

func TestSerialHostFunctions(t *testing.T) {
	needGuests(t)
	env := newTestEnv(t, EngineConfig{})
	env.serial.buf["s1"] = []byte("router# show version\n")
	l := env.ks(t, "ks.serial", Capabilities{SerialRead: true, SerialWrite: true, Secrets: &SecretsGrant{Names: []string{"tacacs", "missing"}}})

	out := runOp(t, l, map[string]any{"op": "serial_read", "session": "s1", "n": 8}, "s1")
	if !out.OK || out.Value.(map[string]any)["text"] != "version\n" {
		t.Fatalf("read: %+v", out)
	}
	// session not bound to the call
	if out := runOp(t, l, map[string]any{"op": "serial_read", "session": "s2"}, "s1"); out.Name != "capability_denied" {
		t.Fatalf("unbound session: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "serial_send", "session": "s2", "text": "x"}, "s1"); out.Name != "capability_denied" {
		t.Fatalf("unbound send: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "serial_send", "session": "s1", "text": "show run\n"}, "s1"); !out.OK {
		t.Fatalf("send: %+v", out)
	}
	// secret handle substitution: plaintext reaches the device, never the guest
	if out := runOp(t, l, map[string]any{"op": "serial_send", "session": "s1", "text": "enable SECRET\n", "use_handle": true, "name": "tacacs"}, "s1"); !out.OK {
		t.Fatalf("send with handle: %+v", out)
	}
	sent := env.serial.Sent()
	if len(sent) != 2 || sent[1].Data != "enable s3cr3t\n" || sent[0].P.Source != contracts.SourcePlugin || sent[0].P.Name != "plugin:ks.serial" {
		t.Fatalf("sent %+v", sent)
	}
	if out := runOp(t, l, map[string]any{"op": "serial_send", "session": "s1", "text": "{{secret:0123456789abcdef01234567}}"}, "s1"); out.Name != "invalid_argument" {
		t.Fatalf("forged handle: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "serial_send", "session": "s1", "text": strings.Repeat("x", MaxSerialSend+1)}, "s1"); out.Name != "too_large" {
		t.Fatalf("oversize: %+v", out)
	}
	// secret_use returns opaque handle; secret_read without read grant denied
	if out := runOp(t, l, map[string]any{"op": "secret_use", "name": "tacacs"}); !out.OK || strings.Contains(fmt.Sprint(out.Value), "s3cr3t") {
		t.Fatalf("secret_use: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "secret_read", "name": "tacacs"}); out.Name != "capability_denied" {
		t.Fatalf("secret_read: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "secret_use", "name": "missing"}); out.Name != "not_found" {
		t.Fatalf("missing secret: %+v", out)
	}

	// risk pipeline outcomes are mapped
	for code, want := range map[contracts.ErrorCode]string{
		contracts.ErrRiskBlocked: "risk_blocked", contracts.ErrApprovalRequired: "approval_required",
		contracts.ErrTXDenied: "capability_denied", contracts.ErrNotFound: "not_found", contracts.ErrInvalid: "invalid_argument",
		contracts.ErrResourceLimit: "quota_exceeded", contracts.ErrUnavailable: "unavailable", contracts.ErrInternal: "internal",
	} {
		env.serial.sendErr = contracts.Errf(code, "x")
		if out := runOp(t, l, map[string]any{"op": "serial_send", "session": "s1", "text": "erase\n"}, "s1"); out.Name != want {
			t.Errorf("%s: got %+v", code, out)
		}
	}
	env.serial.sendErr = errors.New("plain")
	if out := runOp(t, l, map[string]any{"op": "serial_send", "session": "s1", "text": "x"}, "s1"); out.Name != "internal" {
		t.Errorf("plain error: %+v", out)
	}
	env.serial.readErr = contracts.Errf(contracts.ErrNotFound, "gone")
	if out := runOp(t, l, map[string]any{"op": "serial_read", "session": "s1"}, "s1"); out.Name != "not_found" {
		t.Errorf("read err: %+v", out)
	}

	// secret_read with read grant
	l2 := env.ks(t, "ks.secretread", Capabilities{Secrets: &SecretsGrant{Names: []string{"tacacs"}, Read: true}})
	if out := runOp(t, l2, map[string]any{"op": "secret_read", "name": "tacacs"}); !out.OK || out.Value != "s3cr3t" {
		t.Fatalf("secret_read granted: %+v", out)
	}
	if len(env.events.ByType("plugin.secret_read")) == 0 {
		t.Fatal("secret_read not audited")
	}
}

func TestServicesUnavailable(t *testing.T) {
	needGuests(t)
	e, err := NewEngine(EngineConfig{CacheDir: sharedCache}, HostServices{Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	env := &testEnv{e: e}
	l := env.ks(t, "ks.nosvc", Capabilities{SerialRead: true, SerialWrite: true, Secrets: &SecretsGrant{Names: []string{"a"}, Read: true}})
	for _, a := range []map[string]any{
		{"op": "serial_read", "session": "s"}, {"op": "serial_send", "session": "s", "text": "x"},
		{"op": "secret_use", "name": "a"}, {"op": "secret_read", "name": "a"}, {"op": "emit", "name": "x", "text": "y"},
	} {
		if out := runOp(t, l, a, "s"); out.Name != "unavailable" {
			t.Errorf("%v: %+v", a["op"], out)
		}
	}
}

func TestFilesystemHostFunctions(t *testing.T) {
	needGuests(t)
	env := newTestEnv(t, EngineConfig{})
	os.MkdirAll(filepath.Join(env.files, "configs"), 0o755)
	os.WriteFile(filepath.Join(env.files, "configs", "a.txt"), []byte("hostname lab"), 0o644)
	os.WriteFile(filepath.Join(env.files, "secret.txt"), []byte("nope"), 0o644)
	os.Symlink(filepath.Join(env.files, "secret.txt"), filepath.Join(env.files, "configs", "link"))
	l := env.ks(t, "ks.fs", Capabilities{Filesystem: []FSGrant{{"configs", FSReadOnly}, {"exports", FSReadWrite}}})

	if out := runOp(t, l, map[string]any{"op": "fs_read", "path": "configs/a.txt"}); !out.OK || out.Value != "hostname lab" {
		t.Fatalf("read: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "fs_read", "path": "/configs/a.txt"}); !out.OK {
		t.Fatalf("read abs: %+v", out)
	}
	for _, p := range []string{"configs/../secret.txt", "secret.txt", "configsx/a"} {
		if out := runOp(t, l, map[string]any{"op": "fs_read", "path": p}); out.Name != "capability_denied" {
			t.Errorf("%s: %+v", p, out)
		}
	}
	if out := runOp(t, l, map[string]any{"op": "fs_read", "path": "configs/link"}); out.OK {
		t.Fatalf("symlink escape: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "fs_read", "path": "configs/none"}); out.Name != "not_found" {
		t.Fatalf("missing: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "fs_read", "path": "configs"}); out.Name != "invalid_argument" {
		t.Fatalf("dir read: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "fs_write", "path": "configs/b", "data": "x"}); out.Name != "capability_denied" {
		t.Fatalf("write ro: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "fs_write", "path": "exports/sub/out.txt", "data": "dump"}); !out.OK {
		t.Fatalf("write rw: %+v", out)
	}
	if b, _ := os.ReadFile(filepath.Join(env.files, "exports", "sub", "out.txt")); string(b) != "dump" {
		t.Fatalf("written %q", b)
	}
	if out := runOp(t, l, map[string]any{"op": "fs_write", "path": "exports", "data": "x"}); out.Name != "capability_denied" {
		t.Fatalf("write grant root: %+v", out)
	}
	// WASI preopens honour the grant mode.
	if out := runOp(t, l, map[string]any{"op": "wasi_read", "path": "/configs/a.txt"}); !out.OK || out.Value != "hostname lab" {
		t.Fatalf("wasi read: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "wasi_write", "path": "/configs/new", "data": "x"}); out.OK {
		t.Fatal("wasi write to ro mount")
	}
	// WASI mounts are always read-only; writes go through csd.fs_write.
	if out := runOp(t, l, map[string]any{"op": "wasi_write", "path": "/exports/w.txt", "data": "x"}); out.OK {
		t.Fatalf("wasi write must be refused: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "wasi_read", "path": "/exports/sub/out.txt"}); !out.OK || out.Value != "dump" {
		t.Fatalf("wasi read of rw grant: %+v", out)
	}
	// No escape from a mount via symlink or "..".
	for _, p := range []string{"/configs/link", "/configs/../secret.txt", "/configs/../../../../etc/hosts"} {
		if out := runOp(t, l, map[string]any{"op": "wasi_read", "path": p}); out.OK {
			t.Fatalf("WASI escape via %s: %+v", p, out)
		}
	}
	if out := runOp(t, l, map[string]any{"op": "wasi_read", "path": "/secret.txt"}); out.OK {
		t.Fatal("wasi read outside mounts")
	}
}

func TestResolveFS(t *testing.T) {
	l := &Loaded{grants: Capabilities{Filesystem: []FSGrant{{"a", FSReadOnly}, {"a/b", FSReadWrite}}}}
	cases := []struct {
		p       string
		write   bool
		ok      bool
		grant   string
		relPath string
	}{
		{"a/x", false, true, "a", "x"},
		{"a/b/x", false, true, "a/b", "x"},
		{"a/b/x", true, true, "a/b", "x"},
		{"a/x", true, false, "", ""},
		{"a", false, true, "a", "."},
		{"../a", false, false, "", ""},
		{"b", false, false, "", ""},
	}
	for _, c := range cases {
		g, rel, ok := l.resolveFS(c.p, c.write)
		if ok != c.ok || g.Path != c.grant || rel != c.relPath {
			t.Errorf("%s/%v: %v %q %q", c.p, c.write, ok, g.Path, rel)
		}
	}
}

func TestDataReadAndKV(t *testing.T) {
	needGuests(t)
	env := newTestEnv(t, EngineConfig{})
	l := env.ks(t, "ks.data", Capabilities{}, "rules/vendor.yaml")
	if out := runOp(t, l, map[string]any{"op": "data_read", "name": "rules/vendor.yaml"}); !out.OK || out.Value != "data:rules/vendor.yaml" {
		t.Fatalf("data: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "kv_set", "key": "a", "data": "1"}); !out.OK {
		t.Fatal(out)
	}
	out := runOp(t, l, map[string]any{"op": "kv_get", "key": "a"})
	if v := out.Value.(map[string]any); v["value"] != "1" || v["found"] != true {
		t.Fatal(out)
	}
	if out := runOp(t, l, map[string]any{"op": "kv_set", "key": "a", "n": -1}); !out.OK {
		t.Fatal(out)
	}
	out = runOp(t, l, map[string]any{"op": "kv_get", "key": "a"})
	if v := out.Value.(map[string]any); v["found"] != false {
		t.Fatal(out)
	}
	if out := runOp(t, l, map[string]any{"op": "kv_set", "key": "big", "data": strings.Repeat("x", DefaultKVQuota)}); out.Name != "quota_exceeded" {
		t.Fatal(out)
	}
	if out := runOp(t, l, map[string]any{"op": "kv_set", "key": "", "data": "x"}); out.Name != "invalid_argument" {
		t.Fatal(out)
	}
}

func TestEmitEvent(t *testing.T) {
	needGuests(t)
	env := newTestEnv(t, EngineConfig{})
	l := env.ks(t, "ks.events", Capabilities{})
	if out := runOp(t, l, map[string]any{"op": "emit", "name": "link_down", "text": "port 1 down", "session": "s1"}, "s1"); !out.OK {
		t.Fatal(out)
	}
	evs := env.events.ByType("plugin.ks.events.link_down")
	if len(evs) != 1 || evs[0].Source != contracts.SourcePlugin || evs[0].SessionID != "s1" || evs[0].Data["plugin_id"] != "ks.events" {
		t.Fatalf("%+v", evs)
	}
	if out := runOp(t, l, map[string]any{"op": "emit", "name": "Bad Type", "text": "x"}); out.Name != "invalid_argument" {
		t.Fatal(out)
	}
	if out := runOp(t, l, map[string]any{"op": "emit", "name": "x", "text": "x", "session": "other"}); out.Name != "capability_denied" {
		t.Fatal(out)
	}
	env.events.err = contracts.Errf(contracts.ErrResourceLimit, "full")
	if out := runOp(t, l, map[string]any{"op": "emit", "name": "x", "text": "x"}); out.Name != "quota_exceeded" {
		t.Fatal(out)
	}
}

func TestHTTPFetch(t *testing.T) {
	needGuests(t)
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "http://198.51.100.7/elsewhere", http.StatusFound)
		case "/big":
			w.Write([]byte(strings.Repeat("b", MaxHTTPBody+10)))
		default:
			gotAuth = r.Header.Get("Authorization")
			w.Header().Set("X-Test", "1")
			io.WriteString(w, "pong")
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	env := newTestEnv(t, EngineConfig{})
	l := env.ks(t, "ks.http", Capabilities{HTTPOutbound: &HTTPGrant{Hosts: []string{u.Host}}, Secrets: &SecretsGrant{Names: []string{"tacacs"}}})

	out := runOp(t, l, map[string]any{"op": "http", "url": srv.URL + "/ping", "use_handle": true, "name": "tacacs"})
	if !out.OK || out.Value.(map[string]any)["body"] != "pong" || gotAuth != "Bearer s3cr3t" {
		t.Fatalf("%+v auth=%q", out, gotAuth)
	}
	if out := runOp(t, l, map[string]any{"op": "http", "url": "http://198.51.100.7/"}); out.Name != "capability_denied" {
		t.Fatalf("not allowlisted: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "http", "url": srv.URL + "/redirect"}); out.Name != "unavailable" {
		t.Fatalf("redirect: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "http", "url": "::bad"}); out.Name != "invalid_argument" {
		t.Fatalf("bad url: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "http", "url": srv.URL + "/big"}); !out.OK {
		t.Fatalf("big: %+v", out)
	}
	if out := runOp(t, l, map[string]any{"op": "http", "url": "http://" + u.Hostname() + ":1/"}); out.Name != "capability_denied" {
		t.Fatalf("other port: %+v", out)
	}
}

func TestHostAllowed(t *testing.T) {
	allow := []string{"example.com", "*.lab.example", "192.0.2.5:8443"}
	cases := []struct {
		host, port string
		ok         bool
	}{
		{"example.com", "443", true},
		{"EXAMPLE.com.", "80", true},
		{"sub.example.com", "443", false},
		{"a.lab.example", "443", true},
		{"lab.example", "443", false},
		{"192.0.2.5", "8443", true},
		{"192.0.2.5", "443", false},
	}
	for _, c := range cases {
		if got := hostAllowed(allow, c.host, c.port); got != c.ok {
			t.Errorf("%s:%s = %v", c.host, c.port, got)
		}
	}
	for raw, ok := range map[string]bool{
		"https://example.com/x": true, "http://example.com": true, "ftp://example.com": false,
		"https://user:pw@example.com": false, "https://192.0.2.5:8443/": true,
	} {
		u, _ := url.Parse(raw)
		if urlAllowed(allow, u) != ok {
			t.Errorf("%s", raw)
		}
	}
}

func TestMapServiceErrAndHerr(t *testing.T) {
	if e := herr(StatusQuota, "x %d", 1); e.Error() != "quota_exceeded: x 1" {
		t.Fatal(e.Error())
	}
	var he *hostError
	if !errors.As(mapServiceErr(contracts.Errf(contracts.ErrForbidden, "f")), &he) || he.status != StatusDenied {
		t.Fatal(he)
	}
	if err := decode(nil, &struct{}{}); err == nil {
		t.Fatal("empty decoded")
	}
	if err := decode([]byte("{"), &struct{}{}); err == nil {
		t.Fatal("bad json decoded")
	}
}

func TestBrokerSerial(t *testing.T) {
	b := BrokerSerial{Broker: &fakeBroker{}}
	if _, _, err := b.ReadBuffer(context.Background(), "s", 0, 1); err == nil {
		t.Fatal("expected unavailable")
	}
	b.ReadFn = func(context.Context, string, uint64, int) ([]byte, uint64, error) { return []byte("x"), 1, nil }
	if d, n, err := b.ReadBuffer(context.Background(), "s", 0, 1); err != nil || string(d) != "x" || n != 1 {
		t.Fatal(d, n, err)
	}
	p := contracts.Principal{Name: "plugin:x", Source: contracts.SourcePlugin}
	if err := b.Send(context.Background(), "s", []byte("hi"), p); err != nil {
		t.Fatal(err)
	}
	fb := b.Broker.(*fakeBroker)
	if fb.id != "s" || string(fb.req.Data) != "hi" || fb.req.Principal.Source != contracts.SourcePlugin {
		t.Fatalf("%+v", fb)
	}
}

type fakeBroker struct {
	contracts.Broker
	id  string
	req contracts.TXRequest
}

func (f *fakeBroker) Send(_ context.Context, id string, req contracts.TXRequest) error {
	f.id, f.req = id, req
	return nil
}

func TestHostFunctionNamesCoverDispatch(t *testing.T) {
	l := &Loaded{}
	for name := range l.hostFuncs() {
		if _, ok := hostFunctionNames[name]; !ok {
			t.Errorf("%s missing from hostFunctionNames", name)
		}
	}
	if len(hostFunctionNames) != len(l.hostFuncs())+2 {
		t.Fatal("hostFunctionNames out of sync")
	}
}
