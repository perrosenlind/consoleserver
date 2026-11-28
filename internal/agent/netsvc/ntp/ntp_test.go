package ntp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var update = flag.Bool("update", false, "update golden files")

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", "golden", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with -update)", p, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s mismatch\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func newTestManager(t *testing.T) (*Manager, *systest.FS, *systest.Runner, *persist.Store) {
	t.Helper()
	fs := systest.NewFS()
	r := systest.NewRunner()
	nl := systest.NewNetlink(
		sys.Link{Name: "eth0", Addrs: []netip.Prefix{pfx("192.0.2.10/24")}},
		sys.Link{Name: "eth1", Addrs: []netip.Prefix{pfx("198.51.100.1/25"), pfx("fe80::1/64"), pfx("2001:db8::1/64")}},
		sys.Link{Name: "eth2"},
		sys.Link{Name: "lo", Addrs: []netip.Prefix{pfx("127.0.0.1/8")}},
	)
	st, err := persist.Open(fs, persist.DefaultPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	return NewManager(fs, r, nl, st, nil), fs, r, st
}

func TestValidHost(t *testing.T) {
	for _, tc := range []struct {
		h  string
		ok bool
	}{
		{"192.0.2.1", true}, {"2001:db8::1", true}, {"pool.ntp.org", true}, {"ntp1.example.net.", true},
		{"a", true}, {"", false}, {"-bad.example", false}, {"bad-.example", false}, {"x y", false},
		{"a;rm -rf", false}, {strings.Repeat("a", 64) + ".com", false}, {strings.Repeat("a.", 130) + "com", false},
		{"under_score.example", false}, {"..", false},
	} {
		if got := ValidHost(tc.h); got != tc.ok {
			t.Errorf("ValidHost(%q)=%v want %v", tc.h, got, tc.ok)
		}
	}
}

func TestConfigValidate(t *testing.T) {
	many := make([]Server, MaxServers+1)
	for i := range many {
		many[i] = Server{Host: "192.0.2.1"}
	}
	manyIf := make([]string, MaxServe+1)
	for i := range manyIf {
		manyIf[i] = "eth0"
	}
	for _, tc := range []struct {
		name string
		c    Config
		ok   bool
	}{
		{"empty", Config{}, true},
		{"good", Config{Servers: []Server{{Host: "192.0.2.1"}}, ServeInterfaces: []string{"eth0"}}, true},
		{"bad host", Config{Servers: []Server{{Host: "bad host"}}}, false},
		{"bad iface", Config{ServeInterfaces: []string{"eth0/../x"}}, false},
		{"too many servers", Config{Servers: many}, false},
		{"too many ifaces", Config{ServeInterfaces: manyIf}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.c.Validate()
			if (err == nil) != tc.ok {
				t.Fatalf("err=%v", err)
			}
			if err != nil {
				var ce *contracts.Error
				if !errors.As(err, &ce) || ce.Code != contracts.ErrInvalid {
					t.Fatalf("want invalid_argument, got %v", err)
				}
			}
		})
	}
}

func TestRenderGolden(t *testing.T) {
	golden(t, "csd.sources", RenderSources([]Server{
		{Host: "192.0.2.1", IBurst: true, Prefer: true},
		{Host: "pool.example.net", Pool: true, IBurst: true},
		{Host: "198.51.100.5"},
	}))
	golden(t, "csd-one.conf", RenderServe([]string{"eth1"}, []netip.Prefix{pfx("198.51.100.0/25"), pfx("2001:db8::/64")}))
	golden(t, "csd-two.conf", RenderServe([]string{"eth0", "eth1"}, []netip.Prefix{pfx("192.0.2.0/24"), pfx("198.51.100.0/25")}))
}

func TestApplyWritesAndReloads(t *testing.T) {
	m, fs, r, st := newTestManager(t)
	ctx := context.Background()
	cfg := Config{Servers: []Server{{Host: "192.0.2.1", IBurst: true}}, Persistent: true}
	if err := m.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.CommandLines(); !reflect.DeepEqual(got, []string{"chronyc reload sources"}) {
		t.Fatalf("cmds %v", got)
	}
	if s, ok := fs.Get(SourcesPath); !ok || !strings.Contains(s, "server 192.0.2.1 iburst") {
		t.Fatalf("sources %q", s)
	}
	if _, ok := fs.Get(ConfPath); ok {
		t.Fatal("conf should not exist")
	}
	if sp, ok := st.Get(Kind, specID); !ok || !sp.Persistent {
		t.Fatalf("spec %+v", sp)
	}
	if !reflect.DeepEqual(m.Config(), cfg) {
		t.Fatalf("config %+v", m.Config())
	}

	// Same config again: nothing changes, no reload.
	r.Reset()
	if err := m.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if len(r.Calls()) != 0 {
		t.Fatalf("unexpected cmds %v", r.CommandLines())
	}

	// Enable serving: conf changes -> restart (not reload).
	r.Reset()
	cfg.ServeInterfaces = []string{"eth1"}
	if err := m.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.CommandLines(); !reflect.DeepEqual(got, []string{"systemctl restart chrony"}) {
		t.Fatalf("cmds %v", got)
	}
	conf, _ := fs.Get(ConfPath)
	golden(t, "applied-eth1.conf", []byte(conf))

	// Clear everything: both files removed, restart, spec deleted (temporary+empty).
	r.Reset()
	if err := m.Apply(ctx, Config{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := fs.Get(SourcesPath); ok {
		t.Fatal("sources not removed")
	}
	if _, ok := fs.Get(ConfPath); ok {
		t.Fatal("conf not removed")
	}
	if got := r.CommandLines(); !reflect.DeepEqual(got, []string{"systemctl restart chrony"}) {
		t.Fatalf("cmds %v", got)
	}
	if _, ok := st.Get(Kind, specID); ok {
		t.Fatal("spec should be deleted")
	}
}

func TestApplyErrors(t *testing.T) {
	ctx := context.Background()
	t.Run("invalid", func(t *testing.T) {
		m, _, _, _ := newTestManager(t)
		if err := m.Apply(ctx, Config{Servers: []Server{{Host: "$(x)"}}}); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("unknown iface", func(t *testing.T) {
		m, _, _, _ := newTestManager(t)
		err := m.Apply(ctx, Config{ServeInterfaces: []string{"wlan9"}})
		var ce *contracts.Error
		if !errors.As(err, &ce) || ce.Code != contracts.ErrNotFound {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no address", func(t *testing.T) {
		m, _, _, _ := newTestManager(t)
		for _, i := range []string{"eth2", "lo"} {
			err := m.Apply(ctx, Config{ServeInterfaces: []string{i}})
			var ce *contracts.Error
			if !errors.As(err, &ce) || ce.Code != contracts.ErrInvalid {
				t.Fatalf("%s: got %v", i, err)
			}
		}
	})
	t.Run("reload fails", func(t *testing.T) {
		m, _, r, _ := newTestManager(t)
		r.On("chronyc", systest.Fail(1, "506 Cannot talk to daemon"))
		err := m.Apply(ctx, Config{Servers: []Server{{Host: "192.0.2.1"}}})
		var ce *contracts.Error
		if !errors.As(err, &ce) || ce.Code != contracts.ErrUnavailable {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("restart fails", func(t *testing.T) {
		m, _, r, _ := newTestManager(t)
		r.On("systemctl", systest.Fail(1, "failed"))
		if err := m.Apply(ctx, Config{ServeInterfaces: []string{"eth0"}}); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("write sources fails", func(t *testing.T) {
		m, fs, _, _ := newTestManager(t)
		fs.FailWrite[SourcesPath] = errors.New("ro fs")
		if err := m.Apply(ctx, Config{Servers: []Server{{Host: "192.0.2.1"}}}); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("write conf fails", func(t *testing.T) {
		m, fs, _, _ := newTestManager(t)
		fs.FailWrite[ConfPath] = errors.New("ro fs")
		if err := m.Apply(ctx, Config{ServeInterfaces: []string{"eth0"}}); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("store fails", func(t *testing.T) {
		m, fs, _, _ := newTestManager(t)
		fs.FailWrite[persist.DefaultPath] = errors.New("ro fs")
		if err := m.Apply(ctx, Config{Servers: []Server{{Host: "192.0.2.1"}}}); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("no store", func(t *testing.T) {
		m, _, _, _ := newTestManager(t)
		m.Store = nil
		if err := m.Apply(ctx, Config{Servers: []Server{{Host: "192.0.2.1"}}}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestParseTracking(t *testing.T) {
	tr, err := ParseTracking(fixture(t, "tracking_synced.csv"))
	if err != nil {
		t.Fatal(err)
	}
	if !tr.Synced || tr.RefID != "C0000201" || tr.RefName != "192.0.2.1" || tr.Stratum != 3 ||
		tr.SystemOffset != -0.000012345 || tr.FrequencyPPM != -12.345 || tr.UpdateInterval != 64.5 || tr.Leap != "Normal" {
		t.Fatalf("%+v", tr)
	}
	if tr.RefTime.Unix() != 1767323045 || tr.RefTime.Nanosecond() < 499000000 || tr.RefTime.Location().String() != "UTC" {
		t.Fatalf("reftime %v", tr.RefTime)
	}
	un, err := ParseTracking(fixture(t, "tracking_unsynced.csv"))
	if err != nil {
		t.Fatal(err)
	}
	if un.Synced || !un.RefTime.IsZero() {
		t.Fatalf("%+v", un)
	}
	for _, bad := range []string{"", "a,b,c\n", "C0000201,x,notint,0,0,0,0,0,0,0,0,0,0,Normal\n",
		"C0000201,x,3,0,zz,0,0,0,0,0,0,0,0,Normal\n", "\"unterminated\n"} {
		if _, err := ParseTracking([]byte(bad)); err == nil {
			t.Errorf("ParseTracking(%q) want error", bad)
		}
	}
}

func TestParseSources(t *testing.T) {
	s, err := ParseSources(fixture(t, "sources.csv"))
	if err != nil {
		t.Fatal(err)
	}
	if len(s) != 5 {
		t.Fatalf("len %d", len(s))
	}
	want0 := Source{Mode: "server", State: "synced", Name: "192.0.2.1", Stratum: 2, PollLog2: 6, Reach: 0o377, LastRxSeconds: 32,
		AdjustedOffset: -0.000012, MeasuredOffset: -0.000013, Error: 0.000234}
	if s[0] != want0 {
		t.Fatalf("got %+v", s[0])
	}
	if s[2].State != "unreachable" || s[2].LastRxSeconds != -1 || s[2].Reach != 0 {
		t.Fatalf("%+v", s[2])
	}
	if s[3].Mode != "peer" || s[3].State != "falseticker" || s[4].Mode != "refclock" || s[4].State != "variable" || s[1].State != "combined" {
		t.Fatalf("%+v", s)
	}
	empty, err := ParseSources(nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty: %v %v", empty, err)
	}
	for _, bad := range []string{
		"^,*,a,2,6\n",
		"!,*,a,2,6,377,1,0,0,0\n",
		"^,*,a,x,6,377,1,0,0,0\n",
		"^,*,a,2,x,377,1,0,0,0\n",
		"^,*,a,2,6,999,1,0,0,0\n",
		"^,*,a,2,6,377,x,0,0,0\n",
		"^,*,a,2,6,377,1,0,0,y\n",
		"\"bad\n",
	} {
		if _, err := ParseSources([]byte(bad)); err == nil {
			t.Errorf("ParseSources(%q) want error", bad)
		}
	}
}

func TestStatus(t *testing.T) {
	m, _, r, _ := newTestManager(t)
	ctx := context.Background()
	r.On("chronyc", func(c sys.Cmd) (sys.Result, error) {
		switch c.Args[1] {
		case "tracking":
			return sys.Result{Stdout: fixture(t, "tracking_synced.csv")}, nil
		default:
			return sys.Result{Stdout: fixture(t, "sources.csv")}, nil
		}
	})
	r.On("timedatectl", systest.Output("Europe/Stockholm\n"))
	st := m.Status(ctx)
	if st.Tracking == nil || !st.Tracking.Synced || len(st.Sources) != 5 || st.Timezone != "Europe/Stockholm" || len(st.Errors) != 0 {
		t.Fatalf("%+v", st)
	}

	// Failing and unparsable outputs are reported, not fatal.
	r.On("chronyc", systest.Fail(1, "506 Cannot talk to daemon"))
	r.On("timedatectl", systest.Fail(1, "no"))
	st = m.Status(ctx)
	if st.Tracking != nil || len(st.Errors) != 2 || st.Timezone != "" || st.Sources == nil {
		t.Fatalf("%+v", st)
	}
	r.On("chronyc", systest.Output("garbage\n"))
	st = m.Status(ctx)
	if len(st.Errors) != 2 {
		t.Fatalf("%+v", st)
	}
}

func TestTimezone(t *testing.T) {
	m, fs, r, _ := newTestManager(t)
	fs.Set(ZoneinfoDir+"/Europe/Stockholm", "TZif")
	fs.Set(ZoneinfoDir+"/UTC", "TZif")
	_ = fs.MkdirAll(ZoneinfoDir+"/America", 0o755)
	ctx := context.Background()
	for _, tc := range []struct {
		tz string
		ok bool
	}{
		{"Europe/Stockholm", true}, {"UTC", true}, {"America", false}, {"Mars/Olympus", false},
		{"../etc/passwd", false}, {"Europe/../UTC", false}, {"", false}, {"Europe/Stockholm;reboot", false},
	} {
		r.Reset()
		err := m.SetTimezone(ctx, tc.tz)
		if (err == nil) != tc.ok {
			t.Errorf("SetTimezone(%q) err=%v", tc.tz, err)
		}
		if tc.ok && !reflect.DeepEqual(r.CommandLines(), []string{"timedatectl set-timezone " + tc.tz}) {
			t.Errorf("cmds %v", r.CommandLines())
		}
		if !tc.ok && len(r.Calls()) != 0 {
			t.Errorf("cmd ran for invalid tz %q", tc.tz)
		}
	}
	r.On("timedatectl", systest.Fail(1, "denied"))
	if err := m.SetTimezone(ctx, "UTC"); err == nil {
		t.Fatal("want error")
	}
}

func TestRestorer(t *testing.T) {
	m, fs, r, _ := newTestManager(t)
	ctx := context.Background()
	cfg := Config{Servers: []Server{{Host: "192.0.2.1"}}, ServeInterfaces: []string{"eth0"}, Persistent: true}
	raw, _ := json.Marshal(cfg)
	rs := m.Restorer()
	if err := rs.Restore(ctx, persist.Spec{Kind: Kind, ID: specID, Persistent: true, Config: raw}); err != nil {
		t.Fatal(err)
	}
	if _, ok := fs.Get(ConfPath); !ok {
		t.Fatal("conf not written")
	}
	if err := rs.Restore(ctx, persist.Spec{Config: []byte("{bad")}); err == nil {
		t.Fatal("want decode error")
	}

	// Cleanup removes both files and restarts.
	r.Reset()
	if err := rs.Cleanup(ctx, persist.Spec{}); err != nil {
		t.Fatal(err)
	}
	if len(fs.Paths()) != 1 { // only the persist store remains
		t.Fatalf("paths %v", fs.Paths())
	}
	if !reflect.DeepEqual(r.CommandLines(), []string{"systemctl restart chrony"}) {
		t.Fatalf("cmds %v", r.CommandLines())
	}
	// Cleanup when only sources exist -> reload.
	fs.Set(SourcesPath, "server 192.0.2.1\n")
	r.Reset()
	if err := rs.Cleanup(ctx, persist.Spec{}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.CommandLines(), []string{"chronyc reload sources"}) {
		t.Fatalf("cmds %v", r.CommandLines())
	}
	// Nothing to clean -> no commands.
	r.Reset()
	if err := rs.Cleanup(ctx, persist.Spec{}); err != nil || len(r.Calls()) != 0 {
		t.Fatalf("err=%v cmds=%v", err, r.CommandLines())
	}
	// Restore end-to-end via the Reconciler.
	st, _ := persist.Open(fs, "/tmp/x.json", nil)
	_ = st.Put(Kind, specID, true, cfg)
	rec := &persist.Reconciler{Store: st, Restorers: map[string]persist.Restorer{Kind: rs}}
	res, err := rec.Reconcile(ctx)
	if err != nil || len(res.Restored) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestHTTP(t *testing.T) {
	m, fs, r, _ := newTestManager(t)
	fs.Set(ZoneinfoDir+"/UTC", "TZif")
	r.On("chronyc", func(c sys.Cmd) (sys.Result, error) {
		if c.Args[0] == "-c" && c.Args[1] == "tracking" {
			return sys.Result{Stdout: []byte("C0000201,192.0.2.1,3,0,0,0,0,0,0,0,0,0,0,Normal\n")}, nil
		}
		return sys.Result{}, nil
	})
	mux := http.NewServeMux()
	m.Register(mux, httpx.AllowAll)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	if rec := do("GET", "/agent/v1/services/ntp", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"synced":true`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := do("PUT", "/agent/v1/services/ntp/config", `{"servers":[{"host":"192.0.2.1"}]}`); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := do("PUT", "/agent/v1/services/ntp/config", `{"servers":[{"host":"bad host"}]}`); rec.Code != 400 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := do("PUT", "/agent/v1/services/ntp/config", `{"bogus":1}`); rec.Code != 400 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := do("PUT", "/agent/v1/services/ntp/timezone", `{"timezone":"UTC"}`); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := do("PUT", "/agent/v1/services/ntp/timezone", `{}`); rec.Code != 400 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := do("PUT", "/agent/v1/services/ntp/timezone", `{"x"`); rec.Code != 400 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := do("PUT", "/agent/v1/services/ntp/timezone", `{"timezone":"Nope/Nope"}`); rec.Code != 400 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	// Denied.
	mux2 := http.NewServeMux()
	m.Register(mux2, httpx.AuthorizerFunc(func(*http.Request, string) error { return errors.New("no") }))
	rec := httptest.NewRecorder()
	mux2.ServeHTTP(rec, httptest.NewRequest("GET", "/agent/v1/services/ntp", nil))
	if rec.Code != 403 {
		t.Fatalf("%d", rec.Code)
	}
}
