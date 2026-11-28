package nat

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var update = flag.Bool("update", false, "rewrite golden files")

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read golden (run with -update): %v", err)
	}
	if string(want) != got {
		t.Errorf("%s mismatch\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

func pf(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func code(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

var (
	labRule = Rule{ID: "lab", FromInterface: "eth1", FromSubnet: pf("192.0.2.0/24"), To: "wlan0", Masquerade: true}
	usbRule = Rule{ID: "usb", FromInterface: "usb0", To: "eth0", Masquerade: true}
	rtRule  = Rule{ID: "routed", FromSubnet: pf("198.51.100.0/24"), To: "eth0"}
)

func TestRenderGolden(t *testing.T) {
	golden(t, "empty.nft", Render(nil))
	golden(t, "rules.nft", Render([]Rule{usbRule, rtRule, labRule}))
	golden(t, "forward-only.nft", Render([]Rule{rtRule}))
}

func TestValidate(t *testing.T) {
	cases := []struct {
		name string
		r    Rule
		want string
	}{
		{"ok iface", Rule{ID: "a", FromInterface: "eth1", To: "eth0"}, ""},
		{"ok subnet masks", Rule{ID: "a", FromSubnet: pf("192.0.2.77/24"), To: "eth0"}, ""},
		{"bad id", Rule{ID: "", FromInterface: "eth1", To: "eth0"}, "invalid id"},
		{"no from", Rule{ID: "a", To: "eth0"}, "required"},
		{"bad from", Rule{ID: "a", FromInterface: "eth 1", To: "eth0"}, "from_interface"},
		{"v6", Rule{ID: "a", FromSubnet: pf("2001:db8::/64"), To: "eth0"}, "IPv4"},
		{"bad to", Rule{ID: "a", FromInterface: "eth1", To: `eth0"; flush ruleset`}, "upstream"},
		{"same", Rule{ID: "a", FromInterface: "eth1", To: "eth1"}, "differ"},
		{"lo", Rule{ID: "a", FromInterface: "eth1", To: "lo"}, "loopback"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := c.r
			err := r.Validate()
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if r.FromSubnet.IsValid() && r.FromSubnet != r.FromSubnet.Masked() {
					t.Fatal("not masked")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) || code(err) != contracts.ErrInvalid {
				t.Fatalf("err %v want %q", err, c.want)
			}
		})
	}
}

type env struct {
	r  *systest.Runner
	fs *systest.FS
	st *persist.Store
	m  *Manager
}

func newEnv(t *testing.T, fwd string) *env {
	t.Helper()
	e := &env{r: systest.NewRunner(), fs: systest.NewFS()}
	e.fs.Set(DefaultForwardPath, fwd)
	var err error
	if e.st, err = persist.Open(e.fs, "/var/lib/csd/netsvc/services.json", systest.NewClock()); err != nil {
		t.Fatal(err)
	}
	if e.m, err = New(Config{Runner: e.r, FS: e.fs, Store: e.st, MaxRules: 2}); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) forward() string { v, _ := e.fs.Get(DefaultForwardPath); return strings.TrimSpace(v) }

func (e *env) lastScript(t *testing.T) string {
	t.Helper()
	calls := e.r.Calls()
	if len(calls) == 0 {
		t.Fatal("no nft call")
	}
	c := calls[len(calls)-1]
	if strings.Join(c.Argv(), " ") != "nft -f -" {
		t.Fatalf("argv %v", c.Argv())
	}
	return string(c.Stdin)
}

func TestAddRemoveForwarding(t *testing.T) {
	e := newEnv(t, "0\n")
	ctx := context.Background()
	if e.forward() != "0" {
		t.Fatal("precondition")
	}
	if _, err := e.m.Add(ctx, labRule); err != nil {
		t.Fatal(err)
	}
	if e.forward() != "1" {
		t.Fatal("ip_forward not enabled")
	}
	if s, ok := e.fs.Get(DefaultStatePath); !ok || !strings.Contains(s, `"0"`) {
		t.Fatalf("state %q", s)
	}
	if got := e.lastScript(t); got != Render([]Rule{labRule}) {
		t.Fatalf("script %s", got)
	}
	if sp, ok := e.st.Get(Kind, "lab"); !ok || sp.Persistent {
		t.Fatal("store")
	}
	if _, err := e.m.Add(ctx, usbRule); err != nil {
		t.Fatal(err)
	}
	st := e.m.Status()
	if len(st.Rules) != 2 || !st.IPForwardManaged || st.PreviousIPForward != "0" {
		t.Fatalf("status %+v", st)
	}
	if !strings.Contains(e.m.Script(), `iifname "usb0" oifname "eth0" masquerade`) {
		t.Fatal(e.m.Script())
	}
	if r, err := e.m.Get("usb"); err != nil || r.To != "eth0" {
		t.Fatal(r, err)
	}
	// Limit 2.
	if _, err := e.m.Add(ctx, rtRule); code(err) != contracts.ErrResourceLimit {
		t.Fatalf("limit %v", err)
	}
	// Replace existing id within limit.
	u2 := usbRule
	u2.Masquerade = false
	if _, err := e.m.Add(ctx, u2); err != nil {
		t.Fatal(err)
	}
	if err := e.m.Remove(ctx, "lab"); err != nil {
		t.Fatal(err)
	}
	if e.forward() != "1" {
		t.Fatal("forward dropped while a rule is active")
	}
	if err := e.m.Remove(ctx, "usb"); err != nil {
		t.Fatal(err)
	}
	if e.forward() != "0" {
		t.Fatal("ip_forward not restored")
	}
	if _, ok := e.fs.Get(DefaultStatePath); ok {
		t.Fatal("state file left")
	}
	if got := e.lastScript(t); got != Render(nil) {
		t.Fatalf("final script %s", got)
	}
	if len(e.st.List(Kind)) != 0 {
		t.Fatal("store not empty")
	}
	if err := e.m.Remove(ctx, "usb"); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := e.m.Get("usb"); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := e.m.Add(ctx, Rule{}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
}

func TestPreviousForwardOne(t *testing.T) {
	e := newEnv(t, "1")
	ctx := context.Background()
	if _, err := e.m.Add(ctx, labRule); err != nil {
		t.Fatal(err)
	}
	if err := e.m.Remove(ctx, "lab"); err != nil {
		t.Fatal(err)
	}
	if e.forward() != "1" {
		t.Fatal("should stay 1")
	}
	// Garbage value is treated as 0.
	e2 := newEnv(t, "garbage")
	if _, err := e2.m.Add(ctx, labRule); err != nil {
		t.Fatal(err)
	}
	if e2.m.Status().PreviousIPForward != "0" {
		t.Fatal("garbage not normalized")
	}
}

func TestNftFailureRollsBack(t *testing.T) {
	e := newEnv(t, "0")
	ctx := context.Background()
	e.r.On("nft", systest.Fail(1, "Error: syntax error"))
	if _, err := e.m.Add(ctx, labRule); err == nil || !strings.Contains(err.Error(), "nft apply failed") {
		t.Fatalf("err %v", err)
	}
	if len(e.m.Status().Rules) != 0 {
		t.Fatal("rule kept")
	}
	// Forwarding remains managed since the rollback nft also failed; Settle fixes it.
	e.r.On("nft", nil)
	if err := e.m.Settle(ctx); err != nil {
		t.Fatal(err)
	}
	if e.forward() != "0" {
		t.Fatal("not restored by settle")
	}
	// Removal failure keeps the rule.
	if _, err := e.m.Add(ctx, labRule); err != nil {
		t.Fatal(err)
	}
	e.r.On("nft", systest.Fail(1, "boom"))
	if err := e.m.Remove(ctx, "lab"); err == nil {
		t.Fatal("want error")
	}
	if _, err := e.m.Get("lab"); err != nil {
		t.Fatal("rule lost on failed removal")
	}
}

func TestForwardErrors(t *testing.T) {
	ctx := context.Background()
	// Missing ip_forward file.
	e := newEnv(t, "0")
	_ = e.fs.Remove(DefaultForwardPath)
	if _, err := e.m.Add(ctx, labRule); err == nil || !strings.Contains(err.Error(), "read ip_forward") {
		t.Fatal(err)
	}
	// State file cannot be written: forwarding must NOT be flipped.
	e = newEnv(t, "0")
	e.fs.FailWrite[DefaultStatePath] = errors.New("ro")
	if _, err := e.m.Add(ctx, labRule); err == nil || !strings.Contains(err.Error(), "persist") {
		t.Fatal(err)
	}
	if e.forward() != "0" {
		t.Fatal("forward flipped without persisted state")
	}
	// ip_forward write fails.
	e = newEnv(t, "0")
	e.fs.FailWrite[DefaultForwardPath] = errors.New("perm")
	if _, err := e.m.Add(ctx, labRule); err == nil || !strings.Contains(err.Error(), "enable ip_forward") {
		t.Fatal(err)
	}
	// Restore write fails.
	e = newEnv(t, "0")
	if _, err := e.m.Add(ctx, labRule); err != nil {
		t.Fatal(err)
	}
	e.fs.FailWrite[DefaultForwardPath] = errors.New("perm")
	if err := e.m.RemoveInternal(ctx, "lab"); err == nil || !strings.Contains(err.Error(), "restore ip_forward") {
		t.Fatal(err)
	}
	// Store failure on Add undoes the rule.
	e = newEnv(t, "0")
	e.fs.FailWrite["/var/lib/csd/netsvc/services.json"] = errors.New("ro")
	if _, err := e.m.Add(ctx, labRule); err == nil {
		t.Fatal("want store error")
	}
	if len(e.m.Status().Rules) != 0 || e.forward() != "0" {
		t.Fatal("not undone")
	}
}

func TestCrashRecovery(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, "0")
	if _, err := e.m.Add(ctx, labRule); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash: new manager on the same FS, no rules restored.
	m2, err := New(Config{Runner: e.r, FS: e.fs})
	if err != nil {
		t.Fatal(err)
	}
	if !m2.Status().IPForwardManaged {
		t.Fatal("state not loaded")
	}
	// Restoring a persistent rule must keep the ORIGINAL previous value.
	raw, _ := json.Marshal(usbRule)
	if err := m2.Restorer().Restore(ctx, persist.Spec{ID: "usb", Kind: Kind, Persistent: true, Config: raw}); err != nil {
		t.Fatal(err)
	}
	if err := m2.Settle(ctx); err != nil { // no-op with rules
		t.Fatal(err)
	}
	if m2.Status().PreviousIPForward != "0" {
		t.Fatal("previous value overwritten")
	}
	if err := m2.Restorer().Cleanup(ctx, persist.Spec{}); err != nil {
		t.Fatal(err)
	}
	if err := m2.Restorer().Restore(ctx, persist.Spec{Config: []byte("[")}); err == nil {
		t.Fatal("bad json")
	}
	if err := m2.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if e.forward() != "0" || len(m2.Status().Rules) != 0 {
		t.Fatal("close did not restore")
	}
	if err := m2.Close(ctx); err != nil { // idempotent, no nft call
		t.Fatal(err)
	}

	// Settle after a crash with no rules restores forwarding.
	e3 := newEnv(t, "1")
	e3.fs.Set(DefaultStatePath, `{"previous_ip_forward":"0"}`)
	m3, err := New(Config{Runner: e3.r, FS: e3.fs})
	if err != nil {
		t.Fatal(err)
	}
	if err := m3.Settle(ctx); err != nil {
		t.Fatal(err)
	}
	if e3.forward() != "0" {
		t.Fatal("settle did not restore")
	}
	// Corrupt state file.
	e3.fs.Set(DefaultStatePath, `{`)
	if _, err := New(Config{Runner: e3.r, FS: e3.fs}); err == nil {
		t.Fatal("want decode error")
	}
}

func TestHTTP(t *testing.T) {
	e := newEnv(t, "0")
	mux := http.NewServeMux()
	e.m.Register(mux, httpx.AllowAll)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec
	}
	body, _ := json.Marshal(labRule)
	if rec := do("POST", Base, string(body)); rec.Code != 200 {
		t.Fatalf("post %d %s", rec.Code, rec.Body)
	}
	if rec := do("POST", Base, `{`); rec.Code != 400 {
		t.Fatalf("bad %d", rec.Code)
	}
	if rec := do("GET", Base, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ip_forward_managed":true`) {
		t.Fatalf("status %s", rec.Body)
	}
	if rec := do("GET", Base+"/ruleset", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), "masquerade") {
		t.Fatalf("ruleset %s", rec.Body)
	}
	if rec := do("GET", Base+"/lab", ""); rec.Code != 200 {
		t.Fatalf("get %d", rec.Code)
	}
	if rec := do("DELETE", Base+"/lab", ""); rec.Code != 204 {
		t.Fatalf("delete %d", rec.Code)
	}
	if rec := do("GET", Base+"/lab", ""); rec.Code != 404 {
		t.Fatalf("get %d", rec.Code)
	}
}

var _ sys.Runner = (*systest.Runner)(nil)
