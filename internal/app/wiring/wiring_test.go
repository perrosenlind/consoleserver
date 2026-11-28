package wiring

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/api/apitest"
	"github.com/perrosenlind/consoleserver/internal/app/backup"
	"github.com/perrosenlind/consoleserver/internal/app/diag"
	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/app/server"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/config"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// fakeBroker adds the BrokerClient extras to apitest.FakeBroker.
type fakeBroker struct {
	*apitest.FakeBroker
	mu        sync.Mutex
	reloads   int
	decisions []string
	decideErr error
	held      []contracts.Approval
	healthErr error
}

func (f *fakeBroker) Health(context.Context) (contracts.Health, error) {
	return contracts.Health{Component: "broker", Status: "ok"}, f.healthErr
}
func (f *fakeBroker) ListApprovals(_ context.Context, _ contracts.ApprovalState) ([]contracts.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]contracts.Approval(nil), f.held...), nil
}

func (f *fakeBroker) ReloadPolicy(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reloads++
	return nil
}
func (f *fakeBroker) DecideApproval(_ context.Context, sid, aid, d string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.decisions = append(f.decisions, sid+"/"+aid+"="+d)
	return f.decideErr
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func openDB(t *testing.T) *db.DB {
	t.Helper()
	d, err := db.Open(context.Background(), db.Options{DSN: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func build(t *testing.T) (*App, *fakeBroker, *db.DB) {
	t.Helper()
	c := config.Default()
	c.StateDir = t.TempDir()
	c.Timezone = "UTC"
	c.App.Listeners = []config.Listener{{Service: "web", Address: "127.0.0.1:8443", TLS: config.TLSSelfSigned}}
	d := openDB(t)
	fb := &fakeBroker{FakeBroker: apitest.NewFakeBroker()}
	a, err := Build(context.Background(), Options{Config: c, DB: d, Broker: fb, Logger: quiet(), Version: "t1",
		WebUI: http.NotFoundHandler()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.Start(ctx)
	a.Start(ctx) // idempotent
	t.Cleanup(func() {
		cancel()
		cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer ccancel()
		if err := a.Close(cctx); err != nil {
			t.Errorf("close: %v", err)
		}
		_ = a.Close(cctx) // idempotent
	})
	return a, fb, d
}

func TestBuildAndServe(t *testing.T) {
	a, fb, _ := build(t)
	srv := httptest.NewServer(a.Handler)
	defer srv.Close()
	get := func(p string) (int, string) {
		res, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	for _, p := range []string{"/api/v1/health", "/api/v1/workflows", "/api/v1/risk-rules", "/api/v1/secrets", "/api/v1/events",
		"/api/v1/settings/general", "/api/v1/vendors", "/api/v1/health/dashboard"} {
		if code, body := get(p); code != 200 {
			t.Errorf("%s: %d %s", p, code, body)
		}
	}
	// agent-less: network proxy answers unavailable, not 404/500.
	if code, _ := get("/api/v1/network/interfaces"); code != 503 {
		t.Errorf("network without agent: %d", code)
	}
	req, _ := http.NewRequest("POST", srv.URL+"/api/v1/risk-rules", strings.NewReader(`{"name":"r1","pattern":"^reload","scope":"global","action":"block","enabled":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSD-Client", "rest")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	fb.mu.Lock()
	n := fb.reloads
	fb.mu.Unlock()
	if res.StatusCode != 201 || n == 0 {
		t.Fatalf("rule create %d reloads %d", res.StatusCode, n)
	}
	names := map[string]bool{}
	for _, tl := range toolsOf(a.MCP) {
		names[tl] = true
	}
	for _, want := range []string{"list_adapters", "run_workflow", "run_script", "ping", "read_file", "capture_config", "cli_library_search", "get_timeline", "list_approvals", "call_plugin_tool"} {
		if !names[want] {
			t.Errorf("missing MCP tool %s", want)
		}
	}
	if a.Services.Vault == nil || a.Services.Workflows == nil {
		t.Fatal("services not built")
	}
}

func toolsOf(s *mcp.Server) []string {
	srv := httptest.NewServer(s)
	defer srv.Close()
	post := func(sid, body string) (*http.Response, []byte) {
		req, _ := http.NewRequest("POST", srv.URL, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if sid != "" {
			req.Header.Set("Mcp-Session-Id", sid)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, nil
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, b
	}
	res, _ := post("", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	if res == nil {
		return nil
	}
	_, b := post(res.Header.Get("Mcp-Session-Id"), `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	var out struct {
		Result struct {
			Tools []struct{ Name string } `json:"tools"`
		} `json:"result"`
	}
	_ = json.Unmarshal(b, &out)
	var names []string
	for _, t := range out.Result.Tools {
		names = append(names, t.Name)
	}
	return names
}

func TestBuildErrors(t *testing.T) {
	if _, err := Build(context.Background(), Options{}); err == nil {
		t.Fatal("missing deps")
	}
	c := config.Default()
	c.StateDir = filepath.Join(t.TempDir(), "x")
	d := openDB(t)
	d.Close() // closed DB: stores fail to open
	if _, err := Build(context.Background(), Options{Config: c, DB: d, Broker: &fakeBroker{FakeBroker: apitest.NewFakeBroker()}, Logger: quiet()}); err == nil {
		t.Fatal("closed db accepted")
	}
}

func TestMapListeners(t *testing.T) {
	ls, err := MapListeners([]config.Listener{
		{Address: "192.0.2.10:443"},
		{Service: "api", Address: "192.0.2.10:8443", TLS: config.TLSFile, CertFile: "c", KeyFile: "k"},
		{Service: "mcp", Address: "127.0.0.1:8080", TLS: config.TLSNone},
		{Address: "192.0.2.10:9443", TLS: config.TLSACME, AllowAny: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []server.TLSMode{server.TLSSelfSigned, server.TLSUploaded, server.TLSPlain, server.TLSACME}
	for i, l := range ls {
		if l.TLS != want[i] {
			t.Errorf("%d: %s", i, l.TLS)
		}
	}
	if ls[0].Service != "web" || !ls[3].AllowAny || ls[1].CertFile != "c" {
		t.Fatal(ls)
	}
	if _, err := MapListeners([]config.Listener{{Address: "x:1", TLS: "rot13"}}); err == nil {
		t.Fatal("bad tls")
	}
}

func TestBackupSections(t *testing.T) {
	d := openDB(t)
	ctx := context.Background()
	reloads := 0
	reg, err := newBackupRegistry(d, func(context.Context) { reloads++ })
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(docSection{name: "macros", repo: d.MustDocs(db.TableMacros)}); err == nil {
		t.Fatal("duplicate section registered")
	}
	sec := docSection{name: "macros", table: db.TableMacros, repo: d.MustDocs(db.TableMacros), d: d}
	if _, err := sec.repo.Create(ctx, "m1", map[string]any{"a": 1}, true); err != nil {
		t.Fatal(err)
	}
	out, err := sec.Export(ctx)
	if err != nil || !strings.Contains(string(out), `"m1"`) {
		t.Fatal(string(out), err)
	}
	for _, bad := range []string{`{`, `[{"name":""}]`, `[{"name":"a"},{"name":"a"}]`} {
		if sec.Validate(json.RawMessage(bad)) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	// merge updates m1, adds m2
	if err := sec.Import(ctx, json.RawMessage(`[{"name":"m1","body":{"a":2},"enabled":false},{"name":"m2"}]`), backup.ModeMerge); err != nil {
		t.Fatal(err)
	}
	// replace keeps only m2
	if err := sec.Import(ctx, json.RawMessage(`[{"name":"m2","body":{}}]`), backup.ModeReplace); err != nil {
		t.Fatal(err)
	}
	out, _ = sec.Export(ctx)
	if strings.Contains(string(out), `"m1"`) || !strings.Contains(string(out), `"m2"`) {
		t.Fatal(string(out))
	}
	if sec.Import(ctx, json.RawMessage(`[{"name":""}]`), backup.ModeMerge) == nil {
		t.Fatal("invalid import")
	}
	// ids survive an export → wipe → import round trip
	wf := docSection{name: "workflows", table: db.TableWorkflows, repo: d.MustDocs(db.TableWorkflows), d: d}
	if err := wf.Import(ctx, json.RawMessage(`[{"id":"wf-keep","name":"Nightly","body":{"x":1}}]`), backup.ModeMerge); err != nil {
		t.Fatal(err)
	}
	exp, _ := wf.Export(ctx)
	if err := wf.Import(ctx, json.RawMessage(`[]`), backup.ModeReplace); err != nil {
		t.Fatal(err)
	}
	if _, err := wf.repo.Get(ctx, "wf-keep"); err == nil {
		t.Fatal("replace with empty set kept row")
	}
	if err := wf.Import(ctx, exp, backup.ModeReplace); err != nil {
		t.Fatal(err)
	}
	if got, err := wf.repo.Get(ctx, "wf-keep"); err != nil || got.Name != "Nightly" {
		t.Fatal(got, err)
	}
	if err := wf.Import(ctx, exp, backup.ModeMerge); err != nil { // update path
		t.Fatal(err)
	}
	if wf.Validate(json.RawMessage(`[{"id":"a","name":"x"},{"id":"a","name":"y"}]`)) == nil {
		t.Fatal("duplicate id accepted")
	}
	// vendor-materialized risk rules are skipped both ways
	rr := docSection{name: "risk_rules", table: db.TableRiskRules, repo: d.MustDocs(db.TableRiskRules), d: d}
	if err := rr.Import(ctx, json.RawMessage(`[{"id":"u1","name":"mine","body":{"origin":"user"}},{"id":"vendor.x","name":"v","body":{"origin":"vendor"}}]`), backup.ModeReplace); err != nil {
		t.Fatal(err)
	}
	if _, err := rr.repo.Get(ctx, "vendor.x"); err == nil {
		t.Fatal("vendor rule imported")
	}
	if out, _ := rr.Export(ctx); !strings.Contains(string(out), `"u1"`) {
		t.Fatal(string(out))
	}
	rr.after = func(context.Context) { reloads++ }
	if err := rr.Import(ctx, json.RawMessage(`[]`), backup.ModeMerge); err != nil || reloads != 1 {
		t.Fatal("policy reload after restore", reloads, err)
	}
	_ = reg
	if err := (docSection{name: "x", table: db.TableMacros, repo: d.MustDocs(db.TableMacros)}).upsert(ctx, "new-id", "n", json.RawMessage(`{}`), true); err == nil {
		t.Fatal("upsert without db handle")
	}

	ss := settingsSection{repo: d.Settings()}
	_ = d.Settings().Set(ctx, "app.general", map[string]any{"timezone": "UTC"})
	_ = d.Settings().Set(ctx, "app.listeners", []int{1})
	_ = d.Settings().Set(ctx, "old.key", 1)
	out, err = ss.Export(ctx)
	if err != nil || strings.Contains(string(out), "app.listeners") || !strings.Contains(string(out), "app.general") {
		t.Fatal(string(out), err)
	}
	if ss.Validate(json.RawMessage(`[]`)) == nil || ss.Name() != "settings" {
		t.Fatal("validate")
	}
	if err := ss.Import(ctx, json.RawMessage(`{"app.general":{"timezone":"Europe/Stockholm"},"app.listeners":[2]}`), backup.ModeReplace); err != nil {
		t.Fatal(err)
	}
	all, _ := d.Settings().All(ctx)
	if _, ok := all["old.key"]; ok {
		t.Fatal("replace kept old key")
	}
	if string(all["app.listeners"]) != "[1]" {
		t.Fatal("listeners must not be imported", string(all["app.listeners"]))
	}
	if ss.Import(ctx, json.RawMessage(`x`), backup.ModeMerge) == nil {
		t.Fatal("bad settings")
	}
	tctx, tx, err := bestEffortTx{}.Begin(ctx)
	if err != nil || tctx == nil || tx.Commit() != nil || tx.Rollback() != nil {
		t.Fatal("tx")
	}
}

func TestEventGlue(t *testing.T) {
	st := events.NewMemStore(events.Options{})
	s := eventSink{pub: st, log: quiet()}
	s.Emit(contracts.Event{Category: "x", Type: "a"})
	ctxSink{s}.Emit(context.Background(), contracts.Event{Category: "y", Type: "b", Severity: "warning"})
	_ = pluginSink{s}.Publish(context.Background(), contracts.Event{Category: "plugin", Type: "c"})
	vaultSink{s}.Emit(contracts.Event{Category: "audit", Type: "d"})
	riskSink{s}.Emit(contracts.Event{Category: "risk", Type: "e"})
	eventSink{}.Emit(contracts.Event{}) // nil publisher is a no-op
	r := eventRepo{st}
	evs, err := r.ListEvents(context.Background(), api.EventQuery{Category: "x", Limit: 10})
	if err != nil || len(evs) != 1 || evs[0].Severity != "info" || evs[0].TS.IsZero() {
		t.Fatal(evs, err)
	}
	if _, err := r.AppendEvent(context.Background(), contracts.Event{Category: "z", Type: "f"}); err != nil {
		t.Fatal(err)
	}
	n := 0
	if err := (diagEvents{st}).Events(context.Background(), time.Time{}, time.Time{}, func(contracts.Event) error { n++; return nil }); err != nil || n != 6 {
		t.Fatal(n, err)
	}
	stop := errors.New("stop")
	if err := (diagEvents{st}).Events(context.Background(), time.Time{}, time.Time{}, func(contracts.Event) error { return stop }); !errors.Is(err, stop) {
		t.Fatal(err)
	}
}

func TestDeviceGlue(t *testing.T) {
	ctx := context.Background()
	fb := &fakeBroker{FakeBroker: apitest.NewFakeBroker()}
	ads := api.NewMemAdapterRepo(contracts.Adapter{ID: "a1", DeviceID: "d1"}, contracts.Adapter{ID: "a2"})
	devs := api.NewMemDeviceRepo()
	if _, err := devs.CreateDevice(ctx, contracts.Device{ID: "d1", Name: "FGT", Inventory: contracts.DeviceInventory{Vendor: contracts.InventoryField{Value: "fortinet"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := devs.CreateDevice(ctx, contracts.Device{ID: "d2", Name: "SW"}); err != nil {
		t.Fatal(err)
	}
	dr := deviceResolver{devices: devs, broker: fb, adapter: ads}
	if d, err := dr.LookupDevice(ctx, "d1"); err != nil || d.Name != "FGT" {
		t.Fatal(d, err)
	}
	if d, err := dr.GetDevice(ctx, "d1"); err != nil || d.ID != "d1" {
		t.Fatal(d, err)
	}
	if ids, err := dr.GroupMembers(ctx, ""); err != nil || len(ids) != 2 {
		t.Fatal(ids, err)
	}
	// no session yet: SessionFor opens one on the device's adapter
	sid, err := dr.SessionFor(ctx, "d1")
	if err != nil || sid == "" {
		t.Fatal(sid, err)
	}
	if again, _ := dr.SessionFor(ctx, "d1"); again != sid {
		t.Fatal("existing session not reused")
	}
	if _, err := dr.SessionFor(ctx, "d2"); err == nil {
		t.Fatal("device without adapter")
	}
	fb.AddSession(contracts.KindSSH, "d1")
	ss, err := dr.SessionsForDevice(ctx, "d1")
	if err != nil || len(ss) != 2 || ss[0].Kind != contracts.KindSerial {
		t.Fatal(ss, err)
	}

	sr := sessionResolver{adapters: ads, devices: devs}
	info, _ := sr.ResolveSession(ctx, contracts.Session{ID: sid, Kind: contracts.KindSerial, Target: "a1"})
	if info.DeviceID != "d1" || info.Vendor != "fortinet" || info.AdapterID != "a1" {
		t.Fatal(info)
	}
	if info, _ := sr.ResolveSession(ctx, contracts.Session{ID: "x", Kind: contracts.KindSSH}); info.DeviceID != "" {
		t.Fatal(info)
	}

	sd := sessionDevice(ads, fb)
	if id, err := sd(ctx, sid); err != nil || id != "d1" {
		t.Fatal(id, err)
	}
	s2 := fb.AddSession(contracts.KindSerial, "a2")
	if _, err := sd(ctx, s2); err == nil {
		t.Fatal("adapter without device")
	}
	if _, err := sd(ctx, "missing"); err == nil {
		t.Fatal("missing session")
	}
	if v := sessionVendor(ads, devs, fb)(ctx, sid); v != "fortinet" {
		t.Fatal(v)
	}
	if v := sessionVendor(ads, devs, fb)(ctx, s2); v != "" {
		t.Fatal(v)
	}
	rr := riskResolver(ads, devs, fb)
	if tg, _ := rr(ctx, sid, ""); tg.Device != "d1" || tg.Vendor != "fortinet" {
		t.Fatal(tg)
	}
	if tg, _ := rr(ctx, "missing", ""); tg.Device != "" {
		t.Fatal(tg)
	}

	ds := deviceStore{devs}
	if err := ds.SaveInventory(ctx, "d2", contracts.DeviceInventory{Vendor: contracts.InventoryField{Value: "cisco"}}, "cisco.ios"); err != nil {
		t.Fatal(err)
	}
	d2, _ := ds.GetDevice(ctx, "d2")
	if d2.Labels["vendor_profile"] != "cisco.ios" || d2.Inventory.Vendor.Value != "cisco" {
		t.Fatal(d2)
	}
	if err := ds.SaveInventory(ctx, "nope", contracts.DeviceInventory{}, "x"); err == nil {
		t.Fatal("missing device")
	}

	// recent output from the ring
	_ = fb.EmitRX(sid, "boot\r\n")
	_ = fb.EmitRX(sid, "FortiGate-60F # ")
	out, err := recentOutput{fb}.RecentOutput(ctx, sid, 8)
	if err != nil || string(out) != "e-60F # " {
		t.Fatalf("%q %v", out, err)
	}
	if _, err := (recentOutput{fb}).RecentOutput(ctx, "missing", 8); err == nil {
		t.Fatal("missing")
	}

	if peers := mgmtPeers(fb)(); peers == nil {
		_ = peers // no attached clients: empty is fine
	}
}

func TestApprovalNotifier(t *testing.T) {
	fb := &fakeBroker{FakeBroker: apitest.NewFakeBroker()}
	n := approvalNotifier{b: fb, log: quiet()}
	ctx := context.Background()
	if err := n.NotifyDecision(ctx, contracts.Approval{ID: "a"}); err != nil || len(fb.decisions) != 0 {
		t.Fatal("no session: skipped")
	}
	if err := n.NotifyDecision(ctx, contracts.Approval{ID: "a", SessionID: "s", State: contracts.ApprovalApproved}); err != nil || fb.decisions[0] != "s/a=approved" {
		t.Fatal(fb.decisions, err)
	}
	fb.decideErr = contracts.Errf(contracts.ErrNotFound, "no endpoint")
	if err := n.NotifyDecision(ctx, contracts.Approval{ID: "b", SessionID: "s"}); err != nil {
		t.Fatal("404 tolerated", err)
	}
	fb.decideErr = contracts.Errf(contracts.ErrUnavailable, "down")
	if err := n.NotifyDecision(ctx, contracts.Approval{ID: "c", SessionID: "s"}); err == nil {
		t.Fatal("other errors returned")
	}
	// A deny of an approval the broker already settled (withdrawn) is fine;
	// an approve that came too late is not.
	fb.decideErr = contracts.Errf(contracts.ErrConflict, "approval is denied")
	if err := n.NotifyDecision(ctx, contracts.Approval{ID: "d", SessionID: "s", State: contracts.ApprovalDenied}); err != nil {
		t.Fatal("conflict on deny tolerated", err)
	}
	if err := n.NotifyDecision(ctx, contracts.Approval{ID: "e", SessionID: "s", State: contracts.ApprovalApproved}); err == nil {
		t.Fatal("conflict on approve returned")
	}
}

func TestHealthFuncs(t *testing.T) {
	d := openDB(t)
	if h, err := dbHealth(d)(context.Background()); err != nil || h.Status != "ok" {
		t.Fatal(h, err)
	}
	d.Close()
	if _, err := dbHealth(d)(context.Background()); err == nil {
		t.Fatal("closed db healthy")
	}
	if _, err := vaultHealth(nil)(context.Background()); err == nil {
		t.Fatal("nil vault healthy")
	}
	fb := &fakeBroker{FakeBroker: apitest.NewFakeBroker(), healthErr: errors.New("down")}
	hs := serviceHealth{b: fb}.ServiceHealth(context.Background())
	if len(hs) != 2 || hs[1].Status != "failing" || hs[1].Component != "broker" {
		t.Fatal(hs)
	}
}

func TestBookmarkSource(t *testing.T) {
	ctx := context.Background()
	repo := api.NewMemBookmarkRepo()
	now := time.Now().UTC()
	for i, s := range []string{"s1", "s2", "s1"} {
		_ = repo.PutBookmark(ctx, contracts.Bookmark{ID: string(rune('a' + i)), SessionID: s, TS: now.Add(time.Duration(i) * time.Minute)})
	}
	bs := bookmarkSource{repo}
	l, err := bs.ListBookmarks(ctx, now, now.Add(10*time.Minute), []string{"s1"}, 0)
	if err != nil || len(l) != 2 {
		t.Fatal(l, err)
	}
	l, _ = bs.ListBookmarks(ctx, now.Add(time.Minute), time.Time{}, nil, 1)
	if len(l) != 1 {
		t.Fatal(l)
	}
	n := 0
	_ = bs.Bookmarks(ctx, time.Time{}, now.Add(90*time.Second), func(contracts.Bookmark) error { n++; return nil })
	if n != 2 {
		t.Fatal(n)
	}
	stop := errors.New("stop")
	if err := bs.Bookmarks(ctx, time.Time{}, time.Time{}, func(contracts.Bookmark) error { return stop }); !errors.Is(err, stop) {
		t.Fatal(err)
	}
}

func TestConsoleLogs(t *testing.T) {
	fb := apitest.NewFakeBroker()
	sid := fb.AddSession(contracts.KindSerial, "a1")
	c := consoleLogs{fb}
	if _, err := c.OpenConsoleLog(context.Background(), diag.ConsoleLogSelector{AdapterID: "a1"}, time.Time{}, time.Time{}); err == nil {
		t.Fatal("adapter-only selector")
	}
	rc, err := c.OpenConsoleLog(context.Background(), diag.ConsoleLogSelector{SessionID: sid}, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if s, err := readBounded(rc, 1<<20); err != nil {
		t.Fatal(s, err)
	}
	if _, err := readBounded(io.NopCloser(strings.NewReader("toolong")), 3); err == nil {
		t.Fatal("bound")
	}
	if durationOr(0, time.Second) != time.Second || durationOr(time.Minute, time.Second) != time.Minute {
		t.Fatal("durationOr")
	}
}

func TestWorkflowGlueErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := (transferRunner{}).Transfer(ctx, workflow.TransferRequest{Password: "x"}); err == nil {
		t.Fatal("plaintext password accepted")
	}
	if _, err := (configManager{}).readCandidate(ctx, "configs/x"); err == nil {
		t.Fatal("no reader")
	}
}

func TestAppHealthListenerAddressMissing(t *testing.T) {
	ok := serviceHealth{}.appHealth()
	if ok.Status != "ok" || ok.Checks != nil {
		t.Fatalf("no issues source: %+v", ok)
	}
	none := serviceHealth{issues: func() []string { return nil }}.appHealth()
	if none.Status != "ok" {
		t.Fatalf("no issues: %+v", none)
	}
	h := serviceHealth{issues: func() []string {
		return []string{"listener_address_missing: 192.0.2.73:443", "listener_address_missing: 198.51.100.7:443"}
	}}.appHealth()
	if h.Component != "app" || h.Status != "degraded" ||
		h.Checks["listener_address_missing"] != "192.0.2.73:443, 198.51.100.7:443" {
		t.Fatalf("degraded health: %+v", h)
	}
	fb := &fakeBroker{FakeBroker: apitest.NewFakeBroker()}
	hs := serviceHealth{b: fb, issues: func() []string { return []string{"listener_address_missing: 192.0.2.73:443"} }}.ServiceHealth(context.Background())
	if hs[0].Status != "degraded" {
		t.Fatalf("ServiceHealth app: %+v", hs[0])
	}
}
