package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

var ctxb = context.Background()

func quiet() *slog.Logger { return slog.New(slog.DiscardHandler) }

func openDB(t *testing.T) *db.DB {
	t.Helper()
	d, err := db.Open(ctxb, db.Options{DSN: filepath.Join(t.TempDir(), "csd.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func doc(t *testing.T, d *db.DB, table, name string, body any, enabled bool) string {
	t.Helper()
	repo, _ := d.Docs(table)
	got, err := repo.Create(ctxb, name, body, enabled)
	if err != nil {
		t.Fatal(err)
	}
	return got.ID
}

func mcp(id string) contracts.Principal {
	return contracts.Principal{Name: "agent", Source: contracts.SourceMCP, ClientID: id}
}

type fixture struct {
	d         *db.DB
	p         *Policy
	adapterID string
	mu        sync.Mutex
	resub     []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{d: openDB(t)}
	reg, err := vendor.Load(vendor.Options{Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	dv := contracts.Device{Name: "FGT-LAB-A"}
	dv.Inventory.Vendor.Value = "cisco"
	if err := f.d.Devices().Create(ctxb, &dv); err != nil {
		t.Fatal(err)
	}
	a, _, err := f.d.Adapters().MarkPresent(ctxb, contracts.AdapterIdentity{Key: "usb-serial:0403:6001:FT000001"}, "/dev/ttyUSB0", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.Adapters().UpdateConfig(ctxb, a.ID, db.AdapterConfig{DeviceID: &dv.ID}); err != nil {
		t.Fatal(err)
	}
	f.adapterID = a.ID
	f.p = New(Config{DB: f.d, Vendors: reg, Logger: quiet(),
		Session: func(id string) (SessionRef, bool) {
			return SessionRef{Kind: contracts.KindSerial, Target: a.ID}, id == "s1"
		},
		Resubmit: func(sid string, req contracts.TXRequest) {
			f.mu.Lock()
			f.resub = append(f.resub, sid+":"+string(req.Data))
			f.mu.Unlock()
		}})
	t.Cleanup(f.p.Close)
	return f
}

func (f *fixture) info() session.SessionInfo {
	return session.SessionInfo{ID: "s1", Kind: contracts.KindSerial, Target: f.adapterID, AdapterID: f.adapterID, TXMode: contracts.TXShared}
}

func TestNotLoadedRefusesAutomationOnly(t *testing.T) {
	f := newFixture(t)
	d, err := f.p.Check(ctxb, f.info(), contracts.TXRequest{Data: []byte("show run\r"), Principal: mcp("m")})
	if err != nil || d.Action != session.Block || d.Err == nil || d.Err.Code != contracts.ErrUnavailable {
		t.Fatalf("%+v %v", d, err)
	}
	d, err = f.p.Check(ctxb, f.info(), contracts.TXRequest{Data: []byte("x"), Principal: contracts.Principal{Source: contracts.SourceWeb, ClientID: "w"}})
	if err != nil || d.Action != session.Allow {
		t.Fatalf("%+v %v", d, err)
	}
	if f.p.Loaded() {
		t.Fatal("loaded")
	}
}

func TestReloadAndChecks(t *testing.T) {
	f := newFixture(t)
	doc(t, f.d, db.TableRiskRules, "no shutdown", contracts.RiskRule{Pattern: `^\s*nuke\b`, Scope: "global", Action: contracts.RiskBlock}, true)
	doc(t, f.d, db.TableRiskRules, "approve debug", contracts.RiskRule{Pattern: `^\s*debug all`, Scope: "global", Action: contracts.RiskApproval}, true)
	doc(t, f.d, db.TableRiskRules, "broken", contracts.RiskRule{Pattern: `(`, Scope: "global", Action: contracts.RiskBlock}, true)
	doc(t, f.d, db.TableRiskRules, "badjson", "not-an-object", true)
	// Override (disable) a vendor default by id.
	repo, _ := f.d.Docs(db.TableRiskRules)
	_ = repo
	doc(t, f.d, db.TableRedactionRules, "secret", contracts.RedactionRule{Pattern: `community (\S+)`, Scope: "global"}, true)
	doc(t, f.d, db.TableRedactionRules, "badre", contracts.RedactionRule{Pattern: `(`, Scope: "global"}, true)
	doc(t, f.d, db.TableMaintenanceWindows, "sat", risk.Window{Weekly: []risk.WeeklySpan{{Days: []time.Weekday{time.Saturday}, Start: "22:00", End: "06:00"}}}, true)
	doc(t, f.d, db.TableMaintenanceWindows, "bad", risk.Window{TZ: "Nowhere/Zone"}, true)
	sum, err := f.p.Reload(ctxb)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Version != 1 || sum.Windows != 1 || len(sum.Dropped) != 4 || sum.RiskRules < 3 {
		t.Fatalf("%+v", sum)
	}
	check := func(data string, p contracts.Principal) session.Decision {
		t.Helper()
		d, err := f.p.Check(ctxb, f.info(), contracts.TXRequest{Data: []byte(data), Principal: p})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := check("show run\r", mcp("m1")); d.Action != session.Allow {
		t.Fatalf("%+v", d)
	}
	if d := check("nuke\r", mcp("m1")); d.Action != session.Block || d.Err == nil || d.Err.Code != contracts.ErrRiskBlocked {
		t.Fatalf("%+v", d)
	}
	// Vendor default (cisco, via adapter -> device inventory): a confirm
	// rule, which automation sources get as an approval.
	if d := check("write erase\r", mcp("m4")); d.Action != session.NeedsApproval || !strings.HasPrefix(d.RuleID, "vendor.cisco.") ||
		d.Err.Details["mode"] != risk.ModeApproval {
		t.Fatalf("%+v", d)
	}
	d := check("debug all\r", mcp("m2"))
	if d.Action != session.NeedsApproval || d.ApprovalID == "" || d.Err.Code != contracts.ErrApprovalRequired {
		t.Fatalf("%+v", d)
	}
	// Approve over HTTP, then the identical resubmission is allowed.
	mux := http.NewServeMux()
	f.p.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	post := func(path, body string) (int, []byte) {
		resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	get := func(path string) (int, []byte) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	if code, b := get("/broker/v1/approvals?state=pending"); code != 200 || !bytes.Contains(b, []byte(d.ApprovalID)) {
		t.Fatal(code, string(b))
	}
	if code, _ := get("/broker/v1/approvals?limit=x"); code != 400 {
		t.Fatal(code)
	}
	if code, _ := get("/broker/v1/approvals/" + d.ApprovalID); code != 200 {
		t.Fatal(code)
	}
	if code, _ := get("/broker/v1/approvals/nope"); code != 404 {
		t.Fatal(code)
	}
	if code, _ := post("/broker/v1/sessions/other/approvals/"+d.ApprovalID, `{"decision":"approve"}`); code != 404 {
		t.Fatal("wrong session", code)
	}
	if code, _ := post("/broker/v1/sessions/s1/approvals/"+d.ApprovalID, `{"decision":"maybe"}`); code != 400 {
		t.Fatal(code)
	}
	if code, _ := post("/broker/v1/sessions/s1/approvals/"+d.ApprovalID, `{bad`); code != 400 {
		t.Fatal(code)
	}
	code, b := post("/broker/v1/sessions/s1/approvals/"+d.ApprovalID, `{"decision":"approve","decided_by":"ops"}`)
	var a contracts.Approval
	_ = json.Unmarshal(b, &a)
	if code != 200 || a.State != contracts.ApprovalApproved || a.DecidedBy != "ops" {
		t.Fatal(code, string(b))
	}
	if d := check("debug all\r", mcp("m2")); d.Action != session.Allow {
		t.Fatalf("grant not honoured: %+v", d)
	}
	// Deny another.
	d2 := check("debug all\r", mcp("m3"))
	if code, _ := post("/broker/v1/sessions/s1/approvals/"+d2.ApprovalID, `{"decision":"deny","principal":{"name":"ops2"}}`); code != 200 {
		t.Fatal(code)
	}
	if code, b := post("/broker/v1/policy/reload", ""); code != 200 || !bytes.Contains(b, []byte(`"version":2`)) {
		t.Fatal(code, string(b))
	}
	if code, b := get("/broker/v1/policy"); code != 200 || !bytes.Contains(b, []byte(`"version":2`)) {
		t.Fatal(code, string(b))
	}

	// Redaction: DB rule + defaults, vendor scope via the session lookup.
	out := f.p.Redactor().RedactTX("s1", contracts.SourceMCP, []byte("snmp community public123\r"))
	if bytes.Contains(out, []byte("public123")) {
		t.Fatalf("not redacted: %q", out)
	}
	// The ring view redactor uses the same rules with separate state.
	if f.p.ViewRedactor() == f.p.Redactor() {
		t.Fatal("view must not share the log redactor's state")
	}
	if out := f.p.ViewRedactor().RedactTX("s1", contracts.SourceWeb, []byte("snmp community public123\r")); bytes.Contains(out, []byte("public123")) || len(out) == 0 {
		t.Fatalf("view not redacted: %q", out)
	}
	f.p.ObserveRX("s1", []byte("Router#"))
	f.p.Forget("s1")
	if f.p.ViewRedactor().Sessions() != 0 {
		t.Fatal("view state kept after Forget")
	}
}

func TestReloadDBError(t *testing.T) {
	f := newFixture(t)
	if _, err := f.p.Reload(ctxb); err != nil {
		t.Fatal(err)
	}
	f.d.Close()
	if _, err := f.p.Reload(ctxb); err == nil {
		t.Fatal("expected error")
	}
	if !f.p.Loaded() || f.p.Summary().Version != 1 {
		t.Fatal("previous policy must stay")
	}
	mux := http.NewServeMux()
	f.p.Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("POST", "/broker/v1/policy/reload", nil))
	if rec.Code != 503 {
		t.Fatal(rec.Code)
	}
	// Target lookups fail closed (unavailable) for serial sessions.
	f.p.mu.Lock()
	f.p.targets = map[string]cachedTarget{}
	f.p.mu.Unlock()
	d, err := f.p.Check(ctxb, f.info(), contracts.TXRequest{Data: []byte("show\r"), Principal: mcp("x")})
	if err == nil && d.Action == session.Allow {
		t.Fatalf("closed db must not allow: %+v", d)
	}
}

func TestVendorOnlyAndProfiles(t *testing.T) {
	p := New(Config{})
	defer p.Close()
	if _, err := p.Reload(ctxb); err != nil {
		t.Fatal(err)
	}
	si := session.SessionInfo{ID: "ssh1", Kind: contracts.KindSSH, Target: "01PROFILE"}
	d, err := p.Check(ctxb, si, contracts.TXRequest{Data: []byte("ls\r"), Principal: mcp("x")})
	if err != nil || d.Action != session.Allow {
		t.Fatal(d, err)
	}
	if tg, _ := p.resolveTarget(ctxb, "ssh1", contracts.KindSSH, "01PROFILE"); tg.Profile != "01PROFILE" {
		t.Fatal(tg)
	}
	if got := p.redactTarget("x"); got.Vendor != "" {
		t.Fatal(got)
	}
	if mergeRisk([]contracts.RiskRule{{ID: "a", Pattern: "x"}}, []contracts.RiskRule{{ID: "a", Pattern: "y"}, {ID: "b"}})[0].Pattern != "y" {
		t.Fatal("merge")
	}
	if p.Approvals() == nil {
		t.Fatal("approvals")
	}
	ctx, cancel := context.WithCancel(ctxb)
	cancel()
	p.Run(ctx)
}
