package policy

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

type sinkRec struct{ evs []contracts.Event }

func (s *sinkRec) Emit(e contracts.Event) { s.evs = append(s.evs, e) }

// bareFixture: one adapter with no device link, the builtin vendor
// profiles, a controllable clock and an event recorder.
type bareFixture struct {
	d   *db.DB
	p   *Policy
	aid string
	now time.Time
	ev  *sinkRec
}

func newBare(t *testing.T) *bareFixture {
	t.Helper()
	f := &bareFixture{d: openDB(t), now: time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC), ev: &sinkRec{}}
	reg, err := vendor.Load(vendor.Options{Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	a, _, err := f.d.Adapters().MarkPresent(ctxb, contracts.AdapterIdentity{Key: "usb-serial:0403:6001:FT000002"}, "/dev/ttyUSB1", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	f.aid = a.ID
	f.p = New(Config{DB: f.d, Vendors: reg, Logger: quiet(), Events: f.ev, Now: func() time.Time { return f.now }})
	t.Cleanup(f.p.Close)
	if _, err := f.p.Reload(ctxb); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *bareFixture) info() session.SessionInfo {
	return session.SessionInfo{ID: "s1", Kind: contracts.KindSerial, Target: f.aid, AdapterID: f.aid, TXMode: contracts.TXShared}
}

func (f *bareFixture) target(t *testing.T) risk.Target {
	t.Helper()
	tg, err := f.p.resolveTarget(ctxb, "s1", contracts.KindSerial, f.aid)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func (f *bareFixture) linkDevice(t *testing.T, name, vendorName string) string {
	t.Helper()
	dv := contracts.Device{Name: name}
	dv.Inventory.Vendor = contracts.InventoryField{Value: vendorName, Source: "manual"}
	if err := f.d.Devices().Create(ctxb, &dv); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.Adapters().UpdateConfig(ctxb, f.aid, db.AdapterConfig{DeviceID: &dv.ID}); err != nil {
		t.Fatal(err)
	}
	return dv.ID
}

var web = contracts.Principal{Name: "anonymous", Source: contracts.SourceWeb, ClientID: "w1"}

func typeLine(t *testing.T, p *Policy, si session.SessionInfo, line string) session.Decision {
	t.Helper()
	for i := 0; i < len(line)-1; i++ {
		d, err := p.Check(ctxb, si, contracts.TXRequest{Data: []byte(line[i : i+1]), Principal: web})
		if err != nil || d.Action != session.Allow {
			t.Fatalf("key %q: %+v %v", line[i], d, err)
		}
	}
	d, err := p.Check(ctxb, si, contracts.TXRequest{Data: []byte(line[len(line)-1:]), Principal: web})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Regression: no device link and no identification — the vendor is unknown
// and the fortinet factory-reset rule still holds the line.
func TestUnknownVendorSessionHoldsFactoryReset(t *testing.T) {
	f := newBare(t)
	if tg := f.target(t); tg != (risk.Target{}) {
		t.Fatalf("target %+v", tg)
	}
	d := typeLine(t, f.p, f.info(), "execute factoryreset full\r")
	if d.Action != session.NeedsApproval || d.RuleID != "vendor.fortinet.factory-reset" || d.Err == nil ||
		d.Err.Details["mode"] != risk.ModeConfirm || d.Err.Details["confirm_phrase"] != "RUN" || !d.Audited {
		t.Fatalf("%+v", d)
	}
	var req *contracts.Event
	for i := range f.ev.evs {
		if f.ev.evs[i].Type == "risk.approval_requested" {
			req = &f.ev.evs[i]
		}
	}
	if req == nil || req.AdapterID != f.aid || req.Data["vendor_unknown"] != true || req.Data["command"] != "execute factoryreset full" {
		t.Fatalf("events %+v", f.ev.evs)
	}
}

func TestResolvePrefersDeviceVendorOverIdentification(t *testing.T) {
	f := newBare(t)
	// Persisted identification only.
	if err := f.d.Settings().Set(ctxb, identifiedPrefix+f.aid, map[string]any{"vendor": "fortinet", "confidence": 0.9}); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(unknownTargetTTL) // the unknown result was cached briefly
	if tg := f.target(t); tg.Vendor != "fortinet" || tg.Device != "" {
		t.Fatalf("identified: %+v", tg)
	}
	// A linked device's (manual) vendor wins over the identification.
	dev := f.linkDevice(t, "CONSOLE-02", "Cisco")
	if _, err := f.p.Reload(ctxb); err != nil { // links changed: reload drops the cache
		t.Fatal(err)
	}
	tg := f.target(t)
	if tg.Vendor != "cisco" || tg.Device != dev || tg.DeviceName != "CONSOLE-02" {
		t.Fatalf("device: %+v", tg)
	}
	// A cisco session does not get the fortinet rules (this one has no
	// global counterpart)...
	if d := typeLine(t, f.p, f.info(), "diagnose sys session clear\r"); d.Action != session.Allow {
		t.Fatalf("cisco got fortinet rule: %+v", d)
	}
	// ...the global defence-in-depth rule still covers the factory reset.
	if d := typeLine(t, f.p, f.info(), "execute factoryreset\r"); d.RuleID != "global.factory-reset" {
		t.Fatalf("global rule: %+v", d)
	}
	_, _ = f.p.Check(ctxb, f.info(), contracts.TXRequest{Data: []byte("\x15"), Principal: web})
	// ...but its own confirm rule, with the device name as phrase.
	// (the phrase follows the global setting: device name here, RUN by default).
	if err := f.d.Settings().Set(ctxb, "app.general", map[string]any{"critical_confirmation": "phrase_device"}); err != nil {
		t.Fatal(err)
	}
	d := typeLine(t, f.p, f.info(), "write erase\r")
	if d.Action != session.NeedsApproval || d.Err.Details["confirm_phrase"] != "CONSOLE-02" || d.Err.Details["confirm_mode"] != "phrase_device" || !strings.HasPrefix(d.RuleID, "vendor.cisco.") {
		t.Fatalf("%+v", d)
	}
}

func TestPolicyConfirmModeReadsSetting(t *testing.T) {
	f := newBare(t)
	if m := f.p.confirmMode(); m != risk.ConfirmPhraseRun {
		t.Fatalf("default %q", m)
	}
	_ = f.d.Settings().Set(ctxb, "app.general", map[string]any{"critical_confirmation": "click"})
	if m := f.p.confirmMode(); m != risk.ConfirmClick {
		t.Fatalf("click %q", m)
	}
	_ = f.d.Settings().Set(ctxb, "app.general", map[string]any{"critical_confirmation": "junk"})
	if m := f.p.confirmMode(); m != risk.ConfirmPhraseRun {
		t.Fatalf("junk %q", m)
	}
	if m := New(Config{Logger: quiet()}).confirmMode(); m != risk.ConfirmPhraseRun {
		t.Fatalf("no db %q", m)
	}
}

func TestResolveCacheTTLAndUnknownNames(t *testing.T) {
	f := newBare(t)
	f.target(t)
	if err := f.d.Settings().Set(ctxb, identifiedPrefix+f.aid, map[string]any{"vendor": "fortinet"}); err != nil {
		t.Fatal(err)
	}
	if tg := f.target(t); tg.Vendor != "" {
		t.Fatal("cache not used", tg)
	}
	f.now = f.now.Add(unknownTargetTTL)
	if tg := f.target(t); tg.Vendor != "fortinet" {
		t.Fatal("unknown TTL not honoured", tg)
	}
	// Known vendors are cached for the long TTL.
	_ = f.d.Settings().Set(ctxb, identifiedPrefix+f.aid, map[string]any{"vendor": "juniper"})
	f.now = f.now.Add(unknownTargetTTL)
	if tg := f.target(t); tg.Vendor != "fortinet" {
		t.Fatal("known target re-resolved early", tg)
	}
	for in, want := range map[string]string{"FortiNet": "fortinet", " cisco ": "cisco", "Acme Widgets": "", "": ""} {
		if got := f.p.normVendor(in); got != want {
			t.Fatalf("normVendor(%q) = %q", in, want)
		}
	}
	// Profile name and alias resolve too.
	reg := f.p.cfg.Vendors
	for _, pi := range reg.Profiles() {
		pr, _ := reg.Get(pi.ID)
		if pr.Name != "" && f.p.normVendor(pr.Name) != pr.ID {
			t.Fatalf("name %q", pr.Name)
		}
		for _, al := range pr.Aliases {
			if got := f.p.normVendor(al); got != pr.ID && got != strings.ToLower(al) {
				t.Fatalf("alias %q -> %q", al, got)
			}
		}
	}
	if (&Policy{cfg: Config{}}).normVendor(" X ") != "x" {
		t.Fatal("no registry: lowercase")
	}
}

// The local Linux shell is not network gear: vendor rules (e.g. extreme
// "rm <file>") must not prompt there; SSH sessions keep the union.
func TestLocalShellAndSSHTargets(t *testing.T) {
	f := newBare(t)
	if tg, _ := f.p.resolveTarget(ctxb, "sh1", contracts.KindShell, ""); tg.Vendor != LocalShellVendor {
		t.Fatal(tg)
	}
	sh := session.SessionInfo{ID: "sh1", Kind: contracts.KindShell, TXMode: contracts.TXShared}
	if d := typeLine(t, f.p, sh, "rm notes.txt\r"); d.Action != session.Allow {
		t.Fatalf("local shell rm: %+v", d)
	}
	ssh := session.SessionInfo{ID: "ssh1", Kind: contracts.KindSSH, Target: "01PROFILE", TXMode: contracts.TXShared}
	if d := typeLine(t, f.p, ssh, "execute factoryreset\r"); d.Action != session.NeedsApproval {
		t.Fatalf("ssh unknown vendor: %+v", d)
	}
}

func TestResolveIdentificationDecodeError(t *testing.T) {
	f := newBare(t)
	if err := f.d.Settings().Set(ctxb, identifiedPrefix+f.aid, "not-an-object"); err != nil {
		t.Fatal(err)
	}
	if tg := f.target(t); tg.Vendor != "" {
		t.Fatal(tg)
	}
}

// Materialized vendor rows (riskapi) are keyed by the vendor rule id, so a
// user override replaces the default instead of running next to it.
func TestVendorRowOverridesReplaceDefaults(t *testing.T) {
	f := newBare(t)
	f.linkDevice(t, "FGT-LAB-A", "fortinet")
	base := f.p.Summary().RiskRules
	reg := f.p.cfg.Vendors
	var def contracts.RiskRule
	for _, r := range reg.RiskRules("fortinet") {
		if r.ID == "vendor.fortinet.factory-reset" {
			def = r
		}
	}
	row := riskRow{RiskRule: def, Origin: "vendor"}
	row.Action = contracts.RiskBlock // the user's action override
	doc(t, f.d, db.TableRiskRules, def.Name, row, true)
	reboot := riskRow{Origin: "vendor"}
	for _, r := range reg.RiskRules("fortinet") {
		if r.ID == "vendor.fortinet.reboot" {
			reboot.RiskRule = r
		}
	}
	doc(t, f.d, db.TableRiskRules, "reboot", reboot, false) // disabled override
	// An action rule row is not a TX rule.
	doc(t, f.d, db.TableRiskRules, "apply", riskRow{RiskRule: contracts.RiskRule{Pattern: `config\.apply`, Action: contracts.RiskBlock}, Kind: risk.MatchAction, Origin: "user"}, true)
	sum, err := f.p.Reload(ctxb)
	if err != nil {
		t.Fatal(err)
	}
	if sum.RiskRules != base { // overrides replace the defaults (no duplicates); the action rule is dropped
		t.Fatalf("rules %d -> %d", base, sum.RiskRules)
	}
	d := typeLine(t, f.p, f.info(), "execute factoryreset full\r")
	if d.Action != session.Block || d.RuleID != "vendor.fortinet.factory-reset" {
		t.Fatalf("override not applied: %+v", d)
	}
	_, _ = f.p.Check(ctxb, f.info(), contracts.TXRequest{Data: []byte("\x15"), Principal: web})
	f.p.ObserveRX("s1", []byte("\r\x1b[KFGT-LAB-A # ")) // the device echoes the erase
	if d := typeLine(t, f.p, f.info(), "execute reboot\r"); d.RuleID != "global.reboot" {
		t.Fatalf("disabled vendor rule still applies: %+v", d)
	}
	_, _ = f.p.Check(ctxb, f.info(), contracts.TXRequest{Data: []byte("\x15"), Principal: web}) // withdraw
	f.p.ObserveRX("s1", []byte("\r\x1b[KFGT-LAB-A # "))
	if d := typeLine(t, f.p, f.info(), "config.apply\r"); d.Action != session.Allow {
		t.Fatalf("action rule applied to TX: %+v", d)
	}
}

func TestDecodeRiskRow(t *testing.T) {
	for _, tc := range []struct {
		origin, bodyID, want string
	}{{"vendor", "vendor.x.y", "vendor.x.y"}, {"plugin", "p.r", "p.r"}, {"user", "ignored", "row1"}, {"", "ignored", "row1"}, {"vendor", "", "row1"}} {
		body := riskRow{RiskRule: contracts.RiskRule{ID: tc.bodyID, Pattern: "x", Action: contracts.RiskBlock}, Origin: tc.origin}
		d := db.Doc{ID: "row1", Name: "n", Enabled: true}
		d.Body = mustJSON(t, body)
		r, err := decodeRiskRow(d)
		if err != nil || r.ID != tc.want || r.Name != "n" || !r.Enabled {
			t.Fatalf("%+v: %+v %v", tc, r, err)
		}
	}
	bad := db.Doc{ID: "row2", Body: []byte(`"x"`)}
	if _, err := decodeRiskRow(bad); err == nil {
		t.Fatal("bad body")
	}
	if got := lineRules([]riskRow{{RiskRule: contracts.RiskRule{ID: "a"}}, {RiskRule: contracts.RiskRule{ID: "b"}, Kind: risk.MatchAction}}); len(got) != 1 || got[0].ID != "a" {
		t.Fatal(got)
	}
	var ce *contracts.Error
	if errors.As(nil, &ce) {
		t.Fatal()
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
