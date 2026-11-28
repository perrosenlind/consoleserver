package vendor

import (
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestBuiltinGlobalRiskRules(t *testing.T) {
	r := builtin(t)
	g := r.GlobalRiskRules()
	if len(g) < 4 {
		t.Fatalf("global rules: %d", len(g))
	}
	all := map[string]bool{}
	for _, x := range r.RiskRules("") {
		all[x.ID] = true
	}
	byID := map[string]contracts.RiskRule{}
	for _, x := range g {
		if x.Scope != "global" || !strings.HasPrefix(x.ID, "global.") || !all[x.ID] || !x.Enabled {
			t.Fatalf("%+v", x)
		}
		byID[x.ID] = x
	}
	fr := byID["global.factory-reset"]
	if fr.Action != contracts.RiskConfirm || !fr.Critical || fr.Consequence == "" {
		t.Fatalf("factory reset: %+v", fr)
	}
	if byID["global.reboot"].Action != contracts.RiskApproval {
		t.Fatal("reboot must be approval")
	}
	// Destructive vendor defaults are confirm+critical, not hard blocks.
	for _, x := range r.RiskRules("fortinet") {
		if x.ID == "vendor.fortinet.factory-reset" && (x.Action != contracts.RiskConfirm || !x.Critical || x.Consequence == "") {
			t.Fatalf("%+v", x)
		}
	}
	// Shared destructive / benign inputs against the global set.
	re := func(id string) *regexp.Regexp { return regexp.MustCompile(byID[id].Pattern) }
	for id, lines := range map[string][]string{
		"global.factory-reset": {"execute factoryreset full", "request system zeroize", "/system reset-configuration"},
		"global.erase-startup": {"write erase", "erase startup-config"},
		"global.format":        {"format flash:", "execute formatlogdisk"},
		"global.reboot":        {"reload", "execute reboot"},
	} {
		for _, ln := range lines {
			if !re(id).MatchString(ln) {
				t.Errorf("%s should match %q", id, ln)
			}
		}
	}
	for _, ln := range []string{"show running-config", "get system status", "show version", "diagnose sys ha status", "copy running-config startup-config", "write memory"} {
		for id := range byID {
			if re(id).MatchString(ln) {
				t.Errorf("%s matches benign %q", id, ln)
			}
		}
	}
}

func TestCommonRiskValidation(t *testing.T) {
	c := &Common{Risk: []RiskDef{
		{ID: "a", Name: "a", Pattern: "x", Match: []string{"x"}},
		{ID: "a", Name: "dup", Pattern: "y"},
		{ID: "b", Name: "b", Pattern: "("},
		{ID: "c", Name: "c", Pattern: "z", Action: "explode", Match: []string{"nope"}, NoMatch: []string{"z"}},
	}}
	err := compileCommon(c)
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{"duplicate id", "invalid action", "should match", "should not match", "risk b"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
	if c.Risk[0].Action != "approval" {
		t.Fatal("default action")
	}
	if err := compileCommon(&Common{Risk: []RiskDef{{ID: "ok", Name: "ok", Pattern: "x", Action: "confirm"}}}); err != nil {
		t.Fatal(err)
	}
	// A broken common.yaml overlay is rejected with a warning; a valid one
	// supplies global rules.
	bad := fstest.MapFS{FileCommon: {Data: []byte("highlight: {rules: []}\nrisk: [{id: x, name: x, pattern: 'a', match: [b]}]\n")}}
	r, err := Load(Options{BuiltIn: testFS(t, acmeFiles()), Overlay: bad})
	if err != nil || !strings.Contains(strings.Join(r.Warnings(), ""), "common") {
		t.Fatalf("%v %v", err, r.Warnings())
	}
	good := fstest.MapFS{FileCommon: {Data: []byte("highlight: {rules: []}\nrisk: [{id: nuke, name: Nuke, pattern: '^nuke', action: confirm, critical: true, consequence: boom}]\n")}}
	r, err = Load(Options{BuiltIn: testFS(t, acmeFiles()), Overlay: good})
	if err != nil || len(r.Warnings()) != 0 {
		t.Fatal(err, r.Warnings())
	}
	if g := r.GlobalRiskRules(); len(g) != 1 || g[0].ID != "global.nuke" || g[0].Pattern != multiline+"^nuke" || !g[0].Critical || g[0].Consequence != "boom" {
		t.Fatalf("%+v", g)
	}
	// Builtin common with a broken rule fails the load.
	files := testFS(t, acmeFiles())
	files[FileCommon] = &fstest.MapFile{Data: []byte("highlight: {rules: []}\nrisk: [{id: x, name: x, pattern: '('}]\n")}
	if _, err := Load(Options{BuiltIn: files}); err == nil {
		t.Fatal("broken builtin common accepted")
	}
}
