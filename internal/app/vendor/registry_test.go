package vendor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestRegistryAccessors(t *testing.T) {
	r := acmeRegistry(t)
	ps := r.Profiles()
	if len(ps) != 1 || ps[0].ID != "acme" || ps[0].Commands != 7 || ps[0].Origin != "builtin" || len(ps[0].Platforms) != 2 {
		t.Fatalf("profiles: %+v", ps)
	}
	if w := r.Warnings(); len(w) != 0 {
		t.Fatal(w)
	}

	rr := r.RiskRules("acme")
	if len(rr) != 2 {
		t.Fatalf("risk: %+v", rr)
	}
	want := contracts.RiskRule{ID: "vendor.acme.reload", Name: "Reload", Pattern: "(?m)" + `^\s*reload\b`, Scope: "vendor:acme", Action: contracts.RiskApproval, Enabled: true}
	if !reflect.DeepEqual(rr[0], want) {
		t.Fatalf("risk[0] = %+v, want %+v", rr[0], want)
	}
	if rr[1].Action != contracts.RiskBlock || rr[1].Enabled {
		t.Fatalf("risk[1] = %+v", rr[1])
	}
	if len(r.RiskRules("")) != 2 || len(r.RiskRules("nope")) != 0 {
		t.Fatal("risk all/unknown")
	}
	// Returned slices are copies.
	rr[0].Name = "changed"
	if r.RiskRules("acme")[0].Name != "Reload" {
		t.Fatal("RiskRules leaked internal slice")
	}

	red := r.RedactionRules("acme")
	if len(red) != 1 || red[0].ID != "vendor.acme.pw" || red[0].Scope != "vendor:acme" || !red[0].Enabled {
		t.Fatalf("redaction: %+v", red)
	}
	if len(r.RedactionRules("")) != 1 || len(r.RedactionRules("nope")) != 0 {
		t.Fatal("redaction all/unknown")
	}

	hs := r.HighlightRules("acme")
	if hs.Vendor != "acme" || len(hs.Rules) != 3 || hs.Rules[2].Class != "ip" {
		t.Fatalf("highlight: %+v", hs)
	}
	if hs := r.HighlightRules("nope"); hs.Vendor != "" || len(hs.Rules) != 1 {
		t.Fatalf("common highlight: %+v", hs)
	}
	if _, err := json.Marshal(hs); err != nil {
		t.Fatal(err)
	}
}

func TestStore(t *testing.T) {
	dir := t.TempDir()
	opts := Options{BuiltIn: testFS(t, acmeFiles()), Dir: dir}
	s, err := NewStore(opts)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := s.Registry().Get("acme"); len(p.CLI.Commands) != 7 {
		t.Fatal("initial")
	}
	if err := os.MkdirAll(filepath.Join(dir, "acme"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "acme", FileCLI), []byte("commands: [{template: 'show clock', description: 'time'}]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // readers never block during reload
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = s.Registry().Complete("acme", "", "sh")
		}
	}()
	r, err := s.Reload()
	wg.Wait()
	if err != nil || r != s.Registry() {
		t.Fatal(err)
	}
	if p, _ := s.Registry().Get("acme"); len(p.CLI.Commands) != 8 {
		t.Fatal("reload not applied")
	}

	bad := &Store{opts: Options{BuiltIn: testFS(t, map[string]string{FileManifest: ""})}}
	bad.cur.Store(r)
	if got, err := bad.Reload(); err == nil || got != r {
		t.Fatal("failed reload must keep current registry")
	}
	if _, err := NewStore(bad.opts); err == nil {
		t.Fatal("NewStore with bad data")
	}
}

// TestBuiltinRiskRules checks every vendor's default risk and redaction rules
// compile as contracts rules and behave on shared destructive / benign inputs.
func TestBuiltinRiskRules(t *testing.T) {
	r := builtin(t)
	rules := r.RiskRules("")
	if len(rules) < 10 {
		t.Fatalf("only %d risk rules", len(rules))
	}
	ids := map[string]bool{}
	for _, rule := range rules {
		if ids[rule.ID] {
			t.Errorf("duplicate rule id %s", rule.ID)
		}
		ids[rule.ID] = true
		vendorRule := strings.HasPrefix(rule.Scope, "vendor:") && strings.HasPrefix(rule.ID, "vendor.")
		globalRule := rule.Scope == "global" && strings.HasPrefix(rule.ID, "global.")
		if !vendorRule && !globalRule {
			t.Errorf("%s: bad scope/id %q", rule.ID, rule.Scope)
		}
		if rule.Action == contracts.RiskConfirm && rule.Consequence == "" {
			t.Errorf("%s: confirm rule without consequence", rule.ID)
		}
		switch rule.Action {
		case contracts.RiskBlock, contracts.RiskConfirm, contracts.RiskApproval, contracts.RiskAllow:
		default:
			t.Errorf("%s: bad action %q", rule.ID, rule.Action)
		}
		if _, err := regexp.Compile(rule.Pattern); err != nil {
			t.Errorf("%s: %v", rule.ID, err)
		}
	}
	for _, rule := range r.RedactionRules("") {
		if _, err := regexp.Compile(rule.Pattern); err != nil {
			t.Errorf("%s: %v", rule.ID, err)
		}
	}

	positives := map[string][]string{
		"fortinet": {"execute factoryreset", "execute reboot", "execute formatlogdisk"},
		"cisco":    {"write erase", "reload", "erase startup-config", "format flash:"},
		"juniper":  {"request system zeroize", "request system reboot", "load factory-default"},
		"paloalto": {"request system private-data-reset", "request restart system"},
		"arista":   {"reload", "write erase"},
		"huawei":   {"reboot", "reset saved-configuration"},
		"mikrotik": {"/system reset-configuration", "/system reboot"},
		"aruba":    {"erase startup-config"},
		"extreme":  {"unconfigure switch all", "reboot"},
		"dell":     {"reload"},
	}
	negatives := []string{"show version", "show running-config | include erase", "get system status", "display version", "show interfaces", "ping 192.0.2.1"}
	for vendor, cmds := range positives {
		vr := r.RiskRules(vendor)
		matches := func(cmd string) bool {
			for _, rule := range vr {
				if regexp.MustCompile(rule.Pattern).MatchString(cmd) {
					return true
				}
			}
			return false
		}
		for _, c := range cmds {
			if !matches(c) {
				t.Errorf("%s: %q not flagged", vendor, c)
			}
		}
		for _, c := range negatives {
			if matches(c) {
				t.Errorf("%s: benign %q flagged", vendor, c)
			}
		}
	}

	secrets := map[string][]string{
		"fortinet": {"set password ENC SH2aBcDeF0000", "set psksecret ENC x1y2z3"},
		"cisco":    {"enable secret 9 $9$abcdefgh", "snmp-server community lab-ro RO", "username admin privilege 15 secret 9 $9$x"},
		"juniper":  {`encrypted-password "$6$abc$def";`, `secret "$9$abcdef";`},
	}
	for vendor, lines := range secrets {
		for _, l := range lines {
			hit := false
			for _, rule := range r.RedactionRules(vendor) {
				m := regexp.MustCompile(rule.Pattern).FindStringSubmatch(l)
				if m != nil && (len(m) == 1 || m[1] != "") {
					hit = true
				}
			}
			if !hit {
				t.Errorf("%s: secret in %q not redacted", vendor, l)
			}
		}
	}
}

// TestBuiltinHighlightPortable re-checks all shipped highlight rules for JS portability.
func TestBuiltinHighlightPortable(t *testing.T) {
	r := builtin(t)
	for _, p := range r.Profiles() {
		hs := r.HighlightRules(p.ID)
		if err := compileHighlight(HighlightSpec{Rules: hs.Rules}, p.ID); err != nil {
			t.Error(err)
		}
		classes := map[string]bool{}
		for _, rule := range hs.Rules {
			classes[rule.Class] = true
		}
		for _, c := range []string{"prompt", "error", "ip", "mac"} {
			if !classes[c] {
				t.Errorf("%s: no %s highlight rule", p.ID, c)
			}
		}
		b, err := json.Marshal(hs)
		if err != nil || !strings.Contains(string(b), `"rules"`) {
			t.Errorf("%s: json %s %v", p.ID, b, err)
		}
	}
}

func TestBuiltinCaptureProcedures(t *testing.T) {
	r := builtin(t)
	for v, plats := range requiredVendors {
		for _, pl := range plats {
			cp, ok := r.CaptureProcedure(v, pl)
			if !ok {
				continue // reported by TestBuiltinVendorsComplete
			}
			if cp.CaptureCommand == "" || cp.Deploy.Strategy == "" {
				t.Errorf("%s/%s: incomplete procedure %+v", v, pl, cp)
			}
			if cp.Deploy.Strategy == DeployCommit && len(cp.Deploy.Commit) == 0 {
				t.Errorf("%s/%s: commit strategy without commit", v, pl)
			}
		}
	}
	for _, v := range []string{"juniper", "paloalto"} {
		if cp, ok := r.CaptureProcedure(v, ""); !ok || cp.Deploy.Strategy != DeployCommit {
			t.Errorf("%s: expected commit deploy strategy", v)
		}
	}
}
