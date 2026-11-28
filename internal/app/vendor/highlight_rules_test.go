package vendor

import (
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// hlSpan mirrors the web highlighter's span resolution (earliest start wins,
// then earlier rule, then longer) for fixture assertions. Group rules colour
// only their capture group. Unlike the browser it does not resume matching at
// the end of a group, so fixtures avoid back-to-back group matches.
type hlSpan struct {
	s, e, rule int
	class      string
}

func compileRule(t testing.TB, r HighlightRule) *regexp.Regexp {
	t.Helper()
	pat := r.Pattern
	if r.Flags == "i" {
		pat = "(?i)" + pat
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		t.Fatalf("compile %q: %v", r.Pattern, err)
	}
	return re
}

// highlightSpans returns "class:text" for the coloured parts of one line.
func highlightSpans(t testing.TB, rules []HighlightRule, line string) []string {
	t.Helper()
	var spans []hlSpan
	for i, r := range rules {
		re := compileRule(t, r)
		for _, m := range re.FindAllStringSubmatchIndex(line, -1) {
			s, e := m[0], m[1]
			if r.Group > 0 {
				s, e = m[2*r.Group], m[2*r.Group+1]
			}
			if s < 0 || e <= s {
				continue
			}
			spans = append(spans, hlSpan{s, e, i, r.Class})
		}
	}
	sort.SliceStable(spans, func(a, b int) bool {
		x, y := spans[a], spans[b]
		if x.s != y.s {
			return x.s < y.s
		}
		if x.rule != y.rule {
			return x.rule < y.rule
		}
		return x.e > y.e
	})
	var out []string
	end := -1
	for _, sp := range spans {
		if sp.s >= end {
			out = append(out, sp.class+":"+line[sp.s:sp.e])
			end = sp.e
		}
	}
	return out
}

func TestHighlightFixtures(t *testing.T) {
	r := builtin(t)
	cases := []struct {
		vendor string
		line   string
		want   []string
	}{
		// FortiOS (FortiGate / FortiSwitch) config blocks
		{"fortinet", `S124EF0000000001 # config switch interface`, []string{"prompt:S124EF0000000001 #", "keyword:config", "section:switch interface"}},
		{"fortinet", `S124EF0000000001 (interface) # edit "port19"`, []string{"prompt:S124EF0000000001 (interface) #", "keyword:edit", `string:"port19"`}},
		{"fortinet", `S124EF0000000001 (port19) # set allowed-vlans 4093`, []string{"prompt:S124EF0000000001 (port19) #", "keyword:set", "key:allowed-vlans", "number:4093"}},
		{"fortinet", `S124EF0000000001 (port19) # set allowed-vlans 1,200-201,4088-4094`, []string{"prompt:S124EF0000000001 (port19) #", "keyword:set", "key:allowed-vlans", "range:1,200-201,4088-4094"}},
		{"fortinet", `S124EF0000000001 (port19) # set stp-state disabled`, []string{"prompt:S124EF0000000001 (port19) #", "keyword:set", "key:stp-state", "disabled:disabled"}},
		{"fortinet", `    next`, []string{"keyword:next"}},
		{"fortinet", `end`, []string{"keyword:end"}},
		{"fortinet", `DC-FW01 # get system status`, []string{"prompt:DC-FW01 #", "keyword:get", "section:system status"}},
		{"fortinet", `Login incorrect`, []string{"error:Login incorrect"}},
		{"fortinet", `Command fail. Return code -651`, []string{"error:Command fail. Return code -651"}},
		{"fortinet", `Unknown action 0`, []string{"error:Unknown action 0"}},
		{"fortinet", `#config-version=FGT60F-7.2.10:opmode=0`, []string{"comment:#config-version=FGT60F-7.2.10:opmode=0"}},
		{"fortinet", `Hostname: DC-FW01`, []string{"key:Hostname"}},
		// Cisco
		{"cisco", `Router(config)#interface GigabitEthernet0/1`, []string{"prompt:Router(config)#", "keyword:interface", "interface:GigabitEthernet0/1"}},
		{"cisco", ` ip address 192.0.2.1`, []string{"keyword:ip", "ip:192.0.2.1"}},
		{"cisco", ` no shutdown`, []string{"keyword:no shutdown"}},
		{"cisco", `router ospf 1`, []string{"keyword:router", "section:ospf 1"}},
		{"cisco", `! last changed`, []string{"comment:! last changed"}},
		{"cisco", `% Invalid input detected at '^' marker.`, []string{"error:% Invalid input detected at '^' marker."}},
		{"cisco", `GigabitEthernet0/1 is up, line protocol is down`, []string{"interface:GigabitEthernet0/1", "enabled:up", "disabled:down"}},
		// Arista / Aruba
		{"arista", `switch(config-if-Et1)#switchport mode trunk`, []string{"prompt:switch(config-if-Et1)#", "keyword:switchport"}},
		{"arista", `Ethernet1 is up`, []string{"interface:Ethernet1", "enabled:up"}},
		{"aruba", `switch(config)# vlan 200`, []string{"prompt:switch(config)#", "keyword:vlan", "number:200"}},
		{"aruba", `Invalid input: foo`, []string{"error:Invalid input: foo"}},
		// Juniper
		{"juniper", `user@DC-SW01> show vlans`, []string{"prompt:user@DC-SW01> ", "keyword:show", "section:vlans"}},
		{"juniper", `user@DC-SW01# set interfaces ge-0/0/1 unit 0 family inet address 192.0.2.1/24`, []string{"prompt:user@DC-SW01# ", "keyword:set", "section:interfaces", "interface:ge-0/0/1", "number:0", "cidr:192.0.2.1/24"}},
		{"juniper", `        description "uplink";`, []string{"key:description", `string:"uplink"`}},
		{"juniper", `## Last changed`, []string{"comment:## Last changed"}},
		// MikroTik / PAN-OS / Huawei / Dell / Extreme
		{"mikrotik", `[admin@DC-RTR01] > /ip address add address=192.0.2.2/24 interface=ether1`, []string{"prompt:[admin@DC-RTR01] > ", "keyword:/ip address add", "key:address", "cidr:192.0.2.2/24", "key:interface", "interface:ether1"}},
		{"paloalto", `admin@DC-FW01> show system info`, []string{"prompt:admin@DC-FW01> ", "keyword:show", "section:system info"}},
		{"huawei", `<DC-SW01>display vlan 10`, []string{"prompt:<DC-SW01>", "keyword:display", "number:10"}},
		{"dell", `OS10# show running-configuration`, []string{"prompt:OS10#", "keyword:show"}},
		{"extreme", `* DC-SW01.1 # show ports`, []string{"prompt:* DC-SW01.1 # ", "keyword:show"}},
		// Generic fallback (vendor "" -> common rules only)
		{"", `S124EF0000000001 # config switch interface`, []string{"prompt:S124EF0000000001 #", "keyword:config", "section:switch interface"}},
		{"", `    edit "port19"`, []string{"keyword:edit", `string:"port19"`}},
		{"", `    set allowed-vlans 1,200-201,4088-4094`, []string{"keyword:set", "key:allowed-vlans", "range:1,200-201,4088-4094"}},
		{"", `    set native-vlan 4094`, []string{"keyword:set", "key:native-vlan", "number:4094"}},
		{"", `Login incorrect`, []string{"error:Login incorrect"}},
		{"", `gw 192.0.2.1, peer 198.51.100.7/31.`, []string{"ip:192.0.2.1", "cidr:198.51.100.7/31"}},
		{"", `addr 2001:db8::1/64`, []string{"ipv6:2001:db8::1/64"}},
		{"", `mac 00:11:22:aa:bb:cc`, []string{"mac:00:11:22:aa:bb:cc"}},
		{"", `v7.2.10.1234 build 2024-01-02 12:30:01`, nil},
		{"", `! comment`, []string{"comment:! comment"}},
	}
	for _, c := range cases {
		rules := r.HighlightRules(c.vendor).Rules
		got := highlightSpans(t, rules, c.line)
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%s %q:\n got  %q\n want %q", c.vendor, c.line, got, c.want)
		}
	}
}

// TestHighlightRulesStructure checks properties every shipped rule must keep.
func TestHighlightRulesStructure(t *testing.T) {
	r := builtin(t)
	vendors := map[string]bool{"": true}
	for _, p := range r.Profiles() {
		vendors[p.ID] = true
	}
	lookaround := regexp.MustCompile(`\(\?[=!<]|\\[1-9]`)
	for v := range vendors {
		rules := r.HighlightRules(v).Rules
		if len(rules) == 0 {
			t.Errorf("%q: no rules", v)
		}
		classes := map[string]bool{}
		for i, rule := range rules {
			classes[rule.Class] = true
			if lookaround.MatchString(rule.Pattern) {
				t.Errorf("%q[%d]: lookaround/backreference not portable: %s", v, i, rule.Pattern)
			}
			re := compileRule(t, rule)
			if rule.Group > re.NumSubexp() {
				t.Errorf("%q[%d]: group %d > %d capture groups", v, i, rule.Group, re.NumSubexp())
			}
		}
		// The richer class set must be present for every vendor (own or common rules).
		for _, c := range []string{"prompt", "keyword", "section", "key", "string", "number", "range", "ip", "cidr", "ipv6", "mac", "interface", "enabled", "disabled", "error", "warning", "comment"} {
			if !classes[c] {
				t.Errorf("%q: no %q rule", v, c)
			}
		}
	}
}

// TestHighlightRulesBounded runs every rule over adversarial long lines; RE2 is
// linear, so this guards against accidentally quadratic constructs.
func TestHighlightRulesBounded(t *testing.T) {
	r := builtin(t)
	inputs := []string{
		strings.Repeat("a", 4000), strings.Repeat("1,", 2000), strings.Repeat("1-", 2000), strings.Repeat("ff:", 1300),
		"config " + strings.Repeat("a ", 2000) + "!", "set " + strings.Repeat("k-", 2000), strings.Repeat("{ ", 2000),
		strings.Repeat("192.0.2.", 500), strings.Repeat(`"`, 4000), strings.Repeat("(x) ", 1000),
	}
	start := time.Now()
	for _, p := range r.Profiles() {
		for _, rule := range r.HighlightRules(p.ID).Rules {
			re := compileRule(t, rule)
			for _, in := range inputs {
				re.FindAllStringSubmatchIndex(in, -1)
			}
		}
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("rules too slow on adversarial input: %v", d)
	}
}

func TestCompileHighlightGroup(t *testing.T) {
	cases := []struct {
		rule HighlightRule
		want string
	}{
		{HighlightRule{Class: "key", Pattern: `set (\w+)`, Group: 1}, ""},
		{HighlightRule{Class: "key", Pattern: `set (?:\w+)`, Group: 1}, "group 1 out of range"},
		{HighlightRule{Class: "key", Pattern: `set (\w+)`, Group: -1}, "out of range"},
		{HighlightRule{Class: "key", Pattern: `(?<=a)b`}, "not JavaScript-portable"},
		{HighlightRule{Class: "section", Pattern: `(?:invalid)x`}, ""},
	}
	for _, c := range cases {
		err := compileHighlight(HighlightSpec{Rules: []HighlightRule{c.rule}}, "o")
		if c.want == "" {
			if err != nil {
				t.Errorf("%+v: %v", c.rule, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: err = %v, want %q", c.rule, err, c.want)
		}
	}
}
