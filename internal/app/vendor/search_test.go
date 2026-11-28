package vendor

import (
	"reflect"
	"strings"
	"testing"
)

func TestTokenizeAndStem(t *testing.T) {
	cases := map[string][]string{
		"Show BGP Neighbors":                  {"show", "bgp", "neighbor"},
		"diagnose sniffer packet {interface}": {"diagnose", "sniffer", "packet"},
		"how do I capture the packets?":       {"capture", "packet"},
		"policies entries":                    {"policy", "entry"},
		"addresses classes":                   {"address", "class"},
		"tracing dropped":                     {"trac", "dropp"},
		"status bus is feed":                  {"status", "bus", "feed"},
		"ip-address 10.0.0.1":                 {"ip", "address", "10", "0", "0", "1"},
		"":                                    nil,
	}
	for in, want := range cases {
		if got := tokenize(in, nil); !reflect.DeepEqual(got, want) {
			t.Errorf("tokenize(%q) = %v, want %v", in, got, want)
		}
	}
	if stem("ing") != "ing" || stem("bring") != "bring" || stem("ss") != "ss" {
		t.Error("short words must not be stemmed")
	}
}

func TestSearchAcme(t *testing.T) {
	r := acmeRegistry(t)
	res := r.SearchCLI("packet capture", "acme", "", 5)
	if len(res) == 0 || res[0].Command.Template != "snoop {interface}" {
		t.Fatalf("synonym search: %+v", res)
	}
	res = r.SearchCLI("bgp neighbors", "acme", "rx", 5)
	if len(res) == 0 || res[0].Command.ID != "show-ip-bgp-summary" || res[0].Vendor != "acme" || res[0].Score <= 0 {
		t.Fatalf("bgp: %+v", res)
	}
	// Platform filter excludes rx-only commands.
	for _, h := range r.SearchCLI("bgp routing table", "acme", "sw", 10) {
		if !h.Command.AppliesTo("sw") {
			t.Fatalf("platform filter leaked %+v", h)
		}
	}
	// Common synonyms: reboot <-> reload.
	if res := r.SearchCLI("reboot", "", "", 0); len(res) == 0 || res[0].Command.Template != "reload" {
		t.Fatalf("reboot: %+v", res)
	}
	if res := r.SearchCLI("", "acme", "", 5); res != nil {
		t.Fatal("empty query")
	}
	if res := r.SearchCLI("the of a", "acme", "", 5); res != nil {
		t.Fatal("stopword-only query")
	}
	if res := r.SearchCLI("show", "other", "", 5); len(res) != 0 {
		t.Fatal("unknown vendor")
	}
	if res := r.SearchCLI("show", "acme", "", 2); len(res) != 2 {
		t.Fatalf("limit: %d", len(res))
	}
	if res := r.SearchCLI("show", "acme", "", 1000); len(res) > maxLimit {
		t.Fatal("limit cap")
	}
	if res := r.SearchCLI(strings.Repeat("show ", 1000), "acme", "", 1); len(res) != 1 {
		t.Fatal("long query")
	}
}

func TestSearchDeterministic(t *testing.T) {
	r := builtin(t)
	a := r.SearchCLI("show interface errors", "", "", 20)
	for i := 0; i < 5; i++ {
		if b := r.SearchCLI("show interface errors", "", "", 20); !reflect.DeepEqual(a, b) {
			t.Fatal("search results not deterministic")
		}
	}
}

// TestSearchRelevance checks the task-oriented searches named in §24.
func TestSearchRelevance(t *testing.T) {
	r := builtin(t)
	cases := []struct {
		query, vendor, platform string
		topN                    int
		want                    []string // any of these templates (prefix match) within topN
	}{
		{"packet capture", "fortinet", "", 1, []string{"diagnose sniffer packet"}},
		{"sniffer", "fortinet", "fortigate", 1, []string{"diagnose sniffer packet"}},
		{"bgp neighbors", "fortinet", "", 2, []string{"get router info bgp"}},
		{"bgp neighbors", "cisco", "", 3, []string{"show ip bgp summary", "show ip bgp neighbors", "show bgp"}},
		{"bgp neighbors", "cisco", "ios", 2, []string{"show ip bgp summary", "show ip bgp neighbors"}},
		{"packet capture", "cisco", "asa", 3, []string{"capture"}},
		{"show interface errors", "cisco", "ios", 3, []string{"show interfaces"}},
		{"bgp neighbors", "juniper", "", 3, []string{"show bgp summary", "show bgp neighbor"}},
		{"packet capture", "juniper", "", 3, []string{"monitor traffic"}},
		{"bgp neighbors", "arista", "", 3, []string{"show ip bgp summary", "show ip bgp neighbors", "show bgp"}},
		{"ha status", "paloalto", "", 3, []string{"show high-availability"}},
		{"routing table", "mikrotik", "", 3, []string{"/ip route print"}},
		{"factory reset", "fortinet", "", 1, []string{"execute factoryreset"}},
	}
	for _, c := range cases {
		res := r.SearchCLI(c.query, c.vendor, c.platform, c.topN)
		ok := false
		for _, h := range res {
			for _, w := range c.want {
				if strings.HasPrefix(h.Command.Template, w) {
					ok = true
				}
			}
		}
		if !ok {
			var got []string
			for _, h := range res {
				got = append(got, h.Command.Template)
			}
			t.Errorf("SearchCLI(%q, %q, %q): top %d = %q, want one of %q", c.query, c.vendor, c.platform, c.topN, got, c.want)
		}
	}
}

func BenchmarkSearchCLI(b *testing.B) {
	r := builtin(b)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = r.SearchCLI("show bgp neighbors", "", "", 10)
	}
}
