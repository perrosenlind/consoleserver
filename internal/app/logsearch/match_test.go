package logsearch

import (
	"fmt"
	"testing"
)

func spansText(line string, sp [][2]int) []string {
	var out []string
	for _, s := range sp {
		out = append(out, line[s[0]:s[1]])
	}
	return out
}

func TestPresets(t *testing.T) {
	cases := []struct {
		preset string
		line   string
		want   []string
	}{
		{"ipv4", "ping 192.0.2.10 from 198.51.100.1/24 ok", []string{"192.0.2.10", "198.51.100.1/24"}},
		{"ipv4", "version 1.2.3 and 999.1.1.1", nil},
		{"ipv6", "addr 2001:db8::1/64 gw fe80::1%eth0", []string{"2001:db8::1/64", "fe80::1"}},
		{"ipv6", "full 2001:0db8:0000:0000:0000:0000:0000:0001 x", []string{"2001:0db8:0000:0000:0000:0000:0000:0001"}},
		{"ipv6", "time 10:00:00 and 12:34", nil},
		{"ipv6", "mapped ::ffff:192.0.2.1 end", []string{"::ffff:192.0.2.1"}},
		{"mac", "mac 00:00:5e:00:53:01 and 00-00-5E-00-53-02 and 0000.5e00.5303", []string{"00:00:5e:00:53:01", "00-00-5E-00-53-02", "0000.5e00.5303"}},
		{"mac", "mixed 00:00-5e:00:53:01", nil},
		{"interface", "Gi1/0/1 up, TenGigabitEthernet1/1/2 down, port1, eth0, ge-0/0/0.0, ae1, Vlan100, internal7",
			[]string{"Gi1/0/1", "TenGigabitEthernet1/1/2", "port1", "eth0", "ge-0/0/0.0", "ae1", "Vlan100", "internal7"}},
		{"interface", "nothing here 1/0/1", nil},
		{"error", "Kernel panic - not syncing; Traceback (most recent); ERROR: x; crashed", []string{"panic", "Traceback", "ERROR", "crashed"}},
		{"error", "terrorist errand", nil},
		{"serial", "Serial-Number: FT000001ABC model FGT60F", []string{"FT000001ABC"}},
		{"serial", "HOSTNAME12 AB12 ABCDEFGHIJ 1234567890", nil},
	}
	for _, c := range cases {
		t.Run(c.preset+"/"+c.line, func(t *testing.T) {
			m, err := newMatcher("", false, false, []string{c.preset})
			if err != nil {
				t.Fatal(err)
			}
			got := spansText(c.line, m.match(c.line))
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
	if len(Presets()) != 6 {
		t.Fatalf("presets = %d", len(Presets()))
	}
	for _, p := range Presets() {
		if p.Name == "" || p.Description == "" || p.Pattern == "" {
			t.Fatalf("incomplete preset %+v", p)
		}
	}
}

func TestMatcher(t *testing.T) {
	cases := []struct {
		name    string
		query   string
		regex   bool
		ci      bool
		presets []string
		line    string
		want    []string
	}{
		{"plain", "err", false, false, nil, "err ERR err", []string{"err", "err"}},
		{"plain none", "xyz", false, false, nil, "abc", nil},
		{"plain ci", "err", false, true, nil, "err ERR Err", []string{"err", "ERR", "Err"}},
		{"plain meta", "a.b", false, true, nil, "axb a.b", []string{"a.b"}},
		{"regex", `link (up|down)`, true, false, nil, "link up, LINK down", []string{"link up"}},
		{"regex ci", `link (up|down)`, true, true, nil, "link up, LINK down", []string{"link up", "LINK down"}},
		{"regex empty matches", `x*`, true, false, nil, "abc", nil},
		{"merge overlap", "192.0", false, false, []string{"ipv4"}, "at 192.0.2.1", []string{"192.0.2.1"}},
		{"duplicate preset", "", false, false, []string{"error", "error"}, "fatal", []string{"fatal"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, err := newMatcher(c.query, c.regex, c.ci, c.presets)
			if err != nil {
				t.Fatal(err)
			}
			got := spansText(c.line, m.match(c.line))
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestMatcherErrors(t *testing.T) {
	long := make([]byte, MaxPatternLen+1)
	for i := range long {
		long[i] = 'a'
	}
	for name, f := range map[string]func() error{
		"empty":        func() error { _, err := newMatcher("", false, false, nil); return err },
		"too long":     func() error { _, err := newMatcher(string(long), false, false, nil); return err },
		"bad regex":    func() error { _, err := newMatcher("(", true, false, nil); return err },
		"bad preset":   func() error { _, err := newMatcher("", false, false, []string{"nope"}); return err },
		"many presets": func() error { _, err := newMatcher("", false, false, make([]string, 7)); return err },
	} {
		if err := f(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestSpanCap(t *testing.T) {
	m, _ := newMatcher("a", false, false, nil)
	line := ""
	for i := 0; i < 100; i++ {
		line += "a "
	}
	if n := len(m.match(line)); n != maxSpans {
		t.Fatalf("spans = %d", n)
	}
	// Many regex + plain spans are merged and capped too.
	m2, _ := newMatcher("a", false, false, []string{"error"})
	line2 := ""
	for i := 0; i < 40; i++ {
		line2 += "a error "
	}
	if n := len(m2.match(line2)); n != maxSpans {
		t.Fatalf("merged spans = %d", n)
	}
	if got := mergeSpans([][2]int{{5, 9}, {0, 3}, {2, 4}, {6, 7}}); fmt.Sprint(got) != "[[0 4] [5 9]]" {
		t.Fatalf("merge = %v", got)
	}
}
