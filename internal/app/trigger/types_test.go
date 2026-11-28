package trigger

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestCompileConditionAndMatch(t *testing.T) {
	tests := []struct {
		name    string
		c       Condition
		line    string
		ok      bool
		match   string
		groups  []string
		wantErr string
	}{
		{"literal", Condition{Type: MatchLiteral, Pattern: "panic"}, "kernel panic now", true, "panic", nil, ""},
		{"literal default type", Condition{Pattern: "x"}, "axb", true, "x", nil, ""},
		{"literal case sensitive miss", Condition{Type: MatchLiteral, Pattern: "PANIC"}, "panic", false, "", nil, ""},
		{"literal fold", Condition{Type: MatchLiteral, Pattern: "PANIC", CaseInsensitive: true}, "Kernel Panic", true, "Panic", nil, ""},
		{"regex groups", Condition{Type: MatchRegex, Pattern: `port (\d+) (up|down)`}, "port 7 down", true, "port 7 down", []string{"7", "down"}, ""},
		{"regex optional group", Condition{Type: MatchRegex, Pattern: `a(b)?c`}, "ac", true, "ac", []string{""}, ""},
		{"regex fold", Condition{Type: MatchRegex, Pattern: `link down`, CaseInsensitive: true}, "LINK DOWN", true, "LINK DOWN", nil, ""},
		{"regex miss", Condition{Type: MatchRegex, Pattern: `^x$`}, "y", false, "", nil, ""},
		{"empty", Condition{Type: MatchRegex}, "", false, "", nil, "pattern required"},
		{"too long", Condition{Type: MatchLiteral, Pattern: strings.Repeat("a", MaxPatternLen+1)}, "", false, "", nil, "longer"},
		{"bad regex", Condition{Type: MatchRegex, Pattern: `(`}, "", false, "", nil, "invalid regex"},
		{"too complex", Condition{Type: MatchRegex, Pattern: `(a{1000}){1000}`}, "", false, "", nil, ""},
		{"bad type", Condition{Type: "glob", Pattern: "x"}, "", false, "", nil, "literal or regex"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := compileCondition(tc.c)
			if tc.name == "too complex" {
				if err == nil {
					t.Fatal("expected complexity error")
				}
				return
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			mt, g, _, ok := m.match(tc.line)
			if ok != tc.ok || mt != tc.match || strings.Join(g, ",") != strings.Join(tc.groups, ",") {
				t.Fatalf("match = %q %q %v", mt, g, ok)
			}
		})
	}
}

func TestLastMatchWindow(t *testing.T) {
	m, err := compileCondition(Condition{Type: MatchRegex, Pattern: `(?s)BEGIN.*END(\d)`})
	if err != nil {
		t.Fatal(err)
	}
	s := "BEGIN\nx\nEND1"
	if mt, g, ok := m.lastMatch(s, strings.Index(s, "END1")); !ok || g[0] != "1" || !strings.HasPrefix(mt, "BEGIN") {
		t.Fatalf("expected match touching last line: %q %v %v", mt, g, ok)
	}
	if _, _, ok := m.lastMatch("BEGIN\nEND1\nother", len("BEGIN\nEND1\n")); ok {
		t.Fatal("match not touching last line must not count")
	}
	// literal in window compiles to quoted regex
	lm, err := compileCondition(Condition{Type: MatchLiteral, Pattern: "a.b", WindowLines: 2})
	if err != nil || lm.re == nil {
		t.Fatalf("literal window: %v", err)
	}
	if _, _, ok := lm.lastMatch("axb\na.b", 4); !ok {
		t.Fatal("quoted literal should match")
	}
	if _, _, ok := lm.lastMatch("a.b\naxb", 4); ok {
		t.Fatal("old match must not count")
	}
	// literal matcher (no regex) path of lastMatch
	pm := &matcher{literal: "zz"}
	if _, _, ok := pm.lastMatch("a\nzz", 2); !ok {
		t.Fatal("literal lastMatch")
	}
	if _, _, ok := pm.lastMatch("zz\na", 3); ok {
		t.Fatal("literal lastMatch before minEnd")
	}
	// optional group unset inside window
	om, _ := compileCondition(Condition{Type: MatchRegex, Pattern: `q(r)?`})
	if _, g, ok := om.lastMatch("x\nq", 2); !ok || g[0] != "" {
		t.Fatal("optional group")
	}
}

func intp(i int) *int { return &i }

func TestTriggerValidate(t *testing.T) {
	acts := map[string]Action{"create_event": EventAction{}, "webhook": NotifyAction{Kind: "webhook"}}
	base := func() Trigger {
		return Trigger{Name: " t ", Condition: Condition{Type: MatchLiteral, Pattern: "x"}}
	}
	tests := []struct {
		name    string
		mut     func(*Trigger)
		wantErr string
	}{
		{"ok defaults", func(*Trigger) {}, ""},
		{"no name", func(t *Trigger) { t.Name = " " }, "name required"},
		{"bad source", func(t *Trigger) { t.Sources = []SourceKind{"mqtt"} }, "unknown source"},
		{"bad severity", func(t *Trigger) { t.Severity = "fatal" }, "invalid severity"},
		{"window too big", func(t *Trigger) { t.Condition.WindowLines = MaxWindowLines + 1 }, "window_lines"},
		{"bad pattern", func(t *Trigger) { t.Condition = Condition{Type: MatchRegex, Pattern: "("} }, "invalid regex"},
		{"too many scope", func(t *Trigger) { t.Scope.Groups = make([]string, MaxScopeEntries+1) }, "limited"},
		{"bad glob", func(t *Trigger) { t.Scope.Vendors = []string{"["} }, "invalid scope glob"},
		{"bad syslog sev", func(t *Trigger) { t.Scope.MaxSyslogSeverity = intp(9) }, "max_syslog_severity"},
		{"negative limit", func(t *Trigger) { t.Limits.Cooldown = -1 }, "negative"},
		{"rate without per", func(t *Trigger) { t.Limits.RateMax = 1 }, "rate_per"},
		{"rate too high", func(t *Trigger) {
			t.Limits.RateMax, t.Limits.RatePer = 1001, contracts.Duration(time.Second)
		}, "rate_max"},
		{"too many actions", func(t *Trigger) { t.Actions = make([]ActionSpec, MaxActions+1) }, "at most"},
		{"unknown action", func(t *Trigger) { t.Actions = []ActionSpec{{Type: "nuke"}} }, "unknown or unavailable"},
		{"action validator", func(t *Trigger) { t.Actions = []ActionSpec{{Type: "webhook"}} }, "target"},
		{"action ok", func(t *Trigger) {
			t.Actions = []ActionSpec{{Type: "webhook", Params: map[string]any{"target": "x"}}, {Type: "create_event"}}
		}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tr := base()
			tc.mut(&tr)
			err := tr.Validate(acts)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if tr.Name != "t" || tr.Severity != "warning" || len(tr.Sources) != 1 {
					t.Fatalf("defaults not applied: %+v", tr)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestScopeMatch(t *testing.T) {
	info := SessionInfo{SessionID: "s1", AdapterID: "a1", DeviceID: "FGT-LAB-A", Groups: []string{"lab", "edge"}, Vendor: "Fortinet"}
	tests := []struct {
		name   string
		sc     Scope
		syslog bool
		host   string
		want   bool
	}{
		{"empty", Scope{}, false, "", true},
		{"session", Scope{SessionIDs: []string{"s1"}}, false, "", true},
		{"session miss", Scope{SessionIDs: []string{"s2"}}, false, "", false},
		{"adapter glob", Scope{AdapterIDs: []string{"a*"}}, false, "", true},
		{"adapter miss", Scope{AdapterIDs: []string{"b*"}}, false, "", false},
		{"device glob", Scope{DeviceIDs: []string{"FGT-*"}}, false, "", true},
		{"device miss", Scope{DeviceIDs: []string{"SW-*"}}, false, "", false},
		{"group", Scope{Groups: []string{"edge"}}, false, "", true},
		{"group miss", Scope{Groups: []string{"core"}}, false, "", false},
		{"vendor case", Scope{Vendors: []string{"fortinet"}}, false, "", true},
		{"vendor exact", Scope{Vendors: []string{"Fortinet"}}, false, "", true},
		{"vendor miss", Scope{Vendors: []string{"cisco"}}, false, "", false},
		{"syslog ignores session", Scope{SessionIDs: []string{"zzz"}}, true, "h", true},
		{"syslog host", Scope{SyslogHosts: []string{"192.0.2.*"}}, true, "192.0.2.5", true},
		{"syslog host miss", Scope{SyslogHosts: []string{"198.51.100.*"}}, true, "192.0.2.5", false},
		{"console ignores hosts", Scope{SyslogHosts: []string{"none"}}, false, "", true},
	}
	for _, tc := range tests {
		if got := scopeMatch(tc.sc, info, tc.host, tc.syslog); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestLimiter(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }
	type step struct {
		at   float64
		key  string
		want bool
	}
	tests := []struct {
		name  string
		lim   Limits
		steps []step
	}{
		{"unlimited", Limits{}, []step{{0, "a", true}, {0, "a", true}}},
		{"cooldown", Limits{Cooldown: contracts.Duration(10 * time.Second)}, []step{
			{0, "a", true}, {5, "a", false}, {9.9, "a", false}, {10, "a", true}, {11, "b", true}, {12, "b", false}}},
		{"debounce extends on suppressed matches", Limits{Debounce: contracts.Duration(2 * time.Second)}, []step{
			{0, "a", true}, {1, "a", false}, {2.5, "a", false}, {5, "a", true}}},
		{"rate", Limits{RateMax: 2, RatePer: contracts.Duration(10 * time.Second)}, []step{
			{0, "a", true}, {1, "a", true}, {2, "a", false}, {10.5, "a", true}, {11.5, "a", true}, {12, "a", false}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := newLimiter()
			for i, s := range tc.steps {
				if got := l.allow(tc.lim, s.key, at(s.at)); got != s.want {
					t.Fatalf("step %d (t=%v key=%s): got %v want %v", i, s.at, s.key, got, s.want)
				}
			}
		})
	}
}

func TestLimiterEviction(t *testing.T) {
	l := newLimiter()
	t0 := time.Now()
	for i := 0; i < maxLimiterKeys+10; i++ {
		l.allow(Limits{}, string(rune('a'+i%26))+time.Duration(i).String(), t0.Add(time.Duration(i)))
	}
	if len(l.keys) > maxLimiterKeys {
		t.Fatalf("keys = %d", len(l.keys))
	}
}

func TestRealClock(t *testing.T) {
	c := RealClock{}
	if time.Since(c.Now()) > time.Minute {
		t.Fatal("now")
	}
	done := make(chan struct{})
	c.AfterFunc(time.Millisecond, func() { close(done) })
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("AfterFunc did not fire")
	}
	stop := c.AfterFunc(time.Hour, func() {})
	if !stop() {
		t.Fatal("stop")
	}
}

func TestDefaultTriggersValidAndMatch(t *testing.T) {
	e, err := New(context.Background(), Config{Actions: []Action{EventAction{}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(e.List()) != len(DefaultTriggers()) {
		t.Fatalf("defaults not installed: %d", len(e.List()))
	}
	samples := map[string][]string{
		"builtin.kernel_panic": {"Kernel panic - not syncing: VFS: Unable to mount root fs", "BUG: unable to handle kernel NULL pointer"},
		"builtin.ha_failover":  {"HA state changed to master", "VRRP: transitioned to MASTER", "cluster failover initiated"},
		"builtin.link_down":    {"Interface GigabitEthernet0/1, changed state to down", "eth0: Link is Down", "port1 link down"},
		"builtin.crash":        {"Segmentation fault (core dumped)", "panic: runtime error: index out of range", "Traceback (most recent call last):"},
		"builtin.reboot":       {"The system is going down for reboot NOW!", "Rebooting...", "U-Boot 2023.01", "Starting kernel ..."},
	}
	negatives := []string{"login: ", "show interface status", "All links up", "uptime 3 days"}
	for _, tr := range DefaultTriggers() {
		m, err := compileCondition(tr.Condition)
		if err != nil {
			t.Fatalf("%s: %v", tr.ID, err)
		}
		for _, s := range samples[tr.ID] {
			if _, _, _, ok := m.match(s); !ok {
				t.Errorf("%s should match %q", tr.ID, s)
			}
		}
		for _, s := range negatives {
			if _, _, _, ok := m.match(s); ok {
				t.Errorf("%s should not match %q", tr.ID, s)
			}
		}
	}
}
