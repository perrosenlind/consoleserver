package risk

import (
	"sync"
	"testing"
	"time"
	_ "time/tzdata" // tests only: deterministic zones regardless of host
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock(t time.Time) *fakeClock { return &fakeClock{t: t} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func mustLoc(t *testing.T, name string) *time.Location {
	t.Helper()
	l, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestParseHHMM(t *testing.T) {
	tests := []struct {
		in   string
		want int
		ok   bool
	}{
		{"00:00", 0, true}, {"22:30", 1350, true}, {"24:00", 1440, true}, {"9:05", 545, true},
		{"24:01", 0, false}, {"25:00", 0, false}, {"12:60", 0, false}, {"12", 0, false},
		{"ab:cd", 0, false}, {"-1:00", 0, false}, {"12:5", 0, false},
	}
	for _, tt := range tests {
		got, err := parseHHMM(tt.in)
		if (err == nil) != tt.ok || got != tt.want {
			t.Errorf("parseHHMM(%q) = %d, %v", tt.in, got, err)
		}
	}
}

func TestCompileWindowErrors(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	bad := []Window{
		{},
		{ID: "w", TZ: "Mars/Olympus"},
		{ID: "w", Weekly: []WeeklySpan{{Days: []time.Weekday{1}, Start: "x", End: "01:00"}}},
		{ID: "w", Weekly: []WeeklySpan{{Days: []time.Weekday{1}, Start: "01:00", End: "x"}}},
		{ID: "w", Weekly: []WeeklySpan{{Start: "01:00", End: "02:00"}}},
		{ID: "w", Weekly: []WeeklySpan{{Days: []time.Weekday{7}, Start: "01:00", End: "02:00"}}},
		{ID: "w", OneOff: []Span{{Start: now, End: now}}},
	}
	for i, w := range bad {
		if _, err := compileWindow(w); err == nil {
			t.Errorf("%d: expected error", i)
		}
		if _, err := WindowActive(w, now); err == nil {
			t.Errorf("%d: WindowActive expected error", i)
		}
	}
}

type winCase struct {
	name string
	at   time.Time
	want bool
}

func runWindow(t *testing.T, w Window, cases []winCase) {
	t.Helper()
	for _, c := range cases {
		got, err := WindowActive(w, c.at)
		if err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("%s (%s): active=%v want %v", c.name, c.at.Format(time.RFC3339), got, c.want)
		}
	}
}

func TestWindowWeeklyAndOneOff(t *testing.T) {
	sto := mustLoc(t, "Europe/Stockholm")
	// 2026-11-24 is a Tuesday.
	w := Window{ID: "w", TZ: "Europe/Stockholm",
		Weekly: []WeeklySpan{{Days: []time.Weekday{time.Tuesday, time.Thursday}, Start: "02:00", End: "04:00"}},
		OneOff: []Span{{Start: time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC), End: time.Date(2026, 11, 25, 13, 0, 0, 0, time.UTC)}},
	}
	runWindow(t, w, []winCase{
		{"before", time.Date(2026, 11, 24, 1, 59, 59, 0, sto), false},
		{"start inclusive", time.Date(2026, 11, 24, 2, 0, 0, 0, sto), true},
		{"inside", time.Date(2026, 11, 24, 3, 30, 0, 0, sto), true},
		{"end exclusive", time.Date(2026, 11, 24, 4, 0, 0, 0, sto), false},
		{"other weekday", time.Date(2026, 11, 23, 3, 0, 0, 0, sto), false},
		{"thursday", time.Date(2026, 11, 26, 3, 0, 0, 0, sto), true},
		{"tz matters: 02:30 UTC is 03:30 local", time.Date(2026, 11, 24, 2, 30, 0, 0, time.UTC), true},
		{"tz matters: 03:30 UTC is 04:30 local", time.Date(2026, 11, 24, 3, 30, 0, 0, time.UTC), false},
		{"one-off start", time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC), true},
		{"one-off end exclusive", time.Date(2026, 11, 25, 13, 0, 0, 0, time.UTC), false},
	})
	runWindow(t, Window{ID: "empty"}, []winCase{{"no spans", time.Now(), false}})
	runWindow(t, Window{ID: "utc", Weekly: []WeeklySpan{{Days: []time.Weekday{time.Monday}, Start: "23:00", End: "24:00"}}}, []winCase{
		{"24:00 end inside", time.Date(2026, 11, 23, 23, 59, 0, 0, time.UTC), true},
		{"24:00 end exclusive", time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC), false},
	})
}

func TestWindowOvernight(t *testing.T) {
	sto := mustLoc(t, "Europe/Stockholm")
	// Fri 22:00 -> Sat 02:00. 2026-11-27 is a Friday.
	w := Window{ID: "w", TZ: "Europe/Stockholm",
		Weekly: []WeeklySpan{{Days: []time.Weekday{time.Friday}, Start: "22:00", End: "02:00"}}}
	runWindow(t, w, []winCase{
		{"fri 21:59", time.Date(2026, 11, 27, 21, 59, 0, 0, sto), false},
		{"fri 22:00", time.Date(2026, 11, 27, 22, 0, 0, 0, sto), true},
		{"fri 23:59", time.Date(2026, 11, 27, 23, 59, 59, 0, sto), true},
		{"sat 00:00", time.Date(2026, 11, 28, 0, 0, 0, 0, sto), true},
		{"sat 01:59", time.Date(2026, 11, 28, 1, 59, 59, 0, sto), true},
		{"sat 02:00", time.Date(2026, 11, 28, 2, 0, 0, 0, sto), false},
		{"sat 22:00 (sat not a start day)", time.Date(2026, 11, 28, 22, 0, 0, 0, sto), false},
		{"thu 23:00", time.Date(2026, 11, 26, 23, 0, 0, 0, sto), false},
	})
	// Start == End means a full 24h span.
	full := Window{ID: "f", Weekly: []WeeklySpan{{Days: []time.Weekday{time.Monday}, Start: "06:00", End: "06:00"}}}
	runWindow(t, full, []winCase{
		{"mon 06:00", time.Date(2026, 11, 23, 6, 0, 0, 0, time.UTC), true},
		{"tue 05:59", time.Date(2026, 11, 24, 5, 59, 0, 0, time.UTC), true},
		{"tue 06:00", time.Date(2026, 11, 24, 6, 0, 0, 0, time.UTC), false},
	})
}

func TestWindowDST(t *testing.T) {
	sto := mustLoc(t, "Europe/Stockholm")
	// Verify the calendar assumption: offsets change on these nights.
	_, before := time.Date(2026, 3, 29, 1, 0, 0, 0, sto).Zone()
	_, after := time.Date(2026, 3, 29, 4, 0, 0, 0, sto).Zone()
	if before != 3600 || after != 7200 {
		t.Fatalf("spring-forward not on 2026-03-29: %d -> %d", before, after)
	}
	_, before = time.Date(2026, 10, 25, 1, 0, 0, 0, sto).Zone()
	_, after = time.Date(2026, 10, 25, 4, 0, 0, 0, sto).Zone()
	if before != 7200 || after != 3600 {
		t.Fatalf("fall-back not on 2026-10-25: %d -> %d", before, after)
	}

	sun := []time.Weekday{time.Sunday}
	// Spring forward: Sun 01:00-04:00 local is only 2h of real time.
	spring := Window{ID: "s", TZ: "Europe/Stockholm", Weekly: []WeeklySpan{{Days: sun, Start: "01:00", End: "04:00"}}}
	start := time.Date(2026, 3, 29, 0, 0, 0, 0, time.UTC) // 01:00 CET
	runWindow(t, spring, []winCase{
		{"00:59 CET", start.Add(-time.Minute), false},
		{"01:00 CET", start, true},
		{"01:59 CET", start.Add(59 * time.Minute), true},
		{"03:00 CEST (1h real later)", start.Add(time.Hour), true},
		{"03:59 CEST", start.Add(time.Hour + 59*time.Minute), true},
		{"04:00 CEST (2h real later)", start.Add(2 * time.Hour), false},
	})
	// A bound inside the gap (02:30 does not exist) normalizes to 03:30 CEST.
	gap := Window{ID: "g", TZ: "Europe/Stockholm", Weekly: []WeeklySpan{{Days: sun, Start: "02:30", End: "05:00"}}}
	runWindow(t, gap, []winCase{
		{"03:29 CEST", time.Date(2026, 3, 29, 3, 29, 0, 0, sto), false},
		{"03:30 CEST", time.Date(2026, 3, 29, 3, 30, 0, 0, sto), true},
		{"04:59 CEST", time.Date(2026, 3, 29, 4, 59, 0, 0, sto), true},
	})
	// Fall back: Sun 01:00-04:00 local is 4h real; both 02:30s are inside.
	fall := Window{ID: "f", TZ: "Europe/Stockholm", Weekly: []WeeklySpan{{Days: sun, Start: "01:00", End: "04:00"}}}
	fstart := time.Date(2026, 10, 24, 23, 0, 0, 0, time.UTC) // 01:00 CEST
	runWindow(t, fall, []winCase{
		{"00:59 CEST", fstart.Add(-time.Minute), false},
		{"first 02:30 CEST", fstart.Add(90 * time.Minute), true},
		{"second 02:30 CET", fstart.Add(150 * time.Minute), true},
		{"03:59 CET", fstart.Add(239 * time.Minute), true},
		{"04:00 CET (4h real later)", fstart.Add(4 * time.Hour), false},
	})
	// Overnight window across the spring-forward night: Sat 22:00 -> Sun 06:00 (7h real).
	night := Window{ID: "n", TZ: "Europe/Stockholm", Weekly: []WeeklySpan{{Days: []time.Weekday{time.Saturday}, Start: "22:00", End: "06:00"}}}
	nstart := time.Date(2026, 3, 28, 21, 0, 0, 0, time.UTC) // Sat 22:00 CET
	runWindow(t, night, []winCase{
		{"sat 21:59", nstart.Add(-time.Minute), false},
		{"sat 22:00", nstart, true},
		{"6h59 real later = sun 05:59 CEST", nstart.Add(6*time.Hour + 59*time.Minute), true},
		{"7h real later = sun 06:00 CEST", nstart.Add(7 * time.Hour), false},
	})
}
