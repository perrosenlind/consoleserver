package schedule

import (
	"strings"
	"testing"
	"time"

	_ "time/tzdata" // DST tests must not depend on host zoneinfo
)

func mustLoc(t *testing.T, name string) *time.Location {
	t.Helper()
	l, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestParseCronErrors(t *testing.T) {
	for _, s := range []string{"", "* * *", "* * * * * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8",
		"*/0 * * * *", "*/99 * * * *", "5-1 * * * *", "a * * * *", "* * * FOO *", "1,,2 * * * *", "@sometimes", "1-x * * * *",
		strings.Repeat("1,", 200) + "1 * * * *"} {
		if _, err := ParseCron(s); err == nil {
			t.Errorf("%q should fail", s)
		}
	}
}

func TestCronNextUTC(t *testing.T) {
	base := time.Date(2026, 1, 15, 10, 30, 0, 0, time.UTC) // Thursday
	cases := []struct {
		spec string
		want time.Time
	}{
		{"* * * * *", time.Date(2026, 1, 15, 10, 31, 0, 0, time.UTC)},
		{"*/15 * * * *", time.Date(2026, 1, 15, 10, 45, 0, 0, time.UTC)},
		{"0 * * * *", time.Date(2026, 1, 15, 11, 0, 0, 0, time.UTC)},
		{"@hourly", time.Date(2026, 1, 15, 11, 0, 0, 0, time.UTC)},
		{"@daily", time.Date(2026, 1, 16, 0, 0, 0, 0, time.UTC)},
		{"@midnight", time.Date(2026, 1, 16, 0, 0, 0, 0, time.UTC)},
		{"@weekly", time.Date(2026, 1, 18, 0, 0, 0, 0, time.UTC)},
		{"@monthly", time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)},
		{"@yearly", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
		{"@ANNUALLY", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
		{"30 10 * * *", time.Date(2026, 1, 16, 10, 30, 0, 0, time.UTC)},
		{"15 9-17/4 * * MON-FRI", time.Date(2026, 1, 15, 13, 15, 0, 0, time.UTC)},
		{"0 0 * * 7", time.Date(2026, 1, 18, 0, 0, 0, 0, time.UTC)},
		{"0 0 * * sun", time.Date(2026, 1, 18, 0, 0, 0, 0, time.UTC)},
		{"0 0 29 2 *", time.Date(2028, 2, 29, 0, 0, 0, 0, time.UTC)},
		{"0 0 1 JAN-MAR *", time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)},
		{"0 12 13 * 5", time.Date(2026, 1, 16, 12, 0, 0, 0, time.UTC)}, // dom OR dow: next Friday
		{"0 12 ? * 5", time.Date(2026, 1, 16, 12, 0, 0, 0, time.UTC)},
		{"*/20 * * * * *", time.Date(2026, 1, 15, 10, 30, 20, 0, time.UTC)},
		{"5 0 0 1 1 *", time.Date(2027, 1, 1, 0, 0, 5, 0, time.UTC)},
		{"0 5/20 * * * *", time.Date(2026, 1, 15, 10, 45, 0, 0, time.UTC)},
		{"0 0 31 * *", time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC)},
		{"0 0 31 4 *", time.Time{}}, // never
		{"59 23 31 12 *", time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)},
	}
	for _, c := range cases {
		cr, err := ParseCron(c.spec)
		if err != nil {
			t.Fatalf("%s: %v", c.spec, err)
		}
		if got := cr.Next(base, nil); !got.Equal(c.want) {
			t.Errorf("%s: got %v want %v", c.spec, got, c.want)
		}
		if cr.String() != c.spec {
			t.Fatal("String")
		}
	}
}

func TestCronTimezone(t *testing.T) {
	sto := mustLoc(t, "Europe/Stockholm")
	c, _ := ParseCron("0 9 * * *")
	got := c.Next(time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC), sto)
	if want := time.Date(2026, 1, 15, 8, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("%v", got)
	}
	got = c.Next(time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC), sto)
	if want := time.Date(2026, 6, 15, 7, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("summer %v", got)
	}
	if got.Location() != time.UTC {
		t.Fatal("Next must return UTC")
	}
}

// America/New_York 2026: spring forward Mar 8 02:00 EST -> 03:00 EDT,
// fall back Nov 1 02:00 EDT -> 01:00 EST.
func TestCronDST(t *testing.T) {
	ny := mustLoc(t, "America/New_York")
	seq := func(spec string, from time.Time, n int) []time.Time {
		c, err := ParseCron(spec)
		if err != nil {
			t.Fatal(err)
		}
		var out []time.Time
		for i := 0; i < n; i++ {
			from = c.Next(from, ny)
			out = append(out, from)
		}
		return out
	}
	utc := func(y int, m time.Month, d, h, mi int) time.Time { return time.Date(y, m, d, h, mi, 0, 0, time.UTC) }
	check := func(name string, got, want []time.Time) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s: %v", name, got)
		}
		for i := range want {
			if !got[i].Equal(want[i]) {
				t.Fatalf("%s[%d]: got %v (%v) want %v", name, i, got[i], got[i].In(ny), want[i])
			}
		}
	}
	// Fixed time inside the spring-forward gap runs once, at the end of the gap.
	got := seq("30 2 * * *", utc(2026, 3, 7, 0, 0), 3)
	check("spring fixed 02:30", got, []time.Time{
		utc(2026, 3, 7, 7, 30), // Mar 7 02:30 EST
		utc(2026, 3, 8, 7, 0),  // Mar 8 02:30 does not exist -> 03:00 EDT
		utc(2026, 3, 9, 6, 30), // Mar 9 02:30 EDT
	})
	// Every 30 minutes (hour "*") simply skips the missing hour.
	check("spring every 30m", seq("*/30 * * * *", utc(2026, 3, 8, 6, 0), 4), []time.Time{
		utc(2026, 3, 8, 6, 30), // 01:30 EST
		utc(2026, 3, 8, 7, 0),  // 03:00 EDT
		utc(2026, 3, 8, 7, 30), // 03:30 EDT
		utc(2026, 3, 8, 8, 0),
	})
	// Fixed time in the repeated hour runs once (first occurrence).
	check("fall fixed 01:30", seq("30 1 * * *", utc(2026, 10, 31, 12, 0), 2), []time.Time{
		utc(2026, 11, 1, 5, 30), // 01:30 EDT
		utc(2026, 11, 2, 6, 30), // Nov 2 01:30 EST
	})
	// Every 30 minutes runs in both occurrences of the repeated hour.
	check("fall every 30m", seq("*/30 * * * *", utc(2026, 11, 1, 5, 0), 5), []time.Time{
		utc(2026, 11, 1, 5, 30), // 01:30 EDT
		utc(2026, 11, 1, 6, 0),  // 01:00 EST
		utc(2026, 11, 1, 6, 30), // 01:30 EST
		utc(2026, 11, 1, 7, 0),  // 02:00 EST
		utc(2026, 11, 1, 7, 30),
	})
	// Hourly at :00 keeps a 1-hour real cadence through the fall-back.
	check("fall hourly", seq("0 * * * *", utc(2026, 11, 1, 4, 30), 3), []time.Time{
		utc(2026, 11, 1, 5, 0), utc(2026, 11, 1, 6, 0), utc(2026, 11, 1, 7, 0),
	})
	// Several fixed times in the gap collapse into one run.
	check("spring fixed list", seq("0,15,45 2 * * *", utc(2026, 3, 8, 6, 0), 2), []time.Time{
		utc(2026, 3, 8, 7, 0), utc(2026, 3, 9, 6, 0),
	})
	// Seconds field near a transition.
	check("seconds", seq("0,30 59 1 * * *", utc(2026, 3, 8, 6, 0), 2), []time.Time{
		time.Date(2026, 3, 8, 6, 59, 0, 0, time.UTC), time.Date(2026, 3, 8, 6, 59, 30, 0, time.UTC),
	})
}

func TestInstants(t *testing.T) {
	ny := mustLoc(t, "America/New_York")
	v, _ := instants(time.Date(2026, 11, 1, 1, 30, 0, 0, time.UTC), ny)
	if len(v) != 2 || v[1].Sub(v[0]) != time.Hour {
		t.Fatal(v)
	}
	v, gap := instants(time.Date(2026, 3, 8, 2, 30, 0, 0, time.UTC), ny)
	if len(v) != 0 || !gap.Equal(time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC)) {
		t.Fatal(v, gap)
	}
	v, _ = instants(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), ny)
	if len(v) != 1 {
		t.Fatal(v)
	}
}
