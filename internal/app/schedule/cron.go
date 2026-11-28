package schedule

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Cron is a parsed cron expression.
//
// Syntax: 5 fields "min hour dom month dow" or 6 fields with leading
// seconds "sec min hour dom month dow". Each field accepts "*", "?" (dom and
// dow only), numbers, ranges "a-b", steps "*/n", "a-b/n", "a/n", and comma
// lists. Months accept JAN..DEC, weekdays SUN..SAT (0 or 7 = Sunday).
// Descriptors: @yearly, @annually, @monthly, @weekly, @daily, @midnight,
// @hourly. When both dom and dow are restricted a day matches either (Vixie
// cron semantics).
//
// Daylight-saving behaviour (evaluated in the schedule's time zone):
//   - Expressions whose hour field is "*" are matched on real instants: in a
//     repeated (fall-back) hour they fire in both occurrences, and wall times
//     skipped by spring-forward simply do not occur.
//   - Expressions with restricted hours fire once per wall-clock time: a
//     repeated time fires only on its first occurrence, and a time inside a
//     spring-forward gap fires once at the end of the gap (e.g. 02:30 → 03:00).
type Cron struct {
	src                          string
	sec, min, hour, dom, mon, dw uint64
	domStar, dowStar, hourStar   bool
}

var descriptors = map[string]string{
	"@yearly":   "0 0 0 1 1 *",
	"@annually": "0 0 0 1 1 *",
	"@monthly":  "0 0 0 1 * *",
	"@weekly":   "0 0 0 * * 0",
	"@daily":    "0 0 0 * * *",
	"@midnight": "0 0 0 * * *",
	"@hourly":   "0 0 * * * *",
}

var monthNames = map[string]int{"JAN": 1, "FEB": 2, "MAR": 3, "APR": 4, "MAY": 5, "JUN": 6, "JUL": 7, "AUG": 8, "SEP": 9, "OCT": 10, "NOV": 11, "DEC": 12}
var dowNames = map[string]int{"SUN": 0, "MON": 1, "TUE": 2, "WED": 3, "THU": 4, "FRI": 5, "SAT": 6}

// ParseCron parses a cron expression.
func ParseCron(spec string) (*Cron, error) {
	s := strings.TrimSpace(spec)
	if len(s) > 256 {
		return nil, fmt.Errorf("cron: expression too long")
	}
	if strings.HasPrefix(s, "@") {
		d, ok := descriptors[strings.ToLower(s)]
		if !ok {
			return nil, fmt.Errorf("cron: unknown descriptor %q", s)
		}
		s = d
	}
	f := strings.Fields(s)
	switch len(f) {
	case 5:
		f = append([]string{"0"}, f...)
	case 6:
	default:
		return nil, fmt.Errorf("cron: expected 5 or 6 fields, got %d", len(f))
	}
	c := &Cron{src: spec}
	var err error
	if c.sec, _, err = parseField(f[0], 0, 59, nil, false); err != nil {
		return nil, fmt.Errorf("cron seconds: %w", err)
	}
	if c.min, _, err = parseField(f[1], 0, 59, nil, false); err != nil {
		return nil, fmt.Errorf("cron minutes: %w", err)
	}
	if c.hour, c.hourStar, err = parseField(f[2], 0, 23, nil, false); err != nil {
		return nil, fmt.Errorf("cron hours: %w", err)
	}
	if c.dom, c.domStar, err = parseField(f[3], 1, 31, nil, true); err != nil {
		return nil, fmt.Errorf("cron day-of-month: %w", err)
	}
	if c.mon, _, err = parseField(f[4], 1, 12, monthNames, false); err != nil {
		return nil, fmt.Errorf("cron month: %w", err)
	}
	if c.dw, c.dowStar, err = parseField(f[5], 0, 7, dowNames, true); err != nil {
		return nil, fmt.Errorf("cron day-of-week: %w", err)
	}
	if c.dw&(1<<7) != 0 {
		c.dw |= 1
		c.dw &^= 1 << 7
	}
	return c, nil
}

// String returns the original expression.
func (c *Cron) String() string { return c.src }

func parseField(f string, lo, hi int, names map[string]int, question bool) (uint64, bool, error) {
	if f == "*" || (question && f == "?") {
		var b uint64
		for i := lo; i <= hi; i++ {
			b |= 1 << i
		}
		return b, true, nil
	}
	var bits uint64
	for _, part := range strings.Split(f, ",") {
		if part == "" {
			return 0, false, fmt.Errorf("empty list element in %q", f)
		}
		rng, stepStr, hasStep := strings.Cut(part, "/")
		step := 1
		if hasStep {
			n, err := strconv.Atoi(stepStr)
			if err != nil || n < 1 || n > hi-lo+1 {
				return 0, false, fmt.Errorf("bad step %q", stepStr)
			}
			step = n
		}
		var a, b int
		switch {
		case rng == "*":
			a, b = lo, hi
		default:
			x, y, isRange := strings.Cut(rng, "-")
			var err error
			if a, err = value(x, names); err != nil {
				return 0, false, err
			}
			b = a
			if isRange {
				if b, err = value(y, names); err != nil {
					return 0, false, err
				}
			} else if hasStep {
				b = hi
			}
		}
		if a < lo || b > hi || a > b {
			return 0, false, fmt.Errorf("value out of range %d-%d in %q", lo, hi, part)
		}
		for i := a; i <= b; i += step {
			bits |= 1 << i
		}
	}
	return bits, false, nil
}

func value(s string, names map[string]int) (int, error) {
	if n, ok := names[strings.ToUpper(s)]; ok {
		return n, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("bad value %q", s)
	}
	return n, nil
}

func (c *Cron) dayMatch(t time.Time) bool {
	dom := c.dom&(1<<t.Day()) != 0
	dow := c.dw&(1<<int(t.Weekday())) != 0
	if c.domStar || c.dowStar {
		return dom && dow
	}
	return dom || dow
}

// nextCivil returns the smallest civil time >= t (a UTC-labelled wall clock)
// matching the expression, or zero if none within 5 years.
func (c *Cron) nextCivil(t time.Time) time.Time {
	t = t.Truncate(time.Second)
	limit := t.Year() + 5
wrap:
	if t.Year() > limit {
		return time.Time{}
	}
	for c.mon&(1<<int(t.Month())) == 0 {
		t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, time.UTC)
		if t.Month() == time.January {
			goto wrap
		}
	}
	for !c.dayMatch(t) {
		t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, time.UTC)
		if t.Day() == 1 {
			goto wrap
		}
	}
	for c.hour&(1<<t.Hour()) == 0 {
		t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, time.UTC)
		if t.Hour() == 0 {
			goto wrap
		}
	}
	for c.min&(1<<t.Minute()) == 0 {
		t = t.Truncate(time.Minute).Add(time.Minute)
		if t.Minute() == 0 {
			goto wrap
		}
	}
	for c.sec&(1<<t.Second()) == 0 {
		t = t.Add(time.Second)
		if t.Second() == 0 {
			goto wrap
		}
	}
	return t
}

func civil(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.UTC)
}

// instants maps a civil time in loc to the real instants that show it
// (two in a fall-back overlap, none in a spring-forward gap). For a gap it
// also returns the instant the gap ends.
func instants(cv time.Time, loc *time.Location) (valid []time.Time, gapEnd time.Time) {
	seen := map[int]bool{}
	var firstOff int
	for i, probe := range []time.Time{cv.Add(-12 * time.Hour), cv.Add(12 * time.Hour)} {
		_, off := probe.In(loc).Zone()
		if i == 0 {
			firstOff = off
		}
		if seen[off] {
			continue
		}
		seen[off] = true
		inst := cv.Add(-time.Duration(off) * time.Second)
		if civil(inst.In(loc)).Equal(cv) {
			valid = append(valid, inst.UTC())
		}
	}
	sort.Slice(valid, func(i, j int) bool { return valid[i].Before(valid[j]) })
	if len(valid) == 0 {
		inst := cv.Add(-time.Duration(firstOff) * time.Second)
		start, _ := inst.In(loc).ZoneBounds()
		gapEnd = start.UTC()
	}
	return valid, gapEnd
}

const maxOffsetDelta = 3 * time.Hour

// Next returns the first activation strictly after `after`, evaluated in
// loc (nil = UTC), as a UTC time; zero if none within 5 years.
func (c *Cron) Next(after time.Time, loc *time.Location) time.Time {
	if loc == nil {
		loc = time.UTC
	}
	a := after.In(loc)
	// Fast path: no zone transition anywhere near.
	start, end := a.ZoneBounds()
	if (start.IsZero() || start.Before(after.Add(-2*maxOffsetDelta))) && (end.IsZero() || end.After(after.Add(2*maxOffsetDelta))) {
		cv := c.nextCivil(civil(a).Add(time.Second))
		if cv.IsZero() {
			return time.Time{}
		}
		_, off := a.Zone()
		inst := cv.Add(-time.Duration(off) * time.Second).UTC()
		if end.IsZero() || inst.Before(end) {
			return inst
		}
	}
	var best time.Time
	cv := c.nextCivil(civil(a).Add(-maxOffsetDelta))
	for i := 0; i < 200000 && !cv.IsZero(); i++ {
		if !best.IsZero() && cv.After(civil(best.In(loc)).Add(maxOffsetDelta)) {
			break
		}
		valid, gapEnd := instants(cv, loc)
		var cands []time.Time
		switch {
		case c.hourStar:
			cands = valid
		case len(valid) > 0:
			cands = valid[:1]
		default:
			cands = []time.Time{gapEnd}
		}
		for _, inst := range cands {
			if inst.After(after) && (best.IsZero() || inst.Before(best)) {
				best = inst
			}
		}
		cv = c.nextCivil(cv.Add(time.Second))
	}
	return best
}
