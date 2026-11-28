package risk

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// WeeklySpan is a recurring wall-clock span starting on each of Days.
// Start/End are "HH:MM" (End may be "24:00"); End <= Start means the span
// ends on the following day (overnight).
type WeeklySpan struct {
	Days  []time.Weekday `json:"days"`
	Start string         `json:"start"`
	End   string         `json:"end"`
}

// Span is a one-off absolute interval [Start, End).
type Span struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Window is a maintenance window (§45).
type Window struct {
	ID     string       `json:"id"`
	Name   string       `json:"name,omitempty"`
	TZ     string       `json:"tz,omitempty"` // IANA zone; "" = UTC
	Weekly []WeeklySpan `json:"weekly,omitempty"`
	OneOff []Span       `json:"one_off,omitempty"`
}

type weekly struct {
	days       [7]bool
	sMin, eMin int // minutes since midnight
	overnight  bool
}

type compiledWindow struct {
	id     string
	loc    *time.Location
	weekly []weekly
	oneOff []Span
}

// parseHHMM parses "HH:MM" into minutes since midnight (0..1440).
func parseHHMM(s string) (int, error) {
	h, m, ok := strings.Cut(s, ":")
	if !ok {
		return 0, fmt.Errorf("risk: invalid time %q (want HH:MM)", s)
	}
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if err1 != nil || err2 != nil || hh < 0 || hh > 24 || mm < 0 || mm > 59 || (hh == 24 && mm != 0) || len(m) != 2 {
		return 0, fmt.Errorf("risk: invalid time %q (want HH:MM)", s)
	}
	return hh*60 + mm, nil
}

func compileWindow(w Window) (*compiledWindow, error) {
	if w.ID == "" {
		return nil, fmt.Errorf("risk: window without id")
	}
	loc := time.UTC
	if w.TZ != "" {
		l, err := time.LoadLocation(w.TZ)
		if err != nil {
			return nil, fmt.Errorf("risk: window %q: %w", w.ID, err)
		}
		loc = l
	}
	cw := &compiledWindow{id: w.ID, loc: loc}
	for _, ws := range w.Weekly {
		s, err := parseHHMM(ws.Start)
		if err != nil {
			return nil, fmt.Errorf("risk: window %q: %w", w.ID, err)
		}
		e, err := parseHHMM(ws.End)
		if err != nil {
			return nil, fmt.Errorf("risk: window %q: %w", w.ID, err)
		}
		if len(ws.Days) == 0 {
			return nil, fmt.Errorf("risk: window %q: weekly span without days", w.ID)
		}
		cs := weekly{sMin: s, eMin: e, overnight: e <= s}
		for _, d := range ws.Days {
			if d < time.Sunday || d > time.Saturday {
				return nil, fmt.Errorf("risk: window %q: invalid weekday %d", w.ID, d)
			}
			cs.days[d] = true
		}
		cw.weekly = append(cw.weekly, cs)
	}
	for _, sp := range w.OneOff {
		if !sp.End.After(sp.Start) {
			return nil, fmt.Errorf("risk: window %q: one-off span ends before it starts", w.ID)
		}
		cw.oneOff = append(cw.oneOff, sp)
	}
	return cw, nil
}

// active reports whether t falls inside the window.
func (w *compiledWindow) active(t time.Time) bool {
	for _, sp := range w.oneOff {
		if !t.Before(sp.Start) && t.Before(sp.End) {
			return true
		}
	}
	if len(w.weekly) == 0 {
		return false
	}
	lt := t.In(w.loc)
	y, m, d := lt.Date()
	for back := 0; back <= 1; back++ {
		day := time.Date(y, m, d-back, 0, 0, 0, 0, w.loc)
		wd := day.Weekday()
		for i := range w.weekly {
			ws := &w.weekly[i]
			if !ws.days[wd] {
				continue
			}
			if back == 1 && !ws.overnight {
				continue
			}
			start := time.Date(y, m, d-back, 0, ws.sMin, 0, 0, w.loc)
			endDay := d - back
			if ws.overnight {
				endDay++
			}
			end := time.Date(y, m, endDay, 0, ws.eMin, 0, 0, w.loc)
			if !t.Before(start) && t.Before(end) {
				return true
			}
		}
	}
	return false
}

// WindowActive reports whether a single window definition is open at t
// (convenience for UIs and tests; the engine uses compiled windows).
func WindowActive(w Window, t time.Time) (bool, error) {
	cw, err := compileWindow(w)
	if err != nil {
		return false, err
	}
	return cw.active(t), nil
}
