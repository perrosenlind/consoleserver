package pcapconv

import (
	"io"
	"regexp"
	"strings"
	"time"
)

// Tcpdump parses tcpdump -x/-xx/-X/-XX output (also as printed by many
// Linux-based appliances):
//
//	10:00:00.123456 IP 192.0.2.1.443 > 198.51.100.2.51514: Flags [P.], ...
//		0x0000:  4500 0034 1c46 4000 4006 b1e6 c000 0201  E..4.F@.@.......
//
// Timestamps: time of day (default; date from Options.BaseTime in
// Options.Location, rolled forward a day when time goes backwards by more
// than 12h), -tt epoch seconds, -tttt "YYYY-MM-DD hh:mm:ss.frac", or none
// (-t; BaseTime + n µs). -ttt/-ttttt deltas are read as time of day (gap).
// With -i any, "eth0 In"/"Out" after the timestamp sets interface and
// direction. -x/-X start at the network header, -xx/-XX at the link header
// (Ethernet or Linux cooked v1), detected per packet.
type Tcpdump struct{}

// ID implements Parser.
func (Tcpdump) ID() string { return "tcpdump.hex" }

// Vendor implements Parser.
func (Tcpdump) Vendor() string { return "Generic (tcpdump)" }

var (
	tdTSRe    = regexp.MustCompile(`^(?:(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,9})?)|(\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?)|(\d{9,}\.\d{1,9}))\s+(.*)$`)
	tdIfDirRe = regexp.MustCompile(`^([A-Za-z][\w.\-:@]*)\s+(In|Out|M|B|P)\s+`)
	tdRowRe   = regexp.MustCompile(`^\s+0x[0-9a-f]{4}:  `)
	tdFlowRe  = regexp.MustCompile(`^(IP6?|ARP|IPv4|IPv6|STP|LLDP|[0-9a-f]{2}(:[0-9a-f]{2}){5}) `)
)

type tdClock struct {
	o    *Options
	last time.Time
	day  time.Time
}

// parse parses a tcpdump timestamp match.
func (c *tdClock) parse(m []string) (time.Time, bool) {
	switch {
	case m[1] != "":
		t, err := time.ParseInLocation("2006-01-02 15:04:05.999999999", m[1], c.o.Location)
		return t.UTC(), err == nil
	case m[2] != "":
		if c.day.IsZero() {
			b := c.o.BaseTime.In(c.o.Location)
			c.day = time.Date(b.Year(), b.Month(), b.Day(), 0, 0, 0, 0, c.o.Location)
		}
		d, ok := parseClock(m[2])
		if !ok {
			return time.Time{}, false
		}
		t := c.day.Add(d)
		if !c.last.IsZero() && t.Before(c.last.Add(-12*time.Hour)) {
			c.day = c.day.AddDate(0, 0, 1)
			t = c.day.Add(d)
		}
		c.last = t
		return t.UTC(), true
	case m[3] != "":
		d, ok := parseSeconds(m[3])
		return time.Unix(0, 0).Add(d).UTC(), ok
	}
	return time.Time{}, false
}

// parseClock parses "hh:mm:ss.frac" into the offset since midnight.
func parseClock(s string) (time.Duration, bool) {
	if len(s) < 8 || s[2] != ':' || s[5] != ':' {
		return 0, false
	}
	h, m := int(s[0]-'0')*10+int(s[1]-'0'), int(s[3]-'0')*10+int(s[4]-'0')
	if h > 23 || m > 59 {
		return 0, false
	}
	sec, ok := parseSeconds(s[6:])
	if !ok || sec >= 61*time.Second {
		return 0, false
	}
	return time.Duration(h)*time.Hour + time.Duration(m)*time.Minute + sec, true
}

func tdMeta(rest string) meta {
	var md meta
	if m := tdIfDirRe.FindStringSubmatch(rest); m != nil {
		md.iface = m[1]
		switch m[2] {
		case "In", "B", "M":
			md.dir = DirIn
		case "Out":
			md.dir = DirOut
		}
	}
	return md
}

// Detect implements Parser.
func (Tcpdump) Detect(sample []byte) float64 {
	var rows, flows, arrows, banner int
	for _, l := range sampleLines(sample, 2000) {
		switch {
		case tdRowRe.MatchString(l):
			rows++
		case strings.HasPrefix(l, "tcpdump: ") || strings.HasPrefix(l, "listening on ") || strings.HasPrefix(l, "reading from file"):
			banner++
		case strings.Contains(l, " > ") && (strings.Contains(l, "IP ") || strings.Contains(l, "IP6 ") || strings.Contains(l, "Flags [") || strings.Contains(l, "ARP, ")):
			flows++
		case strings.Contains(l, " -> "):
			arrows++
		}
	}
	score := 0.0
	if rows > 0 {
		score += 0.5
	}
	if flows > 0 {
		score += 0.35
	}
	if banner > 0 {
		score += 0.2
	}
	if arrows > flows {
		score -= 0.3
	}
	return clamp01(score)
}

// Parse implements Parser.
func (Tcpdump) Parse(r io.Reader, w Writer, opts Options) (Stats, error) {
	var st Stats
	opts = opts.withDefaults()
	a := newAssembler(w, opts, &st)
	conv0 := conversions(w)
	lr := newLineReader(r, &st)
	a.lr = lr
	clk := &tdClock{o: &opts}
	for {
		l, err := lr.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return st, err
		}
		if off, rest, ok := parseOffset(l, offset0x); ok {
			if err := a.row(off, rest); err != nil {
				return st, err
			}
			continue
		}
		if isNoise(l) {
			continue
		}
		if m := tdTSRe.FindStringSubmatch(l); m != nil {
			md := tdMeta(m[4])
			md.ts, md.hasTS = clk.parse(m)
			if err := a.header(md); err != nil {
				return st, err
			}
			continue
		}
		// Headers without timestamps (-t) start with a protocol or MAC
		// address, which a wrapped fragment of hex digits cannot.
		if !isSpace(l[0]) && tdFlowRe.MatchString(tdStripIf(l)) {
			if err := a.header(tdMeta(l)); err != nil {
				return st, err
			}
			continue
		}
		a.cont(l)
	}
	return st, a.finish(conv0)
}

// tdStripIf removes a leading "eth0 In " so the flow pattern can match.
func tdStripIf(l string) string {
	if loc := tdIfDirRe.FindStringIndex(l); loc != nil {
		return l[loc[1]:]
	}
	return l
}
