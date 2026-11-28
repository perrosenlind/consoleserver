package pcapconv

import (
	"io"
	"regexp"
	"strings"
	"time"
)

// CiscoIOSXE parses "show monitor capture <name> buffer dump" (and the hex
// part of "buffer detailed") output from Cisco IOS-XE Embedded Packet
// Capture. No device samples were available; the parser is deliberately
// tolerant and accepts:
//
//	 0                                          packet index line
//	  0000:  01005E00 00020000 0C07AC1D 080045C0   ..^...........E.
//	0000  00 50 56 8d 7a 6a 00 50  56 8d cb 11 08 00 45 00   .PV.zj.PV.....E.
//	  1   0.000123 192.0.2.1 -> 198.51.100.2 ICMP 114 Echo (ping) request
//	  Arrival Time: May  1, 2024 10:00:00.123456000 UTC
//
// Hex groups of 2, 4 or 8 digits are accepted. Brief summary lines give a
// relative time (added to Options.BaseTime); Arrival Time lines give an
// absolute one. Otherwise packets get BaseTime + n µs. EPC captures L2
// frames, but the link layer is still detected per packet.
type CiscoIOSXE struct{}

// ID implements Parser.
func (CiscoIOSXE) ID() string { return "cisco.iosxe.epc" }

// Vendor implements Parser.
func (CiscoIOSXE) Vendor() string { return "Cisco IOS-XE" }

var (
	ciscoIndexRe   = regexp.MustCompile(`^\s*\d+\s*$`)
	ciscoSummaryRe = regexp.MustCompile(`^\s*\d+\s+(\d+\.\d+)\s+\S+\s+(->|→)\s+\S+`)
	ciscoArrivalRe = regexp.MustCompile(`^\s*Arrival Time:\s+(\w{3})\s+(\d{1,2}),\s+(\d{4})\s+(\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s*(\S+)?`)
	ciscoWordRowRe = regexp.MustCompile(`^\s*[0-9A-Fa-f]{4}:\s+[0-9A-Fa-f]{8}(\s|$)`)
	ciscoByteRowRe = regexp.MustCompile(`^[0-9a-fA-F]{4}  [0-9a-fA-F]{2} [0-9a-fA-F]{2} `)
)

// parseArrival parses an "Arrival Time:" line. Zone abbreviations other
// than UTC/GMT are interpreted in Options.Location.
func parseArrival(m []string, loc *time.Location) (time.Time, bool) {
	zone := m[5]
	if zone != "" && zone != "UTC" && zone != "GMT" {
		zone = ""
	}
	if zone != "" {
		loc = time.UTC
	}
	clock := m[4]
	t, err := time.ParseInLocation("Jan 2 2006 15:04:05.999999999", m[1]+" "+m[2]+" "+m[3]+" "+clock, loc)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// Detect implements Parser.
func (CiscoIOSXE) Detect(sample []byte) float64 {
	var words, bytesRows, banner int
	for _, l := range sampleLines(sample, 2000) {
		switch {
		case ciscoWordRowRe.MatchString(l):
			words++
		case ciscoByteRowRe.MatchString(l):
			bytesRows++
		case strings.Contains(l, "monitor capture") || strings.Contains(l, "buffer dump"):
			banner++
		}
	}
	score := 0.0
	if words > 0 {
		score += 0.6
	}
	if bytesRows > 0 {
		score += 0.4
	}
	if banner > 0 {
		score += 0.3
	}
	return clamp01(score)
}

// Parse implements Parser.
func (CiscoIOSXE) Parse(r io.Reader, w Writer, opts Options) (Stats, error) {
	var st Stats
	opts = opts.withDefaults()
	a := newAssembler(w, opts, &st)
	conv0 := conversions(w)
	lr := newLineReader(r, &st)
	a.lr = lr
	for {
		l, err := lr.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return st, err
		}
		if off, rest, ok := parseOffset(l, offsetColon|offsetSpaces); ok {
			if err := a.row(off, rest); err != nil {
				return st, err
			}
			continue
		}
		if isNoise(l) {
			continue
		}
		switch {
		case ciscoIndexRe.MatchString(l):
			err = a.header(meta{})
		case ciscoSummaryRe.MatchString(l):
			m := ciscoSummaryRe.FindStringSubmatch(l)
			md := meta{}
			if d, ok := parseSeconds(m[1]); ok {
				md.ts, md.hasTS = opts.BaseTime.Add(d).UTC(), true
			}
			err = a.header(md)
		case ciscoArrivalRe.MatchString(l):
			if t, ok := parseArrival(ciscoArrivalRe.FindStringSubmatch(l), opts.Location); ok {
				a.setTime(t)
			}
		default:
			a.cont(l)
		}
		if err != nil {
			return st, err
		}
	}
	return st, a.finish(conv0)
}
