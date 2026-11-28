package pcapconv

import (
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// FortiGate parses "diagnose sniffer packet <intf> '<filter>' <verbose>
// <count> <tsformat>" output.
//
// Header lines (one per packet) look like
//
//	2024-05-01 10:00:00.123456 port1 in 192.0.2.1.443 -> 198.51.100.2.51514: psh 12345 ack 678
//	0.918957 port1 out 192.0.2.1 -> 198.51.100.2: icmp: echo reply
//	192.0.2.1.443 -> 198.51.100.2.51514: psh 12345 ack 678
//
// with an absolute timestamp (tsformat "a" = UTC or "l" = local, see
// Options.Location), a relative one (default or "r", added to
// Options.BaseTime) or none (BaseTime + n µs). Interface and direction are
// present for verbosity 4-6. Verbosity 2/3/5/6 add hex rows
//
//	0x0000	 4500 0034 1c46 4000 4006 b1e6 c000 0201	E..4.F@.@.......
//
// that start at the IP header or, for 3/6 on interfaces that have one, at
// the Ethernet header; this is detected per packet. Verbosity 1/4 output
// has no bytes and yields SkipNoData for every header.
type FortiGate struct{}

// ID implements Parser.
func (FortiGate) ID() string { return "fortigate.sniffer" }

// Vendor implements Parser.
func (FortiGate) Vendor() string { return "Fortinet FortiGate" }

var (
	fgHeaderRe    = regexp.MustCompile(`^(?:(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?)|(\d+\.\d{6,9}))?\s*(?:([A-Za-z][\w.\-:/@]*)\s+(in|out|--)\s+)?(\S.*)$`)
	fgFlowRe      = regexp.MustCompile(`^[0-9A-Fa-f:.]+ -> [0-9A-Fa-f:.]+|^arp (who-has|reply)\b`)
	fgIfacesRe    = regexp.MustCompile(`^interfaces=\[([^\]]*)\]`)
	fgRowTabRe    = regexp.MustCompile(`^0x[0-9a-fA-F]{4}[\t ]`) // tabs may arrive expanded to spaces
	fgCmdRe       = regexp.MustCompile(`diag(nose)? sniffer packet`)
	fgPartialTSRe = regexp.MustCompile(`^\d{4}-\d{2}(-\d{0,2}([ T][\d:.]*)?)?$`)
)

// parseFGHeader parses a FortiGate packet header line.
func parseFGHeader(s string, o *Options) (meta, bool) {
	m := fgHeaderRe.FindStringSubmatch(s)
	if m == nil {
		return meta{}, false
	}
	var md meta
	switch {
	case m[1] != "":
		t, err := time.ParseInLocation("2006-01-02 15:04:05.999999999", strings.Replace(m[1], "T", " ", 1), o.Location)
		if err != nil {
			return meta{}, false
		}
		md.ts, md.hasTS = t.UTC(), true
	case m[2] != "":
		d, ok := parseSeconds(m[2])
		if !ok {
			return meta{}, false
		}
		md.ts, md.hasTS = o.BaseTime.Add(d).UTC(), true
	}
	if m[3] != "" {
		md.iface = m[3]
		switch m[4] {
		case "in":
			md.dir = DirIn
		case "out":
			md.dir = DirOut
		}
	}
	if !md.hasTS && md.iface == "" && !fgFlowRe.MatchString(m[5]) {
		return meta{}, false
	}
	return md, true
}

// parseSeconds parses "12.345678" exactly into a Duration.
func parseSeconds(s string) (time.Duration, bool) {
	ip, fp, _ := strings.Cut(s, ".")
	sec, err := strconv.ParseInt(ip, 10, 64)
	if err != nil || sec > 1<<33 {
		return 0, false
	}
	if len(fp) > 9 {
		fp = fp[:9]
	}
	var ns int64
	if fp != "" {
		n, err := strconv.ParseInt(fp, 10, 64)
		if err != nil {
			return 0, false
		}
		for i := len(fp); i < 9; i++ {
			n *= 10
		}
		ns = n
	}
	return time.Duration(sec)*time.Second + time.Duration(ns), true
}

// Detect implements Parser.
func (FortiGate) Detect(sample []byte) float64 {
	var rows, colonRows, flows, banner int
	for _, l := range sampleLines(sample, 2000) {
		switch {
		case fgRowTabRe.MatchString(l):
			rows++
		case strings.HasPrefix(l, "0x") && len(l) > 7 && l[6] == ':':
			colonRows++
		case fgIfacesRe.MatchString(l) || strings.HasPrefix(l, "filters=[") || fgCmdRe.MatchString(l):
			banner++
		case strings.Contains(l, " -> "):
			if md, ok := parseFGHeader(l, &Options{Location: time.UTC}); ok && (md.hasTS || md.iface != "") {
				flows++
			}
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
		score += 0.3
	}
	if colonRows > rows {
		score -= 0.2
	}
	return clamp01(score)
}

func clamp01(f float64) float64 {
	if f < 0 {
		return 0
	}
	if f > 1 {
		return 1
	}
	return f
}

// Parse implements Parser.
func (FortiGate) Parse(r io.Reader, w Writer, opts Options) (Stats, error) {
	var st Stats
	opts = opts.withDefaults()
	a := newAssembler(w, opts, &st)
	conv0 := conversions(w)
	lr := newLineReader(r, &st)
	a.lr = lr
	// hdr holds the current header text while no rows followed it, so a
	// header broken at the terminal width can be re-joined and re-parsed.
	// hdrReg says whether it was already registered with the assembler.
	var hdr []byte
	hdrOpen, hdrReg := false, false
	for {
		l, err := lr.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return st, err
		}
		if off, rest, ok := parseOffset(l, offset0x); ok {
			hdrOpen = false
			if err := a.row(off, rest); err != nil {
				return st, err
			}
			continue
		}
		if m := fgIfacesRe.FindStringSubmatch(l); m != nil {
			if n := strings.TrimSpace(m[1]); n != "" && n != "any" && !strings.ContainsAny(n, ", ") && opts.DefaultInterface == "" {
				a.o.DefaultInterface = n
			}
			continue
		}
		if isNoise(l) {
			continue
		}
		md, ok := parseFGHeader(l, &opts)
		switch {
		case ok && (!hdrOpen || md.hasTS && hdrReg):
			if err := a.header(md); err != nil {
				return st, err
			}
			hdr, hdrOpen, hdrReg = append(hdr[:0], l...), true, true
		case !hdrOpen && fgPartialTSRe.MatchString(l):
			// A timestamp cut by a terminal wrap; the rest follows.
			hdr, hdrOpen, hdrReg = append(hdr[:0], l...), true, false
		case hdrOpen && len(hdr)+len(l) <= maxRowText:
			hdr = append(hdr, l...)
			if md, ok := parseFGHeader(string(hdr), &opts); ok {
				if !hdrReg {
					if err := a.header(md); err != nil {
						return st, err
					}
				}
				a.replaceHeader(md)
				hdrReg = true
			}
		default:
			a.cont(l)
			continue
		}
		if lr.trail {
			hdr = append(hdr, ' ')
		}
	}
	return st, a.finish(conv0)
}
