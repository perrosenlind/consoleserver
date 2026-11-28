// Command console2pcap is a developer tool that converts console packet
// dumps (FortiGate diagnose sniffer packet, Cisco IOS-XE EPC buffer dump,
// tcpdump -x/-xx/-X/-XX) to pcap or pcapng.
//
//	console2pcap -in sniffer.txt -out sniffer.pcapng
//	console2pcap -in sniffer.txt -out sniffer.pcap -linktype sll
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/pcapconv"
)

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("console2pcap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	in := fs.String("in", "-", "input text file (- for stdin)")
	out := fs.String("out", "", "output file (- for stdout; required)")
	format := fs.String("format", "", "pcapng, pcap (µs) or pcap-ns; default from -out extension (.pcapng => pcapng, else pcap)")
	linktype := fs.String("linktype", "en10mb", "classic pcap link type: en10mb, raw or sll")
	parser := fs.String("parser", "", "parser ID (default: auto-detect); see -list")
	tz := fs.String("tz", "UTC", "time zone for local timestamps (FortiGate tsformat l, tcpdump time of day)")
	base := fs.String("base", "", "base time (RFC 3339) for relative or missing timestamps")
	iface := fs.String("iface", "", "interface name for packets without one")
	keep := fs.Bool("keep-truncated", false, "write truncated packets instead of skipping them")
	list := fs.Bool("list", false, "list parsers and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *list {
		for _, p := range pcapconv.Default.Parsers() {
			fmt.Fprintf(stdout, "%-20s %s\n", p.ID(), p.Vendor())
		}
		return 0
	}
	if *out == "" {
		fmt.Fprintln(stderr, "console2pcap: -out is required")
		return 2
	}
	cfg := pcapconv.Config{ParserID: *parser}
	var err error
	f := *format
	if f == "" {
		f = "pcap"
		if strings.EqualFold(filepath.Ext(*out), ".pcapng") {
			f = "pcapng"
		}
	}
	if cfg.Format, err = pcapconv.ParseFormat(f); err != nil {
		return fail(stderr, err)
	}
	if cfg.LinkType, err = pcapconv.ParseLinkType(*linktype); err != nil {
		return fail(stderr, err)
	}
	if cfg.Options.Location, err = time.LoadLocation(*tz); err != nil {
		return fail(stderr, err)
	}
	if *base != "" {
		if cfg.Options.BaseTime, err = time.Parse(time.RFC3339Nano, *base); err != nil {
			return fail(stderr, err)
		}
	}
	cfg.Options.DefaultInterface = *iface
	cfg.Options.KeepTruncated = *keep

	var r io.Reader = stdin
	if *in != "-" {
		fin, err := os.Open(*in)
		if err != nil {
			return fail(stderr, err)
		}
		defer fin.Close()
		r = fin
	}
	var w io.Writer = stdout
	var fout *os.File
	if *out != "-" {
		if fout, err = os.Create(*out); err != nil {
			return fail(stderr, err)
		}
		w = fout
	}
	st, p, err := pcapconv.Convert(r, w, cfg)
	if fout != nil {
		if cerr := fout.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		if fout != nil && errors.Is(err, pcapconv.ErrNoParser) {
			os.Remove(*out)
		}
		return fail(stderr, err)
	}
	fmt.Fprintf(stderr, "parser=%s packets=%d bytes=%d skipped=%d truncated=%d synthesized=%d lines=%d",
		p.ID(), st.Packets, st.Bytes, st.Skipped, st.Truncated, st.Synthesized, st.Lines)
	for _, k := range []pcapconv.SkipReason{pcapconv.SkipTruncated, pcapconv.SkipOffsetGap, pcapconv.SkipMissingStart,
		pcapconv.SkipTooLarge, pcapconv.SkipNoData, pcapconv.SkipUnconvertible, pcapconv.SkipTooManyIfaces, pcapconv.SkipEmpty} {
		if n := st.SkipReasons[k]; n > 0 {
			fmt.Fprintf(stderr, " %s=%d", k, n)
		}
	}
	if len(st.Interfaces) > 0 {
		fmt.Fprintf(stderr, " interfaces=%s", strings.Join(st.Interfaces, ","))
	}
	fmt.Fprintln(stderr)
	if st.Packets == 0 {
		fmt.Fprintln(stderr, "console2pcap: no packets with hex data found (header-only verbosity such as FortiGate 1/4?)")
		return 1
	}
	return 0
}

func fail(w io.Writer, err error) int {
	fmt.Fprintln(w, "console2pcap:", err)
	return 1
}
