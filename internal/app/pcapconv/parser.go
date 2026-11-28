// Package pcapconv converts text packet dumps printed on a device console
// (FortiGate "diagnose sniffer packet", Cisco IOS-XE "show monitor capture
// ... buffer dump", tcpdump -x/-xx/-X/-XX) into real capture files
// (requirements §56).
//
// Design
//
//   - A Parser is a vendor capability: it scores a text sample (Detect) and
//     streams a text dump into a Writer (Parse). Parsers are kept in a
//     Registry so plugins can add vendors; Default holds the built-ins.
//   - Parsing is streaming and bounded: input is read line by line with a
//     maximum line length (MaxLine), each packet is capped (Options.MaxPacket)
//     and the pcapng interface table is capped (MaxInterfaces). Memory use is
//     independent of input size.
//   - Each packet's link layer is detected from its bytes (Classify): a
//     valid IPv4 header (checksum) or IPv6 header gives LinkTypeRaw, a known
//     ethertype at offset 12 gives LinkTypeEthernet. The first nibble alone is
//     not trusted, because MAC addresses may start with 4 or 6.
//   - Writers: classic libpcap (µs or ns) with one link type for the whole
//     file, and pcapng with one interface description block per
//     (interface name, link type) pair, emitted lazily. pcapng is preferred
//     for FortiGate captures that span several interfaces because interface
//     names, per-interface link types and direction survive. For classic
//     pcap, packets are converted to the file's link type (see ConvertLink):
//     IP packets get a synthesized Ethernet header with locally administered
//     MACs 02:00:00:00:00:01 / 02:00:00:00:00:02, Ethernet frames are
//     stripped for RAW, and LINUX_SLL carries the direction.
//   - Packets that cannot be reconstructed are not written; they are
//     counted in Stats.Skipped by a fixed set of reasons.
package pcapconv

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"
)

// LinkType is a libpcap LINKTYPE_* value.
type LinkType uint16

// Supported link types.
const (
	LinkTypeEthernet LinkType = 1   // LINKTYPE_ETHERNET (DLT_EN10MB)
	LinkTypeRaw      LinkType = 101 // LINKTYPE_RAW: starts with an IPv4/IPv6 header
	LinkTypeLinuxSLL LinkType = 113 // LINKTYPE_LINUX_SLL (Linux cooked v1)
)

// String returns the short libpcap name of the link type.
func (l LinkType) String() string {
	switch l {
	case LinkTypeEthernet:
		return "EN10MB"
	case LinkTypeRaw:
		return "RAW"
	case LinkTypeLinuxSLL:
		return "LINUX_SLL"
	}
	return fmt.Sprintf("LINKTYPE(%d)", uint16(l))
}

// ParseLinkType parses a link type name (en10mb, ethernet, raw, sll, linux_sll).
func ParseLinkType(s string) (LinkType, error) {
	switch s {
	case "en10mb", "EN10MB", "ethernet", "eth":
		return LinkTypeEthernet, nil
	case "raw", "RAW", "ip":
		return LinkTypeRaw, nil
	case "sll", "linux_sll", "LINUX_SLL", "SLL":
		return LinkTypeLinuxSLL, nil
	}
	return 0, fmt.Errorf("pcapconv: unknown link type %q", s)
}

// Direction of a packet relative to the capturing device.
type Direction uint8

// Directions.
const (
	DirUnknown Direction = iota
	DirIn
	DirOut
)

// String returns "in", "out" or "unknown".
func (d Direction) String() string {
	switch d {
	case DirIn:
		return "in"
	case DirOut:
		return "out"
	}
	return "unknown"
}

// Packet is one reconstructed packet.
type Packet struct {
	Time      time.Time
	Interface string // interface name as printed by the device; may be empty
	Direction Direction
	LinkType  LinkType
	Data      []byte // captured bytes; only valid during WritePacket
	OrigLen   int    // original length; 0 means len(Data)
}

// Writer receives packets from a Parser.
type Writer interface {
	// WritePacket writes one packet. A *SkipError means the packet cannot be
	// represented by this writer; the parser counts it and continues. Any
	// other error aborts parsing.
	WritePacket(p *Packet) error
	// Flush flushes buffered output. It does not close the underlying writer.
	Flush() error
}

// SkipError reports that a single packet was not written.
type SkipError struct{ Reason SkipReason }

func (e *SkipError) Error() string { return "pcapconv: packet skipped: " + string(e.Reason) }

// SkipReason is a fixed reason why a packet was not written. The set is
// closed so Stats.SkipReasons stays bounded.
type SkipReason string

// Skip reasons.
const (
	SkipTruncated     SkipReason = "truncated"       // fewer bytes than the IP/ARP header says
	SkipOffsetGap     SkipReason = "offset_gap"      // hex offsets jumped, went backwards or a row was short
	SkipMissingStart  SkipReason = "missing_start"   // hex rows without a row at offset 0
	SkipTooLarge      SkipReason = "too_large"       // exceeds Options.MaxPacket
	SkipNoData        SkipReason = "no_data"         // header line without hex bytes (e.g. verbosity 1/4)
	SkipUnconvertible SkipReason = "unconvertible"   // cannot be represented in the output link type
	SkipTooManyIfaces SkipReason = "too_many_ifaces" // pcapng interface table full
	SkipEmpty         SkipReason = "empty"           // zero bytes decoded
)

// Options control parsing.
type Options struct {
	// Location is used for absolute timestamps printed in local time
	// (FortiGate tsformat "l", tcpdump time-of-day). Default UTC.
	Location *time.Location
	// BaseTime anchors relative timestamps (FortiGate default/"r", Cisco
	// relative times) and supplies the date for time-of-day-only stamps.
	// Packets without any timestamp get BaseTime + n µs. Default Unix epoch.
	BaseTime time.Time
	// KeepTruncated writes truncated packets (caplen < origlen) instead of
	// skipping them. They are then counted in Stats.Truncated.
	KeepTruncated bool
	// MaxPacket caps reconstructed packet size (default DefaultMaxPacket).
	MaxPacket int
	// DefaultInterface names packets whose header carries no interface.
	DefaultInterface string
}

// DefaultMaxPacket is the default per-packet cap (also the snaplen written).
const DefaultMaxPacket = 262144

// MaxLine is the maximum accepted input line length; longer lines are
// discarded and counted in Stats.LongLines.
const MaxLine = 64 << 10

func (o Options) withDefaults() Options {
	if o.Location == nil {
		o.Location = time.UTC
	}
	if o.BaseTime.IsZero() {
		o.BaseTime = time.Unix(0, 0).UTC()
	}
	if o.MaxPacket <= 0 {
		o.MaxPacket = DefaultMaxPacket
	}
	return o
}

// Stats summarizes one conversion.
type Stats struct {
	Lines       int                // input lines read
	LongLines   int                // lines discarded for exceeding MaxLine
	Packets     int                // packets written
	Bytes       int64              // captured bytes written
	Truncated   int                // truncated packets written (KeepTruncated)
	Synthesized int                // packets whose link header was synthesized/converted
	Skipped     int                // packets not written
	SkipReasons map[SkipReason]int // per-reason counts, keys from the fixed set
	Interfaces  []string           // distinct interface names seen, in order (bounded)
}

func (s *Stats) skip(r SkipReason) {
	s.Skipped++
	if s.SkipReasons == nil {
		s.SkipReasons = make(map[SkipReason]int)
	}
	s.SkipReasons[r]++
}

func (s *Stats) noteInterface(name string) {
	if name == "" || len(s.Interfaces) >= MaxInterfaces {
		return
	}
	for _, n := range s.Interfaces {
		if n == name {
			return
		}
	}
	s.Interfaces = append(s.Interfaces, name)
}

// Parser is a vendor capability that turns console text into packets.
type Parser interface {
	// ID is a stable identifier such as "fortigate.sniffer".
	ID() string
	// Vendor is a human-readable vendor name.
	Vendor() string
	// Detect scores how likely sample is this parser's format, 0..1.
	Detect(sample []byte) float64
	// Parse streams r into w. It never closes w and calls w.Flush at the end.
	Parse(r io.Reader, w Writer, opts Options) (Stats, error)
}

// Registry holds parsers by ID. It is safe for concurrent use.
type Registry struct {
	mu      sync.RWMutex
	parsers map[string]Parser
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{parsers: make(map[string]Parser)} }

// ErrDuplicateParser is returned when registering an ID twice.
var ErrDuplicateParser = errors.New("pcapconv: parser already registered")

// ErrNoParser is returned when no parser matches.
var ErrNoParser = errors.New("pcapconv: no parser recognizes the input")

// Register adds p. IDs must be unique and non-empty.
func (r *Registry) Register(p Parser) error {
	if p == nil || p.ID() == "" {
		return errors.New("pcapconv: parser must have an ID")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.parsers[p.ID()]; ok {
		return fmt.Errorf("%w: %s", ErrDuplicateParser, p.ID())
	}
	r.parsers[p.ID()] = p
	return nil
}

// Unregister removes the parser with the given ID, reporting whether it existed.
func (r *Registry) Unregister(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.parsers[id]
	delete(r.parsers, id)
	return ok
}

// Get returns the parser with the given ID.
func (r *Registry) Get(id string) (Parser, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.parsers[id]
	return p, ok
}

// Parsers returns all parsers sorted by ID.
func (r *Registry) Parsers() []Parser {
	r.mu.RLock()
	out := make([]Parser, 0, len(r.parsers))
	for _, p := range r.parsers {
		out = append(out, p)
	}
	r.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out
}

// DetectThreshold is the minimum score Detect accepts.
const DetectThreshold = 0.2

// Detect returns the best-scoring parser for sample (ties broken by ID).
func (r *Registry) Detect(sample []byte) (Parser, float64, error) {
	var best Parser
	bestScore := 0.0
	for _, p := range r.Parsers() {
		if s := p.Detect(sample); s > bestScore {
			best, bestScore = p, s
		}
	}
	if best == nil || bestScore < DetectThreshold {
		return nil, bestScore, ErrNoParser
	}
	return best, bestScore, nil
}

// Default is the registry with the built-in parsers.
var Default = NewRegistry()

func init() {
	for _, p := range []Parser{FortiGate{}, CiscoIOSXE{}, Tcpdump{}} {
		if err := Default.Register(p); err != nil {
			panic(err)
		}
	}
}

// Register adds p to Default.
func Register(p Parser) error { return Default.Register(p) }

// SampleSize is how many bytes Convert peeks for detection.
const SampleSize = 64 << 10

// Format is an output file format.
type Format int

// Output formats.
const (
	FormatPCAPNG   Format = iota
	FormatPCAP            // classic libpcap, microsecond timestamps
	FormatPCAPNano        // classic libpcap, nanosecond timestamps
)

// ParseFormat parses "pcapng", "pcap" or "pcap-ns"/"pcapns".
func ParseFormat(s string) (Format, error) {
	switch s {
	case "pcapng", "ng":
		return FormatPCAPNG, nil
	case "pcap", "pcap-us", "libpcap":
		return FormatPCAP, nil
	case "pcap-ns", "pcapns", "pcap-nano":
		return FormatPCAPNano, nil
	}
	return 0, fmt.Errorf("pcapconv: unknown format %q", s)
}

// Config selects parser and output for Convert.
type Config struct {
	ParserID string    // empty = auto-detect
	Registry *Registry // nil = Default
	Format   Format
	LinkType LinkType // classic pcap only; 0 = Ethernet
	Options  Options
}

// Convert detects (unless cfg.ParserID is set) and converts in to out.
func Convert(in io.Reader, out io.Writer, cfg Config) (Stats, Parser, error) {
	reg := cfg.Registry
	if reg == nil {
		reg = Default
	}
	br := bufio.NewReaderSize(in, SampleSize)
	var p Parser
	if cfg.ParserID != "" {
		var ok bool
		if p, ok = reg.Get(cfg.ParserID); !ok {
			return Stats{}, nil, fmt.Errorf("pcapconv: unknown parser %q", cfg.ParserID)
		}
	} else {
		sample, err := br.Peek(SampleSize)
		if err != nil && err != io.EOF && !errors.Is(err, bufio.ErrBufferFull) {
			return Stats{}, nil, err
		}
		if p, _, err = reg.Detect(sample); err != nil {
			return Stats{}, nil, err
		}
	}
	var w Writer
	snap := cfg.Options.withDefaults().MaxPacket
	switch cfg.Format {
	case FormatPCAPNG:
		w = NewPCAPNGWriter(out, PCAPNGOptions{Nanosecond: true, Snaplen: snap})
	case FormatPCAP, FormatPCAPNano:
		lt := cfg.LinkType
		if lt == 0 {
			lt = LinkTypeEthernet
		}
		pw, err := NewPCAPWriter(out, lt, cfg.Format == FormatPCAPNano, snap)
		if err != nil {
			return Stats{}, p, err
		}
		w = pw
	default:
		return Stats{}, p, fmt.Errorf("pcapconv: unknown format %d", cfg.Format)
	}
	st, err := p.Parse(br, w, cfg.Options)
	return st, p, err
}
