// Package tools implements the host agent's network diagnostic tools (§48):
// ping, traceroute, DNS lookup, ARP/neighbour table and TCP port test, all
// with explicit interface selection (SO_BINDTODEVICE on Linux), hard
// timeouts and bounded, streamable output.
//
// Every tool reports progress through an Emit callback (one event per reply,
// hop, record, ...) and returns a final summary. The number of events per
// run is capped by the request limits below, so output is always bounded.
package tools

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Hard limits applied to every request.
const (
	MaxToolDuration = 5 * time.Minute // absolute wall-clock cap for any tool run
	MaxPingCount    = 100
	MaxPingSize     = 1400
	MaxPingTimeout  = 10 * time.Second
	MinPingInterval = 200 * time.Millisecond
	MaxPingInterval = 10 * time.Second
	MaxHops         = 64
	MaxHopWait      = 10 * time.Second
	MaxDNSTimeout   = 30 * time.Second
	MaxTCPTimeout   = 30 * time.Second
	MaxNeighbors    = 4096
	MaxDNSRecords   = 512
	maxLineLen      = 4096
)

// Emit receives one streamed event. Returning an error aborts the tool
// (e.g. the HTTP client went away). Emit may be nil.
type Emit func(event any) error

func (e Emit) send(v any) error {
	if e == nil {
		return nil
	}
	return e(v)
}

// PacketConn is the ICMP socket seam used by Ping. Addresses are plain IPs.
type PacketConn interface {
	WriteTo(b []byte, dst net.IP) (int, error)
	ReadFrom(b []byte) (int, net.IP, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// PacketOpener opens an ICMP (ipv6=false) or ICMPv6 socket, optionally
// bound to iface.
type PacketOpener func(ctx context.Context, ipv6 bool, iface string) (PacketConn, error)

// DialFunc opens a connection, optionally bound to iface.
type DialFunc func(ctx context.Context, network, address, iface string) (net.Conn, error)

// LookupFunc resolves a host name to IPs (network "ip", "ip4" or "ip6").
type LookupFunc func(ctx context.Context, network, host string) ([]net.IP, error)

// Toolkit bundles the OS seams. Zero-value fields get platform defaults.
type Toolkit struct {
	Runner     sys.Runner  // traceroute
	Netlink    sys.Netlink // neighbour table
	FS         sys.FS      // /etc/resolv.conf
	OpenPacket PacketOpener
	Dial       DialFunc
	LookupIP   LookupFunc

	// minInterval overrides MinPingInterval (tests only).
	minInterval time.Duration
}

// New returns a Toolkit with real OS implementations.
func New(r sys.Runner, nl sys.Netlink, fs sys.FS) *Toolkit {
	return &Toolkit{Runner: r, Netlink: nl, FS: fs}
}

func (t *Toolkit) openPacket() PacketOpener {
	if t.OpenPacket != nil {
		return t.OpenPacket
	}
	return openICMP
}

func (t *Toolkit) dial() DialFunc {
	if t.Dial != nil {
		return t.Dial
	}
	return DialDevice
}

func (t *Toolkit) lookup() LookupFunc {
	if t.LookupIP != nil {
		return t.LookupIP
	}
	return net.DefaultResolver.LookupIP
}

// DialDevice dials address with the socket bound to iface (if non-empty).
func DialDevice(ctx context.Context, network, address, iface string) (net.Conn, error) {
	d := &net.Dialer{}
	if iface != "" {
		ctl, err := bindControl(iface)
		if err != nil {
			return nil, err
		}
		d.Control = ctl
	}
	return d.DialContext(ctx, network, address)
}

func invalid(msg string) error { return contracts.Errf(contracts.ErrInvalid, msg) }

// ValidHost reports whether s is an IP literal or an RFC 1123 host name.
// Values starting with '-' are rejected so they can never be taken as
// command-line options.
func ValidHost(s string) bool {
	if s == "" || len(s) > 253 || strings.HasPrefix(s, "-") {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

func validIface(iface string) error {
	if iface != "" && !sys.ValidIfaceName(iface) {
		return invalid("invalid interface name")
	}
	return nil
}

// resolve returns the first address of host matching the family preference.
func (t *Toolkit) resolve(ctx context.Context, host string, want6 bool) (net.IP, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return net.IP(a.Unmap().AsSlice()), nil
	}
	network := "ip4"
	if want6 {
		network = "ip6"
	}
	ips, err := t.lookup()(ctx, network, host)
	if err != nil {
		return nil, contracts.Errf(contracts.ErrNotFound, "resolve "+host+": "+err.Error())
	}
	if len(ips) == 0 {
		return nil, contracts.Errf(contracts.ErrNotFound, "resolve "+host+": no addresses")
	}
	return ips[0], nil
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func clampDur(v contracts.Duration, def, lo, hi time.Duration) time.Duration {
	d := time.Duration(v)
	if d == 0 {
		d = def
	}
	if d < lo {
		d = lo
	}
	if d > hi {
		d = hi
	}
	return d
}
