// Package dnsmasq runs temporary/persistent DHCP and DNS services for
// service and lab networks (§49, §50). Every instance is one supervised
// dnsmasq process bound to exactly one interface (bind-interfaces,
// interface=, except-interface=lo) with its own generated config file under
// /run/csd/dnsmasq/<id>.conf and its own lease file. The distro dnsmasq unit
// is never used. A DHCP server is never started on a management interface.
package dnsmasq

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Limits.
const (
	MaxRecords      = 256
	MaxUpstreams    = 8
	MaxDNSServers   = 8
	MinLeaseTime    = 2 * time.Minute // dnsmasq minimum
	DefaultLease    = 12 * time.Hour
	MaxHostnameLen  = 253
	DefaultPoolSize = 100
)

// DHCP configures the DHCPv4 server part of an instance.
type DHCP struct {
	Enabled bool `json:"enabled"`
	// Subnet served, e.g. 192.0.2.0/24. The interface must hold an address in it.
	Subnet     netip.Prefix `json:"subnet"`
	RangeStart netip.Addr   `json:"range_start,omitzero"` // default: .100 of the subnet
	RangeEnd   netip.Addr   `json:"range_end,omitzero"`   // default: start+99 (clamped)
	// Gateway is announced as option 3 (router). Optional.
	Gateway netip.Addr `json:"gateway,omitzero"`
	// DNSServers are announced as option 6. Empty = dnsmasq default (itself
	// when DNS is enabled).
	DNSServers []netip.Addr       `json:"dns_servers,omitempty"`
	LeaseTime  contracts.Duration `json:"lease_time,omitempty"` // default 12h, min 2m
	Domain     string             `json:"domain,omitempty"`     // option 15 + local domain
}

// Record is a local DNS record. Wildcard=false renders host-record=
// (forward + reverse, exact name); Wildcard=true renders address=/name/ip
// (the name and every subdomain).
type Record struct {
	Name     string       `json:"name"`
	Addrs    []netip.Addr `json:"addrs"`
	Wildcard bool         `json:"wildcard,omitempty"`
}

// DNS configures the DNS server part of an instance.
type DNS struct {
	Enabled bool     `json:"enabled"`
	Records []Record `json:"records,omitempty"`
	// Upstreams are "ip" or "ip:port" / "[ipv6]:port" resolvers (server=).
	Upstreams []string `json:"upstreams,omitempty"`
	// UseSystemResolv reads /etc/resolv.conf for upstreams. Default false
	// (no-resolv): only the explicitly selected upstreams are used.
	UseSystemResolv bool `json:"use_system_resolv,omitempty"`
}

// Spec is one dnsmasq instance.
type Spec struct {
	ID         string `json:"id"`
	Interface  string `json:"interface"`
	DHCP       DHCP   `json:"dhcp"`
	DNS        DNS    `json:"dns"`
	Persistent bool   `json:"persistent"`
}

func invalid(format string, a ...any) error {
	return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf(format, a...))
}

var labelRE = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// ValidHostname reports whether s is an RFC 1123 host/domain name
// (optionally with a trailing dot stripped by the caller).
func ValidHostname(s string) bool {
	if s == "" || len(s) > MaxHostnameLen {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !labelRE.MatchString(l) {
			return false
		}
	}
	return true
}

// parseUpstream accepts "ip", "ip:port" and "[ipv6]:port" and returns the
// dnsmasq server= value ("ip" or "ip#port").
func parseUpstream(s string) (string, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return "", invalid("upstream %q: zones not supported", s)
		}
		return a.String(), nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" {
		return "", invalid("upstream %q is not an IP or IP:port", s)
	}
	return ap.Addr().String() + "#" + strconv.Itoa(int(ap.Port())), nil
}

func nextAddr(a netip.Addr, n int) netip.Addr {
	for i := 0; i < n; i++ {
		a = a.Next()
	}
	return a
}

// lastHost returns the broadcast-1 address of an IPv4 prefix.
func lastHost(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= (1 << (32 - p.Bits())) - 1
	v-- // broadcast - 1
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Normalize applies defaults and validates the spec. It does not check
// host state (interface addresses, management); see Manager.
func (s *Spec) Normalize() error {
	if !sys.ValidID(s.ID) {
		return invalid("invalid id %q", s.ID)
	}
	if !sys.ValidIfaceName(s.Interface) || s.Interface == "lo" {
		return invalid("invalid interface %q", s.Interface)
	}
	if !s.DHCP.Enabled && !s.DNS.Enabled {
		return invalid("at least one of dhcp or dns must be enabled")
	}
	if s.DHCP.Enabled {
		if err := s.DHCP.normalize(); err != nil {
			return err
		}
	}
	if s.DNS.Enabled {
		if err := s.DNS.validate(); err != nil {
			return err
		}
	} else if len(s.DNS.Records) > 0 || len(s.DNS.Upstreams) > 0 {
		return invalid("dns records/upstreams given but dns is disabled")
	}
	return nil
}

func (d *DHCP) normalize() error {
	p := d.Subnet
	if !p.IsValid() || !p.Addr().Is4() {
		return invalid("dhcp.subnet must be an IPv4 prefix (e.g. 192.0.2.0/24)")
	}
	if p.Bits() < 8 || p.Bits() > 30 {
		return invalid("dhcp.subnet prefix length must be between /8 and /30")
	}
	p = p.Masked()
	d.Subnet = p
	first, last := p.Addr().Next(), lastHost(p)
	if !d.RangeStart.IsValid() {
		d.RangeStart = nextAddr(p.Addr(), 100)
		if !p.Contains(d.RangeStart) || d.RangeStart.Compare(last) > 0 {
			d.RangeStart = first
		}
	}
	if !d.RangeEnd.IsValid() {
		d.RangeEnd = nextAddr(d.RangeStart, DefaultPoolSize-1)
		if !p.Contains(d.RangeEnd) || d.RangeEnd.Compare(last) > 0 {
			d.RangeEnd = last
		}
	}
	for name, a := range map[string]netip.Addr{"range_start": d.RangeStart, "range_end": d.RangeEnd} {
		if !a.Is4() || !p.Contains(a) || a.Compare(first) < 0 || a.Compare(last) > 0 {
			return invalid("dhcp.%s %s is not a host address in %s", name, a, p)
		}
	}
	if d.RangeStart.Compare(d.RangeEnd) > 0 {
		return invalid("dhcp.range_start %s is after range_end %s", d.RangeStart, d.RangeEnd)
	}
	if d.Gateway.IsValid() {
		if !d.Gateway.Is4() || !p.Contains(d.Gateway) {
			return invalid("dhcp.gateway %s is not in %s", d.Gateway, p)
		}
		if d.Gateway.Compare(d.RangeStart) >= 0 && d.Gateway.Compare(d.RangeEnd) <= 0 {
			return invalid("dhcp.gateway %s is inside the pool", d.Gateway)
		}
	}
	if len(d.DNSServers) > MaxDNSServers {
		return invalid("too many dhcp.dns_servers (max %d)", MaxDNSServers)
	}
	for _, a := range d.DNSServers {
		if !a.Is4() {
			return invalid("dhcp.dns_servers: %s is not IPv4", a)
		}
	}
	if d.LeaseTime == 0 {
		d.LeaseTime = contracts.Duration(DefaultLease)
	}
	if time.Duration(d.LeaseTime) < MinLeaseTime {
		return invalid("dhcp.lease_time must be at least %s", MinLeaseTime)
	}
	if d.Domain != "" && !ValidHostname(d.Domain) {
		return invalid("invalid dhcp.domain %q", d.Domain)
	}
	return nil
}

func (d *DNS) validate() error {
	if len(d.Records) > MaxRecords {
		return invalid("too many dns.records (max %d)", MaxRecords)
	}
	if len(d.Upstreams) > MaxUpstreams {
		return invalid("too many dns.upstreams (max %d)", MaxUpstreams)
	}
	for i := range d.Records {
		r := &d.Records[i]
		r.Name = strings.TrimSuffix(strings.ToLower(r.Name), ".")
		if !ValidHostname(r.Name) {
			return invalid("invalid record name %q", r.Name)
		}
		if len(r.Addrs) == 0 || len(r.Addrs) > 8 {
			return invalid("record %q needs 1..8 addresses", r.Name)
		}
		for _, a := range r.Addrs {
			if !a.IsValid() || a.Zone() != "" || a.IsUnspecified() {
				return invalid("record %q: invalid address %s", r.Name, a)
			}
		}
	}
	for _, u := range d.Upstreams {
		if _, err := parseUpstream(u); err != nil {
			return err
		}
	}
	return nil
}

// netmask returns the dotted IPv4 netmask of p.
func netmask(p netip.Prefix) string {
	m := ^uint32(0) << (32 - p.Bits())
	return fmt.Sprintf("%d.%d.%d.%d", m>>24, m>>16&0xff, m>>8&0xff, m&0xff)
}

// Paths of one instance.
type Paths struct {
	Config string `json:"config"`
	Leases string `json:"leases"`
	PID    string `json:"pid"`
}

// Render produces the dnsmasq configuration for a normalized spec.
func Render(s Spec, p Paths) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("# generated by csd-agent for service %s; do not edit", s.ID)
	w("keep-in-foreground")
	w("bind-interfaces")
	w("interface=%s", s.Interface)
	w("except-interface=lo")
	w("pid-file=%s", p.PID)
	w("no-hosts")
	w("log-facility=-")
	if s.DNS.Enabled {
		w("domain-needed")
		w("bogus-priv")
		if !s.DNS.UseSystemResolv {
			w("no-resolv")
		}
		w("no-poll")
		for _, u := range s.DNS.Upstreams {
			v, _ := parseUpstream(u)
			w("server=%s", v)
		}
		recs := slices.Clone(s.DNS.Records)
		slices.SortStableFunc(recs, func(a, b Record) int { return strings.Compare(a.Name, b.Name) })
		for _, r := range recs {
			if r.Wildcard {
				for _, a := range r.Addrs {
					w("address=/%s/%s", r.Name, a)
				}
				continue
			}
			parts := []string{r.Name}
			for _, a := range r.Addrs {
				parts = append(parts, a.String())
			}
			w("host-record=%s", strings.Join(parts, ","))
		}
	} else {
		w("port=0")
		w("no-resolv")
	}
	if s.DHCP.Enabled {
		d := s.DHCP
		w("dhcp-range=%s,%s,%s,%d", d.RangeStart, d.RangeEnd, netmask(d.Subnet), int64(time.Duration(d.LeaseTime)/time.Second))
		if d.Gateway.IsValid() {
			w("dhcp-option=option:router,%s", d.Gateway)
		}
		if len(d.DNSServers) > 0 {
			ss := make([]string, len(d.DNSServers))
			for i, a := range d.DNSServers {
				ss[i] = a.String()
			}
			w("dhcp-option=option:dns-server,%s", strings.Join(ss, ","))
		}
		if d.Domain != "" {
			w("domain=%s", d.Domain)
			w("dhcp-option=option:domain-name,%s", d.Domain)
		}
		w("dhcp-leasefile=%s", p.Leases)
		w("dhcp-authoritative")
		w("dhcp-lease-max=1000")
	} else {
		w("no-dhcp-interface=%s", s.Interface)
	}
	return b.String()
}
