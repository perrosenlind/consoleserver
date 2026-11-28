package dnsmasq

import (
	"bufio"
	"bytes"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// MaxLeases bounds the number of leases parsed from one lease file.
const MaxLeases = 4096

// Lease is one entry of a dnsmasq lease file.
type Lease struct {
	// Expires is zero when the lease is infinite.
	Expires  time.Time  `json:"expires,omitzero"`
	Infinite bool       `json:"infinite,omitempty"`
	MAC      string     `json:"mac,omitempty"`  // DHCPv4
	IAID     string     `json:"iaid,omitempty"` // DHCPv6
	IP       netip.Addr `json:"ip"`
	Hostname string     `json:"hostname,omitempty"`
	ClientID string     `json:"client_id,omitempty"`
}

// ParseLeases parses dnsmasq lease file content:
//
//	<expiry> <mac|iaid> <ip> <hostname|*> <clientid|*>
//
// An expiry of 0 means infinite. The "duid <server-duid>" line that
// precedes DHCPv6 leases is skipped, as are malformed lines. At most
// MaxLeases entries are returned.
func ParseLeases(data []byte) []Lease {
	var out []Lease
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	for sc.Scan() {
		if len(out) >= MaxLeases {
			break
		}
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[0] == "duid" {
			continue
		}
		exp, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || exp < 0 {
			continue
		}
		ip, err := netip.ParseAddr(f[2])
		if err != nil {
			continue
		}
		l := Lease{IP: ip}
		if exp == 0 {
			l.Infinite = true
		} else {
			l.Expires = time.Unix(exp, 0).UTC()
		}
		if _, err := net.ParseMAC(f[1]); err == nil && ip.Is4() {
			l.MAC = strings.ToLower(f[1])
		} else {
			l.IAID = f[1]
		}
		if f[3] != "*" {
			l.Hostname = f[3]
		}
		if len(f) > 4 && f[4] != "*" {
			l.ClientID = f[4]
		}
		out = append(out, l)
	}
	return out
}
