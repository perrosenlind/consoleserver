package tools

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// DNSRequest configures a lookup.
type DNSRequest struct {
	Name      string             `json:"name"`
	Type      string             `json:"type,omitempty"`      // A (default), AAAA, MX, TXT, NS, CNAME, PTR, SOA, SRV, ANY
	Server    string             `json:"server,omitempty"`    // IP or IP:port; default first nameserver in /etc/resolv.conf
	Transport string             `json:"transport,omitempty"` // udp (default) | tcp
	Timeout   contracts.Duration `json:"timeout,omitempty"`   // default 5s, max 30s
	Iface     string             `json:"iface,omitempty"`
}

// DNSRecord is one answer/authority/additional record.
type DNSRecord struct {
	Type    string `json:"type"`    // "record"
	Section string `json:"section"` // answer | authority | additional
	Name    string `json:"name"`
	RRType  string `json:"rr_type"`
	TTL     uint32 `json:"ttl"`
	Data    string `json:"data"`
}

// DNSResult is the final result.
type DNSResult struct {
	Type      string      `json:"type"` // "summary"
	Name      string      `json:"name"`
	QType     string      `json:"qtype"`
	Server    string      `json:"server"`
	Rcode     string      `json:"rcode"`
	RTTMs     float64     `json:"rtt_ms"`
	Truncated bool        `json:"truncated,omitempty"`
	Records   []DNSRecord `json:"records"`
}

var allowedQTypes = map[string]uint16{
	"A": dns.TypeA, "AAAA": dns.TypeAAAA, "MX": dns.TypeMX, "TXT": dns.TypeTXT,
	"NS": dns.TypeNS, "CNAME": dns.TypeCNAME, "PTR": dns.TypePTR, "SOA": dns.TypeSOA,
	"SRV": dns.TypeSRV, "ANY": dns.TypeANY,
}

// ResolvConf is where the default upstream server is read from.
const ResolvConf = "/etc/resolv.conf"

// defaultServer returns the first nameserver from resolv.conf.
func (t *Toolkit) defaultServer() (string, error) {
	if t.FS == nil {
		return "", contracts.Errf(contracts.ErrInvalid, "server is required")
	}
	b, err := t.FS.ReadFile(ResolvConf)
	if err != nil {
		return "", contracts.Errf(contracts.ErrUnavailable, "no server given and resolv.conf unreadable")
	}
	cc, err := dns.ClientConfigFromReader(bytes.NewReader(b))
	if err != nil || len(cc.Servers) == 0 {
		return "", contracts.Errf(contracts.ErrUnavailable, "no nameserver in resolv.conf")
	}
	return net.JoinHostPort(cc.Servers[0], "53"), nil
}

// normalizeServer validates "ip" or "ip:port" and returns "ip:port".
func normalizeServer(s string) (string, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return net.JoinHostPort(a.String(), "53"), nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil || ap.Port() == 0 {
		return "", invalid("server must be an IP address or IP:port")
	}
	return ap.String(), nil
}

// DNSQuestion validates a request and builds the query message.
func DNSQuestion(r DNSRequest) (*dns.Msg, string, error) {
	qt := strings.ToUpper(r.Type)
	if qt == "" {
		qt = "A"
	}
	code, ok := allowedQTypes[qt]
	if !ok {
		return nil, "", invalid("unsupported record type " + r.Type)
	}
	name := r.Name
	if qt == "PTR" {
		if a, err := netip.ParseAddr(name); err == nil {
			rev, err := dns.ReverseAddr(a.String())
			if err != nil {
				return nil, "", invalid("invalid address for PTR")
			}
			name = rev
		}
	}
	if _, ok := dns.IsDomainName(name); !ok || name == "" || name == "." && qt != "NS" && qt != "SOA" ||
		len(name) > 254 || strings.HasPrefix(name, "-") || strings.ContainsAny(name, " \t\r\n\\") {
		return nil, "", invalid("invalid name")
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), code)
	m.RecursionDesired = true
	return m, qt, nil
}

func rrData(rr dns.RR) string {
	return strings.TrimSpace(strings.TrimPrefix(rr.String(), rr.Header().String()))
}

// LookupDNS performs one DNS query and streams every record.
func (t *Toolkit) LookupDNS(ctx context.Context, req DNSRequest, emit Emit) (DNSResult, error) {
	msg, qt, err := DNSQuestion(req)
	if err != nil {
		return DNSResult{}, err
	}
	if err := validIface(req.Iface); err != nil {
		return DNSResult{}, err
	}
	transport := strings.ToLower(req.Transport)
	switch transport {
	case "":
		transport = "udp"
	case "udp", "tcp":
	default:
		return DNSResult{}, invalid("transport must be udp or tcp")
	}
	var server string
	if req.Server == "" {
		server, err = t.defaultServer()
	} else {
		server, err = normalizeServer(req.Server)
	}
	if err != nil {
		return DNSResult{}, err
	}
	timeout := clampDur(req.Timeout, 5*time.Second, 100*time.Millisecond, MaxDNSTimeout)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	d := &net.Dialer{Timeout: timeout}
	if req.Iface != "" {
		ctl, err := bindControl(req.Iface)
		if err != nil {
			return DNSResult{}, contracts.Errf(contracts.ErrUnavailable, "interface binding: "+err.Error())
		}
		d.Control = ctl
	}
	c := &dns.Client{Net: transport, Timeout: timeout, Dialer: d}
	resp, rtt, err := c.ExchangeContext(ctx, msg, server)
	if err != nil {
		return DNSResult{}, contracts.Errf(contracts.ErrUnavailable, "query "+server+": "+err.Error())
	}
	res := DNSResult{Type: "summary", Name: msg.Question[0].Name, QType: qt, Server: server,
		Rcode: dns.RcodeToString[resp.Rcode], RTTMs: ms(rtt), Truncated: resp.Truncated, Records: []DNSRecord{}}
	add := func(section string, rrs []dns.RR) error {
		for _, rr := range rrs {
			if len(res.Records) >= MaxDNSRecords {
				res.Truncated = true
				return nil
			}
			if _, ok := rr.(*dns.OPT); ok {
				continue
			}
			h := rr.Header()
			rec := DNSRecord{Type: "record", Section: section, Name: h.Name, RRType: typeString(h.Rrtype), TTL: h.Ttl, Data: rrData(rr)}
			res.Records = append(res.Records, rec)
			if err := emit.send(rec); err != nil {
				return err
			}
		}
		return nil
	}
	for _, s := range []struct {
		n   string
		rrs []dns.RR
	}{{"answer", resp.Answer}, {"authority", resp.Ns}, {"additional", resp.Extra}} {
		if err := add(s.n, s.rrs); err != nil {
			return res, err
		}
	}
	return res, nil
}

func typeString(t uint16) string {
	if s, ok := dns.TypeToString[t]; ok {
		return s
	}
	return "TYPE" + strconv.Itoa(int(t))
}
