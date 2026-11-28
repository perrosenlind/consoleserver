package tools

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// startDNS runs a local authoritative test server on 127.0.0.1 (udp+tcp
// on the same port) and returns its address.
func startDNS(t *testing.T) string {
	t.Helper()
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		add := func(s string) {
			rr, err := dns.NewRR(s)
			if err != nil {
				panic(err)
			}
			m.Answer = append(m.Answer, rr)
		}
		switch {
		case q.Name == "fortimanager.lab." && q.Qtype == dns.TypeA:
			add("fortimanager.lab. 300 IN A 192.0.2.10")
			m.Ns = append(m.Ns, mustRR("lab. 300 IN NS ns.lab."))
			m.Extra = append(m.Extra, mustRR("ns.lab. 300 IN A 192.0.2.53"))
		case q.Name == "fortimanager.lab." && q.Qtype == dns.TypeMX:
			add("fortimanager.lab. 60 IN MX 10 mail.lab.")
		case q.Name == "10.2.0.192.in-addr.arpa." && q.Qtype == dns.TypePTR:
			add("10.2.0.192.in-addr.arpa. 60 IN PTR fortimanager.lab.")
		case q.Name == "many.lab.":
			for i := 0; i < MaxDNSRecords+5; i++ {
				m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: net.IPv4(192, 0, 2, byte(i%250))})
			}
		default:
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		t.Skip("tcp port busy")
	}
	us := &dns.Server{PacketConn: pc, Handler: h}
	ts := &dns.Server{Listener: ln, Handler: h, MaxTCPQueries: 1000}
	go us.ActivateAndServe()
	go ts.ActivateAndServe()
	t.Cleanup(func() { _ = us.Shutdown(); _ = ts.Shutdown() })
	return addr
}

func mustRR(s string) dns.RR {
	rr, err := dns.NewRR(s)
	if err != nil {
		panic(err)
	}
	return rr
}

func TestLookupDNS(t *testing.T) {
	srv := startDNS(t)
	kit := &Toolkit{}
	tests := []struct {
		name      string
		req       DNSRequest
		rcode     string
		answers   int
		records   int
		firstData string
		trunc     bool
	}{
		{name: "A udp", req: DNSRequest{Name: "fortimanager.lab", Server: srv}, rcode: "NOERROR", records: 3, firstData: "192.0.2.10"},
		{name: "A tcp", req: DNSRequest{Name: "fortimanager.lab.", Server: srv, Transport: "TCP"}, rcode: "NOERROR", records: 3, firstData: "192.0.2.10"},
		{name: "MX", req: DNSRequest{Name: "fortimanager.lab", Type: "mx", Server: srv}, rcode: "NOERROR", records: 1, firstData: "10 mail.lab."},
		{name: "PTR from IP", req: DNSRequest{Name: "192.0.2.10", Type: "PTR", Server: srv}, rcode: "NOERROR", records: 1, firstData: "fortimanager.lab."},
		{name: "NXDOMAIN", req: DNSRequest{Name: "nope.lab", Server: srv}, rcode: "NXDOMAIN", records: 0},
		{name: "capped", req: DNSRequest{Name: "many.lab", Server: srv, Transport: "tcp"}, rcode: "NOERROR", records: MaxDNSRecords, trunc: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var streamed int
			res, err := kit.LookupDNS(context.Background(), tc.req, func(ev any) error {
				if ev.(DNSRecord).Type != "record" {
					t.Fatal("type")
				}
				streamed++
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.Rcode != tc.rcode || len(res.Records) != tc.records || streamed != tc.records || res.Truncated != tc.trunc {
				t.Fatalf("res = %+v (streamed %d)", res, streamed)
			}
			if tc.firstData != "" && res.Records[0].Data != tc.firstData {
				t.Fatalf("data = %q", res.Records[0].Data)
			}
			if tc.name == "A udp" {
				if res.Records[1].Section != "authority" || res.Records[2].Section != "additional" || res.Records[0].RRType != "A" || res.Records[0].TTL != 300 {
					t.Fatalf("sections %+v", res.Records)
				}
			}
		})
	}
}

func TestLookupDNSDefaultServerAndErrors(t *testing.T) {
	srv := startDNS(t)
	host, port, _ := net.SplitHostPort(srv)
	fs := systest.NewFS()
	fs.Set(ResolvConf, "# test\nnameserver "+host+"\n")
	kit := &Toolkit{FS: fs}
	// The default server uses port 53, which is not our test server: we only
	// assert it was picked up from resolv.conf.
	s, err := kit.defaultServer()
	if err != nil || s != host+":53" {
		t.Fatalf("default server %q %v", s, err)
	}
	if _, err := (&Toolkit{}).defaultServer(); err == nil {
		t.Fatal("no fs must fail")
	}
	if _, err := (&Toolkit{FS: systest.NewFS()}).defaultServer(); err == nil {
		t.Fatal("missing resolv.conf must fail")
	}
	empty := systest.NewFS()
	empty.Set(ResolvConf, "search lab\n")
	if _, err := (&Toolkit{FS: empty}).defaultServer(); err == nil {
		t.Fatal("no nameserver must fail")
	}

	errs := []struct {
		name string
		req  DNSRequest
		code contracts.ErrorCode
	}{
		{"bad type", DNSRequest{Name: "a.lab", Type: "AXFR", Server: srv}, contracts.ErrInvalid},
		{"bad name", DNSRequest{Name: "-bad name", Server: srv}, contracts.ErrInvalid},
		{"empty name", DNSRequest{Name: "", Server: srv}, contracts.ErrInvalid},
		{"bad transport", DNSRequest{Name: "a.lab", Server: srv, Transport: "quic"}, contracts.ErrInvalid},
		{"bad server", DNSRequest{Name: "a.lab", Server: "dns.example"}, contracts.ErrInvalid},
		{"server port zero", DNSRequest{Name: "a.lab", Server: "192.0.2.1:0"}, contracts.ErrInvalid},
		{"bad iface", DNSRequest{Name: "a.lab", Server: srv, Iface: "x/y"}, contracts.ErrInvalid},
		{"no server no fs", DNSRequest{Name: "a.lab"}, contracts.ErrInvalid},
		{"unreachable", DNSRequest{Name: "a.lab", Server: "127.0.0.1:" + closedPort(t), Transport: "tcp", Timeout: contracts.Duration(200 * time.Millisecond)}, contracts.ErrUnavailable},
	}
	_ = port
	for _, tc := range errs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := (&Toolkit{}).LookupDNS(context.Background(), tc.req, nil)
			var ce *contracts.Error
			if !errors.As(err, &ce) || ce.Code != tc.code {
				t.Fatalf("err = %v, want %s", err, tc.code)
			}
		})
	}
	t.Run("emit abort", func(t *testing.T) {
		_, err := kit.LookupDNS(context.Background(), DNSRequest{Name: "fortimanager.lab", Server: srv}, func(any) error { return errors.New("stop") })
		if err == nil || err.Error() != "stop" {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestDNSQuestion(t *testing.T) {
	m, qt, err := DNSQuestion(DNSRequest{Name: "2001:db8::1", Type: "ptr"})
	if err != nil || qt != "PTR" || !strings.HasSuffix(m.Question[0].Name, "ip6.arpa.") {
		t.Fatalf("%v %s %v", m, qt, err)
	}
	if _, qt, _ := DNSQuestion(DNSRequest{Name: "a.lab"}); qt != "A" {
		t.Fatal(qt)
	}
	for _, typ := range []string{"A", "AAAA", "MX", "TXT", "NS", "CNAME", "PTR", "SOA", "SRV", "ANY"} {
		if _, _, err := DNSQuestion(DNSRequest{Name: "_sip._tcp.lab", Type: typ}); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
	}
	if _, _, err := DNSQuestion(DNSRequest{Name: ".", Type: "NS"}); err != nil {
		t.Fatal("root NS must be allowed")
	}
	if _, _, err := DNSQuestion(DNSRequest{Name: ".", Type: "A"}); err == nil {
		t.Fatal("root A must be rejected")
	}
}

func TestNormalizeServerAndTypeString(t *testing.T) {
	for in, want := range map[string]string{"192.0.2.53": "192.0.2.53:53", "2001:db8::53": "[2001:db8::53]:53", "192.0.2.53:5353": "192.0.2.53:5353"} {
		got, err := normalizeServer(in)
		if err != nil || got != want {
			t.Errorf("%s -> %s %v", in, got, err)
		}
	}
	if typeString(dns.TypeA) != "A" || typeString(65000) != "TYPE65000" {
		t.Fatal("typeString")
	}
}

func closedPort(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	return p
}
