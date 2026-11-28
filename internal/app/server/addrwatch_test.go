package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"
)

func ipnet(s string) net.Addr {
	ip := net.ParseIP(s)
	bits := 32
	if ip.To4() == nil {
		bits = 128
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(24, bits)}
}

type fakeIfaces struct {
	mu    sync.Mutex
	addrs []net.Addr
	err   error
}

func (f *fakeIfaces) get() ([]net.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.addrs, f.err
}

func (f *fakeIfaces) set(a ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addrs = nil
	for _, x := range a {
		f.addrs = append(f.addrs, ipnet(x))
	}
}

func (f *fakeIfaces) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func TestCoveredByWildcard(t *testing.T) {
	v4 := Listener{Address: "0.0.0.0:443", Service: "web"}
	v6 := Listener{Address: "[::]:443", Service: "web"}
	cases := []struct {
		name string
		l    Listener
		all  []Listener
		want bool
	}{
		{"v4 with v6 (v4 first)", v4, []Listener{v4, v6}, true},
		{"v4 with v6 (v6 first)", v4, []Listener{v6, v4}, true},
		{"v6 never skipped", v6, []Listener{v4, v6}, false},
		{"v4 alone", v4, []Listener{v4}, false},
		{"different port", v4, []Listener{v4, {Address: "[::]:8443", Service: "web"}}, false},
		{"different service", v4, []Listener{v4, {Address: "[::]:443", Service: "api"}}, false},
		{"empty service is web", Listener{Address: "0.0.0.0:443"}, []Listener{{Address: "0.0.0.0:443"}, v6}, true},
		{"empty host covers", v4, []Listener{v4, {Address: ":443", Service: "web"}}, true},
		{"specific v4 not wildcard", Listener{Address: "192.0.2.10:443"}, []Listener{{Address: "192.0.2.10:443"}, v6}, false},
		{"hostname", Listener{Address: "csd.example:443"}, []Listener{{Address: "csd.example:443"}, v6}, false},
		{"bad address", Listener{Address: "nope"}, []Listener{v6}, false},
		{"v6 specific does not cover", v4, []Listener{v4, {Address: "[2001:db8::1]:443", Service: "web"}}, false},
		{"bad other", v4, []Listener{v4, {Address: "junk"}}, false},
	}
	for _, c := range cases {
		if _, got := coveredByWildcard(c.l, c.all); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback:", err)
	}
	defer ln.Close()
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	return p
}

func TestOverlappingWildcardsDoNotCrash(t *testing.T) {
	if ln, err := net.Listen("tcp", "[::]:0"); err != nil {
		t.Skip("no IPv6 dual-stack sockets:", err)
	} else {
		ln.Close()
	}
	for _, order := range []string{"v4first", "v6first"} {
		t.Run(order, func(t *testing.T) {
			port := freePort(t)
			v4 := Listener{Address: "0.0.0.0:" + port, TLS: TLSSelfSigned, AllowAny: true}
			v6 := Listener{Address: "[::]:" + port, TLS: TLSSelfSigned, AllowAny: true}
			ls := []Listener{v4, v6}
			if order == "v6first" {
				ls = []Listener{v6, v4}
			}
			s, err := New(Config{StateDir: t.TempDir(), BindRetry: -1, ShutdownTimeout: time.Second, Listeners: ls},
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if err := s.Start(ctx); err != nil {
				t.Fatalf("start: %v", err)
			}
			defer s.Shutdown(context.Background())
			if n := len(s.Addrs()); n != 1 {
				t.Fatalf("want 1 bound listener, got %d", n)
			}
			// The single dual-stack socket answers over IPv4.
			c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
			res, err := c.Get("https://127.0.0.1:" + port + "/")
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
		})
	}
}

func TestCheckAddresses(t *testing.T) {
	f := &fakeIfaces{}
	f.set("192.0.2.10", "127.0.0.1")
	s, err := New(Config{StateDir: t.TempDir(), InterfaceAddrs: f.get, Listeners: []Listener{
		{Address: "192.0.2.10:443", TLS: TLSSelfSigned},
		{Address: "198.51.100.7:443", TLS: TLSSelfSigned},
		{Address: "127.0.0.1:8080", TLS: TLSPlain},
		{Address: "csd.example:8443", TLS: TLSSelfSigned},
		{Address: "[2001:db8::1]:443", TLS: TLSSelfSigned},
	}}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	s.active = s.cfg.Listeners
	s.checkAddresses()
	want := []string{"198.51.100.7:443", "[2001:db8::1]:443"}
	slices.Sort(want)
	if got := s.MissingAddresses(); !slices.Equal(got, want) {
		t.Fatalf("missing %v want %v", got, want)
	}
	is := s.ListenerIssues()
	if len(is) != 2 || is[0] != "listener_address_missing: 198.51.100.7:443" {
		t.Fatalf("issues %v", is)
	}
	// addresses return
	f.set("192.0.2.10", "198.51.100.7", "2001:db8::1")
	s.checkAddresses()
	if got := s.MissingAddresses(); len(got) != 0 {
		t.Fatalf("still missing %v", got)
	}
	// unreadable interface list keeps the last state
	f.set("192.0.2.10")
	s.checkAddresses()
	f.fail(errors.New("boom"))
	s.checkAddresses()
	if got := s.MissingAddresses(); len(got) != 2 {
		t.Fatalf("state changed on error: %v", got)
	}
}

func TestCheckAddressesDynamic(t *testing.T) {
	f := &fakeIfaces{}
	f.set("192.0.2.10")
	s, err := New(Config{StateDir: t.TempDir(), InterfaceAddrs: f.get, Listeners: []Listener{{Address: "192.0.2.10:443", TLS: TLSSelfSigned}}}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	s.dyn = map[string]*dynListener{"203.0.113.9:443": {l: Listener{Address: "203.0.113.9:443"}}}
	s.checkAddresses()
	if got := s.MissingAddresses(); len(got) != 1 || got[0] != "203.0.113.9:443" {
		t.Fatalf("%v", got)
	}
}

func leafOfCert(t *testing.T, c *tls.Certificate) *x509.Certificate {
	t.Helper()
	l, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestRefreshCertAfterRoaming(t *testing.T) {
	f := &fakeIfaces{}
	f.set("192.0.2.73")
	s, err := New(Config{StateDir: t.TempDir(), InterfaceAddrs: f.get, Listeners: []Listener{
		{Address: "0.0.0.0:443", TLS: TLSSelfSigned, AllowAny: true},
	}}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	s.active = s.cfg.Listeners
	cert := func() *tls.Certificate {
		c, err := s.selfSigned.GetCertificate(nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// New() used the host's real interfaces; align the SANs with the fake network.
	s.refreshCert()
	first := cert()
	if !covers(leafOfCert(t, first), []string{"192.0.2.73"}) {
		t.Fatal("cert lacks current address")
	}
	s.refreshCert() // unchanged: same cert
	if cert() != first {
		t.Fatal("regenerated needlessly")
	}
	f.set("198.51.100.20") // roamed to another network
	s.refreshCert()
	if second := cert(); second == first || !covers(leafOfCert(t, second), []string{"198.51.100.20"}) {
		t.Fatal("cert not regenerated for new address")
	}
}

func TestRefreshCertSkips(t *testing.T) {
	f := &fakeIfaces{}
	f.set("192.0.2.73")
	// specific-address listener: no refresh
	s, err := New(Config{StateDir: t.TempDir(), InterfaceAddrs: f.get, Listeners: []Listener{{Address: "192.0.2.10:443", TLS: TLSSelfSigned}}}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	s.active = s.cfg.Listeners
	before, _ := s.selfSigned.GetCertificate(nil)
	s.refreshCert()
	if after, _ := s.selfSigned.GetCertificate(nil); after != before {
		t.Fatal("refreshed without a wildcard listener")
	}
	// no self-signed provider at all
	s.selfSigned = nil
	s.refreshCert()
	// unwritable state dir: logged, no panic
	s2, err := New(Config{StateDir: t.TempDir(), InterfaceAddrs: f.get, Listeners: []Listener{{Address: "0.0.0.0:443", TLS: TLSSelfSigned, AllowAny: true}}}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	s2.active = s2.cfg.Listeners
	s2.selfSigned.Dir = "/dev/null/x"
	f.set("203.0.113.5")
	s2.refreshCert()
}

func TestSetHosts(t *testing.T) {
	s := &SelfSigned{Dir: t.TempDir(), Hosts: []string{"192.0.2.1"}}
	if _, err := s.SetHosts([]string{"192.0.2.1"}); err != nil { // not loaded yet: generates
		t.Fatal(err)
	}
	if gen, err := s.SetHosts([]string{"192.0.2.1"}); err != nil || gen {
		t.Fatal(gen, err)
	}
	if gen, err := s.SetHosts([]string{"192.0.2.1", "198.51.100.2"}); err != nil || !gen {
		t.Fatal(gen, err)
	}
}

func TestMonitorLoop(t *testing.T) {
	f := &fakeIfaces{}
	f.set("192.0.2.10")
	s, err := New(Config{StateDir: t.TempDir(), InterfaceAddrs: f.get, AddrCheckInterval: 10 * time.Millisecond,
		Listeners: []Listener{{Address: "192.0.2.10:443", TLS: TLSSelfSigned}}}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	s.active = s.cfg.Listeners
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.monitor(ctx); close(done) }()
	f.set("203.0.113.1") // address disappears
	deadline := time.Now().Add(3 * time.Second)
	for len(s.MissingAddresses()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(s.MissingAddresses()) != 1 {
		t.Fatal("monitor did not detect the missing address")
	}
	cancel()
	<-done
}
