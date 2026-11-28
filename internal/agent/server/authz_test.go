package server

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestPeerIdentityAndAuthorizer(t *testing.T) {
	mk := func(path, cn string, uri string) error {
		r := httptest.NewRequest("GET", path, nil)
		if cn != "" || uri != "" {
			c := &x509.Certificate{Subject: pkix.Name{CommonName: cn}}
			if uri != "" {
				u, _ := url.Parse(uri)
				c.URIs = []*url.URL{u}
			}
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}}
		} else {
			r.TLS = nil
		}
		return IdentityAuthorizer()(r)
	}
	cases := []struct {
		path, cn, uri string
		ok            bool
	}{
		{"/agent/v1/serial/ports", "broker", "", true},
		{"/agent/v1/serial/ports/k/stream", "", "spiffe://csd/broker", true},
		{"/agent/v1/pty", "broker", "", true},
		{"/agent/v1/pty/pty:1/resize", "broker", "", true},
		{"/agent/v1/ptyx", "broker", "", false},
		{"/agent/v1/events", "broker", "", true},
		{"/agent/v1/health", "broker", "", true},
		{"/agent/v1/health/system", "app", "", true},
		{"/agent/v1/serial/ports", "app", "", false},
		{"/agent/v1/pty", "app", "", false},
		{"/agent/v1/usb/topology", "app", "", true},
		{"/agent/v1/usb/identify", "app", "", true},
		{"/agent/v1/health", "recovery", "", true},
		{"/agent/v1/usb/topology", "recovery", "", false},
		{"/agent/v1/health", "csdctl", "", false},
		{"/agent/v1/health", "", "", false},
		{"/agent/v1/health", "mallory", "", false},
		// URI SAN wins over CN
		{"/agent/v1/serial/ports", "broker", "spiffe://csd/app", false},
		// foreign trust domain ignored -> falls back to CN
		{"/agent/v1/serial/ports", "broker", "spiffe://other/app", true},
	}
	for _, c := range cases {
		err := mk(c.path, c.cn, c.uri)
		if (err == nil) != c.ok {
			t.Errorf("%s cn=%q uri=%q: err=%v", c.path, c.cn, c.uri, err)
		}
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.TLS = &tls.ConnectionState{}
	if PeerIdentity(r) != "" {
		t.Fatal("no certs")
	}
}
