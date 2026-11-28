package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeCA is a minimal RFC 8555 server, sufficient for golang.org/x/crypto/acme. JWS signatures are
// not verified; the account key thumbprint is taken from the newAccount JWK.
type fakeCA struct {
	t   *testing.T
	srv *httptest.Server

	mu        sync.Mutex
	nonce     int
	accounts  map[string]bool
	thumb     string
	authz     map[string]*fAuthz
	orders    map[string]*fOrder
	certs     map[string][]byte
	seq       int
	caKey     *ecdsa.PrivateKey
	caCert    *x509.Certificate
	lifetime  time.Duration
	validate  func(typ, token, keyAuth string) error
	failOrder bool
	wrongName bool
	finalized int
}

type fAuthz struct {
	id, domain, status string
	chals              []map[string]string
}

type fOrder struct {
	id, status string
	authz      []string
	cert       string
}

func newFakeCA(t *testing.T) *fakeCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fake ACME CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	ca, _ := x509.ParseCertificate(der)
	f := &fakeCA{t: t, accounts: map[string]bool{}, authz: map[string]*fAuthz{}, orders: map[string]*fOrder{},
		certs: map[string][]byte{}, caKey: key, caCert: ca, lifetime: 90 * 24 * time.Hour}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCA) url(p string) string { return f.srv.URL + p }

func (f *fakeCA) nextNonce() string {
	f.nonce++
	return fmt.Sprintf("nonce-%d", f.nonce)
}

func (f *fakeCA) reply(w http.ResponseWriter, status int, loc string, v any) {
	w.Header().Set("Replay-Nonce", f.nextNonce())
	if loc != "" {
		w.Header().Set("Location", loc)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func b64(s string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return b
}

func thumbprint(jwk map[string]string) string {
	s := fmt.Sprintf(`{"crv":"%s","kty":"%s","x":"%s","y":"%s"}`, jwk["crv"], jwk["kty"], jwk["x"], jwk["y"])
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (f *fakeCA) authzJSON(a *fAuthz) map[string]any {
	return map[string]any{"status": a.status, "identifier": map[string]string{"type": "dns", "value": a.domain}, "challenges": a.chals}
}

func (f *fakeCA) orderJSON(o *fOrder) map[string]any {
	urls := make([]string, len(o.authz))
	for i, id := range o.authz {
		urls[i] = f.url("/authz/" + id)
	}
	v := map[string]any{"status": o.status, "authorizations": urls, "finalize": f.url("/finalize/" + o.id)}
	if o.cert != "" {
		v["certificate"] = f.url("/cert/" + o.cert)
	}
	return v
}

func (f *fakeCA) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/dir" {
		f.reply(w, 200, "", map[string]any{"newNonce": f.url("/nonce"), "newAccount": f.url("/acct"),
			"newOrder": f.url("/order"), "revokeCert": f.url("/revoke"), "keyChange": f.url("/kc"),
			"meta": map[string]any{"termsOfService": f.url("/tos")}})
		return
	}
	if r.URL.Path == "/nonce" {
		w.Header().Set("Replay-Nonce", f.nextNonce())
		w.WriteHeader(200)
		return
	}
	var jws struct{ Protected, Payload string }
	json.NewDecoder(r.Body).Decode(&jws)
	var prot struct {
		JWK map[string]string `json:"jwk"`
	}
	json.Unmarshal(b64(jws.Protected), &prot)
	payload := b64(jws.Payload)
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	id := ""
	if len(parts) > 1 {
		id = parts[1]
	}
	switch parts[0] {
	case "acct":
		f.thumb = thumbprint(prot.JWK)
		st := 201
		if f.accounts[f.thumb] {
			st = 200
		}
		f.accounts[f.thumb] = true
		f.reply(w, st, f.url("/acct/1"), map[string]any{"status": "valid"})
	case "order":
		if id == "" {
			if f.failOrder {
				f.reply(w, 400, "", map[string]any{"type": "urn:ietf:params:acme:error:rejectedIdentifier", "detail": "policy forbids"})
				return
			}
			var req struct {
				Identifiers []struct{ Type, Value string }
			}
			json.Unmarshal(payload, &req)
			f.seq++
			o := &fOrder{id: fmt.Sprint(f.seq), status: "pending"}
			for _, ident := range req.Identifiers {
				f.seq++
				a := &fAuthz{id: fmt.Sprint(f.seq), domain: ident.Value, status: "pending"}
				for _, typ := range []string{"http-01", "dns-01"} {
					f.seq++
					a.chals = append(a.chals, map[string]string{"type": typ, "url": f.url(fmt.Sprintf("/chal/%s-%d", a.id, f.seq)),
						"token": fmt.Sprintf("tok%d", f.seq), "status": "pending"})
				}
				f.authz[a.id] = a
				o.authz = append(o.authz, a.id)
			}
			f.orders[o.id] = o
			f.reply(w, 201, f.url("/order/"+o.id), f.orderJSON(o))
			return
		}
		o := f.orders[id]
		if o.status == "pending" {
			ready := true
			for _, a := range o.authz {
				ready = ready && f.authz[a].status == "valid"
			}
			if ready {
				o.status = "ready"
			}
		}
		f.reply(w, 200, f.url("/order/"+id), f.orderJSON(o))
	case "authz":
		f.reply(w, 200, "", f.authzJSON(f.authz[id]))
	case "chal":
		aid := strings.SplitN(id, "-", 2)[0]
		a := f.authz[aid]
		var ch map[string]string
		for _, c := range a.chals {
			if strings.HasSuffix(c["url"], "/"+id) {
				ch = c
			}
		}
		keyAuth := ch["token"] + "." + f.thumb
		var err error
		if f.validate != nil {
			f.mu.Unlock()
			err = f.validate(ch["type"], ch["token"], keyAuth)
			f.mu.Lock()
		}
		if err != nil {
			a.status, ch["status"] = "invalid", "invalid"
		} else {
			a.status, ch["status"] = "valid", "valid"
		}
		f.reply(w, 200, "", ch)
	case "finalize":
		var req struct{ CSR string }
		json.Unmarshal(payload, &req)
		csr, err := x509.ParseCertificateRequest(b64(req.CSR))
		if err != nil {
			f.reply(w, 400, "", map[string]any{"type": "urn:ietf:params:acme:error:badCSR", "detail": err.Error()})
			return
		}
		names := csr.DNSNames
		if f.wrongName {
			names = []string{"other.example.net"}
		}
		f.seq++
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(f.seq + 100)), Subject: pkix.Name{CommonName: names[0]},
			DNSNames: names, NotBefore: time.Now().Add(-time.Second), NotAfter: time.Now().Add(f.lifetime),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, f.caCert, csr.PublicKey, f.caKey)
		cid := fmt.Sprint(f.seq)
		f.certs[cid] = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.caCert.Raw})...)
		o := f.orders[id]
		o.status, o.cert = "valid", cid
		f.finalized++
		f.reply(w, 200, f.url("/order/"+id), f.orderJSON(o))
	case "cert":
		w.Header().Set("Replay-Nonce", f.nextNonce())
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Write(f.certs[id])
	default:
		f.reply(w, 404, "", map[string]any{"type": "urn:ietf:params:acme:error:malformed", "detail": "not found"})
	}
}

// staticProvider is a fallback TLS provider.
type staticProvider struct{ c *tls.Certificate }

func (s staticProvider) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return s.c, nil
}

func selfSigned(t *testing.T) *tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "fallback"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
