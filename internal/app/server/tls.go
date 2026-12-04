package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// TLSProvider supplies certificates for a TLS listener. Implementations:
// SelfSigned, Uploaded; ACME (M6) will implement the same interface.
type TLSProvider interface {
	GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
}

// ServerTLSConfig builds a hardened tls.Config around p.
func ServerTLSConfig(p TLSProvider) *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: p.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
	}
}

// ---- self-signed ----

// SelfSigned generates (once) and persists a certificate in Dir (cert.pem /
// key.pem, key 0600), issued by a persistent local CA in the same directory
// (ca.pem / ca-key.pem, 10 years). The leaf is regenerated when missing,
// invalid, within RenewBefore of expiry, not issued by the current CA, or
// when it does not cover all Hosts. Because the CA survives leaf
// regeneration (e.g. when a roaming appliance changes IP), a client can
// trust ca.pem once; that is what makes passkeys (WebAuthn needs an
// error-free TLS page) usable without ACME (ADR-028). The CA is
// name-constrained to the configured DNS names, *.local, localhost and
// private/loopback/link-local IP ranges, limiting what a stolen CA key
// could impersonate.
type SelfSigned struct {
	Dir         string
	Hosts       []string      // DNS names and IPs that must be in the SANs
	Validity    time.Duration // default 397 days (Apple caps trusted leaves at 825)
	RenewBefore time.Duration // default 30 days
	now         func() time.Time

	mu   sync.Mutex
	cert *tls.Certificate
	ca   *x509.Certificate
	caK  *ecdsa.PrivateKey
}

// CAPath and CAKeyPath return the local CA file locations.
func (s *SelfSigned) CAPath() string    { return filepath.Join(s.Dir, "ca.pem") }
func (s *SelfSigned) CAKeyPath() string { return filepath.Join(s.Dir, "ca-key.pem") }

// CACertPEM returns the local CA certificate (PEM) for clients to trust, or
// nil before Load.
func (s *SelfSigned) CACertPEM() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ca == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.ca.Raw})
}

// CertPath and KeyPath return the persisted file locations.
func (s *SelfSigned) CertPath() string { return filepath.Join(s.Dir, "cert.pem") }
func (s *SelfSigned) KeyPath() string  { return filepath.Join(s.Dir, "key.pem") }

func (s *SelfSigned) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// Load loads or (re)generates the certificate. It reports whether a new
// certificate was generated.
func (s *SelfSigned) Load() (generated bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Validity <= 0 {
		s.Validity = 397 * 24 * time.Hour
	}
	if err := s.loadOrCreateCA(); err != nil {
		return false, err
	}
	if s.RenewBefore <= 0 {
		s.RenewBefore = 30 * 24 * time.Hour
	}
	if c, err := tls.LoadX509KeyPair(s.CertPath(), s.KeyPath()); err == nil && s.usable(c) {
		s.cert = &c
		return false, nil
	}
	c, err := s.generate()
	if err != nil {
		return false, err
	}
	s.cert = c
	return true, nil
}

// SetHosts replaces the required SAN set and regenerates the certificate
// when the current one does not cover it. It reports whether a new
// certificate was generated.
func (s *SelfSigned) SetHosts(hosts []string) (bool, error) {
	s.mu.Lock()
	s.Hosts = hosts
	ok := s.cert != nil && s.usable(*s.cert)
	s.mu.Unlock()
	if ok {
		return false, nil
	}
	return s.Load()
}

func (s *SelfSigned) usable(c tls.Certificate) bool {
	if len(c.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return false
	}
	if s.clock().Add(s.RenewBefore).After(leaf.NotAfter) {
		return false
	}
	if s.ca != nil && leaf.CheckSignatureFrom(s.ca) != nil {
		return false
	}
	return covers(leaf, s.Hosts)
}

// covers reports whether every host is in the certificate's SANs.
func covers(leaf *x509.Certificate, hosts []string) bool {
	for _, h := range hosts {
		if ip, err := netip.ParseAddr(h); err == nil {
			if !slices.ContainsFunc(leaf.IPAddresses, func(x net.IP) bool {
				a, ok := netip.AddrFromSlice(x)
				return ok && a.Unmap() == ip.Unmap()
			}) {
				return false
			}
		} else if !slices.ContainsFunc(leaf.DNSNames, func(d string) bool { return strings.EqualFold(d, h) }) {
			return false
		}
	}
	return true
}

func (s *SelfSigned) generate() (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := s.clock()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "csd self-signed", Organization: []string{"csd console server"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(s.Validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range s.Hosts {
		if ip, err := netip.ParseAddr(h); err == nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, net.IP(ip.AsSlice()))
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	if len(tmpl.DNSNames) > 0 {
		tmpl.Subject.CommonName = tmpl.DNSNames[0]
	}
	parent, signer := tmpl, any(key)
	if s.ca != nil {
		tmpl.AuthorityKeyId = s.ca.SubjectKeyId
		parent, signer = s.ca, s.caK
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		return nil, err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if s.ca != nil { // serve the chain so clients that trust the CA validate
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.ca.Raw})...)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	if err := writeAtomic(s.KeyPath(), keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeAtomic(s.CertPath(), certPEM, 0o644); err != nil {
		return nil, err
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// loadOrCreateCA loads the local CA from Dir or creates it. Called with
// s.mu held.
func (s *SelfSigned) loadOrCreateCA() error {
	if s.ca != nil {
		return nil
	}
	if c, k, err := readCA(s.CAPath(), s.CAKeyPath()); err == nil && s.clock().Before(c.NotAfter) {
		s.ca, s.caK = c, k
		return nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	ski := sha1Sum(pub)
	host, _ := os.Hostname()
	cn := "csd local CA"
	if host != "" {
		cn += " (" + host + ")"
	}
	now := s.clock()
	tmpl := &x509.Certificate{
		SerialNumber:                serial,
		Subject:                     pkix.Name{CommonName: cn, Organization: []string{"csd console server"}},
		NotBefore:                   now.Add(-time.Hour),
		NotAfter:                    now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLenZero:              true,
		SubjectKeyId:                ski,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         caPermittedDNS(host),
		PermittedIPRanges:           caPermittedIPs(),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	if err := writeAtomic(s.CAKeyPath(), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return err
	}
	if err := writeAtomic(s.CAPath(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	s.ca, s.caK = c, key
	return nil
}

// caPermittedDNS is the CA's DNS name constraint: the system hostname,
// .local (mDNS), localhost and .lan/.home.arpa/.internal (common private
// zones). A constraint "local" matches "x.local" (RFC 5280 §4.2.1.10).
func caPermittedDNS(host string) []string {
	out := []string{"localhost", "local", "lan", "home.arpa", "internal"}
	if host != "" && !slices.Contains(out, strings.ToLower(host)) {
		out = append(out, strings.ToLower(host))
	}
	return out
}

// caPermittedIPs is the CA's IP constraint: loopback, RFC 1918, CGNAT,
// link-local, IPv6 ULA and link-local.
func caPermittedIPs() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
		"169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}

func readCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cb, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, err
	}
	kb, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	cp, _ := pem.Decode(cb)
	kp, _ := pem.Decode(kb)
	if cp == nil || kp == nil {
		return nil, nil, errors.New("invalid CA PEM")
	}
	c, err := x509.ParseCertificate(cp.Bytes)
	if err != nil {
		return nil, nil, err
	}
	k, err := x509.ParseECPrivateKey(kp.Bytes)
	if err != nil {
		return nil, nil, err
	}
	if !c.IsCA || !k.PublicKey.Equal(c.PublicKey) {
		return nil, nil, errors.New("CA certificate and key do not match")
	}
	return c, k, nil
}

func sha1Sum(b []byte) []byte {
	h := sha1.Sum(b)
	return h[:]
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path))
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// GetCertificate implements TLSProvider.
func (s *SelfSigned) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	c := s.cert
	s.mu.Unlock()
	if c == nil {
		return nil, errors.New("self-signed certificate not loaded")
	}
	return c, nil
}

// SANHosts returns the SAN set for self-signed certificates covering the
// given listeners: each explicit host, plus every interface address for
// wildcard listeners, plus the system hostname and localhost.
func SANHosts(ls []Listener) []string { return sanHosts(ls, net.InterfaceAddrs) }

func sanHosts(ls []Listener, ifaceAddrs func() ([]net.Addr, error)) []string {
	set := map[string]bool{"localhost": true}
	if h, err := os.Hostname(); err == nil && h != "" {
		set[h] = true
		if !strings.Contains(h, ".") { // mDNS name, usable as a WebAuthn RP ID (ADR-028)
			set[h+".local"] = true
		}
	}
	for _, l := range ls {
		host := l.Host()
		if IsWildcard(host) {
			if addrs, err := ifaceAddrs(); err == nil {
				for _, a := range addrs {
					if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
						set[n.IP.String()] = true
					}
				}
			}
			continue
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			set[ip.String()] = true
		} else {
			set[host] = true
		}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	slices.Sort(out)
	return out
}

// ---- uploaded ----

// Uploaded serves an operator-provided certificate and key, reloading them
// when the files change (checked at most every CheckInterval).
type Uploaded struct {
	CertFile, KeyFile string
	CheckInterval     time.Duration // default 30s

	mu        sync.Mutex
	cert      *tls.Certificate
	certMod   time.Time
	keyMod    time.Time
	lastCheck time.Time
}

// Load reads the key pair; it fails if the files are missing or mismatched.
func (u *Uploaded) Load() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.loadLocked()
}

func (u *Uploaded) loadLocked() error {
	cs, err := os.Stat(u.CertFile)
	if err != nil {
		return err
	}
	ks, err := os.Stat(u.KeyFile)
	if err != nil {
		return err
	}
	c, err := tls.LoadX509KeyPair(u.CertFile, u.KeyFile)
	if err != nil {
		return fmt.Errorf("load uploaded certificate: %w", err)
	}
	u.cert, u.certMod, u.keyMod, u.lastCheck = &c, cs.ModTime(), ks.ModTime(), time.Now()
	return nil
}

// GetCertificate implements TLSProvider.
func (u *Uploaded) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	iv := u.CheckInterval
	if iv <= 0 {
		iv = 30 * time.Second
	}
	if time.Since(u.lastCheck) >= iv {
		u.lastCheck = time.Now()
		cs, err1 := os.Stat(u.CertFile)
		ks, err2 := os.Stat(u.KeyFile)
		if err1 == nil && err2 == nil && (!cs.ModTime().Equal(u.certMod) || !ks.ModTime().Equal(u.keyMod)) {
			_ = u.loadLocked() // keep serving the old cert if the new pair is broken
		}
	}
	if u.cert == nil {
		return nil, errors.New("uploaded certificate not loaded")
	}
	return u.cert, nil
}
