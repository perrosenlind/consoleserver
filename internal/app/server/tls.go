package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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

// SelfSigned generates (once) and persists a self-signed certificate in Dir
// (cert.pem / key.pem, key 0600). It is regenerated when missing, invalid,
// within RenewBefore of expiry, or when it does not cover all Hosts.
type SelfSigned struct {
	Dir         string
	Hosts       []string      // DNS names and IPs that must be in the SANs
	Validity    time.Duration // default 825 days
	RenewBefore time.Duration // default 30 days
	now         func() time.Time

	mu   sync.Mutex
	cert *tls.Certificate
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
		s.Validity = 825 * 24 * time.Hour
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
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
