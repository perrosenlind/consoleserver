package pki

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// DefaultReissueWithin re-issues certificates that expire within this window (ADR-017).
const DefaultReissueWithin = 7 * 24 * time.Hour

// Reissued reports one certificate re-issued by ReissueStale.
type Reissued struct {
	Component string    `json:"component"`
	Reason    string    `json:"reason"`
	Serial    string    `json:"serial"`
	NotAfter  time.Time `json:"not_after"`
}

// staleReason reports why the certificate in dir must be re-issued ("" = it is fine).
func (ca *CA) staleReason(dir string, now time.Time, within time.Duration) (string, *x509.Certificate) {
	data, err := os.ReadFile(filepath.Join(dir, CertFile))
	if err != nil {
		return "missing", nil
	}
	cert, err := ParseCertPEM(data)
	if err != nil {
		return "unparsable", nil
	}
	if _, err := os.Stat(filepath.Join(dir, KeyFile)); err != nil {
		return "key missing", cert
	}
	switch {
	case cert.CheckSignatureFrom(ca.cert) != nil:
		return "not signed by the current CA", cert
	case now.After(cert.NotAfter):
		return "expired", cert
	case now.Before(cert.NotBefore):
		return "not yet valid", cert
	case now.Add(within).After(cert.NotAfter):
		return "expires within " + within.String(), cert
	}
	return "", cert
}

// ReissueStale re-issues, from this CA, the certificate of every existing component directory
// <state>/pki/<component>/ whose certificate is missing, unparsable, not signed by this CA, expired,
// not yet valid (clock behind) or expiring within `within` (ADR-017: components cannot renew over
// mTLS with an invalid certificate; the agent owns the CA and fixes them at start). The old DNS/IP
// SANs are kept, and the new files get the owner of the component directory. Errors of single
// components are joined; the others are still processed.
func (ca *CA) ReissueStale(within time.Duration) ([]Reissued, error) {
	ents, err := os.ReadDir(Dir(ca.stateDir))
	if err != nil {
		return nil, err
	}
	now := ca.now()
	var out []Reissued
	var errs []error
	for _, e := range ents {
		name := e.Name()
		if !e.IsDir() || !ValidComponent(name) {
			continue
		}
		dir := ComponentDir(ca.stateDir, name)
		reason, old := ca.staleReason(dir, now, within)
		if reason == "" {
			continue
		}
		var opts IssueOptions
		if old != nil {
			opts.DNSNames, opts.IPAddresses = old.DNSNames, old.IPAddresses
		}
		iss, err := ca.Issue(name, opts)
		if err == nil {
			err = WriteComponent(ca.stateDir, iss)
		}
		if err == nil {
			err = chownLike(dir, filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile), filepath.Join(dir, CAFile))
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		out = append(out, Reissued{Component: name, Reason: reason, Serial: iss.Serial, NotAfter: iss.NotAfter})
	}
	return out, errors.Join(errs...)
}

// IssueToDiskOwned issues a certificate for component into <state>/pki/<component>/ like
// IssueToDisk, then gives the files the owner of an existing component directory (so a csd-owned
// component can read its key when root issued it).
func (ca *CA) IssueToDiskOwned(component string, opts IssueOptions) (*Issued, error) {
	iss, err := ca.IssueToDisk(component, opts)
	if err != nil {
		return nil, err
	}
	dir := ComponentDir(ca.stateDir, component)
	return iss, chownLike(dir, filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile), filepath.Join(dir, CAFile))
}
