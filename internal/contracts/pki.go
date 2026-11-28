package contracts

import "time"

// Internal PKI endpoints hosted by the agent (ADR-005). Every component
// identity may call them; a caller can only renew its OWN identity.
//
//	POST /agent/v1/pki/renew  body PKIRenewRequest -> PKIRenewResponse
//	GET  /agent/v1/pki/crl    -> DER CRL (application/pkix-crl); ?format=pem -> PEM "X509 CRL"

// PKIRenewRequest carries a PEM-encoded PKCS#10 CSR. The CSR's subject CN and
// URI SANs, if set, must name the caller's authenticated identity.
type PKIRenewRequest struct {
	CSR string `json:"csr"`
}

// PKIRenewResponse returns the newly issued certificate and the CA bundle.
type PKIRenewResponse struct {
	Certificate string    `json:"certificate"` // PEM
	CA          string    `json:"ca"`          // PEM
	Serial      string    `json:"serial"`      // lowercase hex, 32 chars
	NotAfter    time.Time `json:"not_after"`
}

// Administrative PKI endpoints, csdctl identity only (ADR-017):
//
//	POST /agent/v1/pki/issue   body PKIIssueRequest  -> PKIIssueResponse
//	POST /agent/v1/pki/revoke  body PKIRevokeRequest -> PKIRevokeResponse
//	GET  /agent/v1/pki/certs   -> {"items": [PKICert]}
//	GET  /agent/v1/pki/ca      -> PEM CA certificate

// PKIIssueRequest issues a certificate for Component. With CSR (PEM PKCS#10
// naming Component or nothing) the certificate is returned and no key leaves
// the caller. Without CSR the agent generates the key and writes
// cert.pem/key.pem/ca.pem to <state>/pki/<component>/ on the device; the key
// is never returned.
type PKIIssueRequest struct {
	Component   string   `json:"component"`
	CSR         string   `json:"csr,omitempty"`
	Lifetime    Duration `json:"lifetime,omitempty"` // default 720h, at most 8760h
	DNSNames    []string `json:"dns_names,omitempty"`
	IPAddresses []string `json:"ip_addresses,omitempty"`
}

// PKIIssueResponse describes the issued certificate.
type PKIIssueResponse struct {
	Component   string    `json:"component"`
	Serial      string    `json:"serial"`
	NotAfter    time.Time `json:"not_after"`
	Certificate string    `json:"certificate,omitempty"` // PEM, CSR mode only
	CA          string    `json:"ca"`                    // PEM
	Path        string    `json:"path,omitempty"`        // directory written on the device (no-CSR mode)
}

// PKIRevokeRequest revokes every unexpired certificate of a component, or one serial.
type PKIRevokeRequest struct {
	Target string `json:"target"`
}

// PKIRevokeResponse reports the number of certificates revoked.
type PKIRevokeResponse struct {
	Revoked int `json:"revoked"`
}

// PKICert is one record of the CA index.
type PKICert struct {
	Serial    string     `json:"serial"`
	Component string     `json:"component"`
	NotBefore time.Time  `json:"not_before"`
	NotAfter  time.Time  `json:"not_after"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	Status    string     `json:"status"` // valid | expired | revoked
}
