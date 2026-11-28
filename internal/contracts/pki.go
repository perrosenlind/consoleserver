package contracts

import "time"

// Internal PKI endpoints hosted by the agent (ADR-005). Every component
// identity may call them; a caller can only renew its OWN identity.
//
//	POST /agent/v1/pki/renew  body PKIRenewRequest -> PKIRenewResponse
//	GET  /agent/v1/pki/crl    -> PEM "X509 CRL"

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
