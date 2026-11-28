package secrets

import (
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

const (
	// MaxValueSize bounds one secret value (PEM keys with chains fit easily).
	MaxValueSize = 64 << 10
	// MaxPassphraseSize bounds an ssh key passphrase.
	MaxPassphraseSize = 1024
	// MaxNameLen bounds a secret name.
	MaxNameLen = 128
)

// validateRequest checks req for its kind. It returns the public key of key
// kinds (for fingerprinting) and never puts the value into an error message.
func validateRequest(req PutRequest) (crypto.PublicKey, error) {
	if req.Name == "" || len(req.Name) > MaxNameLen || !utf8.ValidString(req.Name) {
		return nil, invalidf("name must be 1..%d UTF-8 bytes", MaxNameLen)
	}
	for _, r := range req.Name {
		if r < 0x20 || r == 0x7f {
			return nil, invalidf("name contains control characters")
		}
	}
	if !req.Kind.Valid() {
		return nil, invalidf("unknown kind %q", string(req.Kind))
	}
	if len(req.Value) == 0 {
		return nil, invalidf("value is empty")
	}
	if len(req.Value) > MaxValueSize {
		return nil, invalidf("value exceeds %d bytes", MaxValueSize)
	}
	if len(req.Passphrase) > 0 && req.Kind != KindSSHPrivateKey {
		return nil, invalidf("passphrase is only valid for kind %s", KindSSHPrivateKey)
	}
	if len(req.Passphrase) > MaxPassphraseSize {
		return nil, invalidf("passphrase exceeds %d bytes", MaxPassphraseSize)
	}
	switch req.Kind {
	case KindSSHPrivateKey:
		return validateSSHKey(req.Value, req.Passphrase)
	case KindTLSPrivateKey:
		return validateTLSKey(req.Value)
	case KindWiFiPSK:
		return nil, validatePSK(req.Value)
	}
	return nil, nil
}

func validateSSHKey(pemBytes, pass []byte) (crypto.PublicKey, error) {
	var signer ssh.Signer
	var err error
	if len(pass) > 0 {
		signer, err = ssh.ParsePrivateKeyWithPassphrase(pemBytes, pass)
	} else {
		signer, err = ssh.ParsePrivateKey(pemBytes)
	}
	if err != nil {
		var pm *ssh.PassphraseMissingError
		switch {
		case errors.As(err, &pm):
			return nil, invalidf("ssh private key is encrypted: passphrase required")
		case errors.Is(err, x509.IncorrectPasswordError):
			return nil, invalidf("ssh private key: wrong passphrase")
		}
		// Do not wrap err: parser errors may quote input bytes.
		return nil, invalidf("not a valid ssh private key")
	}
	return signer.PublicKey(), nil
}

type publicKeyer interface{ Public() crypto.PublicKey }

func validateTLSKey(b []byte) (crypto.PublicKey, error) {
	block, rest := pem.Decode(b)
	if block == nil {
		return nil, invalidf("tls private key must be PEM")
	}
	_ = rest
	var key any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, invalidf("unsupported PEM block type %q", block.Type)
	}
	if err != nil {
		return nil, invalidf("not a valid tls private key")
	}
	pk, ok := key.(publicKeyer)
	if !ok {
		return nil, invalidf("unsupported tls private key type")
	}
	return pk.Public(), nil
}

// validatePSK accepts a WPA passphrase (8..63 printable ASCII) or a 64-hex raw PSK.
func validatePSK(b []byte) error {
	if len(b) == 64 {
		if _, err := hex.DecodeString(string(b)); err == nil {
			return nil
		}
	}
	if len(b) < 8 || len(b) > 63 {
		return invalidf("wifi psk must be 8..63 printable ASCII characters or 64 hex digits")
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return invalidf("wifi psk must be printable ASCII")
		}
	}
	return nil
}

// fingerprint computes the public fingerprint of a value.
// Key kinds use the standard public-key fingerprint. Every other kind uses a
// truncated HMAC-SHA256 under the vault's fingerprint key, so that a
// low-entropy password cannot be brute-forced offline from List output.
func fingerprint(fpKey []byte, kind Kind, value []byte, pub crypto.PublicKey) string {
	switch kind {
	case KindSSHPrivateKey:
		if sp, ok := pub.(ssh.PublicKey); ok {
			return ssh.FingerprintSHA256(sp)
		}
	case KindTLSPrivateKey:
		if der, err := x509.MarshalPKIXPublicKey(pub); err == nil {
			s := sha256.Sum256(der)
			return "SHA256-SPKI:" + hex.EncodeToString(s[:])
		}
	}
	m := hmac.New(sha256.New, fpKey)
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write(value)
	return "HMAC-SHA256:" + hex.EncodeToString(m.Sum(nil)[:12])
}
