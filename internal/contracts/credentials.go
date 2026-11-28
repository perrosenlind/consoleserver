package contracts

import (
	"log/slog"
	"math"
)

// SeqFromTail, passed as fromSeq to Broker.Attach (wire: from_seq=
// 18446744073709551615, or ?tail=1 on the broker stream), delivers every
// frame still retained in the session ring (tail inclusive) followed by the
// live stream. fromSeq 0 keeps meaning "live tail only".
const SeqFromTail uint64 = math.MaxUint64

// SessionCredentials is ephemeral credential material for an SSH/Telnet
// session, resolved by the app's secrets service and passed in
// OpenSessionRequest (ADR-011). The broker keeps it in memory only for the
// lifetime of the session, never persists or logs it, and zeroes it on
// close. LogValue redacts it in structured logs.
type SessionCredentials struct {
	Username   string `json:"username,omitempty"`
	Password   []byte `json:"password,omitempty"`
	PrivateKey []byte `json:"private_key,omitempty"` // PEM / OpenSSH
	Passphrase []byte `json:"passphrase,omitempty"`
}

// LogValue implements slog.LogValuer: secrets never reach a log.
func (c *SessionCredentials) LogValue() slog.Value {
	if c == nil {
		return slog.StringValue("<none>")
	}
	return slog.StringValue("[REDACTED]")
}

// Zero overwrites the secret buffers.
func (c *SessionCredentials) Zero() {
	if c == nil {
		return
	}
	for _, b := range [][]byte{c.Password, c.PrivateKey, c.Passphrase} {
		clear(b)
	}
}

// ConnectionTarget carries explicit connection parameters for SSH/Telnet
// sessions (ADR-011); when set it takes precedence over a stored profile
// and the target string.
type ConnectionTarget struct {
	Host          string            `json:"host"`
	Port          int               `json:"port,omitempty"`
	BindInterface string            `json:"bind_interface,omitempty"`
	BindAddress   string            `json:"bind_address,omitempty"`
	HostKeys      []string          `json:"host_keys,omitempty"` // pinned authorized_keys-format lines
	Options       map[string]string `json:"options,omitempty"`   // kind-specific (term, ...)
}

// LogValue implements slog.LogValuer for OpenSessionRequest so credentials
// are excluded even when the whole request is logged.
func (r OpenSessionRequest) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.String("kind", string(r.Kind)), slog.String("target", r.Target),
		slog.String("principal", r.Principal.Name), slog.String("source", string(r.Principal.Source)),
	}
	if r.Connection != nil {
		attrs = append(attrs, slog.String("host", r.Connection.Host), slog.Int("port", r.Connection.Port))
	}
	if r.Credentials != nil {
		attrs = append(attrs, slog.String("credentials", "[REDACTED]"))
	}
	return slog.GroupValue(attrs...)
}
