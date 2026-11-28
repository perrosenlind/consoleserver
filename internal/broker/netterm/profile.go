// Package netterm implements network terminal session endpoints for the
// broker: SSH client sessions (golang.org/x/crypto/ssh) and Telnet client
// sessions, both implementing backend.Endpoint and backend.Breaker so they
// run on the same session machinery as serial ports.
//
// Secrets (passwords, private keys, passphrases) are obtained per connection
// from a CredentialProvider and are never logged.
package netterm

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// DefaultTerm is the terminal type requested when Profile.Term is empty.
const DefaultTerm = "xterm-256color"

// DefaultConnectTimeout bounds TCP connect plus protocol handshake.
const DefaultConnectTimeout = 10 * time.Second

// Profile describes how to reach an SSH/Telnet target.
type Profile struct {
	Host           string
	Port           int // default 22 (ssh) / 23 (telnet)
	Username       string
	LocalAddr      string // optional local bind address ("192.0.2.5" or "192.0.2.5:0")
	Term           string // default DefaultTerm
	ConnectTimeout time.Duration
	SecretRef      string // opaque id handed to the CredentialProvider
}

// Credentials are the secrets used to authenticate an SSH session.
type Credentials struct {
	Username   string
	Password   []byte // zeroed by the owner when the session closes
	PrivateKey []byte // PEM / OpenSSH private key
	Passphrase []byte // for an encrypted PrivateKey
}

// CredentialProvider supplies credentials for a session. Implementations
// (the secrets vault) must never log the returned secrets.
type CredentialProvider interface {
	Credentials(ctx context.Context, kind contracts.SessionKind, target string, p Profile) (Credentials, error)
}

// ProfileResolver maps a session target (profile id) to a Profile.
type ProfileResolver interface {
	ResolveProfile(ctx context.Context, kind contracts.SessionKind, target string) (Profile, error)
}

func defaultPort(kind contracts.SessionKind) (int, error) {
	switch kind {
	case contracts.KindSSH:
		return 22, nil
	case contracts.KindTelnet:
		return 23, nil
	}
	return 0, contracts.Errf(contracts.ErrInvalid, "netterm: unsupported session kind "+string(kind))
}

// ParseTarget parses the fallback target form "[user@]host[:port]" (IPv6
// literals in brackets, e.g. "admin@[2001:db8::1]:2222").
func ParseTarget(kind contracts.SessionKind, target string) (Profile, error) {
	var p Profile
	port, err := defaultPort(kind)
	if err != nil {
		return p, err
	}
	p.Port = port
	t := strings.TrimSpace(target)
	if i := strings.LastIndex(t, "@"); i >= 0 {
		p.Username = t[:i]
		t = t[i+1:]
		if p.Username == "" {
			return p, contracts.Errf(contracts.ErrInvalid, "netterm: empty user in target")
		}
	}
	host := t
	switch {
	case strings.HasPrefix(t, "["):
		if strings.HasSuffix(t, "]") {
			host = t[1 : len(t)-1]
			break
		}
		h, ps, err := net.SplitHostPort(t)
		if err != nil {
			return p, contracts.Errf(contracts.ErrInvalid, "netterm: bad target: "+err.Error())
		}
		host = h
		if p.Port, err = parsePort(ps); err != nil {
			return p, err
		}
	case strings.Count(t, ":") == 1:
		h, ps, err := net.SplitHostPort(t)
		if err != nil {
			return p, contracts.Errf(contracts.ErrInvalid, "netterm: bad target: "+err.Error())
		}
		host = h
		if p.Port, err = parsePort(ps); err != nil {
			return p, err
		}
	}
	if host == "" || strings.ContainsAny(host, " /[]") {
		return p, contracts.Errf(contracts.ErrInvalid, "netterm: bad host in target")
	}
	p.Host = host
	return p, nil
}

func parsePort(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, contracts.Errf(contracts.ErrInvalid, "netterm: bad port "+strconv.Quote(s))
	}
	return n, nil
}

// address returns host:port with the kind's default port applied.
func (p Profile) address(kind contracts.SessionKind) (string, error) {
	if p.Host == "" {
		return "", contracts.Errf(contracts.ErrInvalid, "netterm: profile has no host")
	}
	port := p.Port
	if port == 0 {
		var err error
		if port, err = defaultPort(kind); err != nil {
			return "", err
		}
	}
	return net.JoinHostPort(p.Host, strconv.Itoa(port)), nil
}

func (p Profile) timeout() time.Duration {
	if p.ConnectTimeout > 0 {
		return p.ConnectTimeout
	}
	return DefaultConnectTimeout
}

func (p Profile) term() string {
	if p.Term != "" {
		return p.Term
	}
	return DefaultTerm
}

// DialFunc dials a network connection (test hook / custom routing).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func localTCPAddr(s string) (*net.TCPAddr, error) {
	if s == "" {
		return nil, nil
	}
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return &net.TCPAddr{IP: ip}, nil
	}
	a, err := net.ResolveTCPAddr("tcp", s)
	if err != nil {
		return nil, contracts.Errf(contracts.ErrInvalid, "netterm: bad local address: "+err.Error())
	}
	return a, nil
}

func dialTCP(ctx context.Context, p Profile, addr string, hook DialFunc) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, p.timeout())
	defer cancel()
	if hook != nil {
		return hook(ctx, "tcp", addr)
	}
	la, err := localTCPAddr(p.LocalAddr)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{}
	if la != nil {
		d.LocalAddr = la
	}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, contracts.Errf(contracts.ErrUnavailable, fmt.Sprintf("netterm: dial %s: %v", addr, err))
	}
	return c, nil
}

// isClosedErr reports errors that mean the connection ended normally.
func isClosedErr(err error) bool {
	return err == nil || errors.Is(err, net.ErrClosed) || errors.Is(err, errEOF)
}
