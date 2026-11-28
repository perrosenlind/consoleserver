package netterm

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// HostKeyPolicy verifies an SSH server's host key.
type HostKeyPolicy interface {
	Check(hostport string, remote net.Addr, key ssh.PublicKey) error
}

// KeyMismatchError reports a host key that differs from the recorded one.
type KeyMismatchError struct {
	Host        string
	Fingerprint string // SHA256 fingerprint of the presented key
}

func (e *KeyMismatchError) Error() string {
	return fmt.Sprintf("netterm: host key for %s changed (presented %s); refusing to connect", e.Host, e.Fingerprint)
}

// Unwrap exposes a contracts.Error (conflict) for API error mapping.
func (e *KeyMismatchError) Unwrap() error {
	return contracts.Errf(contracts.ErrConflict, e.Error())
}

func ensureFile(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// TOFU trusts a host key on first use, recording it in a known_hosts file,
// and rejects changed keys afterwards. Safe for concurrent use.
type TOFU struct {
	mu   sync.Mutex
	path string
	cb   ssh.HostKeyCallback
}

// NewTOFU returns a trust-on-first-use policy backed by knownHostsPath
// (created with mode 0600, parent directory 0700, if missing).
func NewTOFU(knownHostsPath string) (*TOFU, error) {
	if err := ensureFile(knownHostsPath); err != nil {
		return nil, err
	}
	cb, err := knownhosts.New(knownHostsPath)
	if err != nil {
		return nil, err
	}
	return &TOFU{path: knownHostsPath, cb: cb}, nil
}

// Check implements HostKeyPolicy.
func (t *TOFU) Check(hostport string, remote net.Addr, key ssh.PublicKey) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	err := t.cb(hostport, remote, key)
	var ke *knownhosts.KeyError
	if err == nil || !errors.As(err, &ke) {
		return err
	}
	if len(ke.Want) > 0 {
		return &KeyMismatchError{Host: hostport, Fingerprint: ssh.FingerprintSHA256(key)}
	}
	// Unknown host (or a new address of a host whose key already matched):
	// record it.
	addrs := []string{knownhosts.Normalize(hostport)}
	if remote != nil {
		if r := knownhosts.Normalize(remote.String()); r != addrs[0] {
			addrs = append(addrs, r)
		}
	}
	f, err := os.OpenFile(t.path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(knownhosts.Line(addrs, key) + "\n")
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return werr
	}
	cb, err := knownhosts.New(t.path)
	if err != nil {
		return err
	}
	t.cb = cb
	return nil
}

type strict struct{ cb ssh.HostKeyCallback }

// NewStrict returns a policy that only accepts keys already present in
// knownHostsPath (created empty if missing).
func NewStrict(knownHostsPath string) (HostKeyPolicy, error) {
	if err := ensureFile(knownHostsPath); err != nil {
		return nil, err
	}
	cb, err := knownhosts.New(knownHostsPath)
	if err != nil {
		return nil, err
	}
	return &strict{cb: cb}, nil
}

func (s *strict) Check(hostport string, remote net.Addr, key ssh.PublicKey) error {
	err := s.cb(hostport, remote, key)
	var ke *knownhosts.KeyError
	if err == nil || !errors.As(err, &ke) {
		return err
	}
	if len(ke.Want) > 0 {
		return &KeyMismatchError{Host: hostport, Fingerprint: ssh.FingerprintSHA256(key)}
	}
	return contracts.Errf(contracts.ErrConflict, "netterm: unknown host key for "+hostport+" ("+ssh.FingerprintSHA256(key)+")")
}
