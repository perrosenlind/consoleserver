// Package ptyhost runs local shell sessions on a pty as an unprivileged user
// (default "csd-shell") and exposes each as a port "pty:<id>" in the port
// manager, so the broker streams it with the same ring/stream machinery as
// serial ports. Root shells are refused unless explicitly allowed.
package ptyhost

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// DefaultUser is the default shell account.
const DefaultUser = "csd-shell"

var (
	ErrRootRefused = errors.New("ptyhost: refusing to run a root shell (not allowed by config)")
	ErrUserDenied  = errors.New("ptyhost: user not allowed")
	ErrLimit       = errors.New("ptyhost: session limit reached")
	ErrInvalid     = errors.New("ptyhost: invalid argument")
	ErrNotFound    = errors.New("ptyhost: no such session")
)

// Config configures the pty host.
type Config struct {
	User         string   // default DefaultUser
	AllowedUsers []string // extra users a request may name (User is always allowed)
	AllowRoot    bool     // permit uid 0 shells
	Shell        string   // override login shell
	MaxSessions  int      // default 8
	RingSize     int      // per-session ring bytes (default: manager default)
	PasswdFile   string   // default /etc/passwd
	// RunAsCurrentUser skips the credential switch (dev/tests). Root is
	// still refused unless AllowRoot.
	RunAsCurrentUser bool
}

// account is a resolved passwd entry.
type account struct {
	Name     string
	UID, GID uint32
	Home     string
	Shell    string
}

// lookupPasswd parses a passwd(5) file for name (pure Go; CGO-free).
func lookupPasswd(path, name string) (account, error) {
	f, err := os.Open(path)
	if err != nil {
		return account{}, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		fs := strings.Split(line, ":")
		if len(fs) < 7 || fs[0] != name {
			continue
		}
		uid, err1 := strconv.ParseUint(fs[2], 10, 32)
		gid, err2 := strconv.ParseUint(fs[3], 10, 32)
		if err1 != nil || err2 != nil {
			return account{}, fmt.Errorf("ptyhost: malformed passwd entry for %q", name)
		}
		return account{Name: name, UID: uint32(uid), GID: uint32(gid), Home: fs[5], Shell: fs[6]}, nil
	}
	if err := sc.Err(); err != nil {
		return account{}, err
	}
	return account{}, fmt.Errorf("%w: %q not in %s", ErrUserDenied, name, path)
}

// sanitizeEnv keeps well-formed KEY=VALUE entries, drops loader/injection
// variables, and bounds the count.
func sanitizeEnv(in []string) ([]string, error) {
	if len(in) > 64 {
		return nil, fmt.Errorf("%w: too many env entries", ErrInvalid)
	}
	var out []string
	for _, kv := range in {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || k == "" || len(kv) > 4096 || strings.ContainsAny(k, " \x00") {
			return nil, fmt.Errorf("%w: env entry %q", ErrInvalid, kv)
		}
		switch {
		case strings.HasPrefix(k, "LD_"), strings.HasPrefix(k, "DYLD_"),
			k == "HOME", k == "USER", k == "LOGNAME", k == "SHELL", k == "PATH", k == "IFS", k == "ENV", k == "BASH_ENV":
			continue // controlled by the agent
		}
		out = append(out, kv)
	}
	return out, nil
}
