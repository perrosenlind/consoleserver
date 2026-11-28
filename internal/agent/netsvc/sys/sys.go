// Package sys holds the OS seams used by every network-service package of the
// host agent: a command Runner, a filesystem (FS), a Clock and a narrow
// Netlink interface. All OS mutation in internal/agent/netsvc goes through
// these interfaces so that unit tests can substitute the fakes in
// package systest and never touch the real network.
package sys

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"time"
)

// DefaultMaxOutput bounds the stdout/stderr captured by Runner.Run.
const DefaultMaxOutput = 1 << 20

// Cmd describes one external command invocation.
type Cmd struct {
	Name  string   `json:"name"`
	Args  []string `json:"args,omitempty"`
	Stdin []byte   `json:"stdin,omitempty"`
	// Stdout/Stderr receive the output of a Start()ed process. They are
	// ignored by Run, which captures output itself. Nil discards.
	Stdout io.Writer `json:"-"`
	Stderr io.Writer `json:"-"`
}

// Argv returns name followed by the arguments.
func (c Cmd) Argv() []string { return append([]string{c.Name}, c.Args...) }

// Result is the outcome of a completed command.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Process is a started long-running command.
type Process interface {
	Pid() int
	// Wait blocks until the process exits. It may be called by one goroutine.
	Wait() error
	Signal(sig os.Signal) error
	Kill() error
}

// Runner executes external commands. A non-zero exit status is reported as
// an *ExitError together with the captured Result.
type Runner interface {
	Run(ctx context.Context, cmd Cmd) (Result, error)
	Start(ctx context.Context, cmd Cmd) (Process, error)
}

// ExitError reports a non-zero exit.
type ExitError struct {
	Cmd      string
	ExitCode int
	Stderr   string
}

func (e *ExitError) Error() string {
	msg := e.Cmd + ": exit status " + itoa(e.ExitCode)
	if e.Stderr != "" {
		msg += ": " + e.Stderr
	}
	return msg
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// FS is the filesystem seam. Paths are absolute host paths.
type FS interface {
	ReadFile(path string) ([]byte, error)
	// WriteFile writes atomically (temp file + rename) with the given mode.
	WriteFile(path string, data []byte, perm os.FileMode) error
	Remove(path string) error
	MkdirAll(path string, perm os.FileMode) error
	// ReadDir returns the sorted entry names of a directory.
	ReadDir(path string) ([]string, error)
	Stat(path string) (FileInfo, error)
	Readlink(path string) (string, error)
}

// FileInfo is the subset of os.FileInfo used by netsvc.
type FileInfo struct {
	Name    string
	Size    int64
	Mode    os.FileMode
	ModTime time.Time
	IsDir   bool
}

// Exists reports whether path exists on fs.
func Exists(fs FS, path string) bool {
	_, err := fs.Stat(path)
	return err == nil
}

// ErrNotExist is returned by FS implementations for missing paths
// (errors.Is(err, os.ErrNotExist) also holds).
var ErrNotExist = os.ErrNotExist

// IsNotExist reports whether err means "file does not exist".
func IsNotExist(err error) bool { return errors.Is(err, os.ErrNotExist) }

// Clock abstracts time for timeouts, auto-revert and restart backoff.
type Clock interface {
	Now() time.Time
	// After behaves like time.After.
	After(d time.Duration) <-chan time.Time
	// AfterFunc behaves like time.AfterFunc.
	AfterFunc(d time.Duration, f func()) Timer
}

// Timer is a stoppable timer created by Clock.AfterFunc.
type Timer interface {
	Stop() bool
}

// RealClock is the wall clock.
type RealClock struct{}

func (RealClock) Now() time.Time                         { return time.Now().UTC() }
func (RealClock) After(d time.Duration) <-chan time.Time { return time.After(d) }
func (RealClock) AfterFunc(d time.Duration, f func()) Timer {
	return time.AfterFunc(d, f)
}

// Link is the netlink view of one network interface.
type Link struct {
	Index     int            `json:"index"`
	Name      string         `json:"name"`
	Type      string         `json:"type"` // netlink type: device, vlan, bridge, veth, ...
	MAC       string         `json:"mac,omitempty"`
	MTU       int            `json:"mtu"`
	AdminUp   bool           `json:"admin_up"`
	OperState string         `json:"oper_state"` // up, down, dormant, unknown, lowerlayerdown
	Loopback  bool           `json:"loopback,omitempty"`
	Parent    string         `json:"parent,omitempty"`  // VLAN parent link
	VLANID    int            `json:"vlan_id,omitempty"` // VLAN id
	Addrs     []netip.Prefix `json:"addrs,omitempty"`
}

// Route is a (default) route.
type Route struct {
	Link    string       `json:"link"`
	Dst     netip.Prefix `json:"dst"` // 0.0.0.0/0 for default
	Gateway netip.Addr   `json:"gateway,omitzero"`
	Metric  int          `json:"metric,omitempty"`
}

// Neighbor is one ARP/NDP table entry.
type Neighbor struct {
	Link  string     `json:"link"`
	IP    netip.Addr `json:"ip"`
	MAC   string     `json:"mac,omitempty"`
	State string     `json:"state"` // reachable, stale, delay, probe, failed, noarp, permanent, incomplete
}

// Netlink is the narrow link/address/route seam.
type Netlink interface {
	Links() ([]Link, error)
	LinkByName(name string) (Link, error)
	AddrAdd(link string, p netip.Prefix) error
	AddrDel(link string, p netip.Prefix) error
	SetLinkUp(link string, up bool) error
	AddVLAN(parent string, id int, name string) error
	DelLink(name string) error
	Routes() ([]Route, error)
	RouteReplace(r Route) error
	RouteDel(r Route) error
	Neighbors() ([]Neighbor, error)
}

// ErrUnsupported is returned by OS implementations on non-Linux platforms.
var ErrUnsupported = errors.New("not supported on this platform")
