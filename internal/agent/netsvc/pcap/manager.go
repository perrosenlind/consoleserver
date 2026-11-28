// Package pcap supervises tcpdump packet captures for the host agent (§55,
// §41): bounded one-shot/background captures written to
// files/pcap/<id>.pcap, and pre-trigger rings that keep a disk-backed
// tcpdump ring (-C/-W) running and, on trigger, keep the pre-window,
// continue for the post-window and merge the ring into one pcap in pure Go.
//
// Admission control is global: a maximum number of concurrently running
// tcpdump processes, a per-capture size cap and a total ring disk quota.
// Requests over a limit fail with contracts.ErrResourceLimit naming the
// limit and current usage.
//
// tcpdump runs with -w only (no packet dissection) and -Z <RunAs>
// (default root) because the output directories are root-owned.
package pcap

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Persist kinds.
const (
	KindCapture = "pcap"
	KindRing    = "pcap-ring"
)

// Kinds lists the persist kinds handled by Manager.Restorer.
var Kinds = []string{KindCapture, KindRing}

// Defaults.
const (
	DefaultFilesDir     = "/var/lib/csd/files/pcap"
	DefaultRingDir      = "/var/lib/csd/pcap-ring"
	DefaultPollInterval = time.Second
	MaxFilterLen        = 1024
	// MaxRecords bounds remembered captures/rings (finished ones are evicted first).
	MaxRecords = 64
	// MaxOutputsPerRing bounds the remembered merged outputs of one ring.
	MaxOutputsPerRing = 16
)

// Limits are the admission-control limits.
type Limits struct {
	MaxConcurrent   int                `json:"max_concurrent"`    // running tcpdump processes (captures + rings)
	MaxCaptureBytes int64              `json:"max_capture_bytes"` // per capture file
	RingQuotaBytes  int64              `json:"ring_quota_bytes"`  // sum of file_mb*1e6*file_count over active rings
	MaxRingFileMB   int                `json:"max_ring_file_mb"`
	MaxRingFiles    int                `json:"max_ring_files"`
	MaxDuration     contracts.Duration `json:"max_duration"`
	DefaultDuration contracts.Duration `json:"default_duration"` // non-background captures without duration/count
	MaxWindow       contracts.Duration `json:"max_window"`       // pre/post trigger windows
}

// DefaultLimits are sized for a Raspberry Pi 3 with an SD card.
func DefaultLimits() Limits {
	return Limits{
		MaxConcurrent:   2,
		MaxCaptureBytes: 100_000_000,
		RingQuotaBytes:  256_000_000,
		MaxRingFileMB:   64,
		MaxRingFiles:    32,
		MaxDuration:     contracts.Duration(24 * time.Hour),
		DefaultDuration: contracts.Duration(5 * time.Minute),
		MaxWindow:       contracts.Duration(time.Hour),
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxConcurrent <= 0 {
		l.MaxConcurrent = d.MaxConcurrent
	}
	if l.MaxCaptureBytes <= 0 {
		l.MaxCaptureBytes = d.MaxCaptureBytes
	}
	if l.RingQuotaBytes <= 0 {
		l.RingQuotaBytes = d.RingQuotaBytes
	}
	if l.MaxRingFileMB <= 0 {
		l.MaxRingFileMB = d.MaxRingFileMB
	}
	if l.MaxRingFiles <= 0 {
		l.MaxRingFiles = d.MaxRingFiles
	}
	if l.MaxDuration <= 0 {
		l.MaxDuration = d.MaxDuration
	}
	if l.DefaultDuration <= 0 {
		l.DefaultDuration = d.DefaultDuration
	}
	if l.MaxWindow <= 0 {
		l.MaxWindow = d.MaxWindow
	}
	return l
}

// Usage is the current consumption against Limits.
type Usage struct {
	Running   int   `json:"running"`
	RingBytes int64 `json:"ring_bytes"`
}

// LimitsStatus is returned by GET /agent/v1/pcap/limits.
type LimitsStatus struct {
	Limits Limits `json:"limits"`
	Usage  Usage  `json:"usage"`
}

// Files opens files for streaming (sys.FS only offers whole-file reads,
// which would defeat bounded-memory merging and downloads).
type Files interface {
	Open(path string) (io.ReadCloser, error)
	Create(path string) (io.WriteCloser, error)
}

// OSFiles is the real Files implementation.
type OSFiles struct{}

func (OSFiles) Open(p string) (io.ReadCloser, error) { return os.Open(p) }

func (OSFiles) Create(p string) (io.WriteCloser, error) {
	if err := os.MkdirAll(path.Dir(p), 0o750); err != nil {
		return nil, err
	}
	return os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
}

// Config configures a Manager.
type Config struct {
	Runner  sys.Runner
	FS      sys.FS
	Files   Files // default OSFiles
	Clock   sys.Clock
	Store   *persist.Store // optional
	Log     *slog.Logger
	Tcpdump string // binary, default "tcpdump"
	RunAs   string // tcpdump -Z user, default "root"

	FilesDir     string
	RingDir      string
	Limits       Limits
	PollInterval time.Duration // size polling, default 1s
}

// Manager owns all captures and rings.
type Manager struct {
	cfg    Config
	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	captures map[string]*capture
	rings    map[string]*ring
	closing  bool
	seq      int
}

// New returns a Manager. Call Close on shutdown.
func New(cfg Config) *Manager {
	if cfg.Files == nil {
		cfg.Files = OSFiles{}
	}
	if cfg.Clock == nil {
		cfg.Clock = sys.RealClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Tcpdump == "" {
		cfg.Tcpdump = "tcpdump"
	}
	if cfg.RunAs == "" {
		cfg.RunAs = "root"
	}
	if cfg.FilesDir == "" {
		cfg.FilesDir = DefaultFilesDir
	}
	if cfg.RingDir == "" {
		cfg.RingDir = DefaultRingDir
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultPollInterval
	}
	cfg.Limits = cfg.Limits.withDefaults()
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{cfg: cfg, ctx: ctx, cancel: cancel, captures: map[string]*capture{}, rings: map[string]*ring{}}
}

// Limits returns the effective limits and current usage.
func (m *Manager) Limits() LimitsStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return LimitsStatus{Limits: m.cfg.Limits, Usage: m.usageLocked()}
}

func (m *Manager) usageLocked() Usage {
	var u Usage
	for _, c := range m.captures {
		if c.active() {
			u.Running++
		}
	}
	for _, r := range m.rings {
		if r.active() {
			u.Running++
			u.RingBytes += r.spec.quotaBytes()
		}
	}
	return u
}

// admitLocked checks the concurrency limit and, for rings, the disk quota.
func (m *Manager) admitLocked(ringBytes int64) error {
	u := m.usageLocked()
	l := m.cfg.Limits
	if u.Running >= l.MaxConcurrent {
		return contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf(
			"too many concurrent captures: %d running, limit is %d (stop a capture or ring first)", u.Running, l.MaxConcurrent))
	}
	if ringBytes > 0 && u.RingBytes+ringBytes > l.RingQuotaBytes {
		return contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf(
			"ring disk quota exceeded: %d bytes in use + %d requested > quota %d bytes", u.RingBytes, ringBytes, l.RingQuotaBytes))
	}
	return nil
}

// Close stops every capture and ring without forgetting persistent specs
// (they are restored on next start).
func (m *Manager) Close() {
	m.mu.Lock()
	m.closing = true
	var caps []*capture
	for _, c := range m.captures {
		caps = append(caps, c)
	}
	var rs []*ring
	for _, r := range m.rings {
		rs = append(rs, r)
	}
	m.mu.Unlock()
	for _, c := range caps {
		m.stopCapture(c, "shutdown")
	}
	for _, r := range rs {
		m.stopRing(r)
	}
	m.cancel()
}

func (m *Manager) isClosing() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closing
}

func (m *Manager) newID(prefix string) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	m.seq++
	return prefix + "-" + hex.EncodeToString(b[:]) + strconv.Itoa(m.seq)
}

func (m *Manager) storePut(kind, id string, persistent bool, spec any) {
	if m.cfg.Store == nil {
		return
	}
	if err := m.cfg.Store.Put(kind, id, persistent, spec); err != nil {
		m.cfg.Log.Warn("pcap: persist spec failed", "kind", kind, "id", id, "err", err)
	}
}

func (m *Manager) storeDelete(kind, id string) {
	if m.cfg.Store == nil || m.isClosing() {
		return
	}
	if err := m.cfg.Store.Delete(kind, id); err != nil {
		m.cfg.Log.Warn("pcap: delete spec failed", "kind", kind, "id", id, "err", err)
	}
}

// ---------------------------------------------------------------- validation

// validateFilterSyntax checks length and characters and splits the filter
// into argv tokens (tcpdump joins trailing arguments with spaces).
func validateFilterSyntax(filter string) ([]string, error) {
	if len(filter) > MaxFilterLen {
		return nil, contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("filter too long (%d > %d bytes)", len(filter), MaxFilterLen))
	}
	for _, r := range filter {
		if r == '\t' || r == ' ' {
			continue
		}
		if unicode.IsControl(r) || r > unicode.MaxASCII {
			return nil, contracts.Errf(contracts.ErrInvalid, "filter contains control or non-ASCII characters")
		}
	}
	return strings.Fields(filter), nil
}

func validIface(name string) error {
	if !sys.ValidIfaceName(name) {
		return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("invalid interface name %q", name))
	}
	return nil
}

// ValidateFilter compiles filter with `tcpdump -d` (on iface when given,
// otherwise against the EN10MB link type) and returns the BPF program.
func (m *Manager) ValidateFilter(ctx context.Context, iface, filter string) (string, error) {
	toks, err := validateFilterSyntax(filter)
	if err != nil {
		return "", err
	}
	args := []string{"-d"}
	if iface != "" {
		if err := validIface(iface); err != nil {
			return "", err
		}
		args = append(args, "-i", iface)
	} else {
		args = append(args, "-y", "EN10MB")
	}
	if len(toks) > 0 {
		args = append(args, "--")
		args = append(args, toks...)
	}
	res, err := m.cfg.Runner.Run(ctx, sys.Cmd{Name: m.cfg.Tcpdump, Args: args})
	if err != nil {
		msg := strings.TrimSpace(string(res.Stderr))
		if msg == "" {
			msg = err.Error()
		}
		if _, ok := err.(*sys.ExitError); ok {
			return "", contracts.Errf(contracts.ErrInvalid, "invalid capture filter: "+msg)
		}
		return "", contracts.Errf(contracts.ErrUnavailable, "tcpdump: "+msg)
	}
	return string(res.Stdout), nil
}

// ---------------------------------------------------------------- files

// FileInfo describes one pcap output file.
type FileInfo struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
}

var fileNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\.pcap$`)

func validFileName(name string) error {
	if !fileNameRE.MatchString(name) || strings.Contains(name, "..") {
		return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("invalid pcap file name %q", name))
	}
	return nil
}

// ListFiles lists the .pcap files in FilesDir, newest first.
func (m *Manager) ListFiles() ([]FileInfo, error) {
	names, err := m.cfg.FS.ReadDir(m.cfg.FilesDir)
	if err != nil {
		if sys.IsNotExist(err) {
			return []FileInfo{}, nil
		}
		return nil, err
	}
	out := []FileInfo{}
	for _, n := range names {
		if validFileName(n) != nil {
			continue
		}
		fi, err := m.cfg.FS.Stat(path.Join(m.cfg.FilesDir, n))
		if err != nil || fi.IsDir {
			continue
		}
		out = append(out, FileInfo{Name: n, Size: fi.Size, ModTime: fi.ModTime})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].ModTime.Equal(out[j].ModTime) {
			return out[i].ModTime.After(out[j].ModTime)
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// OpenFile opens an output file for download.
func (m *Manager) OpenFile(name string) (io.ReadCloser, FileInfo, error) {
	if err := validFileName(name); err != nil {
		return nil, FileInfo{}, err
	}
	p := path.Join(m.cfg.FilesDir, name)
	fi, err := m.cfg.FS.Stat(p)
	if err != nil {
		return nil, FileInfo{}, contracts.Errf(contracts.ErrNotFound, "pcap file "+name+" not found")
	}
	rc, err := m.cfg.Files.Open(p)
	if err != nil {
		return nil, FileInfo{}, contracts.Errf(contracts.ErrNotFound, "pcap file "+name+": "+err.Error())
	}
	return rc, FileInfo{Name: name, Size: fi.Size, ModTime: fi.ModTime}, nil
}

// DeleteFile removes an output file unless a running capture writes it.
func (m *Manager) DeleteFile(name string) error {
	if err := validFileName(name); err != nil {
		return err
	}
	p := path.Join(m.cfg.FilesDir, name)
	m.mu.Lock()
	for _, c := range m.captures {
		if c.file == p && c.active() {
			m.mu.Unlock()
			return contracts.Errf(contracts.ErrConflict, "file is being written by capture "+c.spec.ID)
		}
	}
	m.mu.Unlock()
	if !sys.Exists(m.cfg.FS, p) {
		return contracts.Errf(contracts.ErrNotFound, "pcap file "+name+" not found")
	}
	return m.cfg.FS.Remove(p)
}

// evictLocked drops the oldest finished records beyond MaxRecords.
func (m *Manager) evictLocked() error {
	n := len(m.captures) + len(m.rings)
	if n < MaxRecords {
		return nil
	}
	type rec struct {
		at   time.Time
		drop func()
	}
	var done []rec
	for id, c := range m.captures {
		if !c.active() {
			id := id
			done = append(done, rec{c.endedAt, func() { delete(m.captures, id) }})
		}
	}
	for id, r := range m.rings {
		if !r.active() {
			id := id
			done = append(done, rec{r.startedAt, func() { delete(m.rings, id) }})
		}
	}
	sort.Slice(done, func(i, j int) bool { return done[i].at.Before(done[j].at) })
	for _, d := range done {
		if n < MaxRecords {
			break
		}
		d.drop()
		n--
	}
	if n >= MaxRecords {
		return contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("too many capture records (max %d)", MaxRecords))
	}
	return nil
}
