// Package systest provides in-memory fakes of the sys seams (Runner, FS,
// Clock, Netlink) for unit tests. Nothing here touches the real OS.
package systest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
)

// ---------------------------------------------------------------- Runner

// Handler answers a Run call.
type Handler func(c sys.Cmd) (sys.Result, error)

// Runner is a scripted fake sys.Runner. Calls are recorded in order.
type Runner struct {
	mu sync.Mutex
	// Handlers keyed by command name; Default is used otherwise (nil = success, empty output).
	Handlers map[string]Handler
	Default  Handler
	// StartHook, when set, is called for every Start; returning an error fails the start.
	StartHook func(c sys.Cmd, p *Process) error
	calls     []sys.Cmd
	procs     []*Process
	nextPid   int
}

// NewRunner returns an empty fake runner.
func NewRunner() *Runner { return &Runner{Handlers: map[string]Handler{}} }

// On registers a handler for command name.
func (r *Runner) On(name string, h Handler) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.Handlers == nil {
		r.Handlers = map[string]Handler{}
	}
	r.Handlers[name] = h
}

// Output is a convenience Handler returning fixed stdout.
func Output(stdout string) Handler {
	return func(sys.Cmd) (sys.Result, error) { return sys.Result{Stdout: []byte(stdout)}, nil }
}

// Fail is a convenience Handler returning an ExitError.
func Fail(code int, stderr string) Handler {
	return func(c sys.Cmd) (sys.Result, error) {
		return sys.Result{Stderr: []byte(stderr), ExitCode: code}, &sys.ExitError{Cmd: c.Name, ExitCode: code, Stderr: stderr}
	}
}

func (r *Runner) Run(ctx context.Context, c sys.Cmd) (sys.Result, error) {
	if err := ctx.Err(); err != nil {
		return sys.Result{}, err
	}
	c.Args = slices.Clone(c.Args)
	r.mu.Lock()
	r.calls = append(r.calls, c)
	h := r.Handlers[c.Name]
	if h == nil {
		h = r.Default
	}
	r.mu.Unlock()
	if h == nil {
		return sys.Result{}, nil
	}
	return h(c)
}

func (r *Runner) Start(ctx context.Context, c sys.Cmd) (sys.Process, error) {
	c.Args = slices.Clone(c.Args)
	r.mu.Lock()
	r.calls = append(r.calls, c)
	r.nextPid++
	p := NewProcess(1000 + r.nextPid)
	p.Cmd = c
	hook := r.StartHook
	r.mu.Unlock()
	if hook != nil {
		if err := hook(c, p); err != nil {
			return nil, err
		}
	}
	r.mu.Lock()
	r.procs = append(r.procs, p)
	r.mu.Unlock()
	return p, nil
}

// Calls returns a copy of every recorded command.
func (r *Runner) Calls() []sys.Cmd {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls)
}

// CommandLines renders recorded calls as shell-like lines ("name arg1 arg2").
func (r *Runner) CommandLines() []string {
	var out []string
	for _, c := range r.Calls() {
		out = append(out, strings.Join(c.Argv(), " "))
	}
	return out
}

// Procs returns the processes started so far.
func (r *Runner) Procs() []*Process {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.procs)
}

// LastProc returns the most recently started process or nil.
func (r *Runner) LastProc() *Process {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.procs) == 0 {
		return nil
	}
	return r.procs[len(r.procs)-1]
}

// Reset forgets recorded calls and processes.
func (r *Runner) Reset() {
	r.mu.Lock()
	r.calls, r.procs = nil, nil
	r.mu.Unlock()
}

// Process is a fake sys.Process controlled by the test.
type Process struct {
	Cmd     sys.Cmd
	pid     int
	mu      sync.Mutex
	signals []os.Signal
	exit    chan error
	once    sync.Once
	// ExitOnSignal makes SIGTERM/SIGKILL terminate the process (default true).
	ExitOnSignal bool
}

// NewProcess returns a running fake process.
func NewProcess(pid int) *Process {
	return &Process{pid: pid, exit: make(chan error, 1), ExitOnSignal: true}
}

func (p *Process) Pid() int { return p.pid }

// Wait blocks until Exit is called (or a terminating signal arrives).
func (p *Process) Wait() error { return <-p.exit }

// Exit makes the process exit with err (first call wins).
func (p *Process) Exit(err error) {
	p.once.Do(func() { p.exit <- err })
}

func (p *Process) Signal(sig os.Signal) error {
	p.mu.Lock()
	p.signals = append(p.signals, sig)
	exitOn := p.ExitOnSignal
	p.mu.Unlock()
	if exitOn && (sig == syscall.SIGTERM || sig == syscall.SIGINT || sig == os.Kill) {
		p.Exit(errors.New("signal: " + sig.String()))
	}
	return nil
}

func (p *Process) Kill() error { return p.Signal(os.Kill) }

// Signals returns the signals received.
func (p *Process) Signals() []os.Signal {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.signals)
}

// WriteStdout writes to the Cmd's Stdout writer, if any.
func (p *Process) WriteStdout(s string) {
	if p.Cmd.Stdout != nil {
		_, _ = io.WriteString(p.Cmd.Stdout, s)
	}
}

// ---------------------------------------------------------------- FS

// FS is an in-memory sys.FS. Directories are implicit.
type FS struct {
	mu    sync.Mutex
	files map[string]memFile
	links map[string]string
	dirs  map[string]bool
	// FailWrite, when set, makes WriteFile to that path fail.
	FailWrite map[string]error
}

type memFile struct {
	data []byte
	mode os.FileMode
	mod  time.Time
}

// NewFS returns an empty in-memory filesystem.
func NewFS() *FS {
	return &FS{files: map[string]memFile{}, links: map[string]string{}, dirs: map[string]bool{"/": true}, FailWrite: map[string]error{}}
}

func clean(p string) string { return path.Clean("/" + p) }

func (f *FS) markDirs(p string) {
	for d := path.Dir(p); ; d = path.Dir(d) {
		f.dirs[d] = true
		if d == "/" {
			return
		}
	}
}

// Set creates or replaces a file (test helper).
func (f *FS) Set(p, data string) { _ = f.WriteFile(p, []byte(data), 0o644) }

// Symlink records a symlink target for Readlink (test helper).
func (f *FS) Symlink(p, target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p = clean(p)
	f.links[p] = target
	f.markDirs(p)
}

// Get returns a file's content and whether it exists.
func (f *FS) Get(p string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.files[clean(p)]
	return string(m.data), ok
}

// Mode returns a file's mode.
func (f *FS) Mode(p string) os.FileMode {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.files[clean(p)].mode
}

// Paths lists every file path (sorted).
func (f *FS) Paths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for p := range f.files {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (f *FS) ReadFile(p string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.files[clean(p)]
	if !ok {
		return nil, &os.PathError{Op: "open", Path: p, Err: os.ErrNotExist}
	}
	return slices.Clone(m.data), nil
}

func (f *FS) WriteFile(p string, data []byte, perm os.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	p = clean(p)
	if err := f.FailWrite[p]; err != nil {
		return err
	}
	f.files[p] = memFile{data: slices.Clone(data), mode: perm, mod: time.Now()}
	f.markDirs(p)
	return nil
}

func (f *FS) Remove(p string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	p = clean(p)
	delete(f.files, p)
	delete(f.links, p)
	return nil
}

func (f *FS) MkdirAll(p string, _ os.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	p = clean(p)
	f.dirs[p] = true
	f.markDirs(p)
	return nil
}

func (f *FS) ReadDir(p string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p = clean(p)
	if !f.dirs[p] {
		return nil, &os.PathError{Op: "readdir", Path: p, Err: os.ErrNotExist}
	}
	seen := map[string]bool{}
	add := func(full string) {
		if path.Dir(full) == p && full != p {
			seen[path.Base(full)] = true
		}
	}
	for k := range f.files {
		add(k)
	}
	for k := range f.links {
		add(k)
	}
	for k := range f.dirs {
		add(k)
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

func (f *FS) Stat(p string) (sys.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p = clean(p)
	if m, ok := f.files[p]; ok {
		return sys.FileInfo{Name: path.Base(p), Size: int64(len(m.data)), Mode: m.mode, ModTime: m.mod}, nil
	}
	if _, ok := f.links[p]; ok {
		return sys.FileInfo{Name: path.Base(p), Mode: os.ModeSymlink}, nil
	}
	if f.dirs[p] {
		return sys.FileInfo{Name: path.Base(p), Mode: os.ModeDir | 0o755, IsDir: true}, nil
	}
	return sys.FileInfo{}, &os.PathError{Op: "stat", Path: p, Err: os.ErrNotExist}
}

func (f *FS) Readlink(p string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.links[clean(p)]
	if !ok {
		return "", &os.PathError{Op: "readlink", Path: p, Err: os.ErrNotExist}
	}
	return t, nil
}

// ---------------------------------------------------------------- Clock

// Clock is a manually advanced fake sys.Clock.
type Clock struct {
	mu      sync.Mutex
	now     time.Time
	waiters []*waiter
}

type waiter struct {
	at      time.Time
	ch      chan time.Time
	fn      func()
	stopped bool
}

// NewClock returns a clock at a fixed UTC instant.
func NewClock() *Clock { return &Clock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)} }

func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *Clock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := &waiter{at: c.now.Add(d), ch: make(chan time.Time, 1)}
	c.waiters = append(c.waiters, w)
	return w.ch
}

type fakeTimer struct {
	c *Clock
	w *waiter
}

func (t fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	was := !t.w.stopped
	t.w.stopped = true
	for i, w := range t.c.waiters {
		if w == t.w {
			t.c.waiters = append(t.c.waiters[:i], t.c.waiters[i+1:]...)
			return was
		}
	}
	return false
}

func (c *Clock) AfterFunc(d time.Duration, f func()) sys.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := &waiter{at: c.now.Add(d), fn: f}
	c.waiters = append(c.waiters, w)
	return fakeTimer{c: c, w: w}
}

// Advance moves time forward and fires due timers (AfterFunc callbacks run
// synchronously in the caller's goroutine).
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	var due []*waiter
	keep := c.waiters[:0]
	for _, w := range c.waiters {
		if !w.at.After(now) {
			due = append(due, w)
		} else {
			keep = append(keep, w)
		}
	}
	c.waiters = keep
	c.mu.Unlock()
	for _, w := range due {
		if w.fn != nil {
			w.fn()
		} else {
			w.ch <- now
		}
	}
}

// Waiters returns the number of pending timers.
func (c *Clock) Waiters() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.waiters)
}

// WaitForWaiters blocks (up to 2s real time) until at least n timers are pending.
func (c *Clock) WaitForWaiters(n int) bool {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c.Waiters() >= n {
			return true
		}
		time.Sleep(time.Millisecond)
	}
	return false
}

// ---------------------------------------------------------------- Netlink

// Netlink is an in-memory sys.Netlink. Ops records mutations as strings.
type Netlink struct {
	mu        sync.Mutex
	links     []sys.Link
	routes    []sys.Route
	neighbors []sys.Neighbor
	ops       []string
	// Fail makes operations whose op string has this prefix fail.
	Fail map[string]error
}

// NewNetlink returns a fake with the given links.
func NewNetlink(links ...sys.Link) *Netlink {
	n := &Netlink{Fail: map[string]error{}}
	for i, l := range links {
		if l.Index == 0 {
			l.Index = i + 1
		}
		n.links = append(n.links, l)
	}
	return n
}

func (n *Netlink) record(op string) error {
	n.ops = append(n.ops, op)
	for pfx, err := range n.Fail {
		if strings.HasPrefix(op, pfx) {
			return err
		}
	}
	return nil
}

// Ops returns recorded mutations.
func (n *Netlink) Ops() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.ops)
}

// SetRoutes / SetNeighbors seed tables.
func (n *Netlink) SetRoutes(r ...sys.Route) {
	n.mu.Lock()
	n.routes = slices.Clone(r)
	n.mu.Unlock()
}

func (n *Netlink) SetNeighbors(nb ...sys.Neighbor) {
	n.mu.Lock()
	n.neighbors = slices.Clone(nb)
	n.mu.Unlock()
}

func (n *Netlink) find(name string) int {
	for i, l := range n.links {
		if l.Name == name {
			return i
		}
	}
	return -1
}

func notFound(name string) error { return fmt.Errorf("link %q: %w", name, os.ErrNotExist) }

func cloneLink(l sys.Link) sys.Link { l.Addrs = slices.Clone(l.Addrs); return l }

func (n *Netlink) Links() ([]sys.Link, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.Fail["links"]; err != nil {
		return nil, err
	}
	out := make([]sys.Link, len(n.links))
	for i, l := range n.links {
		out[i] = cloneLink(l)
	}
	return out, nil
}

func (n *Netlink) LinkByName(name string) (sys.Link, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	i := n.find(name)
	if i < 0 {
		return sys.Link{}, notFound(name)
	}
	return cloneLink(n.links[i]), nil
}

func (n *Netlink) AddrAdd(link string, p netip.Prefix) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.record("addr add " + p.String() + " dev " + link); err != nil {
		return err
	}
	i := n.find(link)
	if i < 0 {
		return notFound(link)
	}
	if !slices.Contains(n.links[i].Addrs, p) {
		n.links[i].Addrs = append(n.links[i].Addrs, p)
	}
	return nil
}

func (n *Netlink) AddrDel(link string, p netip.Prefix) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.record("addr del " + p.String() + " dev " + link); err != nil {
		return err
	}
	i := n.find(link)
	if i < 0 {
		return notFound(link)
	}
	n.links[i].Addrs = slices.DeleteFunc(n.links[i].Addrs, func(a netip.Prefix) bool { return a == p })
	return nil
}

func (n *Netlink) SetLinkUp(link string, up bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	st := "down"
	if up {
		st = "up"
	}
	if err := n.record("link set " + link + " " + st); err != nil {
		return err
	}
	i := n.find(link)
	if i < 0 {
		return notFound(link)
	}
	n.links[i].AdminUp = up
	n.links[i].OperState = st
	return nil
}

func (n *Netlink) AddVLAN(parent string, id int, name string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.record(fmt.Sprintf("link add %s link %s vlan %d", name, parent, id)); err != nil {
		return err
	}
	if n.find(parent) < 0 {
		return notFound(parent)
	}
	if n.find(name) >= 0 {
		return fmt.Errorf("link %q: %w", name, os.ErrExist)
	}
	n.links = append(n.links, sys.Link{Index: len(n.links) + 100, Name: name, Type: "vlan", Parent: parent, VLANID: id, OperState: "down"})
	return nil
}

func (n *Netlink) DelLink(name string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.record("link del " + name); err != nil {
		return err
	}
	i := n.find(name)
	if i < 0 {
		return notFound(name)
	}
	n.links = append(n.links[:i], n.links[i+1:]...)
	return nil
}

func (n *Netlink) Routes() ([]sys.Route, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.routes), nil
}

func (n *Netlink) RouteReplace(r sys.Route) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.record(fmt.Sprintf("route replace %s via %s dev %s metric %d", r.Dst, r.Gateway, r.Link, r.Metric)); err != nil {
		return err
	}
	// Kernel semantics: NLM_F_REPLACE matches (table, dst, tos, priority)
	// and ignores the output interface.
	n.routes = slices.DeleteFunc(n.routes, func(x sys.Route) bool { return x.Dst == r.Dst && x.Metric == r.Metric })
	n.routes = append(n.routes, r)
	return nil
}

func (n *Netlink) RouteDel(r sys.Route) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.record(fmt.Sprintf("route del %s dev %s", r.Dst, r.Link)); err != nil {
		return err
	}
	// Kernel semantics: unset (zero) link/metric match any.
	n.routes = slices.DeleteFunc(n.routes, func(x sys.Route) bool {
		return x.Dst == r.Dst && (r.Link == "" || x.Link == r.Link) && (r.Metric == 0 || x.Metric == r.Metric)
	})
	return nil
}

func (n *Netlink) Neighbors() ([]sys.Neighbor, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.neighbors), nil
}
