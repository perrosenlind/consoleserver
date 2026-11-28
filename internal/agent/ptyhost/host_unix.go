//go:build linux || darwin

package ptyhost

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"

	"github.com/perrosenlind/consoleserver/internal/agent/portmgr"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Host spawns and tracks pty sessions.
type Host struct {
	cfg Config
	mgr *portmgr.Manager
	log *slog.Logger

	mu       sync.Mutex
	sessions map[string]*ptyConn
}

// New returns a Host registering sessions in mgr.
func New(cfg Config, mgr *portmgr.Manager, log *slog.Logger) *Host {
	if cfg.User == "" {
		cfg.User = DefaultUser
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 8
	}
	if cfg.PasswdFile == "" {
		cfg.PasswdFile = "/etc/passwd"
	}
	if log == nil {
		log = slog.Default()
	}
	return &Host{cfg: cfg, mgr: mgr, log: log, sessions: map[string]*ptyConn{}}
}

func (h *Host) resolveUser(name string) (account, error) {
	if name == "" {
		name = h.cfg.User
	}
	if h.cfg.RunAsCurrentUser {
		u, err := user.Current()
		if err != nil {
			return account{}, err
		}
		uid, _ := strconv.ParseUint(u.Uid, 10, 32)
		gid, _ := strconv.ParseUint(u.Gid, 10, 32)
		a := account{Name: u.Username, UID: uint32(uid), GID: uint32(gid), Home: u.HomeDir, Shell: "/bin/sh"}
		if pw, err := lookupPasswd(h.cfg.PasswdFile, u.Username); err == nil && pw.Shell != "" {
			a.Shell = pw.Shell
		}
		return a, nil
	}
	if name != h.cfg.User && !slices.Contains(h.cfg.AllowedUsers, name) {
		return account{}, fmt.Errorf("%w: %q", ErrUserDenied, name)
	}
	return lookupPasswd(h.cfg.PasswdFile, name)
}

func newID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Open spawns a shell and registers it as port "pty:<id>".
func (h *Host) Open(req contracts.PTYOpenRequest) (contracts.PortInfo, error) {
	if req.Cols < 0 || req.Rows < 0 || req.Cols > 1000 || req.Rows > 1000 {
		return contracts.PortInfo{}, fmt.Errorf("%w: size %dx%d", ErrInvalid, req.Cols, req.Rows)
	}
	cols, rows := req.Cols, req.Rows
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}
	env, err := sanitizeEnv(req.Env)
	if err != nil {
		return contracts.PortInfo{}, err
	}
	acct, err := h.resolveUser(req.User)
	if err != nil {
		return contracts.PortInfo{}, err
	}
	if acct.UID == 0 && !h.cfg.AllowRoot {
		return contracts.PortInfo{}, ErrRootRefused
	}
	shell := acct.Shell
	if h.cfg.Shell != "" {
		shell = h.cfg.Shell
	}
	if req.Shell != "" {
		shell = req.Shell
	}
	if !filepath.IsAbs(shell) {
		return contracts.PortInfo{}, fmt.Errorf("%w: shell must be an absolute path", ErrInvalid)
	}
	if fi, err := os.Stat(shell); err != nil || fi.IsDir() || fi.Mode()&0o111 == 0 {
		return contracts.PortInfo{}, fmt.Errorf("%w: shell %q not executable", ErrInvalid, shell)
	}
	if shell == "/usr/sbin/nologin" || shell == "/sbin/nologin" || shell == "/bin/false" {
		return contracts.PortInfo{}, fmt.Errorf("%w: account %q has no login shell", ErrInvalid, acct.Name)
	}

	h.mu.Lock()
	if len(h.sessions) >= h.cfg.MaxSessions {
		h.mu.Unlock()
		return contracts.PortInfo{}, ErrLimit
	}
	id := newID()
	h.sessions[id] = nil // reserve
	h.mu.Unlock()
	release := func() { h.mu.Lock(); delete(h.sessions, id); h.mu.Unlock() }

	home := acct.Home
	if home == "" || !filepath.IsAbs(home) {
		home = "/"
	}
	cmd := exec.Command(shell)
	cmd.Args = []string{"-" + filepath.Base(shell)} // login shell convention
	cmd.Dir = home
	if _, err := os.Stat(home); err != nil {
		cmd.Dir = "/"
	}
	cmd.Env = append([]string{
		"TERM=xterm-256color", "HOME=" + home, "USER=" + acct.Name, "LOGNAME=" + acct.Name,
		"SHELL=" + shell, "PATH=/usr/local/bin:/usr/bin:/bin",
	}, env...)
	attrs := &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if !h.cfg.RunAsCurrentUser {
		attrs.Credential = &syscall.Credential{Uid: acct.UID, Gid: acct.GID, Groups: supplementaryGroups(acct.Name)}
	}
	master, err := pty.StartWithAttrs(cmd, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)}, attrs)
	if err != nil {
		release()
		return contracts.PortInfo{}, fmt.Errorf("ptyhost: start shell: %w", err)
	}
	key := "pty:" + id
	c := &ptyConn{master: master, cmd: cmd, exited: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(c.exited) }()

	p, err := h.mgr.Attach(key, contracts.AdapterIdentity{Key: key, Driver: "pty", Product: "local shell (" + acct.Name + ")"}, master.Name(), c, h.cfg.RingSize)
	if err != nil {
		_ = c.Close()
		release()
		return contracts.PortInfo{}, err
	}
	h.mu.Lock()
	h.sessions[id] = c
	h.mu.Unlock()
	h.log.Info("pty session started", "key", key, "user", acct.Name, "shell", shell, "pid", cmd.Process.Pid)

	// Reap: when the shell exits, let subscribers drain the PortGone frame,
	// then remove the port.
	go func() {
		select {
		case <-c.exited:
			time.Sleep(200 * time.Millisecond)
			_ = h.mgr.Close(key)
		case <-p.Done():
		}
		release()
		h.log.Info("pty session ended", "key", key)
	}()
	return p.Info(), nil
}

// Close terminates a session by key ("pty:<id>").
func (h *Host) Close(key string) error {
	return h.mgr.Close(key)
}

// Count returns the number of live sessions.
func (h *Host) Count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.sessions)
}

func supplementaryGroups(name string) []uint32 {
	u, err := user.Lookup(name)
	if err != nil {
		return nil
	}
	ids, err := u.GroupIds()
	if err != nil {
		return nil
	}
	var out []uint32
	for _, s := range ids {
		if v, err := strconv.ParseUint(s, 10, 32); err == nil {
			out = append(out, uint32(v))
		}
	}
	return out
}

// ptyConn adapts a pty master + process to portmgr.Conn.
type ptyConn struct {
	master *os.File
	cmd    *exec.Cmd
	exited chan struct{}
	once   sync.Once
}

var errNotSerial = errors.New("ptyhost: not supported on a pty session")

func (c *ptyConn) Read(b []byte) (int, error)  { return c.master.Read(b) }
func (c *ptyConn) Write(b []byte) (int, error) { return c.master.Write(b) }

// Close hangs up the shell (SIGHUP, then SIGKILL after 2s) and closes the master.
func (c *ptyConn) Close() error {
	c.once.Do(func() {
		if c.cmd.Process != nil {
			_ = syscall.Kill(-c.cmd.Process.Pid, syscall.SIGHUP)
			_ = c.cmd.Process.Signal(syscall.SIGHUP)
			go func() {
				select {
				case <-c.exited:
				case <-time.After(2 * time.Second):
					_ = syscall.Kill(-c.cmd.Process.Pid, syscall.SIGKILL)
					_ = c.cmd.Process.Kill()
				}
			}()
		}
		_ = c.master.Close()
	})
	return nil
}

func (c *ptyConn) Apply(contracts.SerialSettings) error { return nil } // no line settings on a pty
func (c *ptyConn) SetLines(bool, bool) error            { return errNotSerial }
func (c *ptyConn) Lines() (contracts.ModemLines, error) { return contracts.ModemLines{}, errNotSerial }
func (c *ptyConn) Break(time.Duration) error            { return errNotSerial }

// Resize sets the terminal window size.
func (c *ptyConn) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 || cols > 1000 || rows > 1000 {
		return fmt.Errorf("%w: size %dx%d", ErrInvalid, cols, rows)
	}
	return pty.Setsize(c.master, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
}
