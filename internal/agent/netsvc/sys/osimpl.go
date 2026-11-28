package sys

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// ExecRunner runs real commands with os/exec. Output of Run is capped at
// MaxOutput bytes per stream (DefaultMaxOutput when zero).
type ExecRunner struct {
	MaxOutput int
}

// capWriter keeps at most max bytes and silently discards the rest.
type capWriter struct {
	buf bytes.Buffer
	max int
}

func (w *capWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); room > 0 {
		if len(p) > room {
			w.buf.Write(p[:room])
		} else {
			w.buf.Write(p)
		}
	}
	return len(p), nil
}

func (r ExecRunner) Run(ctx context.Context, c Cmd) (Result, error) {
	max := r.MaxOutput
	if max <= 0 {
		max = DefaultMaxOutput
	}
	cmd := exec.CommandContext(ctx, c.Name, c.Args...)
	if c.Stdin != nil {
		cmd.Stdin = bytes.NewReader(c.Stdin)
	}
	out, errb := &capWriter{max: max}, &capWriter{max: max}
	cmd.Stdout, cmd.Stderr = out, errb
	err := cmd.Run()
	res := Result{Stdout: out.buf.Bytes(), Stderr: errb.buf.Bytes()}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.ExitCode = ee.ExitCode()
			return res, &ExitError{Cmd: c.Name, ExitCode: res.ExitCode, Stderr: strings.TrimSpace(string(res.Stderr))}
		}
		return res, err
	}
	return res, nil
}

type execProcess struct{ cmd *exec.Cmd }

func (p *execProcess) Pid() int                   { return p.cmd.Process.Pid }
func (p *execProcess) Wait() error                { return p.cmd.Wait() }
func (p *execProcess) Signal(sig os.Signal) error { return p.cmd.Process.Signal(sig) }
func (p *execProcess) Kill() error                { return p.cmd.Process.Kill() }

func (r ExecRunner) Start(ctx context.Context, c Cmd) (Process, error) {
	cmd := exec.CommandContext(ctx, c.Name, c.Args...)
	if c.Stdin != nil {
		cmd.Stdin = bytes.NewReader(c.Stdin)
	}
	cmd.Stdout, cmd.Stderr = c.Stdout, c.Stderr
	if cmd.Stdout == nil {
		cmd.Stdout = io.Discard
	}
	if cmd.Stderr == nil {
		cmd.Stderr = io.Discard
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &execProcess{cmd: cmd}, nil
}

// OSFS is the real filesystem. Root, when set, is prefixed to every path
// (useful for running against a chroot or a test directory).
type OSFS struct {
	Root string
}

func (f OSFS) p(path string) string {
	if f.Root == "" {
		return path
	}
	return filepath.Join(f.Root, path)
}

func (f OSFS) ReadFile(path string) ([]byte, error) { return os.ReadFile(f.p(path)) }

func (f OSFS) WriteFile(path string, data []byte, perm os.FileMode) error {
	full := f.p(path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(full), "."+filepath.Base(full)+".tmp*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, full); err != nil {
		return err
	}
	ok = true
	return nil
}

func (f OSFS) Remove(path string) error {
	err := os.Remove(f.p(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (f OSFS) MkdirAll(path string, perm os.FileMode) error { return os.MkdirAll(f.p(path), perm) }

func (f OSFS) ReadDir(path string) ([]string, error) {
	ents, err := os.ReadDir(f.p(path))
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}

func (f OSFS) Stat(path string) (FileInfo, error) {
	fi, err := os.Stat(f.p(path))
	if err != nil {
		return FileInfo{}, err
	}
	return FileInfo{Name: fi.Name(), Size: fi.Size(), Mode: fi.Mode(), ModTime: fi.ModTime(), IsDir: fi.IsDir()}, nil
}

func (f OSFS) Readlink(path string) (string, error) { return os.Readlink(f.p(path)) }
