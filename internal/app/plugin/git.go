package plugin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// GitRunner clones a repository into dest (which must not exist).
type GitRunner interface {
	Clone(ctx context.Context, repoURL, ref, dest string) error
}

// ExecGit runs the system git binary with a locked-down configuration:
// shallow single-branch clone, no hooks, no submodules, no prompts, no
// system/global config, only https:// (and file:// when AllowFile) URLs.
type ExecGit struct {
	Binary    string        // default "git"
	Timeout   time.Duration // default 2m
	AllowFile bool          // permit local file:// / absolute-path repositories (tests, air-gapped mirrors)
}

var reGitRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)

// ValidateGitSource checks a repository URL and ref before any git runs.
func ValidateGitSource(repoURL, ref string, allowFile bool) error {
	if repoURL == "" || len(repoURL) > 1024 || strings.HasPrefix(repoURL, "-") ||
		strings.ContainsAny(repoURL, " \t\r\n\x00") {
		return errors.New("invalid repository url")
	}
	if ref != "" && (!reGitRef.MatchString(ref) || strings.Contains(ref, "..") || strings.HasSuffix(ref, ".lock")) {
		return errors.New("invalid git ref")
	}
	if allowFile && filepath.IsAbs(repoURL) {
		return nil
	}
	u, err := url.Parse(repoURL)
	if err != nil {
		return fmt.Errorf("invalid repository url: %w", err)
	}
	switch {
	case u.Scheme == "https" && u.Host != "" && u.User == nil:
		return nil
	case u.Scheme == "file" && allowFile:
		return nil
	}
	return errors.New("repository url must be https:// (credentials in the url are not allowed)")
}

// Clone implements GitRunner.
func (g ExecGit) Clone(ctx context.Context, repoURL, ref, dest string) error {
	if err := ValidateGitSource(repoURL, ref, g.AllowFile); err != nil {
		return err
	}
	bin := g.Binary
	if bin == "" {
		bin = "git"
	}
	to := g.Timeout
	if to <= 0 {
		to = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	fileAllow := "never"
	if g.AllowFile {
		fileAllow = "always"
	}
	args := []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "protocol.allow=never",
		"-c", "protocol.https.allow=always",
		"-c", "protocol.file.allow=" + fileAllow,
		"-c", "core.symlinks=false",
		"-c", "submodule.recurse=false",
		"-c", "http.followRedirects=false",
		"clone", "--depth", "1", "--single-branch", "--no-tags", "--quiet",
	}
	if ref != "" {
		args = append(args, "--branch", ref)
	}
	args = append(args, "--", repoURL, dest)
	cmd := exec.CommandContext(ctx, bin, args...)
	home, err := os.MkdirTemp("", "csd-git-home-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(home)
	cmd.Env = []string{
		"HOME=" + home, "PATH=" + os.Getenv("PATH"), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_ASKPASS=/bin/false", "GIT_SSH_COMMAND=/bin/false", "LC_ALL=C",
	}
	var stderr bytes.Buffer
	cmd.Stderr = &limitedWriter{w: &stderr, n: 4096}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("git clone timed out after %s", to)
		}
		return fmt.Errorf("git clone failed: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

type limitedWriter struct {
	w *bytes.Buffer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if room := l.n - l.w.Len(); room > 0 {
		if len(p) > room {
			l.w.Write(p[:room])
		} else {
			l.w.Write(p)
		}
	}
	return len(p), nil
}
