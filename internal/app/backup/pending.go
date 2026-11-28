package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Restore-on-start (docs/13-update-recovery.md): csd-recovery validates an app archive, removes its
// sealed secrets and stages it as <state>/app/restore/pending.zip (+ pending.json). csd-app imports
// it on its next start with ApplyPending.
const (
	PendingArchiveName = "pending.zip"
	PendingMetaName    = "pending.json"
	// LastRestoreName holds the RestoreResult of the most recent restore attempt.
	LastRestoreName = "last-restore.json"

	// DefaultRestoreTimeout bounds one restore at start (csd-app.service has TimeoutStartSec=90s).
	DefaultRestoreTimeout = 30 * time.Second
	// DefaultRestoreKeep is how many applied-/failed- archives (and their results) are kept.
	DefaultRestoreKeep = 5

	maxPendingMeta = 64 << 10

	RestoreApplied = "applied"
	RestoreFailed  = "failed"
)

// PendingMeta is pending.json as written by csd-recovery.
type PendingMeta struct {
	Source         string    `json:"source"`
	StagedAt       time.Time `json:"staged_at"`
	Sections       []string  `json:"sections"`
	SecretsSkipped bool      `json:"secrets_skipped"`
	Mode           string    `json:"mode"`
}

// RestoreResult records one restore-on-start attempt (last-restore.json and <archive>.json).
type RestoreResult struct {
	Status         string        `json:"status"` // applied | failed
	Source         string        `json:"source,omitempty"`
	StagedAt       *time.Time    `json:"staged_at,omitempty"`
	StartedAt      time.Time     `json:"started_at"`
	FinishedAt     time.Time     `json:"finished_at"`
	Archive        string        `json:"archive,omitempty"` // file name below the restore dir (applied-*/failed-*.zip)
	Mode           Mode          `json:"mode"`
	SecretsSkipped bool          `json:"secrets_skipped"` // the staged archive's sealed secrets were removed by recovery
	Sections       []SectionDiff `json:"sections,omitempty"`
	PolicyRestored bool          `json:"policy_restored,omitempty"` // a policy section was imported
	Error          string        `json:"error,omitempty"`
	Manifest       *Manifest     `json:"manifest,omitempty"`
}

// PendingOptions configures ApplyPending.
type PendingOptions struct {
	// Dir is the restore directory (<state>/app/restore). Required.
	Dir string
	// Timeout bounds the import (default DefaultRestoreTimeout). ApplyPending returns once it
	// expires even if a section import ignores ctx.
	Timeout time.Duration
	// Keep bounds kept applied-/failed- archives (default DefaultRestoreKeep).
	Keep int
	// PolicySections are section names whose import requires a policy reload; the result's
	// PolicyRestored reports whether one of them was imported.
	PolicySections []string
	Principal      contracts.Principal
	Now            func() time.Time
}

func (o *PendingOptions) defaults() {
	if o.Timeout <= 0 {
		o.Timeout = DefaultRestoreTimeout
	}
	if o.Keep <= 0 {
		o.Keep = DefaultRestoreKeep
	}
	if o.Now == nil {
		o.Now = contracts.Now
	}
	if o.Principal.Name == "" {
		o.Principal = contracts.Principal{Name: "recovery", Source: contracts.SourceSystem}
	}
}

// ApplyPending imports a staged pending.zip in replace mode with secrets skipped and moves it aside
// as applied-<ts>.zip or failed-<ts>.zip next to a <same>.json result and last-restore.json.
// Before importing, the archive is renamed to importing-<ts>.zip: an importing-* file found at
// start (csd-app died mid-import) is recorded as failed and never retried, so a bad archive cannot
// cause a restart loop. It returns (nil, nil) when nothing was pending. On a failed restore the
// result is returned together with the error.
func (s *Service) ApplyPending(ctx context.Context, opt PendingOptions) (*RestoreResult, error) {
	if opt.Dir == "" {
		return nil, errors.New("backup: restore dir required")
	}
	opt.defaults()
	var res *RestoreResult
	var resErr error
	if stale, _ := filepath.Glob(filepath.Join(opt.Dir, "importing-*.zip")); len(stale) > 0 {
		sort.Strings(stale)
		for _, p := range stale {
			r := &RestoreResult{Status: RestoreFailed, Mode: ModeReplace, StartedAt: opt.Now().UTC(),
				Error: "csd-app stopped during this import; it was not retried (configuration may be partially restored)"}
			res, resErr = r, errors.New(r.Error)
			s.finishPending(opt, p, r)
		}
	}
	src := filepath.Join(opt.Dir, PendingArchiveName)
	fi, err := os.Lstat(src)
	if errors.Is(err, os.ErrNotExist) {
		return res, resErr
	}
	r := &RestoreResult{Mode: ModeReplace, StartedAt: opt.Now().UTC()}
	meta := readPendingMeta(filepath.Join(opt.Dir, PendingMetaName))
	if meta != nil {
		r.Source, r.SecretsSkipped = meta.Source, meta.SecretsSkipped
		if !meta.StagedAt.IsZero() {
			st := meta.StagedAt
			r.StagedAt = &st
		}
	}
	fail := func(p string, err error) (*RestoreResult, error) {
		r.Status, r.Error = RestoreFailed, err.Error()
		s.finishPending(opt, p, r)
		return r, err
	}
	if err != nil {
		return fail(src, err)
	}
	if !fi.Mode().IsRegular() {
		return fail(src, errors.New("pending.zip is not a regular file"))
	}
	if meta != nil && meta.Mode != "" && Mode(meta.Mode) != ModeReplace {
		return fail(src, fmt.Errorf("pending.json mode %q is not supported (replace only)", meta.Mode))
	}
	importing := uniquePath(opt.Dir, "importing-"+stampName(r.StartedAt), ".zip")
	if err := os.Rename(src, importing); err != nil {
		return fail(src, err)
	}
	rep, err := s.importPending(ctx, importing, opt)
	if err != nil {
		return fail(importing, err)
	}
	r.Status, r.Sections, r.Manifest = RestoreApplied, rep.Sections, &rep.Manifest
	for _, d := range rep.Sections {
		for _, p := range opt.PolicySections {
			if d.Name == p && !d.Skipped {
				r.PolicyRestored = true
			}
		}
	}
	s.finishPending(opt, importing, r)
	return r, nil
}

// importPending opens the archive without following links and imports it, bounded by opt.Timeout.
func (s *Service) importPending(ctx context.Context, file string, opt PendingOptions) (ImportReport, error) {
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ImportReport{}, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return ImportReport{}, errors.New("staged archive is not a regular file")
	}
	ctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	type out struct {
		rep ImportReport
		err error
	}
	done := make(chan out, 1) // buffered: a late import never blocks
	go func() {
		defer f.Close()
		rep, err := s.Import(ctx, f, fi.Size(), ImportOptions{Mode: ModeReplace, SkipSecrets: true, IgnoreUnknown: true,
			Principal: opt.Principal})
		done <- out{rep, err}
	}()
	defer cancel()
	select {
	case o := <-done:
		return o.rep, o.err
	case <-ctx.Done():
		return ImportReport{}, fmt.Errorf("restore did not finish within %s: %w", opt.Timeout, ctx.Err())
	}
}

// finishPending moves file aside as <status>-<ts>.zip, writes its result next to it and as
// last-restore.json, removes pending.json and prunes old archives. Errors are recorded in r.
func (s *Service) finishPending(opt PendingOptions, file string, r *RestoreResult) {
	r.FinishedAt = opt.Now().UTC()
	if r.Status == "" {
		r.Status = RestoreFailed
	}
	dst := uniquePath(opt.Dir, r.Status+"-"+stampName(r.StartedAt), ".zip")
	if err := os.Rename(file, dst); err != nil {
		// Never leave a pending/importing file behind: it would be retried on every start.
		_ = os.Remove(file)
		r.Error = strings.TrimPrefix(r.Error+"; moving the archive aside failed: "+err.Error(), "; ")
	} else {
		r.Archive = filepath.Base(dst)
	}
	_ = os.Remove(filepath.Join(opt.Dir, PendingMetaName))
	b, _ := json.MarshalIndent(r, "", "  ")
	b = append(b, '\n')
	_ = writeFileAtomic(strings.TrimSuffix(dst, ".zip")+".json", b)
	_ = writeFileAtomic(filepath.Join(opt.Dir, LastRestoreName), b)
	pruneRestored(opt.Dir, opt.Keep)
}

// LastRestore returns the most recent restore result in dir, or (nil, nil) if there was none.
func LastRestore(dir string) (*RestoreResult, error) {
	f, err := os.OpenFile(filepath.Join(dir, LastRestoreName), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, err
	}
	var r RestoreResult
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("backup: %s: %w", LastRestoreName, err)
	}
	return &r, nil
}

func readPendingMeta(p string) *PendingMeta {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(f, maxPendingMeta))
	if err != nil {
		return nil
	}
	var m PendingMeta
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return &m
}

func stampName(t time.Time) string { return t.UTC().Format("20060102T150405Z") }

// uniquePath returns dir/base+ext, or dir/base-N+ext when that exists.
func uniquePath(dir, base, ext string) string {
	p := filepath.Join(dir, base+ext)
	for i := 1; i < 1000; i++ {
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			return p
		}
		p = filepath.Join(dir, fmt.Sprintf("%s-%d%s", base, i, ext))
	}
	return p
}

// pruneRestored keeps the newest keep applied-/failed- archives (names sort by time) and their
// result files.
func pruneRestored(dir string, keep int) {
	var zips []string
	for _, pat := range []string{"applied-*.zip", "failed-*.zip"} {
		m, _ := filepath.Glob(filepath.Join(dir, pat))
		zips = append(zips, m...)
	}
	sort.Slice(zips, func(i, j int) bool {
		return restoreStamp(zips[i]) > restoreStamp(zips[j])
	})
	for _, z := range zips[min(keep, len(zips)):] {
		_ = os.Remove(z)
		_ = os.Remove(strings.TrimSuffix(z, ".zip") + ".json")
	}
}

// restoreStamp is the time part of applied-<ts>[-N].zip / failed-<ts>[-N].zip.
func restoreStamp(p string) string {
	b := filepath.Base(p)
	_, rest, _ := strings.Cut(b, "-")
	return rest
}

func writeFileAtomic(p string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(p), ".restore-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}
