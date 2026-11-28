package system

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/bundle"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Bundle import bounds.
const (
	// MaxBundleBytes bounds an uploaded bundle (the app's upload limit).
	MaxBundleBytes = 2 << 30
	// freeMargin is kept free on top of every staging copy.
	freeMargin = 64 << 20
)

var bundleNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)

// validateBundlePath accepts only a plain file name directly inside
// Config.UploadDir, below directories that are not symlinks.
func (s *Service) validateBundlePath(p string) error {
	if p == "" || !path.IsAbs(p) || path.Clean(p) != p {
		return invalid("bundle_path must be a clean absolute path")
	}
	dir, name := path.Split(p)
	if strings.TrimSuffix(dir, "/") != s.cfg.UploadDir || !bundleNameRE.MatchString(name) {
		return invalid("bundle_path must be a file directly inside " + s.cfg.UploadDir)
	}
	// Every directory from / to the upload dir must be a real directory:
	// updates/ and uploads/ are writable by the csd user.
	cur := ""
	for _, c := range strings.Split(strings.TrimPrefix(s.cfg.UploadDir, "/"), "/") {
		cur += "/" + c
		fi, err := s.deps.Tree.Lstat(cur)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return notFound("bundle not found")
			}
			return err
		}
		if !fi.IsDir || fi.Mode&fs.ModeSymlink != 0 {
			return invalid("upload directory component " + cur + " is not a directory (symlinks are not followed)")
		}
	}
	return nil
}

// imported is a verified, root-only copy of an uploaded bundle.
type imported struct {
	s    *Service
	path string // Tree path of the private copy
	v    *bundle.Verified
	ts   *bundle.TrustStore
}

func (i *imported) remove() { _ = i.s.deps.Tree.RemoveAll(i.path) }

// countWriter counts bytes written through it.
type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// verifyError maps a bundle verification failure to an API error without
// echoing file contents.
func verifyError(err error) error {
	switch {
	case errors.Is(err, bundle.ErrUntrustedKey), errors.Is(err, bundle.ErrBadSignature):
		return &contracts.Error{Code: contracts.ErrForbidden, Message: "bundle signature not accepted: " + err.Error()}
	case errors.Is(err, bundle.ErrInvalidBundle), errors.Is(err, bundle.ErrInvalidManifest), errors.Is(err, bundle.ErrDigestMismatch):
		return invalid("bundle verification failed: " + err.Error())
	case errors.Is(err, errStopped):
		return unavailable("staging canceled")
	}
	return invalid("bundle verification failed: not a valid bundle")
}

// importBundle copies the uploaded bundle into a root-only file while
// verifying it in the same pass (signature against Config.TrustDir, manifest
// rules, every payload digest). Only the copy is used afterwards, so the csd
// user cannot change the bytes between verification and installation.
func (s *Service) importBundle(ctx context.Context, src string, progress func(string)) (*imported, error) {
	if err := s.validateBundlePath(src); err != nil {
		return nil, err
	}
	in, size, err := s.deps.Tree.OpenRegular(src)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, notFound("bundle not found")
		}
		return nil, invalid("bundle_path is not a regular file")
	}
	defer in.Close()
	if size > MaxBundleBytes {
		return nil, contracts.Errf(contracts.ErrResourceLimit, "bundle is larger than "+strconv.FormatInt(MaxBundleBytes, 10)+" bytes")
	}
	ts, err := bundle.LoadTrustDir(s.cfg.TrustDir)
	if err != nil {
		return nil, unavailable("trust store " + s.cfg.TrustDir + ": " + err.Error())
	}
	if len(ts.Keys()) == 0 {
		return nil, &contracts.Error{Code: contracts.ErrForbidden, Message: "no trusted update keys in " + s.cfg.TrustDir + " (install one with csd-install --trust-key FILE)"}
	}
	tree := s.deps.Tree
	if err := tree.MkdirAll(s.bundlesDir(), 0o700); err != nil {
		return nil, err
	}
	if err := s.checkFree(s.bundlesDir(), size+freeMargin); err != nil {
		return nil, err
	}
	imp := &imported{s: s, path: path.Join(s.bundlesDir(), ".in-"+s.newID(8)+".csdb"), ts: ts}
	out, err := tree.Create(imp.path, 0o600)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			imp.remove()
		}
	}()
	cw := &countWriter{w: out}
	tee := io.TeeReader(&ctxReader{ctx: ctx, r: io.LimitReader(in, MaxBundleBytes+1)}, cw)
	progress("verifying bundle (signature and payload digests)")
	v, err := bundle.Verify(tee, ts, nil)
	if err == nil {
		// Keep the tar trailer so the copy is a complete archive.
		_, err = io.Copy(io.Discard, tee)
	}
	if cerr := out.Close(); err == nil && cerr != nil {
		return nil, cerr
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, unavailable("staging canceled")
		}
		return nil, verifyError(err)
	}
	if cw.n > MaxBundleBytes {
		return nil, contracts.Errf(contracts.ErrResourceLimit, "bundle grew beyond the size limit while it was copied")
	}
	imp.v = v
	ok = true
	return imp, nil
}

// checkFree refuses when the filesystem holding dir has less than need
// bytes available. An unknown free space does not block.
func (s *Service) checkFree(dir string, need int64) error {
	free, err := s.deps.FreeBytes(dir)
	if err != nil || need <= 0 {
		return nil
	}
	if free < need {
		return contracts.Errf(contracts.ErrResourceLimit, "not enough free space in "+dir+": need "+strconv.FormatInt(need, 10)+" bytes, have "+strconv.FormatInt(free, 10))
	}
	return nil
}

// selectCore finds the core target in the verified manifest.
func (s *Service) selectCore(imp *imported, req StageRequest) (bundle.Target, string, error) {
	m := imp.v.Manifest
	var t bundle.Target
	if req.TargetID != "" {
		var ok bool
		if t, ok = imp.v.Target(req.TargetID); !ok {
			return t, "", invalid("target " + req.TargetID + " is not in the bundle manifest")
		}
		if t.Kind != bundle.KindCore {
			return t, "", invalid("target " + req.TargetID + " is not a core target")
		}
	} else {
		n := 0
		for _, c := range m.Targets {
			if c.Kind == bundle.KindCore && c.AppliesTo(s.cfg.Arch) {
				t, n = c, n+1
			}
		}
		if n != 1 {
			return t, "", invalid("the bundle has " + strconv.Itoa(n) + " core targets for " + s.cfg.Arch + "; pass target_id")
		}
	}
	if !t.AppliesTo(s.cfg.Arch) {
		return t, "", invalid("target " + t.Path + " is for " + t.Arch + ", this host is " + s.cfg.Arch)
	}
	ver := t.EffectiveVersion(m)
	if !ValidVersion(ver) {
		return t, "", invalid("bundle version " + strconv.Quote(ver) + " is not a valid release name")
	}
	if req.Version != "" && req.Version != ver {
		return t, "", invalid("bundle carries version " + ver + ", not " + req.Version)
	}
	if req.BundleID != "" && req.BundleID != m.BundleID {
		return t, "", invalid("bundle_id does not match the verified manifest")
	}
	return t, ver, nil
}

// checkReleaseSeq enforces the anti-rollback floor: a bundle must carry a
// release_seq at least as high as the last activated one. Rolling back goes
// only through system/update/rollback.
func (s *Service) checkReleaseSeq(seq uint64) error {
	floor := s.releaseFloor()
	if floor > 0 && seq < floor {
		return &contracts.Error{Code: contracts.ErrConflict,
			Message: "bundle release_seq " + strconv.FormatUint(seq, 10) + " is older than the installed release_seq " + strconv.FormatUint(floor, 10) + " (anti-rollback; use system/update/rollback to go back)",
			Details: map[string]any{"release_seq": seq, "floor": floor}}
	}
	return nil
}

// checkRelease applies the release policy to a core version: release_seq
// floor, min_from_version against the running version, and no downgrade
// below the running version (both semantic versions).
func (s *Service) checkRelease(seq uint64, minFrom, ver string) error {
	if err := s.checkReleaseSeq(seq); err != nil {
		return err
	}
	cur := s.linkTarget("current")
	if minFrom != "" && bundle.CompareVersions(cur, minFrom) < 0 {
		return conflict("this bundle requires running version " + minFrom + " or later; running " + strconv.Quote(cur))
	}
	nv, errN := bundle.ParseVersion(ver)
	cv, errC := bundle.ParseVersion(cur)
	if errN == nil && errC == nil && nv.Compare(cv) < 0 {
		return conflict("bundle version " + ver + " is older than the running " + cur + " (use system/update/rollback to go back)")
	}
	return nil
}

// extractTarget copies the verified payload member t from the private
// bundle copy to dst; the digest is checked before it is used.
func (s *Service) extractTarget(ctx context.Context, imp *imported, t bundle.Target, dst string) error {
	f, err := s.deps.Tree.Open(imp.path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, r, err := bundle.OpenTarget(f, imp.ts, t.Path)
	if err != nil {
		return verifyError(err)
	}
	out, err := s.deps.Tree.Create(dst, 0o600)
	if err != nil {
		return err
	}
	_, err = io.CopyBuffer(out, &ctxReader{ctx: ctx, r: r}, make([]byte, 32<<10))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = s.deps.Tree.RemoveAll(dst)
		return verifyError(err)
	}
	return nil
}

// untarCore extracts the core release tarball (gzip tar) below dst: only
// regular files and directories, validated names, bounded entries, bytes
// and depth, fixed modes (0755 for bin/ and executables, 0644 otherwise). A
// single top-level directory (csd-<ver>-linux-<arch>/) is stripped, as the
// installer does. It returns the tree root, the sha256 of every file
// (relative to the root) and the total size.
func (s *Service) untarCore(ctx context.Context, tarball, dst string) (string, map[string]string, int64, error) {
	tree := s.deps.Tree
	f, err := tree.Open(tarball)
	if err != nil {
		return "", nil, 0, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(&ctxReader{ctx: ctx, r: f})
	if err != nil {
		return "", nil, 0, invalid("core payload is not a gzip tarball")
	}
	defer gz.Close()
	if err := tree.MkdirAll(dst, 0o755); err != nil {
		return "", nil, 0, err
	}
	tr := tar.NewReader(gz)
	files := map[string]string{}
	seen := map[string]bool{}
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, errStopped) {
				return "", nil, 0, unavailable("staging canceled")
			}
			return "", nil, 0, invalid("core payload: " + err.Error())
		}
		name := strings.TrimSuffix(strings.TrimPrefix(h.Name, "./"), "/")
		if h.Typeflag == tar.TypeXGlobalHeader || name == "" || name == "." {
			continue
		}
		if !validRel(name) || strings.Count(name, "/") > maxStageDepth {
			return "", nil, 0, invalid("core payload has an unsafe or unsupported path " + strconv.Quote(name))
		}
		if seen[name] {
			return "", nil, 0, invalid("core payload has a duplicate entry " + strconv.Quote(name))
		}
		seen[name] = true
		if len(seen) > MaxStageFiles+1 {
			return "", nil, 0, invalid("core payload has too many entries")
		}
		target := path.Join(dst, name)
		switch h.Typeflag {
		case tar.TypeDir:
			if err := tree.MkdirAll(target, 0o755); err != nil {
				return "", nil, 0, err
			}
		case tar.TypeReg:
			total += h.Size
			if h.Size < 0 || total > MaxStageBytes {
				return "", nil, 0, invalid("core payload is too large")
			}
			if err := tree.MkdirAll(path.Dir(target), 0o755); err != nil {
				return "", nil, 0, err
			}
			perm := fs.FileMode(0o644)
			if h.Mode&0o111 != 0 || strings.HasPrefix(name, "bin/") || strings.Contains(name, "/bin/") {
				perm = 0o755
			}
			out, err := tree.Create(target, perm)
			if err != nil {
				return "", nil, 0, err
			}
			hs := sha256.New()
			_, err = io.Copy(io.MultiWriter(out, hs), io.LimitReader(tr, h.Size))
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return "", nil, 0, err
			}
			files[name] = hex.EncodeToString(hs.Sum(nil))
		default:
			return "", nil, 0, invalid("core payload contains a link or special file: " + strconv.Quote(name))
		}
	}
	root := dst
	if top, err := tree.ReadDir(dst); err == nil && len(top) == 1 {
		if fi, err := tree.Lstat(path.Join(dst, top[0])); err == nil && fi.IsDir {
			root = path.Join(dst, top[0])
			stripped := make(map[string]string, len(files))
			for k, v := range files {
				stripped[strings.TrimPrefix(k, top[0]+"/")] = v
			}
			files = stripped
		}
	}
	return root, files, total, nil
}
