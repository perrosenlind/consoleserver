package bundle

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Errors returned by the reader.
var (
	ErrInvalidBundle  = errors.New("bundle: invalid bundle")
	ErrDigestMismatch = errors.New("bundle: payload digest mismatch")
)

const copyBufSize = 32 << 10

func badf(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidBundle, fmt.Sprintf(format, a...))
}

// Verified is the authenticated header of a bundle.
type Verified struct {
	Manifest       *Manifest
	ManifestBytes  []byte
	KeyID          KeyID
	TrustedComment string
	// Signature is the parsed manifest signature; Signature.MarshalText re-creates the .minisig
	// member, so the header can be stored and re-verified later with VerifyHeader.
	Signature *Signature
}

// Target returns the manifest target with the given member path.
func (v *Verified) Target(path string) (Target, bool) {
	for _, t := range v.Manifest.Targets {
		if t.Path == path {
			return t, true
		}
	}
	return Target{}, false
}

// ---- writing ----

// FileSource is one payload member to write.
type FileSource struct {
	Path string // member path ("payload/...")
	Size int64
	Open func() (io.ReadCloser, error)
}

// Write writes a bundle tar: manifest, signature, then files in order. Each file must produce
// exactly Size bytes.
func Write(w io.Writer, manifest, signature []byte, files []FileSource) error {
	tw := tar.NewWriter(w)
	mod := time.Unix(0, 0).UTC()
	put := func(name string, b []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b)), ModTime: mod, Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	if err := put(ManifestName, manifest); err != nil {
		return err
	}
	if err := put(SignatureName, signature); err != nil {
		return err
	}
	buf := make([]byte, copyBufSize)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: f.Path, Mode: 0o644, Size: f.Size, ModTime: mod, Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		n, err := io.CopyBuffer(tw, io.LimitReader(rc, f.Size+1), buf)
		rc.Close()
		if err != nil {
			return err
		}
		if n != f.Size {
			return fmt.Errorf("bundle: %s changed size while writing (%d != %d)", f.Path, n, f.Size)
		}
	}
	return tw.Close()
}

// TrustedComment returns the trusted comment Build signs for m.
func TrustedComment(m *Manifest) string {
	return "timestamp:" + strconv.FormatInt(m.CreatedAt.Unix(), 10) + "\tfile:" + ManifestName +
		"\tproduct:" + m.Product + "\tversion:" + m.Version + "\tbundle:" + m.BundleID
}

// Build fills in sha256/size of every target from the files below dir (dir/<target path>),
// validates and signs the manifest and writes the bundle to w. It returns the final manifest.
func Build(w io.Writer, m Manifest, dir string, sk *SecretKey) (*Manifest, error) {
	if m.FormatVersion == 0 {
		m.FormatVersion = FormatVersion
	}
	if m.Product == "" {
		m.Product = Product
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC().Truncate(time.Second)
	}
	m.Targets = append([]Target(nil), m.Targets...)
	files := make([]FileSource, len(m.Targets))
	for i := range m.Targets {
		t := &m.Targets[i]
		if err := checkPayloadPath(t.Path); err != nil {
			return nil, invalidf("targets[%d]: %v", i, err)
		}
		p := filepath.Join(dir, filepath.FromSlash(t.Path))
		sum, size, err := hashFile(p)
		if err != nil {
			return nil, err
		}
		t.SHA256, t.Size = sum, size
		files[i] = FileSource{Path: t.Path, Size: size, Open: func() (io.ReadCloser, error) { return os.Open(p) }}
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	mb, err := json.MarshalIndent(&m, "", "  ")
	if err != nil {
		return nil, err
	}
	mb = append(mb, '\n')
	sig, err := Sign(sk, bytes.NewReader(mb), TrustedComment(&m), "csd update bundle signature from key "+sk.ID.String())
	if err != nil {
		return nil, err
	}
	if err := Write(w, mb, sig.MarshalText(), files); err != nil {
		return nil, err
	}
	return &m, nil
}

func hashFile(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if !st.Mode().IsRegular() {
		return "", 0, fmt.Errorf("bundle: %s is not a regular file", p)
	}
	h := sha256.New()
	n, err := io.CopyBuffer(h, f, make([]byte, copyBufSize))
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// ---- reading ----

// header reads the manifest and signature members without checking trust.
func header(tr *tar.Reader) (mb []byte, sig *Signature, m *Manifest, err error) {
	read := func(name string, limit int64) ([]byte, error) {
		h, err := tr.Next()
		if err != nil {
			return nil, badf("reading %s: %v", name, err)
		}
		if h.Name != name || h.Typeflag != tar.TypeReg {
			return nil, badf("member %q where %s was expected", h.Name, name)
		}
		if h.Size > limit {
			return nil, badf("%s larger than %d bytes", name, limit)
		}
		b := make([]byte, h.Size)
		if _, err := io.ReadFull(tr, b); err != nil {
			return nil, badf("reading %s: %v", name, err)
		}
		return b, nil
	}
	if mb, err = read(ManifestName, MaxManifestSize); err != nil {
		return nil, nil, nil, err
	}
	sb, err := read(SignatureName, maxSigFileLen)
	if err != nil {
		return nil, nil, nil, err
	}
	if sig, err = ParseSignature(sb); err != nil {
		return nil, nil, nil, err
	}
	m = new(Manifest)
	dec := json.NewDecoder(bytes.NewReader(mb))
	dec.DisallowUnknownFields()
	if err := dec.Decode(m); err != nil {
		return nil, nil, nil, invalidf("%v", err)
	}
	return mb, sig, m, nil
}

// Inspect reads the manifest and signature WITHOUT verifying trust or payload. Use only for display.
func Inspect(r io.Reader) (*Manifest, *Signature, error) {
	_, sig, m, err := header(tar.NewReader(r))
	return m, sig, err
}

// ReadHeader authenticates the manifest against ts and returns it together with the tar reader
// positioned at the first payload member.
func ReadHeader(r io.Reader, ts *TrustStore) (*Verified, *tar.Reader, error) {
	tr := tar.NewReader(r)
	mb, sig, m, err := header(tr)
	if err != nil {
		return nil, nil, err
	}
	v, err := authenticate(mb, sig, m, ts)
	if err != nil {
		return nil, nil, err
	}
	return v, tr, nil
}

// VerifyHeader authenticates a manifest and its .minisig file (the first two members of a bundle,
// stored separately, e.g. by the host agent to re-derive a key rotation later) against ts and
// validates the manifest. It reads no payload.
func VerifyHeader(manifest, signature []byte, ts *TrustStore) (*Verified, error) {
	if int64(len(manifest)) > MaxManifestSize {
		return nil, badf("%s larger than %d bytes", ManifestName, MaxManifestSize)
	}
	if len(signature) > maxSigFileLen {
		return nil, badf("%s larger than %d bytes", SignatureName, maxSigFileLen)
	}
	sig, err := ParseSignature(signature)
	if err != nil {
		return nil, err
	}
	m := new(Manifest)
	dec := json.NewDecoder(bytes.NewReader(manifest))
	dec.DisallowUnknownFields()
	if err := dec.Decode(m); err != nil {
		return nil, invalidf("%v", err)
	}
	return authenticate(manifest, sig, m, ts)
}

// authenticate checks sig over mb with the trusted key it names and validates m.
func authenticate(mb []byte, sig *Signature, m *Manifest, ts *TrustStore) (*Verified, error) {
	if ts == nil {
		return nil, ErrUntrustedKey
	}
	pk, err := ts.Lookup(sig.KeyID)
	if err != nil {
		return nil, err
	}
	if err := sig.Verify(pk, mb); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &Verified{Manifest: m, ManifestBytes: mb, KeyID: sig.KeyID, TrustedComment: sig.TrustedComment, Signature: sig}, nil
}

// Progress is called after each verified chunk with bytes done and the total payload size.
type Progress func(done, total int64)

// Verify authenticates the whole bundle in one streaming pass: signature, manifest, and the
// SHA-256 and size of every payload member. Members not listed in the manifest, duplicates,
// non-regular entries and missing targets are rejected.
func Verify(r io.Reader, ts *TrustStore, progress Progress) (*Verified, error) {
	v, tr, err := ReadHeader(r, ts)
	if err != nil {
		return nil, err
	}
	var total, done int64
	for _, t := range v.Manifest.Targets {
		total += t.Size
	}
	seen := make(map[string]bool, len(v.Manifest.Targets))
	buf := make([]byte, copyBufSize)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, badf("%v", err)
		}
		t, ok := v.Target(h.Name)
		if !ok {
			return nil, badf("member %q is not listed in the manifest", h.Name)
		}
		if seen[h.Name] {
			return nil, badf("duplicate member %q", h.Name)
		}
		seen[h.Name] = true
		if h.Typeflag != tar.TypeReg {
			return nil, badf("member %q is not a regular file", h.Name)
		}
		if h.Size != t.Size {
			return nil, badf("member %q has size %d, manifest says %d", h.Name, h.Size, t.Size)
		}
		hr := newHashReader(tr, t)
		for {
			n, err := hr.Read(buf)
			done += int64(n)
			if progress != nil && n > 0 {
				progress(done, total)
			}
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, err
			}
		}
	}
	for _, t := range v.Manifest.Targets {
		if !seen[t.Path] {
			return nil, badf("target %q missing from bundle", t.Path)
		}
	}
	return v, nil
}

// VerifyFile verifies the bundle file at path.
func VerifyFile(path string, ts *TrustStore, progress Progress) (*Verified, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Verify(f, ts, progress)
}

// OpenTarget re-authenticates the manifest and returns a reader for the payload member at path.
// The reader returns ErrDigestMismatch instead of io.EOF if the content does not match the
// manifest, so callers must write to a temporary location and only commit on a nil error.
func OpenTarget(r io.Reader, ts *TrustStore, path string) (*Verified, io.Reader, error) {
	v, tr, err := ReadHeader(r, ts)
	if err != nil {
		return nil, nil, err
	}
	t, ok := v.Target(path)
	if !ok {
		return nil, nil, badf("no target %q", path)
	}
	for {
		h, err := tr.Next()
		if err != nil {
			return nil, nil, badf("target %q not found: %v", path, err)
		}
		if h.Name != path {
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Size != t.Size {
			return nil, nil, badf("member %q does not match the manifest", path)
		}
		return v, newHashReader(tr, t), nil
	}
}

// ExtractTarget copies the verified payload member at path from the bundle file to dst (created
// with mode 0640 via a temp file in the same directory, renamed only after the digest matched).
func ExtractTarget(bundlePath string, ts *TrustStore, path, dst string) (Target, error) {
	f, err := os.Open(bundlePath)
	if err != nil {
		return Target{}, err
	}
	defer f.Close()
	v, r, err := OpenTarget(f, ts, path)
	if err != nil {
		return Target{}, err
	}
	t, _ := v.Target(path)
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".extract-*")
	if err != nil {
		return Target{}, err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.CopyBuffer(tmp, r, make([]byte, copyBufSize)); err != nil {
		tmp.Close()
		return Target{}, err
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return Target{}, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return Target{}, err
	}
	if err := tmp.Close(); err != nil {
		return Target{}, err
	}
	return t, os.Rename(tmp.Name(), dst)
}

// hashReader hashes what it reads and checks size and digest at EOF.
type hashReader struct {
	r    io.Reader
	h    hash.Hash
	n    int64
	want Target
}

func newHashReader(r io.Reader, t Target) *hashReader {
	return &hashReader{r: io.LimitReader(r, t.Size+1), h: sha256.New(), want: t}
}

func (h *hashReader) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	h.h.Write(p[:n])
	h.n += int64(n)
	if h.n > h.want.Size {
		return n, fmt.Errorf("%w: %s is larger than %d bytes", ErrDigestMismatch, h.want.Path, h.want.Size)
	}
	if errors.Is(err, io.EOF) {
		if h.n != h.want.Size {
			return n, fmt.Errorf("%w: %s is %d bytes, want %d", ErrDigestMismatch, h.want.Path, h.n, h.want.Size)
		}
		if hex.EncodeToString(h.h.Sum(nil)) != h.want.SHA256 {
			return n, fmt.Errorf("%w: %s", ErrDigestMismatch, h.want.Path)
		}
	}
	return n, err
}
