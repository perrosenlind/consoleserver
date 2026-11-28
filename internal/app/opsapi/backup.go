package opsapi

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/backup"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const (
	maxManifestBytes  = 1 << 20
	maxArchiveEntries = 4096
	maxFormParts      = 8
	maxSections       = 256
	msgSecretsCSDCTL  = "secrets backup only via csdctl"
)

// Section is one entry of GET /api/v1/backup/sections.
type Section struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

var errSecretsArchive = &contracts.Error{Code: contracts.ErrForbidden, Message: msgSecretsCSDCTL,
	Details: map[string]any{"reason": "secrets_included"}}

func secretsForbidden(field string) *contracts.Error {
	return &contracts.Error{Code: contracts.ErrInvalid, Message: msgSecretsCSDCTL,
		Details: map[string]any{"field": field, "reason": "secrets_rest_forbidden"}}
}

// inspectArchive reads the manifest and refuses archives that carry
// secrets (manifest flag or any secrets/ entry). Same rules as adminapi.
func inspectArchive(ra io.ReaderAt, size int64) (*backup.Manifest, error) {
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return nil, restx.Invalid("not a valid backup archive")
	}
	if len(zr.File) > maxArchiveEntries {
		return nil, restx.Invalid("archive has too many entries")
	}
	var man *backup.Manifest
	for _, f := range zr.File {
		name := strings.TrimPrefix(strings.ReplaceAll(f.Name, "\\", "/"), "./")
		if strings.HasPrefix(strings.TrimPrefix(name, "/"), "secrets/") {
			return nil, errSecretsArchive
		}
		if name != "manifest.json" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, restx.Invalid("unreadable manifest")
		}
		b, err := io.ReadAll(io.LimitReader(rc, maxManifestBytes+1))
		_ = rc.Close()
		if err != nil || len(b) > maxManifestBytes {
			return nil, restx.Invalid("unreadable manifest")
		}
		man = &backup.Manifest{}
		if err := json.Unmarshal(b, man); err != nil {
			return nil, restx.Invalid("malformed manifest")
		}
	}
	if man == nil {
		return nil, restx.Invalid("archive has no manifest")
	}
	if man.SecretsIncluded {
		return nil, errSecretsArchive
	}
	return man, nil
}

func (h *Handler) backupSections(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, "backups.sections", "backups"); !ok {
		return
	}
	if h.d.BackupRegistry == nil {
		unavailable(w, "backup", "backup section registry not configured")
		return
	}
	q, ok := restx.ParsePage(w, r)
	if !ok {
		return
	}
	names := h.d.BackupRegistry.Sections()
	items := make([]Section, 0, len(names))
	for _, n := range names {
		items = append(items, Section{Name: n, Description: h.d.SectionDescriptions[n]})
	}
	// Registration order is the import (dependency) order: page by index.
	restx.WriteJSON(w, http.StatusOK, pageByIndex(items, q))
}

// lastRestore reports the most recent restore-on-start result (archive staged by csd-recovery).
func (h *Handler) lastRestore(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, "backups.read", "backups"); !ok {
		return
	}
	if h.d.RestoreDir == "" {
		unavailable(w, "backup", "restore directory not configured")
		return
	}
	res, err := backup.LastRestore(h.d.RestoreDir)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	if res == nil {
		restx.WriteError(w, &contracts.Error{Code: contracts.ErrNotFound, Message: "no restore has been recorded"})
		return
	}
	restx.WriteJSON(w, http.StatusOK, res)
}

// pageByIndex pages items in their given order using the index as cursor.
func pageByIndex[T any](items []T, q restx.PageQuery) contracts.Page[T] {
	start := 0
	if q.After != "" {
		if n, err := strconv.Atoi(q.After); err == nil && n >= 0 {
			start = min(n+1, len(items))
		}
	}
	end := min(start+q.Limit, len(items))
	p := contracts.Page[T]{Items: items[start:end]}
	if end < len(items) {
		p.NextCursor = restx.EncodeCursor(strconv.Itoa(end - 1))
	}
	return p
}

type exportReq struct {
	Sections       []string        `json:"sections"`
	IncludeSecrets *bool           `json:"include_secrets"`
	Passphrase     json.RawMessage `json:"passphrase"`
}

// limitWriter fails once more than n bytes are written.
type limitWriter struct {
	w io.Writer
	n int64
}

var errExportTooLarge = errors.New("export too large")

func (l *limitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.n {
		return 0, errExportTooLarge
	}
	l.n -= int64(len(p))
	return l.w.Write(p)
}

func (h *Handler) backupExport(w http.ResponseWriter, r *http.Request) {
	p, ok := h.guard(w, r, "backups.export", "backups")
	if !ok {
		return
	}
	if h.d.Backup == nil {
		unavailable(w, "backup", "backup service not configured")
		return
	}
	var req exportReq
	if !restx.Decode(w, r, &req, true) {
		return
	}
	if req.IncludeSecrets != nil && *req.IncludeSecrets {
		restx.WriteError(w, secretsForbidden("include_secrets"))
		return
	}
	if len(req.Passphrase) > 0 && string(req.Passphrase) != "null" {
		restx.WriteError(w, secretsForbidden("passphrase"))
		return
	}
	if len(req.Sections) > maxSections {
		restx.WriteError(w, restx.InvalidField("sections", "too many"))
		return
	}
	if !acquire(w, h.backSem) {
		return
	}
	defer func() { <-h.backSem }()

	tmp, err := os.CreateTemp(h.d.TempDir, ".csd-export-*")
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
	// IncludeSecrets is never set from REST (ADR-024, §70).
	man, err := h.d.Backup.Export(r.Context(), &limitWriter{w: tmp, n: h.d.MaxExport},
		backup.ExportOptions{Sections: req.Sections, IncludeSecrets: false, Principal: p})
	if errors.Is(err, errExportTooLarge) {
		err = &contracts.Error{Code: contracts.ErrResourceLimit, Message: "export exceeds the size limit",
			Details: map[string]any{"limit": h.d.MaxExport}}
	}
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	size, err := tmp.Seek(0, io.SeekCurrent)
	if err == nil {
		_, err = tmp.Seek(0, io.SeekStart)
	}
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	name := "csd-backup-" + h.now().UTC().Format("20060102T150405Z") + ".zip"
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, tmp); err != nil {
		h.log.Warn("backup export: send failed", "err", err)
		return
	}
	h.log.Info("backup exported", "sections", len(man.Sections), "bytes", size, "source", p.Source)
}

// importQuery is the parsed query of POST backup/import.
type importQuery struct {
	mode          backup.Mode
	dryRun        bool
	ignoreUnknown bool
	sections      []string
}

func parseImportQuery(r *http.Request) (importQuery, error) {
	q := importQuery{mode: backup.Mode(r.URL.Query().Get("mode"))}
	if q.mode == "" {
		q.mode = backup.ModeMerge
	}
	if !q.mode.Valid() {
		return q, restx.InvalidField("mode", "must be merge or replace")
	}
	var err error
	// Safe default: applying requires dry_run=0 explicitly.
	if q.dryRun, err = boolParam(r, "dry_run", true); err != nil {
		return q, err
	}
	if q.ignoreUnknown, err = boolParam(r, "ignore_unknown", false); err != nil {
		return q, err
	}
	skip, err := boolParam(r, "skip_secrets", true)
	if err != nil {
		return q, err
	}
	if !skip {
		return q, secretsForbidden("skip_secrets")
	}
	if r.URL.Query().Has("passphrase") {
		return q, secretsForbidden("passphrase")
	}
	if s := r.URL.Query().Get("sections"); s != "" {
		for _, n := range strings.Split(s, ",") {
			if n = strings.TrimSpace(n); n != "" {
				q.sections = append(q.sections, n)
			}
		}
		if len(q.sections) > maxSections {
			return q, restx.InvalidField("sections", "too many")
		}
	}
	return q, nil
}

func (h *Handler) backupImport(w http.ResponseWriter, r *http.Request) {
	p, ok := h.guard(w, r, "backups.import", "backups")
	if !ok {
		return
	}
	if h.d.Backup == nil {
		unavailable(w, "backup", "backup service not configured")
		return
	}
	q, err := parseImportQuery(r)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	if !acquire(w, h.backSem) {
		return
	}
	defer func() { <-h.backSem }()

	f, size, err := h.receiveUpload(w, r)
	if f != nil {
		defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()
	}
	if err != nil {
		writeUploadError(w, err)
		return
	}
	if _, err := inspectArchive(f, size); err != nil {
		restx.WriteError(w, err)
		return
	}
	rep, err := h.d.Backup.Import(r.Context(), f, size, backup.ImportOptions{Mode: q.mode, DryRun: q.dryRun,
		Sections: q.sections, IgnoreUnknown: q.ignoreUnknown, SkipSecrets: true, Principal: p})
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	h.log.Info("backup import", "dry_run", q.dryRun, "mode", q.mode, "sections", len(rep.Sections), "source", p.Source)
	restx.WriteJSON(w, http.StatusOK, rep)
}

// receiveUpload streams the multipart "file" part to a temp file bounded
// by MaxUpload. The returned file (if any) must be closed and removed.
func (h *Handler) receiveUpload(w http.ResponseWriter, r *http.Request) (*os.File, int64, error) {
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "multipart/form-data" {
		return nil, 0, restx.Invalid("Content-Type must be multipart/form-data with a file field")
	}
	r.Body = http.MaxBytesReader(w, r.Body, h.d.MaxUpload+1<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, 0, restx.Invalid("malformed multipart body")
	}
	var (
		f    *os.File
		size int64
	)
	for n := 0; ; n++ {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return f, 0, uploadErr(err)
		}
		if n >= maxFormParts {
			return f, 0, restx.Invalid("too many multipart parts")
		}
		switch part.FormName() {
		case "file":
			if f != nil {
				return f, 0, restx.InvalidField("file", "only one file allowed")
			}
			if f, err = os.CreateTemp(h.d.TempDir, ".csd-import-*"); err != nil {
				return nil, 0, err
			}
			size, err = io.Copy(f, io.LimitReader(part, h.d.MaxUpload+1))
			if err != nil {
				return f, 0, uploadErr(err)
			}
			if size > h.d.MaxUpload {
				return f, 0, errTooLarge{h.d.MaxUpload}
			}
		case "passphrase":
			return f, 0, secretsForbidden("passphrase")
		default:
			return f, 0, restx.InvalidField("form", "unknown field (use query parameters)")
		}
	}
	if f == nil {
		return nil, 0, restx.InvalidField("file", "required")
	}
	return f, size, nil
}

// errTooLarge is answered with 413.
type errTooLarge struct{ limit int64 }

func (e errTooLarge) Error() string { return "upload too large" }

// writeUploadError writes 413 for oversize uploads, else the mapped error.
func writeUploadError(w http.ResponseWriter, err error) {
	var tl errTooLarge
	if errors.As(err, &tl) {
		restx.WriteJSON(w, http.StatusRequestEntityTooLarge, map[string]*contracts.Error{"error": {
			Code: contracts.ErrResourceLimit, Message: "upload too large", Details: map[string]any{"limit": tl.limit}}})
		return
	}
	restx.WriteError(w, err)
}

func uploadErr(err error) error {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return errTooLarge{mbe.Limit}
	}
	return restx.Invalid("malformed multipart body")
}
