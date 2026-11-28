package adminapi

import (
	"archive/zip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/backup"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const (
	backupExt         = ".zip"
	bookmarksSection  = "bookmarks"
	maxManifestBytes  = 1 << 20
	maxArchiveEntries = 4096
	maxFormField      = 4 << 10
	maxFormParts      = 16
	msgSecretsCSDCTL  = "secrets backup only via csdctl"
)

var backupIDRe = regexp.MustCompile(`^bk-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$`)

// newStamp returns "<prefix>-YYYYMMDDTHHMMSSZ-<8 hex>".
func newStamp(prefix string, t time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + t.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:])
}

// BackupInfo describes a stored archive.
type BackupInfo struct {
	ID        string           `json:"id"`
	FileName  string           `json:"file_name"`
	Size      int64            `json:"size"`
	CreatedAt time.Time        `json:"created_at"`
	Manifest  *backup.Manifest `json:"manifest,omitempty"`
	Notes     []string         `json:"notes,omitempty"`
}

var errSecretsArchive = &contracts.Error{Code: contracts.ErrForbidden, Message: msgSecretsCSDCTL,
	Details: map[string]any{"reason": "secrets_included"}}

// inspectArchive reads the manifest and refuses archives that carry
// secrets (manifest flag or any secrets/ entry).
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
		if strings.HasPrefix(name, "secrets/") || strings.HasPrefix(name, "/secrets/") {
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

func (h *Handler) backupReady(w http.ResponseWriter) bool {
	if h.d.Backup == nil {
		unavailable(w, "backup", "backup service not configured")
		return false
	}
	return true
}

func (h *Handler) backupPath(id string) string { return filepath.Join(h.d.BackupDir, id+backupExt) }

// openBackup opens a stored archive by validated id.
func (h *Handler) openBackup(id string) (*os.File, os.FileInfo, error) {
	if !backupIDRe.MatchString(id) {
		return nil, nil, restx.NotFound("backup", id)
	}
	f, err := os.Open(h.backupPath(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, restx.NotFound("backup", id)
		}
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, restx.NotFound("backup", id)
	}
	return f, st, nil
}

type createBackupReq struct {
	IncludeBookmarks      bool            `json:"include_bookmarks"`
	IncludePluginBinaries bool            `json:"include_plugin_binaries"`
	Sections              []string        `json:"sections"`
	IncludeSecrets        *bool           `json:"include_secrets"`
	Passphrase            json.RawMessage `json:"passphrase"`
}

func (h *Handler) createBackup(w http.ResponseWriter, r *http.Request) {
	p, ok := h.guard(w, r, "backups.create", "backups")
	if !ok || !h.backupReady(w) {
		return
	}
	var req createBackupReq
	if !restx.Decode(w, r, &req, true) {
		return
	}
	if (req.IncludeSecrets != nil && *req.IncludeSecrets) || (len(req.Passphrase) > 0 && string(req.Passphrase) != "null") {
		restx.WriteError(w, &contracts.Error{Code: contracts.ErrInvalid, Message: msgSecretsCSDCTL,
			Details: map[string]any{"field": "include_secrets", "reason": "secrets_rest_forbidden"}})
		return
	}
	if req.IncludePluginBinaries {
		restx.WriteError(w, restx.InvalidField("include_plugin_binaries", "not supported"))
		return
	}
	if len(req.Sections) > 256 {
		restx.WriteError(w, restx.InvalidField("sections", "too many"))
		return
	}
	var notes []string
	sections := req.Sections
	if h.d.BackupRegistry != nil {
		registered := h.d.BackupRegistry.Sections()
		hasBM := slices.Contains(registered, bookmarksSection)
		switch {
		case len(sections) == 0 && !req.IncludeBookmarks && hasBM:
			sections = slices.DeleteFunc(slices.Clone(registered), func(s string) bool { return s == bookmarksSection })
		case len(sections) > 0 && req.IncludeBookmarks && hasBM && !slices.Contains(sections, bookmarksSection):
			sections = append(slices.Clone(sections), bookmarksSection)
		case req.IncludeBookmarks && !hasBM:
			notes = append(notes, "include_bookmarks ignored: no bookmarks section registered")
		}
	} else if req.IncludeBookmarks {
		notes = append(notes, "include_bookmarks ignored: section registry not wired")
	}
	if !acquire(w, h.backSem) {
		return
	}
	defer func() { <-h.backSem }()

	now := h.now()
	id := newStamp("bk", now)
	tmp, err := os.CreateTemp(h.d.BackupDir, ".tmp-backup-*")
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	// IncludeSecrets is never set from REST (ADR-024, §70).
	man, err := h.d.Backup.Export(r.Context(), tmp, backup.ExportOptions{Sections: sections, IncludeSecrets: false, Principal: p})
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	st, err := os.Stat(tmpName)
	if err == nil {
		err = os.Rename(tmpName, h.backupPath(id))
	}
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	syncDir(h.d.BackupDir)
	h.log.Info("backup created", "id", id, "sections", len(man.Sections), "bytes", st.Size(), "source", p.Source)
	restx.WriteJSON(w, http.StatusCreated, BackupInfo{ID: id, FileName: id + backupExt, Size: st.Size(),
		CreatedAt: now.UTC(), Manifest: &man, Notes: notes})
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

func (h *Handler) listBackups(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.guard(w, r, "backups.list", "backups"); !ok || !h.backupReady(w) {
		return
	}
	if err := checkQuery(r, "limit", "cursor"); err != nil {
		restx.WriteError(w, err)
		return
	}
	q, ok := restx.ParsePage(w, r)
	if !ok {
		return
	}
	ents, next, err := pageDir(h.d.BackupDir, func(n string) bool {
		id, ok := strings.CutSuffix(n, backupExt)
		return ok && backupIDRe.MatchString(id)
	}, q)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	items := make([]BackupInfo, 0, len(ents))
	for _, e := range ents {
		items = append(items, BackupInfo{ID: strings.TrimSuffix(e.name, backupExt), FileName: e.name, Size: e.size, CreatedAt: e.mod.UTC()})
	}
	restx.WriteJSON(w, http.StatusOK, contracts.Page[BackupInfo]{Items: items, NextCursor: next})
}

type dirEntry struct {
	name string
	size int64
	mod  time.Time
}

// pageDir lists regular files of dir whose names match, in name order
// (ids embed the creation time, so this is chronological), starting after
// q.After and returning at most q.Limit entries plus the next cursor.
// Memory is bounded by the page size; every file is reachable by paging.
func pageDir(dir string, match func(string) bool, q restx.PageQuery) ([]dirEntry, string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, "", err
	}
	out := make([]dirEntry, 0, min(q.Limit, 64))
	for _, e := range ents {
		n := e.Name()
		if !match(n) || !e.Type().IsRegular() || (q.After != "" && n <= q.After) {
			continue
		}
		if len(out) == q.Limit {
			return out, restx.EncodeCursor(out[len(out)-1].name), nil
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, dirEntry{name: n, size: fi.Size(), mod: fi.ModTime()})
	}
	return out, "", nil
}

func (h *Handler) downloadBackup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := h.guard(w, r, "backups.download", "backups:"+id); !ok || !h.backupReady(w) {
		return
	}
	f, st, err := h.openBackup(id)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	defer f.Close()
	if _, err := inspectArchive(f, st.Size()); err != nil {
		restx.WriteError(w, err)
		return
	}
	serveFile(w, r, f, st, id+backupExt, "application/zip")
}

func serveFile(w http.ResponseWriter, r *http.Request, f io.ReadSeeker, st os.FileInfo, name, ctype string) {
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, "", st.ModTime(), f)
}

func (h *Handler) deleteBackup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := h.guard(w, r, "backups.delete", "backups:"+id)
	if !ok || !h.backupReady(w) {
		return
	}
	f, _, err := h.openBackup(id)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	_ = f.Close()
	if err := os.Remove(h.backupPath(id)); err != nil {
		restx.WriteError(w, err)
		return
	}
	h.log.Info("backup deleted", "id", id, "source", p.Source)
	w.WriteHeader(http.StatusNoContent)
}

type restoreReq struct {
	BackupID      string          `json:"backup_id"`
	DryRun        bool            `json:"dry_run"`
	Mode          backup.Mode     `json:"mode"`
	Sections      []string        `json:"sections"`
	IgnoreUnknown bool            `json:"ignore_unknown"`
	Passphrase    json.RawMessage `json:"passphrase"`
}

func (h *Handler) restoreBackup(w http.ResponseWriter, r *http.Request) {
	p, ok := h.guard(w, r, "backups.restore", "backups")
	if !ok || !h.backupReady(w) {
		return
	}
	if !acquire(w, h.backSem) {
		return
	}
	defer func() { <-h.backSem }()

	var (
		req  restoreReq
		f    *os.File
		size int64
	)
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct == "multipart/form-data" {
		var tmpName string
		var e error
		f, size, tmpName, e = h.receiveUpload(w, r, &req)
		if tmpName != "" {
			defer func() { _ = os.Remove(tmpName) }()
		}
		if f != nil {
			defer f.Close()
		}
		if e != nil {
			writeUploadError(w, e)
			return
		}
	} else {
		if !restx.Decode(w, r, &req, false) {
			return
		}
		if req.BackupID == "" {
			restx.WriteError(w, restx.InvalidField("backup_id", "required (or upload a multipart file)"))
			return
		}
		var st os.FileInfo
		var err error
		if f, st, err = h.openBackup(req.BackupID); err != nil {
			restx.WriteError(w, err)
			return
		}
		defer f.Close()
		size = st.Size()
	}
	if len(req.Passphrase) > 0 && string(req.Passphrase) != "null" {
		restx.WriteError(w, &contracts.Error{Code: contracts.ErrInvalid, Message: msgSecretsCSDCTL,
			Details: map[string]any{"field": "passphrase", "reason": "secrets_rest_forbidden"}})
		return
	}
	if req.Mode == "" {
		req.Mode = backup.ModeMerge
	}
	if !req.Mode.Valid() {
		restx.WriteError(w, restx.InvalidField("mode", "must be merge or replace"))
		return
	}
	if len(req.Sections) > 256 {
		restx.WriteError(w, restx.InvalidField("sections", "too many"))
		return
	}
	if _, err := inspectArchive(f, size); err != nil {
		restx.WriteError(w, err)
		return
	}
	dry := req.DryRun || dryRunHeader(r)
	rep, err := h.d.Backup.Import(r.Context(), f, size, backup.ImportOptions{Mode: req.Mode, DryRun: dry,
		Sections: req.Sections, IgnoreUnknown: req.IgnoreUnknown, SkipSecrets: true, Principal: p})
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	h.log.Info("backup restore", "dry_run", dry, "mode", req.Mode, "sections", len(rep.Sections), "source", p.Source)
	restx.WriteJSON(w, http.StatusOK, rep)
}

// receiveUpload streams a multipart restore request: the "file" part goes
// to a temp file bounded by MaxUpload, the small fields fill req.
func (h *Handler) receiveUpload(w http.ResponseWriter, r *http.Request, req *restoreReq) (*os.File, int64, string, error) {
	r.Body = http.MaxBytesReader(w, r.Body, h.d.MaxUpload+1<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, 0, "", restx.Invalid("malformed multipart body")
	}
	var (
		f       *os.File
		tmpName string
		size    int64
	)
	for n := 0; ; n++ {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return f, 0, tmpName, uploadErr(err)
		}
		if n >= maxFormParts {
			return f, 0, tmpName, restx.Invalid("too many multipart parts")
		}
		name := part.FormName()
		if name == "file" {
			if f != nil {
				return f, 0, tmpName, restx.InvalidField("file", "only one file allowed")
			}
			if f, err = os.CreateTemp(h.d.BackupDir, ".tmp-upload-*"); err != nil {
				return nil, 0, "", err
			}
			tmpName = f.Name()
			size, err = io.Copy(f, io.LimitReader(part, h.d.MaxUpload+1))
			if err != nil {
				return f, 0, tmpName, uploadErr(err)
			}
			if size > h.d.MaxUpload {
				return f, 0, tmpName, tooLarge(h.d.MaxUpload)
			}
			continue
		}
		b, err := io.ReadAll(io.LimitReader(part, maxFormField+1))
		if err != nil {
			return f, 0, tmpName, uploadErr(err)
		}
		if len(b) > maxFormField {
			return f, 0, tmpName, restx.InvalidField(name, "field too large")
		}
		v := strings.TrimSpace(string(b))
		switch name {
		case "dry_run":
			req.DryRun = v == "1" || v == "true"
		case "ignore_unknown":
			req.IgnoreUnknown = v == "1" || v == "true"
		case "mode":
			req.Mode = backup.Mode(v)
		case "sections":
			for _, s := range strings.Split(v, ",") {
				if s = strings.TrimSpace(s); s != "" {
					req.Sections = append(req.Sections, s)
				}
			}
		case "passphrase":
			req.Passphrase = json.RawMessage(`"x"`)
		case "backup_id":
			return f, 0, tmpName, restx.InvalidField("backup_id", "use a JSON body for backup_id")
		default:
			return f, 0, tmpName, restx.InvalidField("form", "unknown field")
		}
	}
	if f == nil {
		return nil, 0, "", restx.InvalidField("file", "required")
	}
	return f, size, tmpName, nil
}

// errTooLarge is answered with 413.
type errTooLarge struct{ limit int64 }

func (e errTooLarge) Error() string { return "upload too large" }

func tooLarge(limit int64) error { return errTooLarge{limit} }

// writeUploadError writes 413 for oversize uploads, else the mapped error.
func writeUploadError(w http.ResponseWriter, err error) {
	var tl errTooLarge
	if errors.As(err, &tl) {
		restx.WriteJSON(w, http.StatusRequestEntityTooLarge, map[string]*contracts.Error{"error": {
			Code: contracts.ErrInvalid, Message: "upload too large", Details: map[string]any{"limit": tl.limit}}})
		return
	}
	restx.WriteError(w, err)
}

func uploadErr(err error) error {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return tooLarge(mbe.Limit)
	}
	return restx.Invalid("malformed multipart body")
}
