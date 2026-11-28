package adminapi

import (
	"errors"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/diag"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var bundleNameRe = regexp.MustCompile(`^diag-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}\.zip$`)

// BundleInfo describes a diagnostics bundle.
type BundleInfo struct {
	Name      string         `json:"name"`
	FilePath  string         `json:"file_path"` // relative to the files root, e.g. bundles/<name>
	Size      int64          `json:"size"`
	CreatedAt time.Time      `json:"created_at"`
	Manifest  *diag.Manifest `json:"manifest,omitempty"`
}

type bundleReq struct {
	From              time.Time `json:"from"`
	To                time.Time `json:"to"`
	Sessions          []string  `json:"sessions"`
	Adapters          []string  `json:"adapters"`
	Events            bool      `json:"events"`
	EventCategories   []string  `json:"event_categories"`
	Bookmarks         bool      `json:"bookmarks"`
	PCAPIDs           []string  `json:"pcap_ids"`
	ComponentLogs     []string  `json:"component_logs"`
	Redact            *bool     `json:"redact"`
	MaxBytes          int64     `json:"max_bytes"`
	OwnerKeys         []string  `json:"owner_keys"`
	SyslogListenerIDs []string  `json:"syslog_listener_ids"`
}

func (h *Handler) diagReady(w http.ResponseWriter) bool {
	if h.d.Diag == nil {
		unavailable(w, "diagnostics", "diagnostics builder not configured")
		return false
	}
	return true
}

func (h *Handler) bundleInfo(name string, size int64, t time.Time, m *diag.Manifest) BundleInfo {
	return BundleInfo{Name: name, FilePath: path.Join(h.d.BundlePrefix, name), Size: size, CreatedAt: t.UTC(), Manifest: m}
}

func (h *Handler) createBundle(w http.ResponseWriter, r *http.Request) {
	p, ok := h.guard(w, r, "diagnostics_bundles.create", "diagnostics_bundles")
	if !ok || !h.diagReady(w) {
		return
	}
	var req bundleReq
	if !restx.Decode(w, r, &req, false) {
		return
	}
	if req.Redact != nil && !*req.Redact {
		restx.WriteError(w, restx.InvalidField("redact", "redaction cannot be disabled"))
		return
	}
	if len(req.OwnerKeys) > 0 {
		restx.WriteError(w, restx.InvalidField("owner_keys", "not supported"))
		return
	}
	if len(req.SyslogListenerIDs) > 0 {
		restx.WriteError(w, restx.InvalidField("syslog_listener_ids", "not supported"))
		return
	}
	dr := diag.Request{From: req.From, To: req.To, Events: req.Events,
		EventCategories: req.EventCategories, Bookmarks: req.Bookmarks,
		PCAPs: req.PCAPIDs, Logs: req.ComponentLogs, MaxBytes: req.MaxBytes}
	if n := len(req.Sessions) + len(req.Adapters); n > 0 {
		if n > 1024 {
			restx.WriteError(w, restx.InvalidField("sessions", "too many selectors"))
			return
		}
		dr.ConsoleLogs = make([]diag.ConsoleLogSelector, 0, n)
		for _, s := range req.Sessions {
			dr.ConsoleLogs = append(dr.ConsoleLogs, diag.ConsoleLogSelector{SessionID: s})
		}
		for _, a := range req.Adapters {
			dr.ConsoleLogs = append(dr.ConsoleLogs, diag.ConsoleLogSelector{AdapterID: a})
		}
	}
	if !acquire(w, h.diagSem) {
		return
	}
	defer func() { <-h.diagSem }()

	now := h.now()
	name := newStamp("diag", now) + ".zip"
	tmp, err := os.CreateTemp(h.d.BundleDir, ".tmp-diag-*")
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	man, err := h.d.Diag.Build(r.Context(), tmp, dr)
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
	if err := os.Chmod(tmpName, 0o640); err != nil {
		restx.WriteError(w, err)
		return
	}
	st, err := os.Stat(tmpName)
	if err == nil {
		err = os.Rename(tmpName, filepath.Join(h.d.BundleDir, name))
	}
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	syncDir(h.d.BundleDir)
	h.log.Info("diagnostics bundle created", "name", name, "bytes", st.Size(), "entries", len(man.Entries),
		"truncated", man.Truncated, "source", p.Source)
	restx.WriteJSON(w, http.StatusCreated, h.bundleInfo(name, st.Size(), now, &man))
}

func (h *Handler) listBundles(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.guard(w, r, "diagnostics_bundles.list", "diagnostics_bundles"); !ok || !h.diagReady(w) {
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
	ents, next, err := pageDir(h.d.BundleDir, bundleNameRe.MatchString, q)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	items := make([]BundleInfo, 0, len(ents))
	for _, e := range ents {
		items = append(items, h.bundleInfo(e.name, e.size, e.mod, nil))
	}
	restx.WriteJSON(w, http.StatusOK, contracts.Page[BundleInfo]{Items: items, NextCursor: next})
}

func (h *Handler) downloadBundle(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := h.guard(w, r, "diagnostics_bundles.download", "diagnostics_bundles:"+name); !ok || !h.diagReady(w) {
		return
	}
	if !bundleNameRe.MatchString(name) {
		restx.WriteError(w, restx.NotFound("diagnostics_bundle", name))
		return
	}
	f, err := os.Open(filepath.Join(h.d.BundleDir, name))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			err = restx.NotFound("diagnostics_bundle", name)
		}
		restx.WriteError(w, err)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		restx.WriteError(w, restx.NotFound("diagnostics_bundle", name))
		return
	}
	serveFile(w, r, f, st, name, "application/zip")
}
