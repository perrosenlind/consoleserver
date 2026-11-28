package opsapi

import (
	"errors"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"

	"github.com/perrosenlind/consoleserver/internal/app/diag"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// EventCategories are the event categories a bundle may filter on.
var EventCategories = []string{"audit", "trigger", "health", "usb", "lock", "workflow", "risk",
	"syslog", "inventory", "notify", "storage", "plugin"}

// bundleIDRe matches generated bundle ids. The file is <id>.zip, the same
// naming adminapi uses, so both surfaces can share BundleDir.
var bundleIDRe = regexp.MustCompile(`^diag-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$`)

// Sources is the body of GET /api/v1/diagnostics/sources.
type Sources struct {
	Pcaps           []PcapInfo `json:"pcaps"`
	Logs            []string   `json:"logs"`
	EventCategories []string   `json:"event_categories"`
	// Errors names sources that could not be listed (content is partial).
	Errors []string `json:"errors,omitempty"`
}

// Bundle is the body of POST /api/v1/diagnostics/bundles.
type Bundle struct {
	ID       string        `json:"id"`
	Size     int64         `json:"size"`
	Filename string        `json:"filename"`
	Manifest diag.Manifest `json:"manifest"`
}

func (h *Handler) diagSources(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, "diagnostics_bundles.sources", "diagnostics_bundles"); !ok {
		return
	}
	out := Sources{Pcaps: []PcapInfo{}, Logs: []string{}, EventCategories: append([]string(nil), EventCategories...)}
	if h.d.Pcaps != nil {
		ps, err := h.d.Pcaps.ListPcaps(r.Context())
		if err != nil {
			h.log.Warn("diagnostics sources: listing pcaps failed", "err", err)
			out.Errors = append(out.Errors, "pcaps unavailable")
		}
		if len(ps) > MaxPcaps {
			ps = ps[:MaxPcaps]
			out.Errors = append(out.Errors, "pcap list truncated")
		}
		out.Pcaps = append(out.Pcaps, ps...)
	}
	if h.d.Logs != nil {
		ls := h.d.Logs.AvailableLogs()
		if len(ls) > MaxLogs {
			ls = ls[:MaxLogs]
		}
		out.Logs = append(out.Logs, ls...)
	}
	restx.WriteJSON(w, http.StatusOK, out)
}

// bundleReq is diag.Request plus the redact flag, which may only be true.
type bundleReq struct {
	diag.Request
	Redact *bool `json:"redact,omitempty"`
}

func (h *Handler) diagCreate(w http.ResponseWriter, r *http.Request) {
	p, ok := h.guard(w, r, "diagnostics_bundles.create", "diagnostics_bundles")
	if !ok {
		return
	}
	if h.d.Diag == nil {
		unavailable(w, "diagnostics", "diagnostics builder not configured")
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
	if !acquire(w, h.diagSem) {
		return
	}
	defer func() { <-h.diagSem }()

	id := stamp("diag", h.now())
	tmp, err := os.CreateTemp(h.d.BundleDir, ".tmp-diag-*")
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	man, err := h.d.Diag.Build(r.Context(), tmp, req.Request)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmpName, 0o640)
	}
	var st os.FileInfo
	if err == nil {
		st, err = os.Stat(tmpName)
	}
	if err == nil {
		err = os.Rename(tmpName, filepath.Join(h.d.BundleDir, id+".zip"))
	}
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	h.log.Info("diagnostics bundle created", "id", id, "bytes", st.Size(), "entries", len(man.Entries),
		"truncated", man.Truncated, "source", p.Source)
	restx.WriteJSON(w, http.StatusCreated, Bundle{ID: id, Size: st.Size(), Filename: id + ".zip", Manifest: man})
}

func (h *Handler) diagDownload(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := h.guard(w, r, "diagnostics_bundles.download", "diagnostics_bundles:"+id); !ok {
		return
	}
	if h.d.Diag == nil {
		unavailable(w, "diagnostics", "diagnostics builder not configured")
		return
	}
	if !bundleIDRe.MatchString(id) {
		restx.WriteError(w, restx.NotFound("diagnostics_bundle", id))
		return
	}
	f, err := os.Open(filepath.Join(h.d.BundleDir, id+".zip"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			err = restx.NotFound("diagnostics_bundle", id)
		}
		restx.WriteError(w, err)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		restx.WriteError(w, &contracts.Error{Code: contracts.ErrNotFound, Message: "diagnostics_bundle not found"})
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": id + ".zip"}))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, "", st.ModTime(), f)
}
