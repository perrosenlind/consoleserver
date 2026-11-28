package files

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// maxJSONBody bounds JSON request bodies (text saves are bounded separately).
const maxJSONBody = 1 << 20

// Register mounts the /api/v1/files/* endpoints (see API.md) on mux.
func (m *Manager) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/files/categories", m.hCategories)
	mux.HandleFunc("GET /api/v1/files/list", m.hList)
	mux.HandleFunc("GET /api/v1/files/stat", m.hStat)
	mux.HandleFunc("GET /api/v1/files/download", m.hDownload)
	mux.HandleFunc("HEAD /api/v1/files/download", m.hDownload)
	// Alias used by the Network UI and docs/06 §5.8 (GET /files/content?path=).
	mux.HandleFunc("GET /api/v1/files/content", m.hDownload)
	mux.HandleFunc("HEAD /api/v1/files/content", m.hDownload)
	mux.HandleFunc("PUT /api/v1/files/upload", m.hUploadRaw)
	mux.HandleFunc("POST /api/v1/files/upload", m.hUploadMultipart)
	mux.HandleFunc("POST /api/v1/files/mkdir", m.hMkdir)
	mux.HandleFunc("POST /api/v1/files/move", m.hMove)
	mux.HandleFunc("POST /api/v1/files/rename", m.hMove)
	mux.HandleFunc("DELETE /api/v1/files", m.hDelete)
	mux.HandleFunc("GET /api/v1/files/checksum", m.hChecksum)
	mux.HandleFunc("GET /api/v1/files/text", m.hTextGet)
	mux.HandleFunc("PUT /api/v1/files/text", m.hTextPut)
	mux.HandleFunc("GET /api/v1/files/trash", m.hTrashList)
	mux.HandleFunc("POST /api/v1/files/trash/{id}/restore", m.hTrashRestore)
	mux.HandleFunc("DELETE /api/v1/files/trash", m.hTrashEmpty)
}

// HTTPStatus maps a contract error code to an HTTP status (docs/02 §5).
func HTTPStatus(code contracts.ErrorCode) int {
	switch code {
	case contracts.ErrNotFound:
		return http.StatusNotFound
	case contracts.ErrInvalid:
		return http.StatusBadRequest
	case contracts.ErrConflict, contracts.ErrLocked, contracts.ErrTXDenied:
		return http.StatusConflict
	case contracts.ErrRiskBlocked, contracts.ErrForbidden:
		return http.StatusForbidden
	case contracts.ErrApprovalRequired:
		return http.StatusAccepted
	case contracts.ErrResourceLimit:
		return http.StatusTooManyRequests
	case contracts.ErrUnavailable:
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}

// WriteError writes the uniform {"error": Error} envelope.
func WriteError(w http.ResponseWriter, err error) {
	var ce *contracts.Error
	if !errors.As(err, &ce) {
		ce = &contracts.Error{Code: contracts.ErrInternal, Message: err.Error()}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			ce.Code = contracts.ErrUnavailable
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(HTTPStatus(ce.Code))
	_ = json.NewEncoder(w).Encode(map[string]any{"error": ce})
}

// WriteJSON writes v as JSON with the given status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxJSONBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return contracts.Errf(contracts.ErrInvalid, "invalid JSON body: "+err.Error())
	}
	return nil
}

func boolParam(r *http.Request, name string) bool {
	v, _ := strconv.ParseBool(r.URL.Query().Get(name))
	return v
}

func (m *Manager) hCategories(w http.ResponseWriter, r *http.Request) {
	WriteJSON(w, http.StatusOK, contracts.Page[Category]{Items: m.Categories()})
}

func (m *Manager) hList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	page, err := m.List(r.Context(), q.Get("path"), q.Get("cursor"), limit)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, page)
}

func (m *Manager) hStat(w http.ResponseWriter, r *http.Request) {
	e, err := m.Stat(r.Context(), r.URL.Query().Get("path"))
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, e)
}

func (m *Manager) hDownload(w http.ResponseWriter, r *http.Request) {
	f, ent, err := m.Open(r.Context(), r.URL.Query().Get("path"))
	if err != nil {
		WriteError(w, err)
		return
	}
	defer f.Close()
	disp := "attachment"
	if boolParam(r, "inline") {
		disp = "inline"
	}
	w.Header().Set("Content-Disposition", mime.FormatMediaType(disp, map[string]string{"filename": ent.Name}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if sums, ok := m.cache.get(ent.Path, ent.Size, ent.ModTime); ok && sums.SHA256 != "" {
		w.Header().Set("ETag", `"`+sums.SHA256+`"`)
	}
	// ServeContent implements Range, If-Range, If-Modified-Since and HEAD.
	// Content type is never sniffed into text/html for downloads.
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, ent.Name, ent.ModTime, f)
}

func (m *Manager) hUploadRaw(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if r.ContentLength > m.cfg.MaxUploadSize {
		e := contracts.Errf(contracts.ErrResourceLimit, "upload exceeds size limit")
		e.Details = map[string]any{"limit": m.cfg.MaxUploadSize}
		WriteError(w, e)
		return
	}
	res, err := m.Upload(r.Context(), q.Get("path"), r.Body, UploadOptions{
		Overwrite:      boolParam(r, "overwrite"),
		ExpectedSHA256: r.Header.Get("X-Expected-SHA256"),
	})
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, res)
}

// hUploadMultipart streams every "file" part of a multipart/form-data body
// into the directory given by ?dir=. Parts are never buffered in memory.
func (m *Manager) hUploadMultipart(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	dir, err := CleanPath(q.Get("dir"))
	if err != nil {
		WriteError(w, err)
		return
	}
	mr, err := r.MultipartReader()
	if err != nil {
		WriteError(w, contracts.Errf(contracts.ErrInvalid, "expected multipart/form-data"))
		return
	}
	const maxParts = 64
	var out []UploadResult
	for i := 0; ; i++ {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			WriteError(w, contracts.Errf(contracts.ErrInvalid, "malformed multipart body"))
			return
		}
		if i >= maxParts {
			part.Close()
			WriteError(w, contracts.Errf(contracts.ErrResourceLimit, "too many parts"))
			return
		}
		if part.FormName() != "file" || part.FileName() == "" {
			part.Close()
			continue
		}
		name := path.Base(strings.ReplaceAll(part.FileName(), "\\", "/"))
		res, err := m.Upload(r.Context(), path.Join(dir, name), part, UploadOptions{Overwrite: boolParam(r, "overwrite")})
		part.Close()
		if err != nil {
			WriteError(w, err)
			return
		}
		out = append(out, res)
	}
	if len(out) == 0 {
		WriteError(w, contracts.Errf(contracts.ErrInvalid, "no file parts"))
		return
	}
	WriteJSON(w, http.StatusCreated, contracts.Page[UploadResult]{Items: out})
}

func (m *Manager) hMkdir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Parents bool   `json:"parents"`
	}
	if err := decodeJSON(r, &req); err != nil {
		WriteError(w, err)
		return
	}
	e, err := m.Mkdir(r.Context(), req.Path, req.Parents)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, e)
}

func (m *Manager) hMove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		From      string `json:"from"`
		To        string `json:"to"`
		Overwrite bool   `json:"overwrite"`
	}
	if err := decodeJSON(r, &req); err != nil {
		WriteError(w, err)
		return
	}
	e, err := m.Move(r.Context(), req.From, req.To, req.Overwrite)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, e)
}

func (m *Manager) hDelete(w http.ResponseWriter, r *http.Request) {
	err := m.Delete(r.Context(), r.URL.Query().Get("path"), DeleteOptions{
		Recursive: boolParam(r, "recursive"), Permanent: boolParam(r, "permanent"),
	})
	if err != nil {
		WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (m *Manager) hChecksum(w http.ResponseWriter, r *http.Request) {
	algos, err := ParseAlgos(r.URL.Query().Get("algo"))
	if err != nil {
		WriteError(w, err)
		return
	}
	sums, err := m.Checksum(r.Context(), r.URL.Query().Get("path"), algos)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, sums)
}

func (m *Manager) hTextGet(w http.ResponseWriter, r *http.Request) {
	t, err := m.LoadText(r.Context(), r.URL.Query().Get("path"))
	if err != nil {
		WriteError(w, err)
		return
	}
	w.Header().Set("ETag", t.ETag)
	if inm := r.Header.Get("If-None-Match"); inm != "" && normETag(inm) == t.ETag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	WriteJSON(w, http.StatusOK, t)
}

func (m *Manager) hTextPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Content string `json:"content"`
		ETag    string `json:"etag"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, m.cfg.MaxTextSize*6+1024)) // JSON escaping headroom
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		WriteError(w, contracts.Errf(contracts.ErrInvalid, "invalid JSON body"))
		return
	}
	ifMatch := r.Header.Get("If-Match")
	if ifMatch == "" {
		ifMatch = req.ETag
	}
	t, err := m.SaveText(r.Context(), r.URL.Query().Get("path"), req.Content, ifMatch)
	if err != nil {
		WriteError(w, err)
		return
	}
	w.Header().Set("ETag", t.ETag)
	WriteJSON(w, http.StatusOK, t)
}

func (m *Manager) hTrashList(w http.ResponseWriter, r *http.Request) {
	items, err := m.ListTrash(r.Context())
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, contracts.Page[TrashItem]{Items: items})
}

func (m *Manager) hTrashRestore(w http.ResponseWriter, r *http.Request) {
	id, _ := url.PathUnescape(r.PathValue("id"))
	e, err := m.Restore(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, e)
}

func (m *Manager) hTrashEmpty(w http.ResponseWriter, r *http.Request) {
	var older time.Duration
	if v := r.URL.Query().Get("older_than"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			WriteError(w, contracts.Errf(contracts.ErrInvalid, "invalid older_than"))
			return
		}
		older = d
	}
	n, err := m.EmptyTrash(r.Context(), older)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]int{"removed": n})
}
