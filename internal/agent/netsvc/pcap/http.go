package pcap

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Authorization actions.
const (
	ActionRead  = "pcap.read"
	ActionWrite = "pcap.write"
)

// Restorer returns the persist.Restorer for KindCapture and KindRing.
// Only background captures and rings stored with persistent=true are
// restored; temporary rings get their stale ring files removed.
func (m *Manager) Restorer() persist.Restorer {
	return persist.RestorerFuncs{RestoreFn: m.restore, CleanupFn: m.cleanup}
}

func (m *Manager) restore(ctx context.Context, sp persist.Spec) error {
	switch sp.Kind {
	case KindCapture:
		var cs CaptureSpec
		if err := json.Unmarshal(sp.Config, &cs); err != nil {
			return err
		}
		if !cs.Background || !cs.Persistent || !sp.Persistent {
			return nil
		}
		_, err := m.startCapture(ctx, cs, true)
		return err
	case KindRing:
		var rs RingSpec
		if err := json.Unmarshal(sp.Config, &rs); err != nil {
			return err
		}
		if !rs.Persistent || !sp.Persistent {
			return nil
		}
		_, err := m.StartRing(ctx, rs)
		return err
	}
	return fmt.Errorf("pcap restorer: unknown kind %q", sp.Kind)
}

func (m *Manager) cleanup(_ context.Context, sp persist.Spec) error {
	if sp.Kind == KindRing {
		m.removeRingFiles(sp.ID)
	}
	return nil
}

// ValidateFilterRequest is the body of POST /agent/v1/pcap/validate-filter.
type ValidateFilterRequest struct {
	Interface string `json:"interface,omitempty"`
	Filter    string `json:"filter"`
}

// ValidateFilterResponse is its response.
type ValidateFilterResponse struct {
	Valid   bool   `json:"valid"`
	Program string `json:"program,omitempty"` // tcpdump -d output
}

// Register mounts the pcap endpoints under /agent/v1/pcap/.
func (m *Manager) Register(mux *http.ServeMux, az httpx.Authorizer) {
	rd := func(h http.HandlerFunc) http.HandlerFunc { return httpx.Guard(az, ActionRead, h) }
	wr := func(h http.HandlerFunc) http.HandlerFunc { return httpx.Guard(az, ActionWrite, h) }
	const p = "/agent/v1/pcap"

	mux.HandleFunc("GET "+p+"/limits", rd(func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, m.Limits(), nil)
	}))
	mux.HandleFunc("POST "+p+"/validate-filter", rd(func(w http.ResponseWriter, r *http.Request) {
		var req ValidateFilterRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		prog, err := m.ValidateFilter(r.Context(), req.Interface, req.Filter)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.Reply(w, ValidateFilterResponse{Valid: true, Program: prog}, nil)
	}))

	// Captures.
	mux.HandleFunc("GET "+p+"/captures", rd(func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, contracts.Page[Capture]{Items: m.ListCaptures()}, nil)
	}))
	mux.HandleFunc("POST "+p+"/captures", wr(func(w http.ResponseWriter, r *http.Request) {
		var spec CaptureSpec
		if err := httpx.Decode(r, &spec); err != nil {
			httpx.WriteError(w, err)
			return
		}
		c, err := m.StartCapture(r.Context(), spec)
		httpx.Reply(w, c, err)
	}))
	mux.HandleFunc("GET "+p+"/captures/{id}", rd(func(w http.ResponseWriter, r *http.Request) {
		c, err := m.GetCapture(r.PathValue("id"))
		httpx.Reply(w, c, err)
	}))
	mux.HandleFunc("POST "+p+"/captures/{id}/stop", wr(func(w http.ResponseWriter, r *http.Request) {
		c, err := m.StopCapture(r.PathValue("id"))
		httpx.Reply(w, c, err)
	}))
	mux.HandleFunc("DELETE "+p+"/captures/{id}", wr(func(w http.ResponseWriter, r *http.Request) {
		keep, _ := strconv.ParseBool(r.URL.Query().Get("keep_file"))
		httpx.Reply(w, nil, m.DeleteCapture(r.PathValue("id"), keep))
	}))
	mux.HandleFunc("GET "+p+"/captures/{id}/file", rd(func(w http.ResponseWriter, r *http.Request) {
		c, err := m.GetCapture(r.PathValue("id"))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		m.serveFile(w, c.File)
	}))

	// Rings.
	mux.HandleFunc("GET "+p+"/rings", rd(func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, contracts.Page[Ring]{Items: m.ListRings()}, nil)
	}))
	mux.HandleFunc("POST "+p+"/rings", wr(func(w http.ResponseWriter, r *http.Request) {
		var spec RingSpec
		if err := httpx.Decode(r, &spec); err != nil {
			httpx.WriteError(w, err)
			return
		}
		rg, err := m.StartRing(r.Context(), spec)
		httpx.Reply(w, rg, err)
	}))
	mux.HandleFunc("GET "+p+"/rings/{id}", rd(func(w http.ResponseWriter, r *http.Request) {
		rg, err := m.GetRing(r.PathValue("id"))
		httpx.Reply(w, rg, err)
	}))
	mux.HandleFunc("POST "+p+"/rings/{id}/trigger", wr(func(w http.ResponseWriter, r *http.Request) {
		rg, err := m.TriggerRing(r.PathValue("id"))
		httpx.Reply(w, rg, err)
	}))
	mux.HandleFunc("POST "+p+"/rings/{id}/stop", wr(func(w http.ResponseWriter, r *http.Request) {
		rg, err := m.StopRing(r.PathValue("id"))
		httpx.Reply(w, rg, err)
	}))
	mux.HandleFunc("DELETE "+p+"/rings/{id}", wr(func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, nil, m.DeleteRing(r.PathValue("id")))
	}))

	// Output files.
	mux.HandleFunc("GET "+p+"/files", rd(func(w http.ResponseWriter, r *http.Request) {
		fs, err := m.ListFiles()
		httpx.Reply(w, contracts.Page[FileInfo]{Items: fs}, err)
	}))
	mux.HandleFunc("GET "+p+"/files/{name}", rd(func(w http.ResponseWriter, r *http.Request) {
		m.serveFile(w, r.PathValue("name"))
	}))
	mux.HandleFunc("DELETE "+p+"/files/{name}", wr(func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, nil, m.DeleteFile(r.PathValue("name")))
	}))
}

func (m *Manager) serveFile(w http.ResponseWriter, name string) {
	rc, fi, err := m.OpenFile(name)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", `attachment; filename="`+fi.Name+`"`)
	w.Header().Set("Content-Length", strconv.FormatInt(fi.Size, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, io.LimitReader(rc, fi.Size))
}
