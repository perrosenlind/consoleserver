package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// MaxWorkspaceLayout bounds a workspace's opaque layout JSON.
const MaxWorkspaceLayout = 256 << 10

// MemWorkspaceRepo is an in-memory WorkspaceRepo.
type MemWorkspaceRepo struct{ t *memTable[Workspace] }

// NewMemWorkspaceRepo returns an empty workspace repo.
func NewMemWorkspaceRepo() *MemWorkspaceRepo {
	return &MemWorkspaceRepo{t: newMemTable[Workspace]("workspace", 1000)}
}

// ListWorkspaces implements WorkspaceRepo.
func (r *MemWorkspaceRepo) ListWorkspaces(_ context.Context, q ListQuery) ([]Workspace, error) {
	return r.t.list(q, func(Workspace) bool { return true }), nil
}

// GetWorkspace implements WorkspaceRepo.
func (r *MemWorkspaceRepo) GetWorkspace(_ context.Context, id string) (Workspace, error) {
	return r.t.get(id)
}

// PutWorkspace implements WorkspaceRepo.
func (r *MemWorkspaceRepo) PutWorkspace(_ context.Context, w Workspace) (Workspace, error) {
	w.UpdatedAt = time.Now().UTC()
	if err := r.t.put(w.ID, w, false); err != nil {
		return Workspace{}, err
	}
	return w, nil
}

// DeleteWorkspace implements WorkspaceRepo.
func (r *MemWorkspaceRepo) DeleteWorkspace(_ context.Context, id string) error { return r.t.delete(id) }

func (a *API) listWorkspaces(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.allow(w, r, "workspaces.list", "workspaces"); !ok {
		return
	}
	q, ok := a.pageParams(w, r)
	if !ok {
		return
	}
	p, err := page(q, func(ws Workspace) string { return ws.ID }, func(q ListQuery) ([]Workspace, error) {
		return a.d.Workspaces.ListWorkspaces(r.Context(), q)
	})
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, p)
}

func (a *API) getWorkspace(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := a.allow(w, r, "workspaces.read", "workspace:"+id); !ok {
		return
	}
	ws, err := a.d.Workspaces.GetWorkspace(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, ws)
}

func (a *API) putWorkspace(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := a.allow(w, r, "workspaces.update", "workspace:"+id); !ok {
		return
	}
	if !authz.ValidClientID(id) {
		WriteError(w, invalidField("id", "must be 1..128 chars of [A-Za-z0-9._:-]"))
		return
	}
	var b struct {
		Name   string          `json:"name"`
		Layout json.RawMessage `json:"layout"`
	}
	if !decode(w, r, &b, false) {
		return
	}
	if b.Name == "" {
		b.Name = id
	}
	if e := validName("name", b.Name); e != nil {
		WriteError(w, e)
		return
	}
	if len(bytes.TrimSpace(b.Layout)) == 0 {
		b.Layout = json.RawMessage(`{}`)
	}
	if len(b.Layout) > MaxWorkspaceLayout {
		WriteError(w, &contracts.Error{Code: contracts.ErrResourceLimit, Message: "layout too large",
			Details: map[string]any{"limit": MaxWorkspaceLayout}})
		return
	}
	ws, err := a.d.Workspaces.PutWorkspace(r.Context(), Workspace{ID: id, Name: b.Name, Layout: b.Layout})
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, ws)
}

func (a *API) deleteWorkspace(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := a.allow(w, r, "workspaces.delete", "workspace:"+id); !ok {
		return
	}
	if err := a.d.Workspaces.DeleteWorkspace(r.Context(), id); err != nil {
		WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
