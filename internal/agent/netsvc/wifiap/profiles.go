package wifiap

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// AP profiles: several named AP definitions can be stored (without
// passphrase) in Config.ProfilesPath; at most one AP runs per radio
// (interface). Activating a profile stops any other plain AP on the same
// interface and starts this one with id = profile id; deactivating stops it
// but keeps the profile. Profiles are data only (not restored by
// themselves); an activated profile with persistent=true is restored like
// any AP.

// MaxProfiles bounds the stored AP profiles.
const MaxProfiles = 16

// ProfileStatus is the view of one stored AP profile.
type ProfileStatus struct {
	Spec   Spec   `json:"spec"`
	Active bool   `json:"active"`
	State  string `json:"state,omitempty"` // AP state when active
}

// ActivateRequest is the body of POST .../profiles/{id}/activate.
type ActivateRequest struct {
	Passphrase Secret `json:"passphrase"`
	Persistent *bool  `json:"persistent,omitempty"` // default: the profile's flag
}

func (m *Manager) loadProfiles() {
	if m.cfg.ProfilesPath == "" {
		return
	}
	var list []Spec
	if _, err := sys.LoadJSON(m.cfg.FS, m.cfg.ProfilesPath, &list); err != nil {
		m.cfg.Log.Error("unreadable AP profiles; ignoring", "err", err)
		return
	}
	for _, s := range list {
		if len(m.profiles) >= MaxProfiles {
			break
		}
		if err := s.Validate(); err == nil {
			m.profiles[s.ID] = s
		}
	}
}

func (m *Manager) saveProfilesLocked() error {
	list := make([]Spec, 0, len(m.profiles))
	for _, s := range m.profiles {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	return sys.SaveJSON(m.cfg.FS, m.cfg.ProfilesPath, list, 0o600)
}

func (m *Manager) profilesEnabled() error {
	if m.cfg.ProfilesPath == "" {
		return contracts.Errf(contracts.ErrUnavailable, "AP profiles are not configured on this agent")
	}
	return nil
}

func (m *Manager) profileStatusLocked(s Spec) ProfileStatus {
	ps := ProfileStatus{Spec: s}
	if a, ok := m.aps[s.ID]; ok {
		ps.Active = true
		ps.State = a.status().State
	}
	return ps
}

// ListProfiles returns the stored AP profiles sorted by id.
func (m *Manager) ListProfiles() []ProfileStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ProfileStatus, 0, len(m.profiles))
	for _, s := range m.profiles {
		out = append(out, m.profileStatusLocked(s))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Spec.ID < out[j].Spec.ID })
	return out
}

// GetProfile returns one AP profile.
func (m *Manager) GetProfile(id string) (ProfileStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.profiles[id]
	if !ok {
		return ProfileStatus{}, contracts.Errf(contracts.ErrNotFound, "no AP profile "+id)
	}
	return m.profileStatusLocked(s), nil
}

// PutProfile creates or replaces a stored AP profile. It does not touch a
// running AP; re-activate to apply.
func (m *Manager) PutProfile(s Spec) (ProfileStatus, error) {
	if err := m.profilesEnabled(); err != nil {
		return ProfileStatus{}, err
	}
	if err := s.Validate(); err != nil {
		return ProfileStatus{}, err
	}
	if strings.HasPrefix(s.ID, "sap-") {
		return ProfileStatus{}, invalid("profile ids starting with sap- are reserved for service APs")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	prev, had := m.profiles[s.ID]
	if !had && len(m.profiles) >= MaxProfiles {
		return ProfileStatus{}, contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("too many AP profiles (max %d)", MaxProfiles))
	}
	m.profiles[s.ID] = s
	if err := m.saveProfilesLocked(); err != nil {
		if had {
			m.profiles[s.ID] = prev
		} else {
			delete(m.profiles, s.ID)
		}
		return ProfileStatus{}, err
	}
	return m.profileStatusLocked(s), nil
}

// DeleteProfile removes a stored profile (409 while it is active).
func (m *Manager) DeleteProfile(id string) error {
	if err := m.profilesEnabled(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	prev, ok := m.profiles[id]
	if !ok {
		return contracts.Errf(contracts.ErrNotFound, "no AP profile "+id)
	}
	if _, running := m.aps[id]; running {
		return contracts.Errf(contracts.ErrConflict, "AP profile "+id+" is active; deactivate it first")
	}
	delete(m.profiles, id)
	if err := m.saveProfilesLocked(); err != nil {
		m.profiles[id] = prev
		return err
	}
	return nil
}

// ProfileSpec returns the stored spec of a profile (used by the Wi-Fi
// client fallback).
func (m *Manager) ProfileSpec(id string) (Spec, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.profiles[id]
	if !ok {
		return Spec{}, contracts.Errf(contracts.ErrNotFound, "no AP profile "+id)
	}
	return s, nil
}

// ActivateProfile starts the profile as the only AP on its interface.
// Plain APs on that interface are stopped; a service AP there is a
// conflict (stop it explicitly).
func (m *Manager) ActivateProfile(ctx context.Context, id string, req ActivateRequest) (Status, error) {
	m.mu.Lock()
	s, ok := m.profiles[id]
	var stop []string
	var blocker string
	if ok {
		for aid, a := range m.aps {
			if aid == id || a.spec.Interface != s.Interface {
				continue
			}
			if strings.HasPrefix(aid, "sap-") {
				blocker = aid
			}
			stop = append(stop, aid)
		}
	}
	m.mu.Unlock()
	if !ok {
		return Status{}, contracts.Errf(contracts.ErrNotFound, "no AP profile "+id)
	}
	if blocker != "" {
		return Status{}, contracts.Errf(contracts.ErrConflict, "interface "+s.Interface+" is used by service AP "+blocker+"; stop it first")
	}
	if err := ValidatePassphrase(string(req.Passphrase)); err != nil {
		return Status{}, err
	}
	if req.Persistent != nil {
		s.Persistent = *req.Persistent
	}
	for _, aid := range stop {
		if err := m.Stop(ctx, aid); err != nil {
			return Status{}, err
		}
	}
	return m.Start(ctx, s, string(req.Passphrase))
}

// DeactivateProfile stops the profile's AP; the profile stays stored.
func (m *Manager) DeactivateProfile(ctx context.Context, id string) error {
	m.mu.Lock()
	_, ok := m.profiles[id]
	m.mu.Unlock()
	if !ok {
		return contracts.Errf(contracts.ErrNotFound, "no AP profile "+id)
	}
	return m.Stop(ctx, id)
}

// RadioAP returns the id of an AP running (or waiting for its secret) on
// iface, or "".
func (m *Manager) RadioAP(iface string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := make([]string, 0, len(m.aps))
	for id, a := range m.aps {
		if a.spec.Interface == iface {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		return ""
	}
	return ids[0]
}

func (m *Manager) registerProfiles(mux *http.ServeMux, az httpx.Authorizer) {
	rd := func(h http.HandlerFunc) http.HandlerFunc { return httpx.Guard(az, "services.read", h) }
	wr := func(h http.HandlerFunc) http.HandlerFunc { return httpx.Guard(az, "services.write", h) }
	mux.HandleFunc("GET "+Base+"/profiles", rd(func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, contracts.Page[ProfileStatus]{Items: m.ListProfiles()}, nil)
	}))
	mux.HandleFunc("GET "+Base+"/profiles/{id}", rd(func(w http.ResponseWriter, r *http.Request) {
		ps, err := m.GetProfile(r.PathValue("id"))
		httpx.Reply(w, ps, err)
	}))
	mux.HandleFunc("PUT "+Base+"/profiles/{id}", wr(func(w http.ResponseWriter, r *http.Request) {
		var s Spec
		if err := httpx.Decode(r, &s); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if s.ID == "" {
			s.ID = r.PathValue("id")
		}
		if s.ID != r.PathValue("id") {
			httpx.WriteError(w, invalid("body id does not match path"))
			return
		}
		ps, err := m.PutProfile(s)
		httpx.Reply(w, ps, err)
	}))
	mux.HandleFunc("DELETE "+Base+"/profiles/{id}", wr(func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, nil, m.DeleteProfile(r.PathValue("id")))
	}))
	mux.HandleFunc("POST "+Base+"/profiles/{id}/activate", wr(func(w http.ResponseWriter, r *http.Request) {
		var req ActivateRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		st, err := m.ActivateProfile(r.Context(), r.PathValue("id"), req)
		httpx.Reply(w, st, err)
	}))
	mux.HandleFunc("POST "+Base+"/profiles/{id}/deactivate", wr(func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, nil, m.DeactivateProfile(r.Context(), r.PathValue("id")))
	}))
}
