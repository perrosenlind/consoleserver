package settingsapi

import (
	"context"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// Field length bounds for profiles.
const (
	maxProfileName = 128
	maxUsername    = 128
	maxRef         = 128
	maxDeviceID    = 64
	maxIfName      = 15
)

type profileKind struct {
	name        string // "ssh" | "telnet"
	table       string
	defaultPort int
	hasKey      bool
}

var (
	kindSSH    = profileKind{name: "ssh", table: db.TableSSHProfiles, defaultPort: 22, hasKey: true}
	kindTelnet = profileKind{name: "telnet", table: db.TableTelnetProfiles, defaultPort: 23}
)

// Profile is an SSH or Telnet connection profile. Credentials are vault
// secret references only (ADR-011); KeyRef is SSH-only.
type Profile struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Host          string    `json:"host"`
	Port          int       `json:"port"`
	Username      string    `json:"username"`
	PasswordRef   string    `json:"password_ref"`
	KeyRef        string    `json:"key_ref,omitempty"`
	BindInterface string    `json:"bind_interface"`
	DeviceID      string    `json:"device_id"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// profileBody is the stored document body (name lives in the row).
type profileBody struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Username      string `json:"username,omitempty"`
	PasswordRef   string `json:"password_ref,omitempty"`
	KeyRef        string `json:"key_ref,omitempty"`
	BindInterface string `json:"bind_interface,omitempty"`
	DeviceID      string `json:"device_id,omitempty"`
}

// sshInput / telnetInput are the strict request bodies: any field not
// listed (notably password, key, private_key) is rejected with 400.
type sshInput struct {
	Name          string `json:"name"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	PasswordRef   string `json:"password_ref"`
	KeyRef        string `json:"key_ref"`
	BindInterface string `json:"bind_interface"`
	DeviceID      string `json:"device_id"`
}

type telnetInput struct {
	Name          string `json:"name"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	PasswordRef   string `json:"password_ref"`
	BindInterface string `json:"bind_interface"`
	DeviceID      string `json:"device_id"`
}

type sshPatch struct {
	Name          *string `json:"name"`
	Host          *string `json:"host"`
	Port          *int    `json:"port"`
	Username      *string `json:"username"`
	PasswordRef   *string `json:"password_ref"`
	KeyRef        *string `json:"key_ref"`
	BindInterface *string `json:"bind_interface"`
	DeviceID      *string `json:"device_id"`
}

type telnetPatch struct {
	Name          *string `json:"name"`
	Host          *string `json:"host"`
	Port          *int    `json:"port"`
	Username      *string `json:"username"`
	PasswordRef   *string `json:"password_ref"`
	BindInterface *string `json:"bind_interface"`
	DeviceID      *string `json:"device_id"`
}

// decodeFull strictly decodes a full profile body for kind k.
func decodeFull(w http.ResponseWriter, r *http.Request, k profileKind) (Profile, bool) {
	if k.hasKey {
		var in sshInput
		if !restx.Decode(w, r, &in, false) {
			return Profile{}, false
		}
		return Profile{Name: in.Name, Host: in.Host, Port: in.Port, Username: in.Username, PasswordRef: in.PasswordRef,
			KeyRef: in.KeyRef, BindInterface: in.BindInterface, DeviceID: in.DeviceID}, true
	}
	var in telnetInput
	if !restx.Decode(w, r, &in, false) {
		return Profile{}, false
	}
	return Profile{Name: in.Name, Host: in.Host, Port: in.Port, Username: in.Username, PasswordRef: in.PasswordRef,
		BindInterface: in.BindInterface, DeviceID: in.DeviceID}, true
}

// decodePatch strictly decodes a merge patch for kind k and applies it to p.
func decodePatch(w http.ResponseWriter, r *http.Request, k profileKind, p *Profile) bool {
	var in sshPatch
	if k.hasKey {
		if !restx.Decode(w, r, &in, false) {
			return false
		}
	} else {
		var t telnetPatch
		if !restx.Decode(w, r, &t, false) {
			return false
		}
		in = sshPatch{Name: t.Name, Host: t.Host, Port: t.Port, Username: t.Username, PasswordRef: t.PasswordRef,
			BindInterface: t.BindInterface, DeviceID: t.DeviceID}
	}
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = *v
		}
	}
	set(&p.Name, in.Name)
	set(&p.Host, in.Host)
	set(&p.Username, in.Username)
	set(&p.PasswordRef, in.PasswordRef)
	set(&p.KeyRef, in.KeyRef)
	set(&p.BindInterface, in.BindInterface)
	set(&p.DeviceID, in.DeviceID)
	if in.Port != nil {
		p.Port = *in.Port
	}
	return true
}

// normalize trims, applies the default port and validates p.
func (k profileKind) normalize(p *Profile) error {
	p.Name = strings.TrimSpace(p.Name)
	p.Host = strings.TrimSpace(p.Host)
	if p.Port == 0 {
		p.Port = k.defaultPort
	}
	switch {
	case p.Name == "" || len(p.Name) > maxProfileName || hasControl(p.Name):
		return restx.InvalidField("name", "required, at most 128 printable characters")
	case p.Host == "":
		return restx.InvalidField("host", "required")
	case strings.Contains(p.Host, "://"):
		return restx.InvalidField("host", "must be a host name or address without scheme")
	case !validHost(strings.TrimSuffix(strings.TrimPrefix(p.Host, "["), "]")):
		return restx.InvalidField("host", "must be a host name or IP address without port or path")
	case p.Port < 1 || p.Port > 65535:
		return restx.InvalidField("port", "must be 1..65535")
	case len(p.Username) > maxUsername || hasControl(p.Username):
		return restx.InvalidField("username", "at most 128 printable characters")
	case !validRef(p.PasswordRef):
		return restx.InvalidField("password_ref", "must be a vault secret id")
	case !validRef(p.KeyRef):
		return restx.InvalidField("key_ref", "must be a vault secret id")
	case !validIfName(p.BindInterface):
		return restx.InvalidField("bind_interface", "must be an interface name")
	case len(p.DeviceID) > maxDeviceID || hasControl(p.DeviceID) || strings.ContainsAny(p.DeviceID, " /"):
		return restx.InvalidField("device_id", "invalid id")
	}
	return nil
}

func hasControl(s string) bool { return strings.ContainsFunc(s, unicode.IsControl) }

func validRef(s string) bool {
	return len(s) <= maxRef && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

func validIfName(s string) bool {
	if len(s) > maxIfName {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func toBody(p Profile) profileBody {
	return profileBody{Host: p.Host, Port: p.Port, Username: p.Username, PasswordRef: p.PasswordRef, KeyRef: p.KeyRef,
		BindInterface: p.BindInterface, DeviceID: p.DeviceID}
}

func fromDoc(d db.Doc) (Profile, error) {
	var b profileBody
	if err := d.Decode(&b); err != nil {
		return Profile{}, err
	}
	return Profile{ID: d.ID, Name: d.Name, Host: b.Host, Port: b.Port, Username: b.Username, PasswordRef: b.PasswordRef,
		KeyRef: b.KeyRef, BindInterface: b.BindInterface, DeviceID: b.DeviceID, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt}, nil
}

func resourceFor(k profileKind, id string) string { return k.name + "_profile:" + id }

// nameTaken returns a conflict error when another profile of kind k has name.
func (h *Handler) nameTaken(ctx context.Context, k profileKind, name, selfID string) error {
	d, err := h.repo[k.name].GetByName(ctx, name)
	switch {
	case db.IsNotFound(err):
		return nil
	case err != nil:
		return err
	case d.ID != selfID:
		return &contracts.Error{Code: contracts.ErrConflict, Message: k.name + " profile name already in use",
			Details: map[string]any{"field": "name", "id": d.ID}}
	}
	return nil
}

func (h *Handler) loadProfile(w http.ResponseWriter, r *http.Request, k profileKind, id string) (Profile, bool) {
	d, err := h.repo[k.name].Get(r.Context(), id)
	if err != nil {
		if db.IsNotFound(err) {
			err = restx.NotFound(k.name+" profile", id)
		}
		restx.WriteError(w, err)
		return Profile{}, false
	}
	p, err := fromDoc(d)
	if err != nil {
		restx.WriteError(w, err)
		return Profile{}, false
	}
	return p, true
}

func (h *Handler) listProfiles(k profileKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.allow(w, r, k.name+"_profiles.list", k.name+"_profile:*") {
			return
		}
		q, ok := restx.ParsePage(w, r)
		if !ok {
			return
		}
		page, err := h.repo[k.name].List(r.Context(), db.DocListOptions{ListOptions: db.ListOptions{Cursor: q.After, Limit: q.Limit}})
		if err != nil {
			restx.WriteError(w, err)
			return
		}
		out := contracts.Page[Profile]{Items: make([]Profile, 0, len(page.Items))}
		for _, d := range page.Items {
			p, err := fromDoc(d)
			if err != nil {
				restx.WriteError(w, err)
				return
			}
			out.Items = append(out.Items, p)
		}
		if page.NextCursor != "" {
			out.NextCursor = restx.EncodeCursor(page.NextCursor)
		}
		restx.WriteJSON(w, http.StatusOK, out)
	}
}

func (h *Handler) createProfile(k profileKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.allow(w, r, k.name+"_profiles.create", k.name+"_profile:*") {
			return
		}
		p, ok := decodeFull(w, r, k)
		if !ok {
			return
		}
		if err := k.normalize(&p); err != nil {
			restx.WriteError(w, err)
			return
		}
		h.pmu.Lock()
		defer h.pmu.Unlock()
		if err := h.nameTaken(r.Context(), k, p.Name, ""); err != nil {
			restx.WriteError(w, err)
			return
		}
		d, err := h.repo[k.name].Create(r.Context(), p.Name, toBody(p), true)
		if err != nil {
			restx.WriteError(w, err)
			return
		}
		p.ID, p.CreatedAt, p.UpdatedAt = d.ID, d.CreatedAt, d.UpdatedAt
		h.log.Info("profile created", "kind", k.name, "id", p.ID)
		restx.WriteJSON(w, http.StatusCreated, p)
	}
}

func (h *Handler) getProfile(k profileKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !h.allow(w, r, k.name+"_profiles.read", resourceFor(k, id)) {
			return
		}
		if p, ok := h.loadProfile(w, r, k, id); ok {
			restx.WriteJSON(w, http.StatusOK, p)
		}
	}
}

// save validates and stores p (existing id) after a PUT or PATCH.
func (h *Handler) save(w http.ResponseWriter, r *http.Request, k profileKind, p Profile) {
	if err := k.normalize(&p); err != nil {
		restx.WriteError(w, err)
		return
	}
	if err := h.nameTaken(r.Context(), k, p.Name, p.ID); err != nil {
		restx.WriteError(w, err)
		return
	}
	d, err := h.repo[k.name].Update(r.Context(), p.ID, p.Name, toBody(p), true)
	if err != nil {
		if db.IsNotFound(err) {
			err = restx.NotFound(k.name+" profile", p.ID)
		}
		restx.WriteError(w, err)
		return
	}
	p.CreatedAt, p.UpdatedAt = d.CreatedAt, d.UpdatedAt
	h.log.Info("profile updated", "kind", k.name, "id", p.ID)
	restx.WriteJSON(w, http.StatusOK, p)
}

func (h *Handler) putProfile(k profileKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !h.allow(w, r, k.name+"_profiles.update", resourceFor(k, id)) {
			return
		}
		p, ok := decodeFull(w, r, k)
		if !ok {
			return
		}
		p.ID = id
		h.pmu.Lock()
		defer h.pmu.Unlock()
		h.save(w, r, k, p)
	}
}

func (h *Handler) patchProfile(k profileKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !h.allow(w, r, k.name+"_profiles.update", resourceFor(k, id)) {
			return
		}
		h.pmu.Lock()
		defer h.pmu.Unlock()
		p, ok := h.loadProfile(w, r, k, id)
		if !ok || !decodePatch(w, r, k, &p) {
			return
		}
		h.save(w, r, k, p)
	}
}

func (h *Handler) deleteProfile(k profileKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !h.allow(w, r, k.name+"_profiles.delete", resourceFor(k, id)) {
			return
		}
		if err := h.repo[k.name].Delete(r.Context(), id); err != nil {
			if db.IsNotFound(err) {
				err = restx.NotFound(k.name+" profile", id)
			}
			restx.WriteError(w, err)
			return
		}
		h.log.Info("profile deleted", "kind", k.name, "id", id)
		w.WriteHeader(http.StatusNoContent)
	}
}
