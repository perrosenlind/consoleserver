package api

import (
	"context"
	"maps"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ---- system ----

// HealthReport is the body of GET /api/v1/health.
type HealthReport struct {
	Status     string             `json:"status"` // ok, degraded
	Version    string             `json:"version"`
	Components []contracts.Health `json:"components"` // sorted by component; "app" first
}

func (a *API) health(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.allow(w, r, "system.health", "system"); !ok {
		return
	}
	rep := HealthReport{Status: "ok", Version: a.d.Version}
	app := contracts.Health{Component: "app", Status: "ok", Version: a.d.Version, Uptime: contracts.Duration(time.Since(a.started).Truncate(time.Second))}
	comps := map[string]contracts.Health{}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	for name, fn := range a.d.Health {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h, err := fn(ctx)
			if err != nil {
				h = contracts.Health{Component: name, Status: "failing", Checks: map[string]string{"error": AsError(err).Message}}
			}
			if h.Component == "" {
				h.Component = name
			}
			mu.Lock()
			comps[name] = h
			if h.Status != "ok" {
				rep.Status = "degraded"
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if authz.IsUnauthenticated(r.Context()) {
		// Public probe (installer, csd-app --healthcheck): status only.
		WriteJSON(w, http.StatusOK, map[string]string{"status": rep.Status})
		return
	}
	rep.Components = append(rep.Components, app)
	for _, name := range slices.Sorted(maps.Keys(comps)) {
		rep.Components = append(rep.Components, comps[name])
	}
	WriteJSON(w, http.StatusOK, rep)
}

// SystemInfo is the body of GET /api/v1/system/info.
type SystemInfo struct {
	Version   string             `json:"version"`
	Hostname  string             `json:"hostname"`
	Platform  string             `json:"platform"` // GOOS/GOARCH
	Arch      string             `json:"arch"`
	GoVersion string             `json:"go_version"`
	StartedAt time.Time          `json:"started_at"`
	Uptime    contracts.Duration `json:"uptime"`
	// UptimeSeconds is Uptime as a number (seconds).
	UptimeSeconds int64 `json:"uptime_seconds"`
	// Timezone is the configured display timezone (storage is UTC).
	Timezone string `json:"timezone"`
}

func (a *API) systemInfo(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.allow(w, r, "system.info", "system"); !ok {
		return
	}
	host, _ := os.Hostname()
	up := time.Since(a.started).Truncate(time.Second)
	tz := a.d.Timezone
	if tz == "" {
		tz = "UTC"
	}
	WriteJSON(w, http.StatusOK, SystemInfo{
		Version: a.d.Version, Hostname: host, Platform: runtime.GOOS + "/" + runtime.GOARCH, Arch: runtime.GOARCH,
		GoVersion: runtime.Version(), StartedAt: a.started.UTC(),
		Uptime: contracts.Duration(up), UptimeSeconds: int64(up / time.Second), Timezone: tz,
	})
}

// ---- validation helpers ----

const maxNameLen = 64

func validName(field, s string) *contracts.Error {
	s2 := strings.TrimSpace(s)
	if s2 == "" {
		return invalidField(field, "required")
	}
	if s2 != s {
		return invalidField(field, "must not have leading/trailing whitespace")
	}
	if utf8.RuneCountInString(s) > maxNameLen {
		return invalidField(field, "too long (max 64)")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return invalidField(field, "control characters not allowed")
		}
	}
	return nil
}

func validLabels(field string, m map[string]string) *contracts.Error {
	if len(m) > 64 {
		return invalidField(field, "at most 64 labels")
	}
	for k, v := range m {
		if k == "" || len(k) > 64 || len(v) > 256 {
			return invalidField(field, "label keys 1..64 chars, values <=256 chars")
		}
	}
	return nil
}

// ValidateSettings checks serial settings ranges (§7).
func ValidateSettings(s contracts.SerialSettings) *contracts.Error {
	if s.Baud < 50 || s.Baud > 4000000 {
		return invalidField("baud", "must be 50..4000000")
	}
	if s.DataBits < 5 || s.DataBits > 8 {
		return invalidField("data_bits", "must be 5..8")
	}
	switch s.Parity {
	case contracts.ParityNone, contracts.ParityOdd, contracts.ParityEven, contracts.ParityMark, contracts.ParitySpace:
	default:
		return invalidField("parity", "must be none|odd|even|mark|space")
	}
	if s.StopBits != 1 && s.StopBits != 1.5 && s.StopBits != 2 {
		return invalidField("stop_bits", "must be 1, 1.5 or 2")
	}
	switch s.Flow {
	case contracts.FlowNone, contracts.FlowRTSCTS, contracts.FlowXONXOFF, contracts.FlowDTRDSR:
	default:
		return invalidField("flow", "must be none|rtscts|xonxoff|dtrdsr")
	}
	return nil
}

// ---- adapters ----

func (a *API) listAdapters(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.allow(w, r, "adapters.list", "adapters"); !ok {
		return
	}
	q, ok := a.pageParams(w, r)
	if !ok {
		return
	}
	var f AdapterFilter
	if s := r.URL.Query().Get("configured"); s != "" {
		b, err := parseBool(s)
		if err != nil {
			WriteError(w, invalidField("configured", "must be true or false"))
			return
		}
		f.Configured = &b
	}
	p, err := page(q, func(x contracts.Adapter) string { return x.ID }, func(q ListQuery) ([]contracts.Adapter, error) {
		return a.d.Adapters.ListAdapters(r.Context(), f, q)
	})
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, p)
}

func (a *API) getAdapter(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := a.allow(w, r, "adapters.get", "adapter:"+id); !ok {
		return
	}
	ad, err := a.d.Adapters.GetAdapter(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, ad)
}

func (a *API) patchAdapter(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	principal, ok := a.allow(w, r, "adapters.update", "adapter:"+id)
	if !ok {
		return
	}
	var req adapterPatchRequest
	if !decode(w, r, &req, false) {
		return
	}
	p := req.AdapterPatch
	if p.Name != nil {
		if e := validName("name", *p.Name); e != nil {
			WriteError(w, e)
			return
		}
	}
	if p.Settings != nil {
		if e := ValidateSettings(*p.Settings); e != nil {
			WriteError(w, e)
			return
		}
	}
	if p.DeviceID != nil && *p.DeviceID != "" {
		if _, err := a.d.Devices.GetDevice(r.Context(), *p.DeviceID); err != nil {
			WriteError(w, err)
			return
		}
	}
	ad, err := a.d.Adapters.UpdateAdapter(r.Context(), id, p)
	if err != nil {
		WriteError(w, err)
		return
	}
	if p.Settings == nil || (req.ApplyLive != nil && !*req.ApplyLive) {
		WriteJSON(w, http.StatusOK, ad)
		return
	}
	WriteJSON(w, http.StatusOK, adapterPatchResponse{Adapter: ad, Live: a.applyLive(r.Context(), ad.ID, *p.Settings, principal)})
}

func (a *API) identifyAdapter(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := a.allow(w, r, "adapters.identify", "adapter:"+id); !ok {
		return
	}
	var body struct {
		Duration *contracts.Duration `json:"duration"`
	}
	if !decode(w, r, &body, true) {
		return
	}
	d := 10 * time.Second
	if body.Duration != nil {
		d = time.Duration(*body.Duration)
	}
	if d < time.Second || d > 5*time.Minute {
		WriteError(w, invalidField("duration", "must be 1s..5m"))
		return
	}
	ad, err := a.d.Adapters.GetAdapter(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	if ad.Identity.USBPath == "" {
		WriteError(w, invalid("adapter has no USB path; identify not supported"))
		return
	}
	if a.d.Agent == nil {
		WriteError(w, contracts.Errf(contracts.ErrUnavailable, "host agent not configured"))
		return
	}
	if err := a.d.Agent.Identify(r.Context(), ad.Identity.USBPath, d); err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, map[string]any{"adapter_id": id, "usb_path": ad.Identity.USBPath, "duration": contracts.Duration(d)})
}

func (a *API) usbTopology(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.allow(w, r, "usb.topology", "usb"); !ok {
		return
	}
	if a.d.Agent == nil {
		WriteError(w, contracts.Errf(contracts.ErrUnavailable, "host agent not configured"))
		return
	}
	n, err := a.d.Agent.USBTopology(r.Context())
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, n)
}

// ---- devices ----

func (a *API) validDeviceGroups(ctx context.Context, groups []string) *contracts.Error {
	if len(groups) > 64 {
		return invalidField("groups", "at most 64 groups")
	}
	for _, g := range groups {
		if _, err := a.d.Groups.GetGroup(ctx, g); err != nil {
			return &contracts.Error{Code: contracts.ErrInvalid, Message: "groups: unknown group " + g, Details: map[string]any{"field": "groups", "group": g}}
		}
	}
	return nil
}

func (a *API) listDevices(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.allow(w, r, "devices.list", "devices"); !ok {
		return
	}
	q, ok := a.pageParams(w, r)
	if !ok {
		return
	}
	group := r.URL.Query().Get("group")
	p, err := page(q, func(x contracts.Device) string { return x.ID }, func(q ListQuery) ([]contracts.Device, error) {
		return a.d.Devices.ListDevices(r.Context(), group, q)
	})
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, p)
}

func (a *API) createDevice(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.allow(w, r, "devices.create", "devices"); !ok {
		return
	}
	var d contracts.Device
	if !decode(w, r, &d, false) {
		return
	}
	if d.ID != "" {
		WriteError(w, invalidField("id", "assigned by the server"))
		return
	}
	if e := validName("name", d.Name); e != nil {
		WriteError(w, e)
		return
	}
	if e := validLabels("labels", d.Labels); e != nil {
		WriteError(w, e)
		return
	}
	if e := a.validDeviceGroups(r.Context(), d.Groups); e != nil {
		WriteError(w, e)
		return
	}
	out, err := a.d.Devices.CreateDevice(r.Context(), d)
	if err != nil {
		WriteError(w, err)
		return
	}
	w.Header().Set("Location", "/api/v1/devices/"+out.ID)
	WriteJSON(w, http.StatusCreated, out)
}

func (a *API) getDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := a.allow(w, r, "devices.get", "device:"+id); !ok {
		return
	}
	d, err := a.d.Devices.GetDevice(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, d)
}

func (a *API) patchDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := a.allow(w, r, "devices.update", "device:"+id); !ok {
		return
	}
	var p DevicePatch
	if !decode(w, r, &p, false) {
		return
	}
	if p.Name != nil {
		if e := validName("name", *p.Name); e != nil {
			WriteError(w, e)
			return
		}
	}
	if p.Labels != nil {
		if e := validLabels("labels", *p.Labels); e != nil {
			WriteError(w, e)
			return
		}
	}
	if p.Groups != nil {
		if e := a.validDeviceGroups(r.Context(), *p.Groups); e != nil {
			WriteError(w, e)
			return
		}
	}
	d, err := a.d.Devices.UpdateDevice(r.Context(), id, p)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, d)
}

func (a *API) deleteDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := a.allow(w, r, "devices.delete", "device:"+id); !ok {
		return
	}
	if err := a.d.Devices.DeleteDevice(r.Context(), id); err != nil {
		WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- groups ----

func (a *API) listGroups(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.allow(w, r, "groups.list", "groups"); !ok {
		return
	}
	q, ok := a.pageParams(w, r)
	if !ok {
		return
	}
	p, err := page(q, func(x contracts.DeviceGroup) string { return x.ID }, func(q ListQuery) ([]contracts.DeviceGroup, error) {
		return a.d.Groups.ListGroups(r.Context(), q)
	})
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, p)
}

func (a *API) createGroup(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.allow(w, r, "groups.create", "groups"); !ok {
		return
	}
	var g contracts.DeviceGroup
	if !decode(w, r, &g, false) {
		return
	}
	if g.ID != "" {
		WriteError(w, invalidField("id", "assigned by the server"))
		return
	}
	if e := validName("name", g.Name); e != nil {
		WriteError(w, e)
		return
	}
	if len(g.Description) > 1024 {
		WriteError(w, invalidField("description", "too long (max 1024)"))
		return
	}
	if e := validLabels("labels", g.Labels); e != nil {
		WriteError(w, e)
		return
	}
	out, err := a.d.Groups.CreateGroup(r.Context(), g)
	if err != nil {
		WriteError(w, err)
		return
	}
	w.Header().Set("Location", "/api/v1/groups/"+out.ID)
	WriteJSON(w, http.StatusCreated, out)
}

func (a *API) getGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := a.allow(w, r, "groups.get", "group:"+id); !ok {
		return
	}
	g, err := a.d.Groups.GetGroup(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, g)
}

func (a *API) patchGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := a.allow(w, r, "groups.update", "group:"+id); !ok {
		return
	}
	var p GroupPatch
	if !decode(w, r, &p, false) {
		return
	}
	if p.Name != nil {
		if e := validName("name", *p.Name); e != nil {
			WriteError(w, e)
			return
		}
	}
	if p.Description != nil && len(*p.Description) > 1024 {
		WriteError(w, invalidField("description", "too long (max 1024)"))
		return
	}
	if p.Labels != nil {
		if e := validLabels("labels", *p.Labels); e != nil {
			WriteError(w, e)
			return
		}
	}
	g, err := a.d.Groups.UpdateGroup(r.Context(), id, p)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, g)
}

func (a *API) deleteGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := a.allow(w, r, "groups.delete", "group:"+id); !ok {
		return
	}
	if err := a.d.Groups.DeleteGroup(r.Context(), id); err != nil {
		WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- events ----

func (a *API) listEvents(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.allow(w, r, "events.list", "events"); !ok {
		return
	}
	q := EventQuery{Since: r.URL.Query().Get("since"), Category: r.URL.Query().Get("category"), Limit: a.d.Limits.DefaultPageSize}
	if s := r.URL.Query().Get("limit"); s != "" {
		lq, ok := a.pageParams(w, r)
		if !ok {
			return
		}
		q.Limit = lq.Limit
	}
	evs, err := a.d.Events.ListEvents(r.Context(), EventQuery{Since: q.Since, Category: q.Category, Limit: q.Limit + 1})
	if err != nil {
		WriteError(w, err)
		return
	}
	p := contracts.Page[contracts.Event]{Items: evs}
	if len(evs) > q.Limit {
		p.Items = evs[:q.Limit]
		p.NextCursor = p.Items[q.Limit-1].ID // events page by ?since=<id>
	}
	if p.Items == nil {
		p.Items = []contracts.Event{}
	}
	WriteJSON(w, http.StatusOK, p)
}
