package api

import (
	"context"
	"encoding/json"
	"io"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Repository interfaces are deliberately narrow so that the DB-backed
// implementations (internal/db) can be wired in later. All List methods use
// keyset pagination: they return at most q.Limit items whose ID sorts
// strictly after q.After, ordered by ID ascending. Not-found conditions
// return *contracts.Error with ErrNotFound.

// ListQuery is a keyset page request.
type ListQuery struct {
	After string // exclusive lower bound on ID ("" = from start)
	Limit int    // >0
}

// AdapterFilter narrows adapter listings.
type AdapterFilter struct {
	Configured *bool // nil = all
}

// AdapterPatch holds the user-configurable adapter fields (only the app
// writes these; presence fields belong to the broker).
type AdapterPatch struct {
	Name          *string                   `json:"name,omitempty"`
	Settings      *contracts.SerialSettings `json:"settings,omitempty"`
	BackgroundLog *bool                     `json:"background_logging,omitempty"`
	DeviceID      *string                   `json:"device_id,omitempty"`
	Configured    *bool                     `json:"configured,omitempty"`
}

// AdapterRepo reads adapters and updates their user-configured fields.
type AdapterRepo interface {
	ListAdapters(ctx context.Context, f AdapterFilter, q ListQuery) ([]contracts.Adapter, error)
	GetAdapter(ctx context.Context, id string) (contracts.Adapter, error)
	UpdateAdapter(ctx context.Context, id string, p AdapterPatch) (contracts.Adapter, error)
}

// DevicePatch holds updatable device fields.
type DevicePatch struct {
	Name      *string                    `json:"name,omitempty"`
	Groups    *[]string                  `json:"groups,omitempty"`
	Inventory *contracts.DeviceInventory `json:"inventory,omitempty"`
	Labels    *map[string]string         `json:"labels,omitempty"`
	// NameSource may set "auto" or "user" explicitly; otherwise a changed Name
	// marks the name as user-chosen (it then no longer follows the hostname).
	NameSource *string `json:"name_source,omitempty"`
}

// ApplyName sets d.Name (and d.NameSource) from the patch.
func (p DevicePatch) ApplyName(d *contracts.Device) error {
	if p.NameSource != nil && *p.NameSource != contracts.NameSourceAuto && *p.NameSource != contracts.NameSourceUser {
		return contracts.Errf(contracts.ErrInvalid, "name_source must be auto or user")
	}
	if p.Name != nil {
		if *p.Name != d.Name {
			d.NameSource = contracts.NameSourceUser
		}
		d.Name = *p.Name
	}
	if p.NameSource != nil {
		d.NameSource = *p.NameSource
	}
	return nil
}

// DeviceRepo stores devices.
type DeviceRepo interface {
	ListDevices(ctx context.Context, group string, q ListQuery) ([]contracts.Device, error)
	GetDevice(ctx context.Context, id string) (contracts.Device, error)
	CreateDevice(ctx context.Context, d contracts.Device) (contracts.Device, error)
	UpdateDevice(ctx context.Context, id string, p DevicePatch) (contracts.Device, error)
	DeleteDevice(ctx context.Context, id string) error
}

// GroupPatch holds updatable group fields.
type GroupPatch struct {
	Name        *string            `json:"name,omitempty"`
	Description *string            `json:"description,omitempty"`
	Labels      *map[string]string `json:"labels,omitempty"`
}

// GroupRepo stores device groups (§14).
type GroupRepo interface {
	ListGroups(ctx context.Context, q ListQuery) ([]contracts.DeviceGroup, error)
	GetGroup(ctx context.Context, id string) (contracts.DeviceGroup, error)
	CreateGroup(ctx context.Context, g contracts.DeviceGroup) (contracts.DeviceGroup, error)
	UpdateGroup(ctx context.Context, id string, p GroupPatch) (contracts.DeviceGroup, error)
	DeleteGroup(ctx context.Context, id string) error
}

// BookmarkRepo stores session bookmarks (§18). PutBookmark is an upsert by
// ID so recording a bookmark the broker already persisted is harmless.
type BookmarkRepo interface {
	ListBookmarks(ctx context.Context, sessionID string, q ListQuery) ([]contracts.Bookmark, error)
	PutBookmark(ctx context.Context, b contracts.Bookmark) error
}

// EventQuery selects system events.
type EventQuery struct {
	Since    string // exclusive event ID cursor
	Category string // "" = all
	Limit    int
}

// EventRepo stores system events.
type EventRepo interface {
	ListEvents(ctx context.Context, q EventQuery) ([]contracts.Event, error)
	AppendEvent(ctx context.Context, e contracts.Event) (contracts.Event, error)
}

// LogExporter streams a session log export (proxied to the broker's
// GET /broker/v1/sessions/{id}/log). Zero times mean unbounded. The caller
// closes the body.
type LogExporter interface {
	ExportLog(ctx context.Context, id string, from, to time.Time, format string) (io.ReadCloser, string, error)
}

// Agent is the subset of the host agent the API needs.
type Agent interface {
	USBTopology(ctx context.Context) (contracts.USBNode, error)
	Identify(ctx context.Context, usbPath string, d time.Duration) error
}

// HealthFunc reports a component's health.
type HealthFunc func(ctx context.Context) (contracts.Health, error)

// Workspace is a saved UI workspace (§13). Layout is opaque to the server:
// the web UI serialises its whole workspace state into it.
type Workspace struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Layout    json.RawMessage `json:"layout"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// WorkspaceRepo stores workspaces. PutWorkspace is an upsert by ID (ids
// are client-chosen); it sets UpdatedAt.
type WorkspaceRepo interface {
	ListWorkspaces(ctx context.Context, q ListQuery) ([]Workspace, error)
	GetWorkspace(ctx context.Context, id string) (Workspace, error)
	PutWorkspace(ctx context.Context, w Workspace) (Workspace, error)
	DeleteWorkspace(ctx context.Context, id string) error
}
