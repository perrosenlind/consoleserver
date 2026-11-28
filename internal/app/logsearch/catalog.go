package logsearch

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/replay/cslseek"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// SessionInfo is one stored session that can be searched.
type SessionInfo struct {
	SessionID string
	OwnerKey  string // log directory key (ADR-015)
	AdapterID string // serial sessions only
	DeviceID  string // device at session start, when known
}

// Filter selects stored sessions. Empty lists do not filter.
type Filter struct {
	SessionIDs []string
	OwnerKeys  []string
	AdapterIDs []string
	DeviceIDs  []string
	Since      time.Time
	Until      time.Time
	Limit      int
}

// Catalog lists stored sessions in a stable order (oldest first). A
// DB-backed implementation (session_history / log_segments, doc 05) can
// replace FSCatalog. truncated reports that Limit cut the list.
type Catalog interface {
	Sessions(ctx context.Context, f Filter) (sessions []SessionInfo, truncated bool, err error)
}

// FSCatalog discovers sessions by walking the logs directory.
type FSCatalog struct {
	Dir string
	// DeviceOf maps an owner key to the device id connected to it (optional).
	// Without it, a DeviceIDs filter is rejected.
	DeviceOf func(ctx context.Context, ownerKey string) string
}

// AdapterIDOf derives the adapter id from an owner key: serial sessions log
// under the adapter ULID; other kinds use a "<kind>-" prefixed key (ADR-015).
func AdapterIDOf(ownerKey string) string {
	for _, p := range []string{"ssh-", "telnet-", "shell-", "adhoc-"} {
		if strings.HasPrefix(ownerKey, p) {
			return ""
		}
	}
	return ownerKey
}

// Sessions implements Catalog.
func (c FSCatalog) Sessions(ctx context.Context, f Filter) ([]SessionInfo, bool, error) {
	if len(f.DeviceIDs) > 0 && c.DeviceOf == nil {
		return nil, false, contracts.Errf(contracts.ErrInvalid, "device_ids filter is not supported by this catalog")
	}
	// Walk without a limit cap below the filter: filtering happens after the
	// walk, so the walk itself is bounded separately.
	refs, walkTrunc, err := cslseek.Sessions(ctx, c.Dir, cslseek.RangeOf(f.Since, f.Until), 0)
	if err != nil {
		return nil, false, err
	}
	out := []SessionInfo{}
	truncated := walkTrunc
	for _, r := range refs {
		info := SessionInfo{SessionID: r.SessionID, OwnerKey: r.LogKey, AdapterID: AdapterIDOf(r.LogKey)}
		if len(f.SessionIDs) > 0 && !slices.Contains(f.SessionIDs, info.SessionID) {
			continue
		}
		if len(f.OwnerKeys) > 0 && !slices.Contains(f.OwnerKeys, info.OwnerKey) {
			continue
		}
		if len(f.AdapterIDs) > 0 && (info.AdapterID == "" || !slices.Contains(f.AdapterIDs, info.AdapterID)) {
			continue
		}
		if c.DeviceOf != nil {
			info.DeviceID = c.DeviceOf(ctx, info.OwnerKey)
		}
		if len(f.DeviceIDs) > 0 && (info.DeviceID == "" || !slices.Contains(f.DeviceIDs, info.DeviceID)) {
			continue
		}
		if f.Limit > 0 && len(out) >= f.Limit {
			truncated = true
			break
		}
		out = append(out, info)
	}
	return out, truncated, nil
}

// LiveSource reads a live session's in-memory ring (the broker ring behind
// GET /api/v1/sessions/{id}/output). It returns at most maxBytes of the
// newest frames, oldest first.
type LiveSource interface {
	ReadLive(ctx context.Context, sessionID string, maxBytes int) ([]contracts.Frame, error)
}
