package wiring

import (
	"context"
	"io"
	"slices"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/diag"
	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/app/trigger"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// sessionResolver implements trigger.SessionResolver: serial sessions map
// to their adapter, its device, the device's groups and vendor.
type sessionResolver struct {
	adapters api.AdapterRepo
	devices  api.DeviceRepo
}

func (r sessionResolver) ResolveSession(ctx context.Context, s contracts.Session) (trigger.SessionInfo, error) {
	info := trigger.SessionInfo{SessionID: s.ID}
	devID := ""
	if s.Kind == contracts.KindSerial {
		info.AdapterID = s.Target
		if a, err := r.adapters.GetAdapter(ctx, s.Target); err == nil {
			devID = a.DeviceID
		}
	}
	if devID == "" {
		return info, nil
	}
	info.DeviceID = devID
	if d, err := r.devices.GetDevice(ctx, devID); err == nil {
		info.Groups = slices.Clone(d.Groups)
		info.Vendor = d.Inventory.Vendor.Value
	}
	return info, nil
}

// consoleLogs implements diag.ConsoleLogProvider via the broker log export.
type consoleLogs struct {
	logs api.LogExporter
}

func (c consoleLogs) OpenConsoleLog(ctx context.Context, sel diag.ConsoleLogSelector, from, to time.Time) (io.ReadCloser, error) {
	if sel.SessionID == "" {
		return nil, contracts.Errf(contracts.ErrInvalid, "console log selection by adapter needs a session id")
	}
	rc, _, err := c.logs.ExportLog(ctx, sel.SessionID, from, to, "text")
	return rc, err
}

// diagEvents implements diag.EventProvider over the event store.
type diagEvents struct{ st events.EventStore }

func (d diagEvents) Events(ctx context.Context, from, to time.Time, fn func(contracts.Event) error) error {
	q := events.Query{From: from, To: to, Limit: 1000}
	for range 1000 { // bounded: at most 1M events
		p, err := d.st.Query(ctx, q)
		if err != nil {
			return err
		}
		for _, e := range p.Items {
			if err := fn(e); err != nil {
				return err
			}
		}
		if p.NextCursor == "" {
			return nil
		}
		q.Cursor = p.NextCursor
	}
	return nil
}

// bookmarkSource implements diag.BookmarkProvider and
// timeline.BookmarkLister over the bookmark repo (all sessions).
type bookmarkSource struct{ repo api.BookmarkRepo }

func (b bookmarkSource) ListBookmarks(ctx context.Context, from, to time.Time, sessionIDs []string, limit int) ([]contracts.Bookmark, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	var out []contracts.Bookmark
	err := b.each(ctx, func(bm contracts.Bookmark) bool {
		if (!from.IsZero() && bm.TS.Before(from)) || (!to.IsZero() && !bm.TS.Before(to)) {
			return true
		}
		if len(sessionIDs) > 0 && !slices.Contains(sessionIDs, bm.SessionID) {
			return true
		}
		out = append(out, bm)
		return len(out) < limit
	})
	return out, err
}

func (b bookmarkSource) Bookmarks(ctx context.Context, from, to time.Time, fn func(contracts.Bookmark) error) error {
	var ferr error
	err := b.each(ctx, func(bm contracts.Bookmark) bool {
		if (!from.IsZero() && bm.TS.Before(from)) || (!to.IsZero() && !bm.TS.Before(to)) {
			return true
		}
		ferr = fn(bm)
		return ferr == nil
	})
	if ferr != nil {
		return ferr
	}
	return err
}

// each walks all bookmarks (bounded to 100k) until fn returns false.
func (b bookmarkSource) each(ctx context.Context, fn func(contracts.Bookmark) bool) error {
	q := api.ListQuery{Limit: 500}
	for n := 0; n < 100_000; {
		page, err := b.repo.ListBookmarks(ctx, "", q)
		if err != nil {
			return err
		}
		for _, bm := range page {
			n++
			if !fn(bm) {
				return nil
			}
		}
		if len(page) < q.Limit {
			return nil
		}
		q.After = page[len(page)-1].ID
	}
	return nil
}
