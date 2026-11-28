package logsapi

import (
	"context"
	"log/slog"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/logsearch"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// catalog is logsearch.FSCatalog with a device mapping from the adapter
// repository (owner key = adapter id for serial sessions, ADR-015). Lookups
// are memoized per Sessions call; the memo is bounded by the number of
// owner directories walked.
type catalog struct {
	dir      string
	adapters api.AdapterRepo // nil: device_ids filter rejected
}

// Sessions implements logsearch.Catalog.
func (c *catalog) Sessions(ctx context.Context, f logsearch.Filter) ([]logsearch.SessionInfo, bool, error) {
	fc := logsearch.FSCatalog{Dir: c.dir}
	if c.adapters != nil {
		memo := map[string]string{}
		fc.DeviceOf = func(ctx context.Context, ownerKey string) string {
			if dev, ok := memo[ownerKey]; ok {
				return dev
			}
			dev := ""
			if id := logsearch.AdapterIDOf(ownerKey); id != "" {
				if a, err := c.adapters.GetAdapter(ctx, id); err == nil {
					dev = a.DeviceID
				}
			}
			memo[ownerKey] = dev
			return dev
		}
	}
	return fc.Sessions(ctx, f)
}

// Live-source bounds.
const (
	liveDrainTimeout = 2 * time.Second
	liveMaxFrames    = 8192
)

// livePrincipal is the identity of the short-lived read-only attachment
// used to read a session ring (it appears in the session's client list).
var livePrincipal = contracts.Principal{Name: "logsearch", Source: contracts.SourceSystem, ClientID: "logsearch"}

// liveSource reads a session ring through contracts.Broker: it attaches
// non-interactively from the oldest retained frame (seq 1 is the lowest
// cursor Attach accepts, so the very first frame of a fresh session is not
// returned), drains up to the head seen at start (or liveDrainTimeout) and
// keeps the newest maxBytes, oldest first.
type liveSource struct {
	b       contracts.Broker
	timeout time.Duration // 0: liveDrainTimeout
}

// ReadLive implements logsearch.LiveSource.
func (l *liveSource) ReadLive(ctx context.Context, sessionID string, maxBytes int) ([]contracts.Frame, error) {
	s, err := l.b.GetSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if s.HeadSeq <= 1 || maxBytes <= 0 {
		return []contracts.Frame{}, nil
	}
	timeout := l.timeout
	if timeout <= 0 {
		timeout = liveDrainTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	sub, err := l.b.Attach(ctx, sessionID, livePrincipal, 1, false)
	if err != nil {
		return nil, err
	}
	defer sub.Close()
	w := &tailWindow{max: maxBytes, maxFrames: liveMaxFrames}
	frames := sub.Frames()
	for {
		select {
		case f, ok := <-frames:
			if !ok {
				return w.frames(), nil
			}
			w.add(f)
			if f.Seq >= s.HeadSeq {
				return w.frames(), nil
			}
		case <-ctx.Done():
			return w.frames(), nil
		}
	}
}

// tailWindow keeps the newest frames within max payload bytes and
// maxFrames frames (always at least the newest frame).
type tailWindow struct {
	max, maxFrames int
	buf            []contracts.Frame
	head, bytes    int
}

func (t *tailWindow) add(f contracts.Frame) {
	t.buf = append(t.buf, f)
	t.bytes += len(f.Data)
	for len(t.buf)-t.head > 1 && (t.bytes > t.max || len(t.buf)-t.head > t.maxFrames) {
		t.bytes -= len(t.buf[t.head].Data)
		t.buf[t.head] = contracts.Frame{}
		t.head++
	}
	if t.head > 0 && t.head >= len(t.buf)/2 {
		t.buf = append(t.buf[:0:0], t.buf[t.head:]...)
		t.head = 0
	}
}

func (t *tailWindow) frames() []contracts.Frame {
	return append([]contracts.Frame{}, t.buf[t.head:]...)
}

// Bookmark lister bounds: pages of bookmarkPage, at most bookmarkPages.
const (
	bookmarkPage  = 1000
	bookmarkPages = 10
)

// bookmarkLister adapts api.BookmarkRepo (keyset pages) to
// replay.BookmarkLister.
type bookmarkLister struct{ repo api.BookmarkRepo }

// ListBookmarks implements replay.BookmarkLister.
func (b bookmarkLister) ListBookmarks(ctx context.Context, sessionID string) ([]contracts.Bookmark, error) {
	var out []contracts.Bookmark
	q := api.ListQuery{Limit: bookmarkPage}
	for range bookmarkPages {
		page, err := b.repo.ListBookmarks(ctx, sessionID, q)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < bookmarkPage {
			break
		}
		q.After = page[len(page)-1].ID
	}
	return out, nil
}

// portStater is implemented by brokers that report the applied settings.
type portStater interface {
	PortState(ctx context.Context, id string) (contracts.SerialSettings, contracts.ModemLines, error)
}

// resolveAdapter maps an adapter id to its open serial session and the
// settings currently applied (broker port state when available, else the
// adapter record). It never opens a session.
func (s *Service) resolveAdapter(ctx context.Context, adapterID string) (string, contracts.SerialSettings, error) {
	var cur contracts.SerialSettings
	var haveCur bool
	if s.d.Adapters != nil {
		a, err := s.d.Adapters.GetAdapter(ctx, adapterID)
		if err != nil {
			return "", cur, err
		}
		cur, haveCur = a.Settings, true
	}
	sessions, err := s.d.Broker.ListSessions(ctx)
	if err != nil {
		return "", cur, err
	}
	sid := ""
	for _, ss := range sessions {
		if ss.Kind == contracts.KindSerial && ss.Target == adapterID && ss.State != contracts.SessionClosed {
			sid = ss.ID
			break
		}
	}
	if sid == "" {
		return "", cur, &contracts.Error{Code: contracts.ErrNotFound,
			Message: "no open serial session for adapter; open a session first",
			Details: map[string]any{"adapter_id": adapterID}}
	}
	if ps, ok := s.d.Broker.(portStater); ok {
		if st, _, err := ps.PortState(ctx, sid); err == nil && st.Baud > 0 {
			cur, haveCur = st, true
		}
	}
	if !haveCur {
		return "", cur, contracts.Errf(contracts.ErrUnavailable, "current serial settings unknown")
	}
	return sid, cur, nil
}

// settingsAccepter stores accepted baud-detect settings on the adapter.
type settingsAccepter struct {
	u   AdapterSettingsUpdater
	log *slog.Logger
}

// Accept implements bauddetect.Accepter.
func (a settingsAccepter) Accept(ctx context.Context, adapterID string, st contracts.SerialSettings, p contracts.Principal) error {
	if _, err := a.u.UpdateAdapter(ctx, adapterID, api.AdapterPatch{Settings: &st}); err != nil {
		return err
	}
	a.log.Info("baud detect accepted", "adapter", adapterID, "baud", st.Baud, "source", p.Source)
	return nil
}
