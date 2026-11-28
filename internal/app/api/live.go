package api

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// adapterPatchRequest is the PATCH /adapters/{id} body: the stored fields plus
// the optional apply_live flag (default true).
type adapterPatchRequest struct {
	AdapterPatch
	ApplyLive *bool `json:"apply_live,omitempty"`
}

// LiveApply reports whether new serial settings reached an open session.
type LiveApply struct {
	Applied   bool   `json:"applied"`
	Reason    string `json:"reason,omitempty"`
	SessionID string `json:"session_id,omitempty"`
}

// adapterPatchResponse is the adapter plus the live-apply outcome (present
// only when the patch carried settings and apply_live was not false).
type adapterPatchResponse struct {
	contracts.Adapter
	Live *LiveApply `json:"live,omitempty"`
}

// liveLockTTL is the short config-lock lease taken while applying settings.
const liveLockTTL = 10 * time.Second

// applyLive pushes st to the open serial session of the adapter, if any. The
// config lock is taken as the requesting principal and released afterwards; a
// lock held by someone else is never forced.
func (a *API) applyLive(ctx context.Context, adapterID string, st contracts.SerialSettings, p contracts.Principal) *LiveApply {
	sessions, err := a.d.Broker.ListSessions(ctx)
	if err != nil {
		return &LiveApply{Reason: "cannot list sessions: " + err.Error()}
	}
	var sess *contracts.Session
	for i := range sessions {
		if s := sessions[i]; s.Kind == contracts.KindSerial && s.Target == adapterID && s.State != contracts.SessionClosed {
			sess = &sessions[i]
			break
		}
	}
	if sess == nil {
		return &LiveApply{Reason: "no open session"}
	}
	out := &LiveApply{SessionID: sess.ID}
	held := sess.ConfigLock != nil && p.ClientID != "" && sess.ConfigLock.Holder == p.ClientID
	if sess.ConfigLock != nil && !held && sess.ConfigLock.ExpiresAt.After(contracts.Now()) {
		out.Reason = "config lock held by " + sess.ConfigLock.Holder
		return out
	}
	if !held {
		if _, err := a.d.Broker.AcquireConfigLock(ctx, sess.ID, p, liveLockTTL); err != nil {
			out.Reason = errReason(err)
			return out
		}
		defer func() {
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			if err := a.d.Broker.ReleaseConfigLock(rctx, sess.ID, p); err != nil {
				a.log.Warn("release config lock after live apply", "session", sess.ID, "err", err)
			}
		}()
	}
	if err := a.d.Broker.ApplySettings(ctx, sess.ID, st, p); err != nil {
		out.Reason = errReason(err)
		return out
	}
	a.ports.forget(sess.ID)
	out.Applied = true
	return out
}

func errReason(err error) string {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Message
	}
	return err.Error()
}

// ---- sessions list: live port state, bounded + briefly cached ----

const (
	portStateTTL      = 2 * time.Second
	portStateParallel = 4
	portStateTimeout  = 1500 * time.Millisecond
	portCacheMax      = 512
)

type portEntry struct {
	st contracts.SerialSettings
	l  contracts.ModemLines
	at time.Time
}

// portCache holds recently fetched port states (bounded by portCacheMax).
type portCache struct {
	mu sync.Mutex
	m  map[string]portEntry
}

func (c *portCache) get(id string) (portEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[id]
	if !ok || time.Since(e.at) > portStateTTL {
		return portEntry{}, false
	}
	return e, true
}

func (c *portCache) put(id string, e portEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil || len(c.m) >= portCacheMax {
		c.m = map[string]portEntry{}
	}
	c.m[id] = e
}

func (c *portCache) forget(id string) {
	c.mu.Lock()
	delete(c.m, id)
	c.mu.Unlock()
}

// fillPortStates fills Settings and Lines of serial sessions in list from the
// broker's port state: cached for portStateTTL, at most portStateParallel
// concurrent lookups, each bounded by portStateTimeout. Failures leave the
// fields unset.
func (a *API) fillPortStates(ctx context.Context, list []contracts.Session) {
	ps, ok := a.d.Broker.(PortStater)
	if !ok {
		return
	}
	sem := make(chan struct{}, portStateParallel)
	var wg sync.WaitGroup
	for i := range list {
		s := &list[i]
		if s.Kind != contracts.KindSerial || s.State == contracts.SessionClosed || (s.Settings != nil && s.Lines != nil) {
			continue
		}
		if e, ok := a.ports.get(s.ID); ok {
			applyPortEntry(s, e)
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(ctx, portStateTimeout)
			defer cancel()
			st, l, err := ps.PortState(cctx, s.ID)
			if err != nil {
				return
			}
			e := portEntry{st: st, l: l, at: time.Now()}
			a.ports.put(s.ID, e)
			applyPortEntry(s, e)
		}()
	}
	wg.Wait()
}

func applyPortEntry(s *contracts.Session, e portEntry) {
	if s.Lines == nil {
		l := e.l
		s.Lines = &l
	}
	if s.Settings == nil && e.st.Baud > 0 {
		st := e.st
		s.Settings = &st
	}
}
