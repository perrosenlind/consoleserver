package wiring

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	"github.com/perrosenlind/consoleserver/internal/app/server"
	"github.com/perrosenlind/consoleserver/internal/app/settingsapi"
)

// liveListeners implements settingsapi.ListenerApplier on the running
// server. The listeners the process started with (csd.yaml / --listen)
// always stay bound — they are the recovery path, so a bad settings change
// can never lock the operator out across a restart. Settings listeners are
// added on top with AddListener and removed with RemoveListener (Close,
// never a draining Shutdown, so applying from a request served on one of
// them cannot deadlock). Until the server is attached, changes are only
// persisted by settingsapi and applied on attach.
type liveListeners struct {
	mu    sync.Mutex
	ctl   ListenerController
	base  map[string]bool
	added map[string]bool
	log   *slog.Logger
}

var errNotAttached = errors.New("listeners: server not running yet")

func (l *liveListeners) ApplyListeners(ctx context.Context, ls []settingsapi.Listener) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ctl == nil {
		return errNotAttached
	}
	return l.applyLocked(ctx, ls)
}

func (l *liveListeners) applyLocked(ctx context.Context, ls []settingsapi.Listener) error {
	want := map[string]server.Listener{}
	for _, s := range ls {
		if l.base[s.Address] {
			continue
		}
		sl := server.Listener{Service: s.Service, Address: s.Address, TLS: server.TLSMode(s.TLS), AllowAny: s.AllowAny}
		if sl.TLS == server.TLSUploaded || sl.TLS == server.TLSACME {
			// Runtime listeners reuse the running certificate provider.
			sl.TLS = server.TLSSelfSigned
		}
		want[s.Address] = sl
	}
	var errs []error
	for a := range l.added {
		if _, keep := want[a]; !keep {
			l.ctl.RemoveListener(a)
			delete(l.added, a)
		}
	}
	for a, sl := range want {
		if l.added[a] {
			continue
		}
		if err := l.ctl.AddListener(ctx, sl); err != nil {
			errs = append(errs, err)
			continue
		}
		l.added[a] = true
	}
	return errors.Join(errs...)
}

// AttachServer connects the running server: the start-up listeners become
// the protected base set, and the stored settings listeners (if any) are
// bound on top. Call once the server has started.
func (a *App) AttachServer(ctx context.Context, ctl ListenerController, base []server.Listener) {
	ll := a.listeners
	if ll == nil {
		return
	}
	ll.mu.Lock()
	ll.ctl = ctl
	ll.base = map[string]bool{}
	for _, b := range base {
		ll.base[b.Address] = true
	}
	ll.mu.Unlock()
	if a.Services.Settings == nil {
		return
	}
	stored, err := a.Services.Settings.Listeners(ctx)
	if err != nil {
		ll.log.Warn("stored listeners", "err", err)
		return
	}
	if err := ll.ApplyListeners(ctx, stored); err != nil {
		ll.log.Warn("binding stored settings listeners", "err", err)
	}
}
