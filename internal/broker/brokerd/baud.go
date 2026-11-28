package brokerd

import (
	"context"
	"net/http"
	"time"

	"github.com/perrosenlind/consoleserver/internal/bauddetect"
	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// BaudDetectPath is the broker baud-detection endpoint (doc 10 §14).
const BaudDetectPath = "POST /broker/v1/sessions/{id}/baud-detect"

// baudHandler adapts a serial session to bauddetect: the opener takes the
// session's config lock (409 locked if another client holds it) and an
// accepted result is stored as the adapter's settings.
func baudHandler(mgr *session.Manager, d *db.DB, lockTTL time.Duration) *bauddetect.Handler {
	h := bauddetect.NewHandler(bauddetect.BrokerOpener{
		Broker:  mgr,
		LockTTL: lockTTL,
		Resolve: func(ctx context.Context, sessionID string) (string, contracts.SerialSettings, error) {
			st, _, err := mgr.PortState(ctx, sessionID)
			return sessionID, st, err
		},
	})
	h.Accepter = adapterAccepter{mgr: mgr, db: d}
	return h
}

// adapterAccepter persists accepted settings on the session's adapter.
type adapterAccepter struct {
	mgr *session.Manager
	db  *db.DB
}

func (a adapterAccepter) Accept(ctx context.Context, sessionID string, s contracts.SerialSettings, _ contracts.Principal) error {
	sess, err := a.mgr.GetSession(ctx, sessionID)
	if err != nil {
		return err
	}
	_, err = a.db.Adapters().UpdateConfig(ctx, sess.Target, db.AdapterConfig{Settings: &s})
	return err
}

func registerBaud(mux *http.ServeMux, h *bauddetect.Handler) { h.RegisterAt(mux, BaudDetectPath) }
