package wiring

import (
	"context"
	"log/slog"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ctxBrokerApproval is the approval Context key linking an app approval to
// the broker-held approval it mirrors.
const ctxBrokerApproval = "broker_approval_id"

// BrokerApprovals lists approvals held by the broker TX policy
// (*brokerclient.Client).
type BrokerApprovals interface {
	ListApprovals(ctx context.Context, state contracts.ApprovalState) ([]contracts.Approval, error)
}

// mirrorBrokerApprovals copies pending broker-held approvals (TX waiting in
// the broker for a human, ADR-022) into the app approval queue, so the one
// queue in the UI shows them; decisions flow back through approvalNotifier
// (POST /broker/v1/sessions/{id}/approvals/{broker id}). Stateless: the
// app queue's pending approvals are the dedupe set, so restarts never
// duplicate.
func mirrorBrokerApprovals(ctx context.Context, b BrokerApprovals, st risk.Store, every time.Duration, log *slog.Logger) {
	if every <= 0 {
		every = 2 * time.Second
	}
	// recent covers the window in which a just-created mirror may not be
	// visible in List yet (bounded).
	recent := map[string]time.Time{}
	step := func() {
		now := time.Now()
		for id, at := range recent {
			if now.Sub(at) > 10*time.Minute {
				delete(recent, id)
			}
		}
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		held, err := b.ListApprovals(cctx, contracts.ApprovalPending)
		if err != nil || len(held) == 0 {
			return
		}
		mine, err := st.List(cctx, risk.ListFilter{State: contracts.ApprovalPending})
		if err != nil {
			return
		}
		known := map[string]bool{}
		for id := range recent {
			known[id] = true
		}
		for _, a := range mine {
			if id, ok := a.Context[ctxBrokerApproval].(string); ok {
				known[id] = true
			}
		}
		for _, h := range held {
			if known[h.ID] {
				continue
			}
			c := map[string]any{ctxBrokerApproval: h.ID}
			for k, v := range h.Context {
				if len(c) < 32 {
					c[k] = v
				}
			}
			m := contracts.Approval{ExpiresAt: h.ExpiresAt, Source: h.Source, SessionID: h.SessionID, DeviceID: h.DeviceID,
				Action: h.Action, Command: h.Command, RuleID: h.RuleID, Context: c}
			if len(recent) >= 1024 {
				return
			}
			if _, err := st.Create(cctx, m); err != nil {
				log.Warn("mirror broker approval", "broker_approval", h.ID, "err", err)
				return
			}
			recent[h.ID] = now
		}
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		step()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// brokerApprovalID returns the broker's id for a (possibly mirrored) app
// approval.
func brokerApprovalID(a contracts.Approval) string {
	if id, ok := a.Context[ctxBrokerApproval].(string); ok && id != "" {
		return id
	}
	return a.ID
}
