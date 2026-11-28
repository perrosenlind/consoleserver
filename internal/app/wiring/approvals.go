package wiring

import (
	"context"
	"log/slog"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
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

// mirrorPoll is how often waitApproval looks for the mirror of a
// broker-held approval.
var mirrorPoll = 250 * time.Millisecond

// waitApproval waits for an approval by id. The id may be an app approval
// or, when the broker held a TX (approval_required from Send), the
// broker's own id: then the app-side mirror (mirrorBrokerApprovals) is
// located by its broker_approval_id and waited on. Bounded by ctx.
func waitApproval(ctx context.Context, st risk.Store, id string) (contracts.ApprovalState, error) {
	if _, err := st.Get(ctx, id); err == nil {
		a, err := st.Wait(ctx, id)
		return a.State, err
	}
	t := time.NewTicker(mirrorPoll)
	defer t.Stop()
	for {
		l, err := st.List(ctx, risk.ListFilter{})
		if err == nil {
			for _, a := range l {
				if bid, _ := a.Context[ctxBrokerApproval].(string); bid == id {
					if a.State != contracts.ApprovalPending {
						return a.State, nil
					}
					w, err := st.Wait(ctx, a.ID)
					return w.State, err
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-t.C:
		}
	}
}

// brokerAwareGate is the workflow ApprovalGate: approval nodes file app
// approvals; TX approvals held by the broker resolve through the mirror.
type brokerAwareGate struct {
	inner interface {
		RequestApproval(ctx context.Context, req workflow.ApprovalRequest) (string, error)
	}
	st risk.Store
}

func (g brokerAwareGate) RequestApproval(ctx context.Context, req workflow.ApprovalRequest) (string, error) {
	return g.inner.RequestApproval(ctx, req)
}

func (g brokerAwareGate) WaitApproval(ctx context.Context, id string) (contracts.ApprovalState, error) {
	return waitApproval(ctx, g.st, id)
}
