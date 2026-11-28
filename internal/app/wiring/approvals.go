package wiring

import (
	"context"
	"log/slog"
	"strings"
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
		if err != nil {
			return
		}
		mine, err := st.List(cctx, risk.ListFilter{State: contracts.ApprovalPending})
		if err != nil {
			return
		}
		reconcileMirrors(cctx, b, st, held, mine, log)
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

// brokerListLimit is the page size of brokerclient.ListApprovals: a list
// this long may be truncated.
const brokerListLimit = 256

// CommentCancelled is the comment of a mirror whose held line the typing
// user cancelled in-pane (the broker records "withdrawn:<client>").
const CommentCancelled = "cancelled by user"

type commentDecider interface {
	Decide(ctx context.Context, id string, st contracts.ApprovalState, decidedBy, comment string) (contracts.Approval, error)
}

// reconcileMirrors settles pending app mirrors whose broker approval is no
// longer pending (withdrawn by Cancel, expired, decided at the broker), so
// the queue and the Approvals badge do not keep showing a line the broker
// no longer holds. Decisions are applied to the store directly (the
// broker already knows them: no notifier round trip).
func reconcileMirrors(ctx context.Context, b BrokerApprovals, st risk.Store, held, mine []contracts.Approval, log *slog.Logger) {
	pending := make(map[string]bool, len(held))
	for _, h := range held {
		pending[h.ID] = true
	}
	var stale []contracts.Approval
	for _, a := range mine {
		if id, ok := a.Context[ctxBrokerApproval].(string); ok && id != "" && !pending[id] {
			stale = append(stale, a)
		}
	}
	if len(stale) == 0 || len(held) >= brokerListLimit {
		return // nothing to do, or the pending list may be truncated
	}
	// The (complete) pending list is authoritative; the full list (which
	// may be truncated or fail) only supplies who decided and how.
	all, err := b.ListApprovals(ctx, "")
	if err != nil {
		all = nil
	}
	final := make(map[string]contracts.Approval, len(all))
	for _, a := range all {
		final[a.ID] = a
	}
	for _, m := range stale {
		bid := m.Context[ctxBrokerApproval].(string)
		ba, ok := final[bid]
		if ok && ba.State == contracts.ApprovalPending {
			continue // listed pending meanwhile (new listing): next tick decides
		}
		state, by, comment := contracts.ApprovalDenied, "system:broker", "no longer held by the broker"
		if ok {
			state, by = ba.State, ba.DecidedBy
			comment = ""
			if strings.HasPrefix(by, "withdrawn:") {
				comment = CommentCancelled
			}
		}
		if state != contracts.ApprovalApproved {
			if state == contracts.ApprovalExpired {
				// Only the store expires (by its own clock): deny with the reason.
				comment = "expired at the broker"
			}
			state = contracts.ApprovalDenied
		}
		var derr error
		if dc, ok := st.(commentDecider); ok {
			_, derr = dc.Decide(ctx, m.ID, state, by, comment)
		} else if state == contracts.ApprovalApproved {
			_, derr = st.Approve(ctx, m.ID, by)
		} else {
			_, derr = st.Deny(ctx, m.ID, by)
		}
		if derr != nil {
			log.Debug("reconcile broker approval mirror", "approval", m.ID, "broker_approval", bid, "err", derr)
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
