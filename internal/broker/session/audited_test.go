package session

import (
	"context"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// A filter that audits its own decisions (the risk policy) suppresses the
// session's generic tx.blocked / tx.approval_required events, so the event
// log shows each decision once.
func TestAuditedDecisionsNotDuplicated(t *testing.T) {
	f := TXFilterFunc(func(_ context.Context, _ SessionInfo, r contracts.TXRequest) (Decision, error) {
		switch string(r.Data) {
		case "a-block":
			return Decision{Action: Block, RuleID: "r", Audited: true}, nil
		case "a-approve":
			return Decision{Action: NeedsApproval, RuleID: "r", ApprovalID: "ap", Audited: true}, nil
		case "block":
			return Decision{Action: Block, RuleID: "r"}, nil
		case "approve":
			return Decision{Action: NeedsApproval, RuleID: "r", ApprovalID: "ap"}, nil
		}
		return Decision{Action: Allow}, nil
	})
	e := newEnv(t, func(c *Config) { c.Filters = []TXFilter{f} })
	s := e.open(t)
	for _, d := range []string{"a-block", "a-approve", "block", "approve"} {
		if err := e.m.Send(ctxb, s.ID, contracts.TXRequest{Data: []byte(d), Principal: web("a")}); err == nil {
			t.Fatalf("%s allowed", d)
		}
	}
	eventually(t, "risk audit events", func() bool { return len(e.st.Events("risk")) >= 2 })
	evs := e.st.Events("risk")
	if len(evs) != 2 || evs[0].Type != "tx.blocked" || evs[1].Type != "tx.approval_required" {
		t.Fatalf("events %+v", evs)
	}
}
