package macro

import (
	"context"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ApprovalWaiter blocks until a pending approval (created by the broker when
// a TX matched an "approval" risk rule) is decided. The caller bounds the
// wait via ctx. Implementations return the final state (approved, denied or
// expired).
type ApprovalWaiter interface {
	WaitApproval(ctx context.Context, approvalID string) (contracts.ApprovalState, error)
}

// Library looks up stored macros by id.
type Library interface {
	GetMacro(ctx context.Context, id string) (*Macro, error)
}
