package configmgmt

import (
	"fmt"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ChangeState is the lifecycle of a configuration change (§63–66).
type ChangeState string

const (
	StatePreviewed      ChangeState = "previewed"
	StateBackingUp      ChangeState = "backing_up"
	StateDeploying      ChangeState = "deploying"
	StateVerifying      ChangeState = "verifying"
	StateSucceeded      ChangeState = "succeeded"
	StateFailed         ChangeState = "failed"
	StateRollingBack    ChangeState = "rolling_back"
	StateRolledBack     ChangeState = "rolled_back"
	StateRollbackFailed ChangeState = "rollback_failed"
)

// transitions is the allowed state machine:
//
//	previewed → backing_up → deploying → verifying → succeeded
//	any active state → failed → rolling_back → rolled_back | rollback_failed
var transitions = map[ChangeState][]ChangeState{
	StatePreviewed:   {StateBackingUp, StateFailed},
	StateBackingUp:   {StateDeploying, StateFailed},
	StateDeploying:   {StateVerifying, StateFailed},
	StateVerifying:   {StateSucceeded, StateFailed},
	StateFailed:      {StateRollingBack},
	StateRollingBack: {StateRolledBack, StateRollbackFailed},
}

// Terminal reports whether no further transition is possible (failed is
// terminal unless a rollback follows).
func (s ChangeState) Terminal() bool {
	switch s {
	case StateSucceeded, StateRolledBack, StateRollbackFailed:
		return true
	}
	return false
}

// CanTransition reports whether from → to is allowed.
func CanTransition(from, to ChangeState) bool {
	for _, t := range transitions[from] {
		if t == to {
			return true
		}
	}
	return false
}

// MaxChangeEvents bounds the per-change event list.
const MaxChangeEvents = 256

// ChangeEvent is one entry of a change's audit trail.
type ChangeEvent struct {
	TS      time.Time      `json:"ts"`
	State   ChangeState    `json:"state"`
	Level   string         `json:"level"` // info | warning | error
	Message string         `json:"message"`
	Data    map[string]any `json:"data,omitempty"`
}

// BackupInfo records the mandatory pre-change backup (§64).
type BackupInfo struct {
	ConfigID string `json:"config_id,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	// Skipped is true only when the backup was impossible and the caller
	// explicitly acknowledged deploying without it.
	Skipped       bool   `json:"skipped,omitempty"`
	SkipReason    string `json:"skip_reason,omitempty"`    // caller-provided justification
	CaptureError  string `json:"capture_error,omitempty"`  // why the capture failed
	Checkpoint    bool   `json:"checkpoint,omitempty"`     // on-device checkpoint created
	CheckpointErr string `json:"checkpoint_err,omitempty"` // checkpoint failure (non-fatal)
}

// DeployResult records what was sent.
type DeployResult struct {
	SessionID   string    `json:"session_id"`
	Method      string    `json:"method"`
	Strategy    Strategy  `json:"strategy"`
	LinesTotal  int       `json:"lines_total"`
	LinesSent   int       `json:"lines_sent"`
	Committed   bool      `json:"committed,omitempty"` // a commit (or line-by-line apply) changed the device
	ErrorLine   string    `json:"error_line,omitempty"`
	FailedAt    string    `json:"failed_at,omitempty"` // redacted command that failed
	Compare     string    `json:"compare,omitempty"`   // Junos "show | compare" output (redacted)
	StartedAt   time.Time `json:"started_at"`
	FinishedAt  time.Time `json:"finished_at"`
	Error       string    `json:"error,omitempty"`
	ErrorCode   string    `json:"error_code,omitempty"`
	TXModeError string    `json:"tx_mode_error,omitempty"`
}

// CheckResult is the outcome of one verification check.
type CheckResult struct {
	Check    Check         `json:"check"`
	OK       bool          `json:"ok"`
	Message  string        `json:"message,omitempty"`
	Duration time.Duration `json:"duration"`
}

// VerifyResult records post-change verification (§66).
type VerifyResult struct {
	OK     bool          `json:"ok"`
	Checks []CheckResult `json:"checks"`
}

// RollbackResult records the rollback attempt.
type RollbackResult struct {
	Path      string        `json:"path"` // vendor | generic | discard | none
	SessionID string        `json:"session_id,omitempty"`
	Method    string        `json:"method,omitempty"`
	ConfigID  string        `json:"config_id,omitempty"`
	OK        bool          `json:"ok"`
	Message   string        `json:"message,omitempty"`
	Commands  []string      `json:"commands,omitempty"` // redacted
	Verify    *VerifyResult `json:"verify,omitempty"`
}

// Change is a configuration change record.
type Change struct {
	ID        string              `json:"id"`
	DeviceID  string              `json:"device_id"`
	Vendor    string              `json:"vendor"`
	Platform  string              `json:"platform,omitempty"`
	SessionID string              `json:"session_id"`
	Principal contracts.Principal `json:"principal"`
	State     ChangeState         `json:"state"`
	CreatedAt time.Time           `json:"created_at"`
	UpdatedAt time.Time           `json:"updated_at"`

	Preview  Preview         `json:"preview"`
	Backup   BackupInfo      `json:"backup"`
	Deploy   *DeployResult   `json:"deploy,omitempty"`
	Verify   *VerifyResult   `json:"verify,omitempty"`
	Rollback *RollbackResult `json:"rollback,omitempty"`
	Error    string          `json:"error,omitempty"`

	ApprovalID string `json:"approval_id,omitempty"`

	Events        []ChangeEvent `json:"events"`
	EventsDropped int           `json:"events_dropped,omitempty"`
}

// transition moves the change to state `to`, appending an event.
func (c *Change) transition(now time.Time, to ChangeState, msg string) error {
	if !CanTransition(c.State, to) {
		return contracts.Errf(contracts.ErrConflict, fmt.Sprintf("change %s: illegal transition %s → %s", c.ID, c.State, to))
	}
	c.State = to
	c.UpdatedAt = now
	level := "info"
	if to == StateFailed || to == StateRollbackFailed {
		level = "error"
	}
	c.event(now, level, msg, nil)
	return nil
}

func (c *Change) event(now time.Time, level, msg string, data map[string]any) {
	if len(c.Events) >= MaxChangeEvents {
		// Keep the first event (creation) and drop the oldest after it.
		copy(c.Events[1:], c.Events[2:])
		c.Events = c.Events[:len(c.Events)-1]
		c.EventsDropped++
	}
	c.Events = append(c.Events, ChangeEvent{TS: now, State: c.State, Level: level, Message: msg, Data: data})
	c.UpdatedAt = now
}

func (c *Change) clone() *Change {
	cp := *c
	cp.Events = append([]ChangeEvent(nil), c.Events...)
	cp.Preview.Commands = append([]PreviewCommand(nil), c.Preview.Commands...)
	if c.Deploy != nil {
		d := *c.Deploy
		cp.Deploy = &d
	}
	if c.Verify != nil {
		v := *c.Verify
		v.Checks = append([]CheckResult(nil), c.Verify.Checks...)
		cp.Verify = &v
	}
	if c.Rollback != nil {
		r := *c.Rollback
		r.Commands = append([]string(nil), c.Rollback.Commands...)
		cp.Rollback = &r
	}
	return &cp
}
