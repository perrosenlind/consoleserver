package workflow

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/workflow/docdecode"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// RunStatus of a workflow run.
type RunStatus string

const (
	RunQueued    RunStatus = "queued"
	RunRunning   RunStatus = "running"
	RunSucceeded RunStatus = "succeeded"
	RunFailed    RunStatus = "failed"
	RunCancelled RunStatus = "cancelled"
)

// Terminal reports whether the run is finished.
func (s RunStatus) Terminal() bool {
	return s == RunSucceeded || s == RunFailed || s == RunCancelled
}

// StepStatus of one step.
type StepStatus string

const (
	StepPending     StepStatus = "pending"
	StepRunning     StepStatus = "running"
	StepRetryWait   StepStatus = "retry_wait" // waiting for the next attempt
	StepSucceeded   StepStatus = "succeeded"
	StepFailed      StepStatus = "failed"
	StepSkipped     StepStatus = "skipped"
	StepInterrupted StepStatus = "interrupted" // was running during a restart and is not idempotent
	StepCancelled   StepStatus = "cancelled"
)

// Terminal reports whether the step is finished.
func (s StepStatus) Terminal() bool {
	switch s {
	case StepSucceeded, StepFailed, StepSkipped, StepInterrupted, StepCancelled:
		return true
	}
	return false
}

// Trigger describes what started a run.
type Trigger struct {
	Type         string              `json:"type"` // manual | schedule | trigger | rest | mcp | sub_workflow
	Principal    contracts.Principal `json:"principal"`
	ScheduleID   string              `json:"schedule_id,omitempty"`
	ParentRunID  string              `json:"parent_run_id,omitempty"`
	ParentStepID string              `json:"parent_step_id,omitempty"`
	// Chain lists ancestor workflow ids (sub_workflow cycle detection).
	Chain []string `json:"chain,omitempty"`
}

// Run is the persisted state of one workflow execution. The definition is
// snapshotted so a resumed run is unaffected by later edits.
type Run struct {
	ID           string                `json:"id"`
	WorkflowID   string                `json:"workflow_id"`
	WorkflowName string                `json:"workflow_name"`
	Definition   *Definition           `json:"definition"`
	Inputs       map[string]any        `json:"inputs"` // secrets are references
	Vars         map[string]any        `json:"vars"`
	Status       RunStatus             `json:"status"`
	Error        string                `json:"error,omitempty"`
	Trigger      Trigger               `json:"trigger"`
	Steps        map[string]*StepState `json:"steps"`
	Gotos        int                   `json:"gotos,omitempty"`
	CreatedAt    time.Time             `json:"created_at"`
	StartedAt    time.Time             `json:"started_at,omitempty"`
	FinishedAt   time.Time             `json:"finished_at,omitempty"`
	Resumed      int                   `json:"resumed,omitempty"` // times resumed after restart
}

// StepState is the persisted state of one step.
type StepState struct {
	Status        StepStatus     `json:"status"`
	Attempt       int            `json:"attempt,omitempty"`
	StartedAt     time.Time      `json:"started_at,omitempty"`
	FinishedAt    time.Time      `json:"finished_at,omitempty"`
	NextAttemptAt time.Time      `json:"next_attempt_at,omitempty"`
	Error         string         `json:"error,omitempty"`
	ErrorCode     string         `json:"error_code,omitempty"`
	Outputs       map[string]any `json:"outputs,omitempty"`
	// Handled is true when a failure was absorbed by on_failure continue/goto.
	Handled bool `json:"handled,omitempty"`
	// Activated marks a failure-handler step that was jumped to via goto.
	Activated  bool   `json:"activated,omitempty"`
	Reason     string `json:"reason,omitempty"` // skip reason
	ApprovalID string `json:"approval_id,omitempty"`
	ChildRunID string `json:"child_run_id,omitempty"`
}

// Clone deep-copies the run via JSON (bounded by output limits).
func (r *Run) Clone() *Run {
	b, err := json.Marshal(r)
	if err != nil {
		return nil
	}
	c, err := decodeRun(b)
	if err != nil {
		return nil
	}
	return c
}

// decodeRun decodes a run snapshot keeping integers as int64 (not float64),
// so values have the same types before and after persistence.
func decodeRun(b []byte) (*Run, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var r Run
	if err := dec.Decode(&r); err != nil {
		return nil, err
	}
	docdecode.Normalize(r.Inputs)
	docdecode.Normalize(r.Vars)
	for _, st := range r.Steps {
		if st != nil {
			docdecode.Normalize(st.Outputs)
		}
	}
	if r.Definition != nil {
		r.Definition.normalize()
	}
	return &r, nil
}
