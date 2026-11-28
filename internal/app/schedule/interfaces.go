package schedule

import (
	"context"
	"time"
)

// Store persists schedules.
type Store interface {
	ListSchedules(ctx context.Context) ([]Schedule, error)
	SaveSchedule(ctx context.Context, s Schedule) error
	DeleteSchedule(ctx context.Context, id string) error
}

// Trigger starts a workflow run (e.g. adapts workflow.Engine.Start). It
// should return quickly (queue the run, do not wait for it).
type Trigger interface {
	TriggerWorkflow(ctx context.Context, req TriggerRequest) (runID string, err error)
}

// TriggerRequest describes one scheduled activation.
type TriggerRequest struct {
	ScheduleID   string         `json:"schedule_id"`
	WorkflowID   string         `json:"workflow_id"`
	Inputs       map[string]any `json:"inputs,omitempty"`
	ScheduledFor time.Time      `json:"scheduled_for"` // nominal activation time (UTC)
	Missed       bool           `json:"missed"`        // fired late under the run_once missed-run policy
}
