package system

import (
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Commit-timer bounds.
const (
	MaxCommitTimeout    = time.Hour
	commitRetryInterval = 30 * time.Second
	maxCommitRetries    = 10
)

// updateState is the agent-side commit state of the last activation
// (/var/lib/csd/system/update-state.json). It exists only when activate was
// called with commit_timeout: the app must then POST system/update/commit
// before the deadline, or the agent rolls back on its own.
type updateState struct {
	mu             sync.Mutex
	Pending        string    `json:"pending,omitempty"`
	CommitDeadline time.Time `json:"commit_deadline,omitzero"`
	LastKnownGood  string    `json:"last_known_good,omitempty"`
	LastError      string    `json:"last_error,omitempty"`
	// ReleaseSeq is the anti-rollback floor: the release_seq of the last
	// activated bundle (ReleaseVersion). Staging refuses lower values.
	ReleaseSeq     uint64 `json:"release_seq,omitempty"`
	ReleaseVersion string `json:"release_version,omitempty"`
	retries        int
	timer          sys.Timer
}

// UpdateStatus is GET /agent/v1/system/update/state.
type UpdateStatus struct {
	Current        string    `json:"current"`
	Previous       string    `json:"previous,omitempty"`
	Pending        string    `json:"pending"` // version awaiting commit
	State          string    `json:"state"`   // idle | staged | activating | rolling_back | awaiting_commit
	Staged         []string  `json:"staged"`
	LastKnownGood  string    `json:"last_known_good,omitempty"`
	CommitDeadline time.Time `json:"commit_deadline,omitzero"`
	LastError      string    `json:"last_error,omitempty"`
	Job            string    `json:"job,omitempty"` // running update job id
	ReleaseSeq     uint64    `json:"release_seq"`   // anti-rollback floor
}

// CommitRequest marks an activated version good.
type CommitRequest struct {
	Version string `json:"version"`
}

func (s *Service) updateStatePath() string {
	return path.Join(s.cfg.StateDir, "system", "update-state.json")
}

func (s *Service) saveUpdateStateLocked() {
	u := s.update
	if err := sys.SaveJSON(s.deps.FS, s.updateStatePath(), map[string]any{
		"pending": u.Pending, "commit_deadline": u.CommitDeadline, "last_known_good": u.LastKnownGood, "last_error": u.LastError,
		"release_seq": u.ReleaseSeq, "release_version": u.ReleaseVersion,
	}, 0o600); err != nil {
		s.log.Warn("save update state", "err", err)
	}
}

// loadUpdateState restores the commit state and re-arms the timer.
func (s *Service) loadUpdateState() string {
	var st struct {
		Pending        string    `json:"pending"`
		CommitDeadline time.Time `json:"commit_deadline"`
		LastKnownGood  string    `json:"last_known_good"`
		LastError      string    `json:"last_error"`
		ReleaseSeq     uint64    `json:"release_seq"`
		ReleaseVersion string    `json:"release_version"`
	}
	if _, err := sys.LoadJSON(s.deps.FS, s.updateStatePath(), &st); err != nil {
		s.log.Warn("load update state", "err", err)
		return ""
	}
	u := s.update
	u.mu.Lock()
	defer u.mu.Unlock()
	u.Pending, u.CommitDeadline, u.LastKnownGood, u.LastError = st.Pending, st.CommitDeadline, st.LastKnownGood, st.LastError
	u.ReleaseSeq, u.ReleaseVersion = st.ReleaseSeq, st.ReleaseVersion
	if u.Pending != "" {
		s.armCommitLocked(u.CommitDeadline.Sub(s.deps.Clock.Now()))
	}
	return u.Pending
}

func (s *Service) armCommitLocked(d time.Duration) {
	u := s.update
	if u.timer != nil {
		u.timer.Stop()
	}
	if d < 0 {
		d = 0
	}
	v := u.Pending
	u.timer = s.deps.Clock.AfterFunc(d, func() { s.commitExpired(v) })
}

func (s *Service) stopCommitTimer() {
	u := s.update
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.timer != nil {
		u.timer.Stop()
		u.timer = nil
	}
}

// expectCommit starts the commit window after a successful activation.
func (s *Service) expectCommit(version string, timeout time.Duration) {
	u := s.update
	u.mu.Lock()
	defer u.mu.Unlock()
	// The new app may already have committed (Commit accepts current ==
	// version) before this job noticed the installer exit: never re-open a
	// window that would roll back a healthy, committed update.
	if lkg := u.LastKnownGood; lkg != "" && (lkg == version || strings.HasPrefix(version, lkg+"+")) {
		return
	}
	u.Pending, u.CommitDeadline, u.LastError, u.retries = version, s.deps.Clock.Now().Add(timeout), "", 0
	s.saveUpdateStateLocked()
	s.armCommitLocked(timeout)
}

// clearPending drops a pending commit (an explicit rollback supersedes it).
func (s *Service) clearPending() {
	u := s.update
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.Pending == "" {
		return
	}
	u.Pending, u.CommitDeadline = "", time.Time{}
	if u.timer != nil {
		u.timer.Stop()
		u.timer = nil
	}
	s.saveUpdateStateLocked()
}

// commitExpired rolls back when the app did not commit in time.
func (s *Service) commitExpired(version string) {
	u := s.update
	u.mu.Lock()
	if u.Pending != version || s.ctx.Err() != nil {
		u.mu.Unlock()
		return
	}
	u.mu.Unlock()
	s.log.Error("update not committed in time: rolling back", "version", version)
	j, err := s.startRollback(s.ctx, RollbackRequest{Reason: "commit timeout for " + version}, false)
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.Pending != version {
		return
	}
	if err != nil {
		u.retries++
		u.LastError = "auto-rollback: " + err.Error()
		if errCodeOf(err) == contracts.ErrConflict && u.retries < maxCommitRetries {
			s.armCommitLocked(commitRetryInterval)
		} else {
			u.Pending, u.CommitDeadline = "", time.Time{}
		}
		s.saveUpdateStateLocked()
		return
	}
	u.Pending, u.CommitDeadline = "", time.Time{}
	u.LastError = "auto-rollback started (job " + j.ID + "): " + version + " was not committed in time"
	s.saveUpdateStateLocked()
}

func errCodeOf(err error) contracts.ErrorCode { return httpx.AsError(err).Code }

// Commit marks version good (cancels the auto-rollback timer). Idempotent.
func (s *Service) Commit(req CommitRequest) error {
	if !ValidVersion(req.Version) {
		return invalid("invalid version")
	}
	v, _ := s.GetVersions()
	u := s.update
	u.mu.Lock()
	defer u.mu.Unlock()
	switch {
	case u.Pending == req.Version:
		u.Pending, u.CommitDeadline = "", time.Time{}
		if u.timer != nil {
			u.timer.Stop()
			u.timer = nil
		}
	case u.Pending != "":
		return conflict("version " + u.Pending + " is awaiting commit")
	case v.Current != req.Version:
		return conflict("current version is " + v.Current + ", not " + req.Version)
	}
	u.LastKnownGood, u.LastError = req.Version, ""
	s.saveUpdateStateLocked()
	return nil
}

// UpdateState reports versions, commit state and the running update job.
func (s *Service) UpdateState() UpdateStatus {
	v, _ := s.GetVersions()
	st := UpdateStatus{Current: v.Current, Previous: v.Previous, Staged: v.Staged, State: "idle"}
	u := s.update
	u.mu.Lock()
	st.Pending, st.LastKnownGood, st.CommitDeadline, st.LastError = u.Pending, u.LastKnownGood, u.CommitDeadline, u.LastError
	st.ReleaseSeq = u.ReleaseSeq
	u.mu.Unlock()
	j := s.jobs.busy()
	switch {
	case j != nil && j.Kind == KindActivate:
		st.State, st.Job = "activating", j.ID
	case j != nil && j.Kind == KindRollback:
		st.State, st.Job = "rolling_back", j.ID
	case st.Pending != "":
		st.State = "awaiting_commit"
	case len(st.Staged) > 0:
		st.State = "staged"
	}
	return st
}

func commitSeconds(d contracts.Duration) (int, error) {
	t := time.Duration(d)
	if t < 0 || t > MaxCommitTimeout {
		return 0, invalid("commit_timeout must be between 0 and " + MaxCommitTimeout.String())
	}
	return int(t / time.Second), nil
}

func (s *Service) registerCommit(mux *http.ServeMux, az httpx.Authorizer) {
	mux.HandleFunc("POST /agent/v1/system/update/commit", httpx.Guard(az, ActionUpdate, func(w http.ResponseWriter, r *http.Request) {
		var req CommitRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		err := s.Commit(req)
		httpx.Reply(w, map[string]string{"committed": req.Version}, err)
	}))
	mux.HandleFunc("GET /agent/v1/system/update/state", httpx.Guard(az, ActionSystemRead, func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, s.UpdateState(), nil)
	}))
}

// commitTimeoutParam reads the commit timeout stored in a job's params.
func commitTimeoutParam(j *Job) time.Duration {
	n, err := strconv.Atoi(j.Params["commit_timeout"])
	if err != nil || n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}
