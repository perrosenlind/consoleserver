package system

import (
	"testing"
	"time"
)

// TestEarlyCommitDoesNotArmRollback: the new app committed (current ==
// version) before the activate job saw the installer exit; the commit window
// must not be opened afterwards.
func TestEarlyCommitDoesNotArmRollback(t *testing.T) {
	e, _ := newEnv(t)
	e.installLayout()
	e.fs.Symlink("/usr/lib/csd/current", "1.5.0")
	if err := e.svc.Commit(CommitRequest{Version: "1.5.0"}); err != nil {
		t.Fatal(err)
	}
	e.svc.expectCommit("1.5.0", time.Minute)
	e.svc.expectCommit("1.5.0+abc", time.Minute)
	if st := e.svc.UpdateState(); st.Pending != "" {
		t.Fatalf("pending %q", st.Pending)
	}
	e.svc.expectCommit("1.6.0", time.Minute)
	if st := e.svc.UpdateState(); st.Pending != "1.6.0" {
		t.Fatalf("pending %q", st.Pending)
	}
}
