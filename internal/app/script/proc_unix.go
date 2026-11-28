//go:build unix

package script

import (
	"os/exec"
	"syscall"
)

// setProcAttrs puts the child in its own process group (so a timeout kills
// all descendants) and optionally drops privileges.
func setProcAttrs(cmd *exec.Cmd, c *runAs) {
	attr := &syscall.SysProcAttr{Setpgid: true}
	if c != nil {
		attr.Credential = &syscall.Credential{Uid: c.uid, Gid: c.gid, NoSetGroups: false, Groups: []uint32{}}
	}
	cmd.SysProcAttr = attr
}

// killGroup sends SIGKILL to the child's whole process group.
func killGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
