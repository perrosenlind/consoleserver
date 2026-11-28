//go:build !unix

package script

import "os/exec"

func setProcAttrs(cmd *exec.Cmd, c *runAs) {}

func killGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}
