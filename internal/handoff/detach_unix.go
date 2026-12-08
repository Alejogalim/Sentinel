//go:build !windows

package handoff

import (
	"os/exec"
	"syscall"
)

// detach puts the terminal in its own session, so it outlives the core.
func detach(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
