//go:build unix

package dragnet

import (
	"os/exec"
	"syscall"
)

// groupCmd makes cmd lead its own process group, and kills the whole group when
// its context ends, so the processes the build started die with it.
func groupCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}

// reapGroup kills whatever is left of cmd's process group once cmd has exited.
func reapGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
