//go:build unix

package carbon

import (
	"os/exec"
	"syscall"
)

// setProcessGroup makes cmd lead its own process group so its children can be
// killed with it.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killProcessGroup kills cmd's whole process group. cmd must have started.
func killProcessGroup(cmd *exec.Cmd) error {
	return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}

// capScorerAddressSpace caps this process's address space for the sandboxed
// scorer (see serveScore).
func capScorerAddressSpace() {
	limit := &syscall.Rlimit{Cur: scorerAddressLimit(), Max: scorerAddressLimit()}
	_ = syscall.Setrlimit(syscall.RLIMIT_AS, limit)
}
