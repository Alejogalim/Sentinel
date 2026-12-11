//go:build windows

package carbon

import (
	"os/exec"
	"strconv"
	"syscall"
)

// setProcessGroup starts cmd in a new process group, the Windows counterpart of
// Setpgid, so its tree can be ended with taskkill /T.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}

// killProcessGroup ends cmd's process tree (taskkill /T), then cmd itself. cmd
// must have started. taskkill's own failure is ignored: if the tree is already
// gone, Kill reports that.
func killProcessGroup(cmd *exec.Cmd) error {
	_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
	return cmd.Process.Kill()
}

// capScorerAddressSpace is a no-op on Windows: RLIMIT_AS does not exist there, so
// the scorer's memory cap is Unix-only.
func capScorerAddressSpace() {}
