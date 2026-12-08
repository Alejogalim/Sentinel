//go:build windows

package handoff

import "os/exec"

// detach does nothing on Windows: the terminal already outlives the core.
func detach(*exec.Cmd) {}
