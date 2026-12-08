//go:build !unix

package dragnet

import "os/exec"

// groupCmd has no process group to set up on this platform: the build's direct
// process is killed by its context, as before.
func groupCmd(*exec.Cmd) {}

// reapGroup has no process group to kill on this platform.
func reapGroup(*exec.Cmd) {}
