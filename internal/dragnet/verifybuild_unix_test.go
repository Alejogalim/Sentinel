//go:build unix

package dragnet

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestRunBuildKillsItsProcessGroup: a build that starts a background process and
// outlives its timeout is stopped with that process, so nothing it started survives
// the verification.
func TestRunBuildKillsItsProcessGroup(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pid")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	script := "sleep 60 & echo $! > " + pidFile + "; wait"
	if err := runBuildSteps(ctx, dir, [][]string{{"sh", "-c", script}}, os.Environ()); err == nil {
		t.Fatal("a build past its timeout returned no error")
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for processAlive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("process %d started by the build is still running", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// processAlive reports whether pid is running; a zombie has exited.
func processAlive(pid int) bool {
	out, err := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return false // ps exits non-zero once the pid is gone
	}
	return len(out) > 0 && out[0] != 'Z'
}
