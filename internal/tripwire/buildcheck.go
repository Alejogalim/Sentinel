package tripwire

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// BuildCheck is what happened when the patched tree was built. Ran=false means
// no toolchain was available; Skipped says why. A build that ran and failed is
// the case the feature exists for: the patch was written, and the app no longer
// compiles.
type BuildCheck struct {
	Ran     bool   `json:"ran"`
	OK      bool   `json:"ok"`
	Tool    string `json:"tool,omitempty"`
	Output  string `json:"output,omitempty"`
	Skipped string `json:"skipped,omitempty"`
}

// buildTimeout bounds one build. A patch that takes longer than this is reported
// as skipped rather than holding the request open.
const buildTimeout = 120 * time.Second

// CheckBuild compiles the tree after a patch. It is deliberately best-effort:
// a missing toolchain means "not checked", never "failed", and a failure is
// reported to the caller rather than rolling the patch back — the user can see
// the diff and decide, which is the product's rule everywhere else.
func CheckBuild(root string) BuildCheck {
	if strings.TrimSpace(root) == "" {
		return BuildCheck{Skipped: "no folder to build"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), buildTimeout)
	defer cancel()

	if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
		return runBuild(ctx, root, "go", "go", "build", "./...")
	}
	if _, err := os.Stat(filepath.Join(root, "package.json")); err == nil {
		tsc := filepath.Join(root, "node_modules", ".bin", "tsc")
		if _, err := os.Stat(tsc); err != nil {
			// A TypeScript app without installed dependencies cannot be checked;
			// saying so is better than a green tick that means nothing.
			return BuildCheck{Skipped: "TypeScript app has no node_modules; run npm install to check the patch"}
		}
		return runBuild(ctx, root, "tsc", tsc, "--noEmit")
	}
	return BuildCheck{Skipped: "no go.mod or package.json to build"}
}

func runBuild(ctx context.Context, dir, tool, bin string, args ...string) BuildCheck {
	path, err := exec.LookPath(bin)
	if err != nil {
		// A relative ./node_modules/.bin path is not on PATH.
		if filepath.IsAbs(bin) || strings.HasPrefix(bin, ".") {
			path = filepath.Join(dir, bin)
			if _, statErr := os.Stat(path); statErr != nil {
				return BuildCheck{Tool: tool, Skipped: tool + " not installed"}
			}
		} else {
			return BuildCheck{Tool: tool, Skipped: tool + " not on PATH"}
		}
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	res := BuildCheck{Ran: true, Tool: tool, OK: err == nil}
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			res.Skipped = "the build did not finish in " + buildTimeout.String()
			res.Ran = false
			return res
		}
		res.Output = tail(string(out), 2000)
	}
	return res
}

// tail keeps the end of a build log, which is where the error is.
func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}
