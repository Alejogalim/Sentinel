package dragnet

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// BuildInPlace builds dir as it is and leaves the output there. VerifyBuild
// copies a project before building it because it must not touch the app; Carbon
// measures a copy it made itself, and wants the artifact next to the sources it
// read, so it asks for the same build with the same allowlist and sandbox and
// keeps the result.
//
// dir must already be a throwaway copy: the build writes into it. node_modules is
// used where it is (the caller links it), and is mounted read-only under bwrap
// like VerifyBuild does. A project whose build cannot be determined returns a
// BuildScan that did not run; a refused script returns ErrBuildRefused.
func BuildInPlace(ctx context.Context, dir string, timeout time.Duration) (BuildScan, error) {
	cmd, steps, err := buildSteps(dir)
	if err != nil {
		return BuildScan{}, err
	}
	if len(steps) == 0 {
		return BuildScan{Reason: "no build command: package.json has no build script and no known framework"}, nil
	}

	// HOME lives inside the copy: the sandbox makes the copy writable and hides
	// the real home, so caches and tool state have nowhere else to go. It is
	// removed after the build so it is never mistaken for output.
	home := filepath.Join(dir, ".carbon-build-home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		return BuildScan{}, fmt.Errorf("dragnet: build home: %w", err)
	}
	defer os.RemoveAll(home)

	nodeModules := ""
	if resolved, err := filepath.EvalSymlinks(filepath.Join(dir, "node_modules")); err == nil {
		if nm, err := os.Stat(resolved); err == nil && nm.IsDir() {
			nodeModules = resolved
		}
	}

	if timeout <= 0 {
		timeout = buildTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "NODE_ENV=production", "CI=1"}
	run := steps
	// The copy itself is the sandbox's writable workspace and its working
	// directory; there is no separate scratch tree to bind.
	prefix := sandboxPrefix(dir, dir, nodeModules)
	if prefix != nil {
		prefix = sandboxExtraModules(prefix, nodeModules)
		run = wrapSteps(prefix, steps)
	}
	if err := runBuild(runCtx, dir, run, env); err != nil {
		reason := "build failed: " + err.Error()
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			reason = fmt.Sprintf("build timed out after %s", timeout)
		}
		return BuildScan{Command: cmd, Reason: reason}, nil
	}

	scan, err := scanBuildOutput(dir, nil, false)
	if err != nil {
		return BuildScan{}, err
	}
	scan.Ran = true
	scan.Sandboxed = prefix != nil
	scan.Command = cmd
	if scan.Files == 0 {
		scan.Ran = false
		scan.Reason = "build produced no output in a standard folder (dist, build, out, .next, .output)"
	}
	return scan, nil
}

// sandboxExtraModules binds a linked node_modules' real home back into the
// sandbox. Carbon's copies hold a node_modules of symlinks into the app's own
// install; the sandbox hides /home, so without this bind every dependency would
// resolve to a path the build cannot see. It is read-only: a build must never
// write into the app's install. A node_modules that is a plain folder needs
// nothing extra.
func sandboxExtraModules(prefix []string, nodeModules string) []string {
	src := linkedModulesSource(nodeModules)
	if src == "" {
		return prefix
	}
	// sandboxPrefix ends with --chdir <tree> --; the bind goes before it.
	tail := append([]string{}, prefix[len(prefix)-3:]...)
	head := append(prefix[:len(prefix)-3:len(prefix)-3], "--ro-bind", src, src)
	return append(head, tail...)
}

// linkedModulesSource is the real node_modules a folder of symlinks points into,
// or "" when the folder is not linked.
func linkedModulesSource(nodeModules string) string {
	if nodeModules == "" {
		return ""
	}
	entries, err := os.ReadDir(nodeModules)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.Type()&fs.ModeSymlink == 0 {
			continue
		}
		target, err := filepath.EvalSymlinks(filepath.Join(nodeModules, e.Name()))
		if err != nil {
			continue
		}
		for d := target; ; d = filepath.Dir(d) {
			if filepath.Base(d) == "node_modules" {
				if d == nodeModules {
					return ""
				}
				return d
			}
			if d == filepath.Dir(d) {
				break
			}
		}
	}
	return ""
}
