package dragnet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// ErrBuildRefused reports a build script that verification will not run.
var ErrBuildRefused = errors.New("dragnet: build refused")

// buildTimeout bounds one verification build.
const buildTimeout = 5 * time.Minute

// BuildOptions says which atoms a build is searched for and how long it may run.
type BuildOptions struct {
	Atoms   []Atom
	Timeout time.Duration // 0 means five minutes
	// AtomsSkipMaps leaves sourcemaps out of the atom search. A .map holds the
	// original sources, so a mark found only there shipped to nobody: Tripwire
	// sets this to tell "the bundle carries it" from "the map remembers it".
	AtomsSkipMaps bool
}

// BuildScan is what a verification build produced and what it held.
type BuildScan struct {
	Ran       bool            // the build exited cleanly and its output was read
	Command   string          // the commands that ran, "" when none did
	Files     int             // output files read
	Maps      int             // sourcemap files among them
	Found     map[string]bool // atom hashes present in the output
	Findings  []Finding       // rel "" rules over the output (never a verdict on its own)
	Reason    string          // why the build did not run or did not finish
	Sandboxed bool            // the build ran under bwrap: no network, read-only root outside its copy
}

// buildAllowedRe matches the package.json build scripts that run as written.
var buildAllowedRe = regexp.MustCompile(`^(?:vite build|tsc -b && vite build|tsc && vite build|next build|nuxt build|svelte-kit build|astro build|webpack|rollup -c)$`)

// buildRefusedTerms are shell features, network and destructive commands a build
// script may not contain: the script is refused, not run.
var buildRefusedTerms = []string{";", "|", "`", "$(", "curl", "wget", "rm ", "sh -c"}

// buildFrameworks maps a dependency to the canonical build it implies, most
// specific first (SvelteKit and Nuxt also depend on Vite).
var buildFrameworks = []struct{ dep, cmd string }{
	{"@sveltejs/kit", "svelte-kit build"},
	{"nuxt", "nuxt build"},
	{"next", "next build"},
	{"astro", "astro build"},
	{"vite", "vite build"},
	{"webpack", "webpack"},
	{"rollup", "rollup -c"},
}

// buildOutputDirs are the top-level folders a build writes. A copy leaves them
// out, so a stale output from before the fix is never scanned as the new one.
var buildOutputDirs = map[string]bool{"dist": true, "build": true, "out": true, ".next": true, ".output": true, ".svelte-kit": true, ".astro": true}

// buildScanExts are the output files searched for atoms and rules.
var buildScanExts = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".css": true, ".html": true, ".map": true,
	".json": true, ".txt": true, ".svg": true, ".webmanifest": true, ".wasm": true,
}

// runBuild executes the build steps in dir with env, one after another. Each step
// leads its own process group and the group is killed when the step ends, so a
// background process a build leaves behind cannot outlive verification. It is a
// variable so tests never run a real project's scripts.
var runBuild = runBuildSteps

func runBuildSteps(ctx context.Context, dir string, steps [][]string, env []string) error {
	for _, argv := range steps {
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Dir = dir
		cmd.Env = env
		tail := &tailWriter{max: 1200}
		cmd.Stdout, cmd.Stderr = tail, tail
		groupCmd(cmd)
		err := cmd.Run()
		reapGroup(cmd)
		if err != nil {
			msg := fmt.Sprintf("%s: %v", stepLabel(argv), err)
			if out := strings.TrimSpace(tail.String()); out != "" {
				msg += "\n" + out
			}
			return errors.New(msg)
		}
	}
	return nil
}

// stepLabel names a build step without the sandbox prefix that wraps it.
func stepLabel(argv []string) string {
	if filepath.Base(argv[0]) == "bwrap" {
		if i := slices.Index(argv, "--"); i >= 0 && i+1 < len(argv) {
			argv = argv[i+1:]
		}
	}
	return strings.Join(argv, " ")
}

// tailWriter keeps the last max bytes written: the end of a build log is where
// the error is.
type tailWriter struct {
	max int
	buf []byte
}

func (t *tailWriter) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-t.max:]...)
	}
	return len(p), nil
}

func (t *tailWriter) String() string { return string(t.buf) }

// VerifyBuild builds a throwaway copy of the project and searches its output
// for opts.Atoms. The project itself is never built in place, and node_modules is
// shared by symlink, never installed. A project whose build cannot be determined
// returns a BuildScan that did not run; a refused script returns ErrBuildRefused.
func VerifyBuild(ctx context.Context, root string, opts BuildOptions) (BuildScan, error) {
	cmd, steps, err := buildSteps(root)
	if err != nil {
		return BuildScan{}, err
	}
	if len(steps) == 0 {
		return BuildScan{Reason: "no build command: package.json has no build script and no known framework"}, nil
	}

	work, err := os.MkdirTemp("", "sentinel-verify-*")
	if err != nil {
		return BuildScan{}, fmt.Errorf("dragnet: build workspace: %w", err)
	}
	defer os.RemoveAll(work)
	tree := filepath.Join(work, "tree")
	home := filepath.Join(work, "home")
	if err := copyBuildTree(root, tree); err != nil {
		return BuildScan{}, err
	}
	if err := os.Mkdir(home, 0o755); err != nil {
		return BuildScan{}, fmt.Errorf("dragnet: build home: %w", err)
	}
	nodeModules := ""
	if resolved, err := filepath.EvalSymlinks(filepath.Join(root, "node_modules")); err == nil {
		if nm, err := os.Stat(resolved); err == nil && nm.IsDir() {
			nodeModules = resolved
		}
	}
	if nodeModules != "" {
		if err := linkNodeModules(nodeModules, filepath.Join(tree, "node_modules")); err != nil {
			return BuildScan{}, fmt.Errorf("dragnet: link node_modules: %w", err)
		}
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = buildTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "NODE_ENV=production", "CI=1"}
	run := steps
	prefix := sandboxPrefix(work, tree, nodeModules)
	if prefix != nil {
		run = wrapSteps(prefix, steps)
	}
	if err := runBuild(runCtx, tree, run, env); err != nil {
		reason := "build failed: " + err.Error()
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			reason = fmt.Sprintf("build timed out after %s", timeout)
		}
		return BuildScan{Command: cmd, Reason: reason}, nil
	}

	scan, err := scanBuildOutput(tree, opts.Atoms, opts.AtomsSkipMaps)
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

// sandboxPrefix is the bwrap command line that confines one build step: the root
// filesystem read-only, no network, only work (the scratch copy and its home)
// writable, and /home and /root hidden except the folders PATH and node_modules
// need. It is nil when bwrap is not installed; the build then runs unsandboxed.
func sandboxPrefix(work, tree, nodeModules string) []string {
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		return nil
	}
	args := []string{bwrap, "--unshare-net", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
		"--tmpfs", "/home", "--tmpfs", "/root", "--bind", work, work}
	// The toolchain and node_modules may live under /home: bind them back read-only
	// at their own paths, after the tmpfs that hides /home.
	for _, dir := range sandboxMounts(os.Getenv("PATH"), nodeModules) {
		args = append(args, "--ro-bind", dir, dir)
	}
	return append(args, "--chdir", tree, "--")
}

// sandboxMounts lists the folders under /home or /root that the build needs to
// see: node_modules, each PATH folder, and the runtime that PATH folder belongs
// to (node's npx is a symlink into ../lib, so the bin folder alone is not enough).
// A parent that is a home or a shared tree (~/.local, ~/.cache) is never bound:
// it would hand the build every credential kept there.
func sandboxMounts(path, nodeModules string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(dir string) {
		if dir == "" || seen[dir] || !(strings.HasPrefix(dir, "/home/") || strings.HasPrefix(dir, "/root/")) {
			return
		}
		if _, err := os.Stat(dir); err != nil {
			return
		}
		seen[dir] = true
		out = append(out, dir)
	}
	add(nodeModules)
	for _, dir := range filepath.SplitList(path) {
		add(dir)
		parent := filepath.Dir(dir)
		if filepath.Base(dir) == "bin" && !sharedHomeTree(parent) {
			add(parent)
		}
	}
	return out
}

// sharedHomeTree reports a folder that holds many programs' data: a home itself,
// or a dot folder directly under it.
func sharedHomeTree(dir string) bool {
	parts := strings.Split(strings.Trim(dir, "/"), "/")
	switch {
	case len(parts) <= 2: // /home/<user>, /root/<x>
		return true
	case strings.HasPrefix(parts[len(parts)-1], ".") && len(parts) <= 3:
		return true
	}
	return false
}

// wrapSteps puts prefix in front of every build step.
func wrapSteps(prefix []string, steps [][]string) [][]string {
	out := make([][]string, len(steps))
	for i, s := range steps {
		out[i] = append(append([]string{}, prefix...), s...)
	}
	return out
}

// buildSteps resolves the build commands of the project at root: the package.json
// build script when it is allowlisted, else the canonical build of its framework,
// run through npx --no-install. A script with a refused term returns ErrBuildRefused.
func buildSteps(root string) (string, [][]string, error) {
	raw, err := os.ReadFile(filepath.Join(root, "package.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, fmt.Errorf("dragnet: read package.json: %w", err)
	}
	var pkg struct {
		Scripts         map[string]string `json:"scripts"`
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return "", nil, fmt.Errorf("dragnet: parse package.json: %w", err)
	}

	script := strings.TrimSpace(pkg.Scripts["build"])
	for _, term := range buildRefusedTerms {
		if strings.Contains(script, term) {
			return "", nil, fmt.Errorf("%w: build script contains %q", ErrBuildRefused, term)
		}
	}
	cmd := ""
	if buildAllowedRe.MatchString(script) {
		cmd = script
	} else {
		deps := map[string]bool{}
		for name := range pkg.Dependencies {
			deps[name] = true
		}
		for name := range pkg.DevDependencies {
			deps[name] = true
		}
		for _, f := range buildFrameworks {
			if deps[f.dep] {
				cmd = f.cmd
				break
			}
		}
	}
	if cmd == "" {
		return "", nil, nil
	}

	var steps [][]string
	for _, part := range strings.Split(cmd, " && ") {
		steps = append(steps, append([]string{"npx", "--no-install"}, strings.Fields(part)...))
	}
	return cmd, steps, nil
}

// copyBuildTree copies the regular files of src to dst. It skips node_modules, .git,
// symlinks (never followed) and the top-level build output folders.
func copyBuildTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			if d.Name() == "node_modules" || d.Name() == ".git" || (filepath.Dir(rel) == "." && buildOutputDirs[d.Name()]) {
				if rel == "." {
					return os.MkdirAll(dst, 0o755)
				}
				return filepath.SkipDir
			}
			return os.MkdirAll(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		return copyFile(p, target)
	})
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return fmt.Errorf("dragnet: copy %s: %w", from, err)
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return fmt.Errorf("dragnet: copy %s: %w", from, err)
	}
	out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return fmt.Errorf("dragnet: copy %s: %w", from, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return fmt.Errorf("dragnet: copy %s: %w", from, err)
	}
	return out.Close()
}

// scanBuildOutput reads the output folders of a build under tree and records
// which of atoms appear in it, the sourcemaps it holds and the rules' findings.
func scanBuildOutput(tree string, atoms []Atom, skipMaps bool) (BuildScan, error) {
	want := make(map[string]bool, len(atoms))
	for _, a := range atoms {
		want[a.Hash] = true
	}
	scan := BuildScan{Found: map[string]bool{}}
	for dir := range buildOutputDirs {
		base := filepath.Join(tree, dir)
		st, err := os.Stat(base)
		if err != nil || !st.IsDir() {
			continue
		}
		err = filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !d.Type().IsRegular() || !buildScanExts[path.Ext(p)] {
				return nil
			}
			body, err := os.ReadFile(p)
			if err != nil {
				return fmt.Errorf("dragnet: read build output %s: %w", p, err)
			}
			text := string(body)
			scan.Files++
			if ext := path.Ext(p); !(skipMaps && ext == ".map") {
				for h := range AtomsFound(text, want) {
					scan.Found[h] = true
				}
			}
			switch path.Ext(p) {
			case ".map":
				scan.Maps++
				return nil
			case ".wasm":
				// A binary: searched for the atoms, never read as text for rules.
				return nil
			}
			rel, _ := filepath.Rel(tree, p)
			scan.Findings = append(scan.Findings, analyzeText(text, KindCode, func(line int) Location {
				return Location{File: filepath.ToSlash(rel), Line: line}
			})...)
			return nil
		})
		if err != nil {
			return BuildScan{}, err
		}
	}
	return scan, nil
}

// linkNodeModules makes dst a real folder holding one symlink per entry of src.
// Tools write into node_modules while they build (Vite's .vite-temp, caches), and
// the project's own node_modules must stay untouched and read-only: the entries
// resolve to it, the writes land in dst.
func linkNodeModules(src, dst string) error {
	if err := os.Mkdir(dst, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".vite") || e.Name() == ".cache" {
			continue
		}
		if err := os.Symlink(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
			return err
		}
	}
	return nil
}
