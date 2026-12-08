package carbon

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

// A Tree is a throwaway copy of an app: its working tree, or a git ref checked
// out into a scratch folder. Measure builds inside the copy so the app itself is
// never written to, and Verify compares one copy against another.
//
// Commit is the commit the copy holds ("" when the folder is not a git repo).
// Dirty is only meaningful for a working-tree copy: a ref is never dirty.
type Tree struct {
	Dir    string
	Commit string
	Dirty  bool

	tmp  string // scratch parent, removed by Close
	root string // the app folder this copy came from
	ref  string // "" for the working tree, else the ref that was archived
}

// Close removes the copy and everything under it.
func (t *Tree) Close() error {
	if t == nil || t.tmp == "" {
		return nil
	}
	err := os.RemoveAll(t.tmp)
	t.tmp = ""
	return err
}

// Snapshot copies an app into a scratch folder.
//
// ref == "" copies the working tree as it is now and records HEAD plus whether
// git sees uncommitted changes. ref != "" extracts `git archive <ref>` instead,
// which contains only committed files, so a measurement at a commit is the same
// every run.
//
// A working-tree copy holds the app folder itself. A ref copy of an app that
// belongs to a larger Go module (a monorepo, or the demo app inside Sentinel)
// reproduces the module around it: the module's go.mod and go.sum plus every Go
// package folder of the module the app depends on are extracted with the app, so
// the copy's Go build can run from the module root exactly as it does in place.
// Tree.Dir always names the app folder inside that layout.
//
// The copy leaves out .git, node_modules, symlinks and each project's build
// output, so a stale bundle is never measured as if the build had just written
// it. node_modules is not copied but linked: every folder with a package.json
// and a node_modules gets a real folder of symlinks to the original entries, so
// tools that write into node_modules write into the copy and the app stays
// untouched. Tools resolve dependencies exactly as they do in place.
func Snapshot(ctx context.Context, root, ref string) (*Tree, error) {
	root = filepath.Clean(root)
	st, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("carbon: snapshot %s: %w", root, err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("carbon: snapshot %s: not a folder", root)
	}
	tmp, err := os.MkdirTemp("", "sentinel-carbon-tree-*")
	if err != nil {
		return nil, fmt.Errorf("carbon: snapshot: %w", err)
	}
	tree := &Tree{Dir: filepath.Join(tmp, "tree"), tmp: tmp, root: root, ref: ref}
	fail := func(err error) (*Tree, error) {
		os.RemoveAll(tmp)
		return nil, err
	}

	if ref != "" {
		commit, err := snapshotCommit(ctx, root, ref)
		if err != nil {
			return fail(err)
		}
		appDir, err := snapshotArchiveRef(ctx, root, ref, tree.Dir)
		if err != nil {
			return fail(err)
		}
		tree.Dir = appDir
		tree.Commit = commit
	} else {
		if err := snapshotCopyTree(root, tree.Dir); err != nil {
			return fail(err)
		}
		tree.Commit, tree.Dirty = snapshotGitHead(ctx, root)
	}
	if err := snapshotLinkModules(root, tree.Dir); err != nil {
		return fail(err)
	}
	return tree, nil
}

// snapshotGitHead is `git rev-parse HEAD` plus `git status --porcelain`: the
// commit Verify compares against, and whether what was measured had uncommitted
// edits. A folder that is not a git repo reports "" and is never dirty.
func snapshotGitHead(ctx context.Context, root string) (commit string, dirty bool) {
	out, err := exec.CommandContext(ctx, "git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil {
		return "", false
	}
	commit = strings.TrimSpace(string(out))
	if commit == "" {
		return "", false
	}
	status, err := exec.CommandContext(ctx, "git", "-C", root, "status", "--porcelain").Output()
	if err == nil {
		dirty = strings.TrimSpace(string(status)) != ""
	}
	return commit, dirty
}

// snapshotCommit resolves a ref to the commit it names.
func snapshotCommit(ctx context.Context, root, ref string) (string, error) {
	out, err := exec.CommandContext(ctx, "git", "-C", root, "rev-parse", "--verify", ref+"^{commit}").Output()
	if err != nil {
		msg := strings.TrimSpace(err.Error())
		if ee := new(exec.ExitError); errors.As(err, &ee) {
			if text := strings.TrimSpace(string(ee.Stderr)); text != "" {
				msg = text
			}
		}
		return "", fmt.Errorf("carbon: snapshot %s: %s", ref, msg)
	}
	commit := strings.TrimSpace(string(out))
	if commit == "" {
		return "", fmt.Errorf("carbon: snapshot %s: git named no commit", ref)
	}
	return commit, nil
}

// snapshotArchiveRef extracts the ref into dst and returns the folder the app
// lives in inside it. An app that belongs to a module above its folder brings
// the module files and the module packages it depends on, laid out the way the
// repository holds them, so go build can run from the module root in the copy.
func snapshotArchiveRef(ctx context.Context, root, ref, dst string) (string, error) {
	top, err := snapshotToplevel(ctx, root)
	if err != nil {
		return "", err
	}
	appRel, err := filepath.Rel(top, root)
	if err != nil || strings.HasPrefix(appRel, "..") {
		appRel = "."
	}
	appRel = filepath.ToSlash(appRel)

	paths := snapshotArchivePaths(ctx, root, ref, top, appRel)
	if err := snapshotArchive(ctx, top, ref, dst, paths); err != nil {
		return "", err
	}
	appDir := filepath.Join(dst, filepath.FromSlash(appRel))
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		return "", fmt.Errorf("carbon: archive %s: %w", ref, err)
	}
	return appDir, nil
}

// snapshotToplevel is the repository root the app folder belongs to.
func snapshotToplevel(ctx context.Context, root string) (string, error) {
	out, err := exec.CommandContext(ctx, "git", "-C", root, "rev-parse", "--show-toplevel").Output()
	if err != nil {
		msg := strings.TrimSpace(err.Error())
		if ee := new(exec.ExitError); errors.As(err, &ee) {
			if text := strings.TrimSpace(string(ee.Stderr)); text != "" {
				msg = text
			}
		}
		return "", fmt.Errorf("carbon: snapshot %s: git toplevel: %s", root, msg)
	}
	top := strings.TrimSpace(string(out))
	if top == "" {
		return "", fmt.Errorf("carbon: snapshot %s: git named no toplevel", root)
	}
	return filepath.Clean(top), nil
}

// snapshotArchivePaths is what the ref archive must hold for the app to build in
// place: the app folder, and when the app belongs to a module above it inside
// the repository, that module's go.mod/go.sum and the module packages the app
// depends on. Paths are relative to the git toplevel. A path that the ref does
// not have is left out: the working tree may be ahead of the ref, and one
// missing path must not fail the whole archive.
func snapshotArchivePaths(ctx context.Context, root, ref, top, appRel string) []string {
	paths := []string{appRel}
	seen := map[string]bool{appRel: true}
	add := func(p string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		paths = append(paths, p)
	}

	moduleRoot := snapshotModuleAtOrAbove(root)
	if moduleRoot != "" && moduleRoot != root && snapshotInside(top, moduleRoot) {
		moduleRel, err := filepath.Rel(top, moduleRoot)
		if err == nil && !strings.HasPrefix(moduleRel, "..") {
			prefix := filepath.ToSlash(moduleRel)
			if prefix == "." {
				prefix = ""
			}
			modulePath := func(name string) string {
				if prefix == "" {
					return name
				}
				return prefix + "/" + name
			}
			for _, name := range []string{"go.mod", "go.sum"} {
				if snapshotRefHas(ctx, ref, top, modulePath(name)) {
					add(modulePath(name))
				}
			}
			for _, dir := range snapshotGoDeps(ctx, root, moduleRoot) {
				rel, err := filepath.Rel(top, dir)
				if err != nil || strings.HasPrefix(rel, "..") {
					continue
				}
				p := filepath.ToSlash(rel)
				if snapshotRefHas(ctx, ref, top, p) {
					add(p)
				}
			}
		}
	}
	return paths
}

// snapshotModuleAtOrAbove is the nearest folder at or above root that holds a
// go.mod, or "".
func snapshotModuleAtOrAbove(root string) string {
	for d := filepath.Clean(root); ; d = filepath.Dir(d) {
		if snapshotHasGoMod(d) {
			return d
		}
		if d == filepath.Dir(d) {
			return ""
		}
	}
}

// snapshotInside reports whether dir is top or a folder under it.
func snapshotInside(top, dir string) bool {
	rel, err := filepath.Rel(top, dir)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// snapshotRefHas reports whether path exists in ref. "." always does: the ref
// names a commit, so its tree is there.
func snapshotRefHas(ctx context.Context, ref, top, path string) bool {
	if path == "" || path == "." {
		return true
	}
	cmd := exec.CommandContext(ctx, "git", "-C", top, "cat-file", "-e", ref+":"+path)
	return cmd.Run() == nil
}

// snapshotGoDeps lists the folders of the working tree's module packages the
// app's Go packages depend on. The toolchain answers; when it cannot (no go,
// a tree that does not list), the module files and the app folder are still
// extracted and the build reports what is missing.
func snapshotGoDeps(ctx context.Context, appRoot, moduleRoot string) []string {
	goBin, err := exec.LookPath("go")
	if err != nil {
		return nil
	}
	cmd := exec.CommandContext(ctx, goBin, "list", "-deps", "-f", "{{.Dir}}", "./...")
	cmd.Dir = appRoot
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var dirs []string
	for _, line := range strings.Split(string(out), "\n") {
		dir := strings.TrimSpace(line)
		if dir == "" || seen[dir] {
			continue
		}
		rel, err := filepath.Rel(moduleRoot, dir)
		if err != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		seen[dir] = true
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	return dirs
}

// snapshotArchive extracts `git archive <ref>` into dst, limited to paths when
// any are named. Only the tar format is used, so nothing outside git's own
// semantics is involved.
func snapshotArchive(ctx context.Context, root, ref, dst string, paths []string) error {
	args := []string{"-C", root, "archive", "--format=tar", ref}
	if len(paths) > 0 {
		args = append(args, "--")
		args = append(args, paths...)
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("carbon: archive %s: %w", ref, err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("carbon: archive %s: %w", ref, err)
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		cmd.Wait()
		return fmt.Errorf("carbon: archive %s: %w", ref, err)
	}
	xerr := snapshotExtractTar(stdout, dst)
	if xerr != nil {
		// The pipe is abandoned; killing the process is what closes it.
		_ = cmd.Process.Kill()
	}
	werr := cmd.Wait()
	if xerr != nil {
		return xerr
	}
	if werr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = werr.Error()
		}
		return fmt.Errorf("carbon: archive %s: %s", ref, msg)
	}
	return nil
}

// snapshotExtractTar writes a git tar stream under dst, refusing absolute paths
// and any entry that would land outside it.
func snapshotExtractTar(r io.Reader, dst string) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("carbon: read archive: %w", err)
		}
		name := path.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if name == "." || name == "" {
			continue
		}
		if path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") {
			return fmt.Errorf("carbon: archive entry %q leaves the tree", hdr.Name)
		}
		target := filepath.Join(dst, filepath.FromSlash(name))
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return fmt.Errorf("carbon: extract %s: %w", name, err)
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return fmt.Errorf("carbon: extract %s: %w", name, err)
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fs.FileMode(hdr.Mode)&0o777)
			if err != nil {
				return fmt.Errorf("carbon: extract %s: %w", name, err)
			}
			if _, err := io.Copy(out, tr); err != nil {
				out.Close()
				return fmt.Errorf("carbon: extract %s: %w", name, err)
			}
			if err := out.Close(); err != nil {
				return fmt.Errorf("carbon: extract %s: %w", name, err)
			}
		case tar.TypeSymlink, tar.TypeLink:
			// A symlink in the repo can point anywhere; the copy never follows one.
			continue
		}
	}
}

// snapshotBuildDirs are folders a build writes into. They are skipped in a copy
// so a measurement reads only what this build produced.
var snapshotBuildDirs = map[string]bool{"dist": true, "build": true, "out": true, ".next": true, ".output": true, ".svelte-kit": true, ".astro": true}

// snapshotCopyTree copies the working tree of src to dst. .git, node_modules,
// symlinks and build output folders are left out; build output is recognised by
// a package.json next to it, so a source folder that happens to be called
// "build" is still copied.
func snapshotCopyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("carbon: copy %s: %w", p, err)
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return fmt.Errorf("carbon: copy %s: %w", p, err)
		}
		if rel == "." {
			return os.MkdirAll(dst, 0o755)
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" {
				return filepath.SkipDir
			}
			if snapshotBuildDirs[name] && snapshotHasPackageJSON(filepath.Dir(p)) {
				return filepath.SkipDir
			}
			return os.MkdirAll(target, 0o755)
		}
		if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		return snapshotCopyFile(p, target)
	})
}

// snapshotHasPackageJSON reports whether dir is a project root, which is what
// makes a build folder beside it output rather than source.
func snapshotHasPackageJSON(dir string) bool {
	st, err := os.Stat(filepath.Join(dir, "package.json"))
	return err == nil && st.Mode().IsRegular()
}

// snapshotCopyFile copies one regular file, keeping its permission bits.
func snapshotCopyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return fmt.Errorf("carbon: copy %s: %w", from, err)
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return fmt.Errorf("carbon: copy %s: %w", from, err)
	}
	out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return fmt.Errorf("carbon: copy %s: %w", from, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return fmt.Errorf("carbon: copy %s: %w", from, err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("carbon: copy %s: %w", from, err)
	}
	return nil
}

// snapshotLinkModules gives the copy the dependencies of the original, without
// copying them: for every package.json folder that has a node_modules, the copy
// gets a real folder holding one symlink per entry. Writes a build makes inside
// node_modules land in the copy; reads resolve to the app's own install.
func snapshotLinkModules(root, tree string) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("carbon: link modules in %s: %w", p, err)
		}
		if d.IsDir() {
			// node_modules is huge and its nested package.json files are not the
			// app's own projects: link the ones found on the way down, only.
			if d.Name() == "node_modules" || d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() != "package.json" || !d.Type().IsRegular() {
			return nil
		}
		dir := filepath.Dir(p)
		srcModules, err := filepath.EvalSymlinks(filepath.Join(dir, "node_modules"))
		if err != nil {
			return nil // no node_modules next to this package.json
		}
		st, err := os.Stat(srcModules)
		if err != nil || !st.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, dir)
		if err != nil {
			return fmt.Errorf("carbon: link modules in %s: %w", dir, err)
		}
		dstDir := filepath.Join(tree, rel)
		if err := os.MkdirAll(dstDir, 0o755); err != nil {
			return fmt.Errorf("carbon: link modules in %s: %w", dir, err)
		}
		dst := filepath.Join(dstDir, "node_modules")
		if _, err := os.Lstat(dst); err == nil {
			return nil // the copy already has one (only possible on a ref with node_modules committed)
		}
		return snapshotLinkEntries(srcModules, dst)
	})
}

// snapshotNodeTempDirs are node_modules folders a build writes into. They are
// created empty and writable in the copy instead of linked: linking them makes
// the build write into the app's install (and the sandbox mounts it read-only,
// so the build fails with EROFS).
var snapshotNodeTempDirs = map[string]bool{".vite": true, ".vite-temp": true}

// snapshotLinkEntries makes dst a folder of symlinks to src's entries, except
// for the tool cache folders a build writes into.
func snapshotLinkEntries(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return fmt.Errorf("carbon: link modules %s: %w", src, err)
	}
	if err := os.Mkdir(dst, 0o755); err != nil {
		return fmt.Errorf("carbon: link modules %s: %w", src, err)
	}
	for _, e := range entries {
		target := filepath.Join(dst, e.Name())
		if e.IsDir() && snapshotNodeTempDirs[e.Name()] {
			if err := os.Mkdir(target, 0o755); err != nil {
				return fmt.Errorf("carbon: link modules %s: %w", src, err)
			}
			continue
		}
		if err := os.Symlink(filepath.Join(src, e.Name()), target); err != nil {
			return fmt.Errorf("carbon: link modules %s: %w", src, err)
		}
	}
	return nil
}

// buildTimeout bounds one web build or one Go build. A build that takes longer
// is reported as timed out rather than waited on.
const buildTimeout = 5 * time.Minute

// BuildOutput is what BuildTree built and, for a web project, where the output
// landed. Dir is root-relative; OutDir and Binary are absolute inside the Tree.
// A build that could not run has Ran=false and Reason set.
type BuildOutput struct {
	Kind      string  `json:"kind"` // "web" | "go"
	Dir       string  `json:"dir"`
	Ran       bool    `json:"ran"`
	Command   string  `json:"command"`
	Seconds   float64 `json:"seconds"`
	OutDir    string  `json:"outDir"`
	Binary    string  `json:"binary"`
	Files     int     `json:"files"`
	Bytes     int64   `json:"bytes"`
	Reason    string  `json:"reason,omitempty"`
	Sandboxed bool    `json:"sandboxed"`
}

// buildResult is the public row plus the dragnet findings BuildInPlace read from
// the output. Measure turns the findings into leaks; BuildTree's signature does
// not carry them, so it keeps them only long enough to hand them to Measure.
type buildResult struct {
	out      BuildOutput
	findings []dragnet.Finding
}

// BuildTree builds the app the profile describes inside the copy. Web projects
// go through Dragnet's sandboxed, allowlisted build; Go mains are built with
// `go build -trimpath` and CGO off. Every build is bounded by buildTimeout and a
// failure is reported per output, never as a missing output.
func BuildTree(ctx context.Context, t *Tree, p Profile) []BuildOutput {
	results := buildTree(ctx, t, p)
	outs := make([]BuildOutput, len(results))
	for i, r := range results {
		outs[i] = r.out
	}
	return outs
}

// buildTree is BuildTree with the findings kept for Measure.
func buildTree(ctx context.Context, t *Tree, p Profile) []buildResult {
	if t == nil || t.Dir == "" {
		return nil
	}
	var results []buildResult
	for _, dir := range buildWebDirs(t, p) {
		results = append(results, buildWebProject(ctx, t, dir))
	}
	results = append(results, buildGoProjects(ctx, t, p)...)
	return results
}

// buildWebDirs lists the root-relative project folders the profile builds as a
// web app: the folders of its build commands, or, when Detect found no command,
// the package.json folders at the root and one level down that have a build
// script.
func buildWebDirs(t *Tree, p Profile) []string {
	var dirs []string
	seen := map[string]bool{}
	add := func(dir string) {
		dir = buildCleanDir(dir)
		if seen[dir] {
			return
		}
		if _, err := os.Stat(filepath.Join(t.Dir, dir, "package.json")); err != nil {
			return
		}
		seen[dir] = true
		dirs = append(dirs, dir)
	}
	for _, c := range p.Build {
		if !buildIsWebCommand(c.Run) {
			continue
		}
		dir := buildCleanDir(c.Dir)
		if dir == "" {
			if prefix, ok := buildPrefixDir(c.Run); ok {
				dir = buildCleanDir(prefix)
			}
		}
		add(dir)
	}
	if len(dirs) == 0 && buildHasStack(p, StackWeb) {
		add("")
		entries, err := os.ReadDir(t.Dir)
		if err == nil {
			for _, e := range entries {
				if e.IsDir() {
					add(e.Name())
				}
			}
		}
	}
	sort.Strings(dirs)
	return dirs
}

// buildHasStack reports whether the profile lists stack.
func buildHasStack(p Profile, stack string) bool {
	for _, s := range p.Stacks {
		if s == stack {
			return true
		}
	}
	return false
}

// buildCleanDir normalises a root-relative project dir: "." and "./" are the root.
func buildCleanDir(dir string) string {
	dir = strings.TrimSpace(strings.TrimPrefix(dir, "./"))
	dir = path.Clean(filepath.ToSlash(dir))
	if dir == "." || dir == "/" {
		return ""
	}
	return strings.TrimPrefix(dir, "/")
}

// buildIsWebCommand reports whether a profile command is a frontend build. It
// looks at every `&&` part, because "tsc -b && vite build" starts with tsc.
func buildIsWebCommand(run string) bool {
	for _, part := range strings.Split(run, "&&") {
		fields := strings.Fields(part)
		if len(fields) == 0 {
			continue
		}
		switch filepath.Base(fields[0]) {
		case "npm", "pnpm", "yarn", "bun", "npx":
			return true
		case "vite", "next", "nuxt", "astro", "webpack", "rollup", "svelte-kit":
			return true
		}
	}
	return false
}

// buildPrefixDir reads `--prefix <dir>` from a package manager command.
func buildPrefixDir(run string) (string, bool) {
	fields := strings.Fields(run)
	for i, f := range fields {
		if (f == "--prefix" || f == "-C" || f == "--dir" || f == "--cwd") && i+1 < len(fields) {
			return fields[i+1], true
		}
	}
	return "", false
}

// buildWebProject builds one web project folder inside the copy and measures
// what it left behind.
func buildWebProject(ctx context.Context, t *Tree, dir string) buildResult {
	projectDir := filepath.Join(t.Dir, dir)
	start := time.Now()
	scan, err := dragnet.BuildInPlace(ctx, projectDir, buildTimeout)
	seconds := time.Since(start).Seconds()

	res := buildResult{out: BuildOutput{
		Kind:      "web",
		Dir:       dir,
		Command:   scan.Command,
		Seconds:   buildRoundSeconds(seconds),
		Sandboxed: scan.Sandboxed,
	}}
	if err != nil {
		res.out.Reason = strings.TrimPrefix(err.Error(), "dragnet: ")
		return res
	}
	res.findings = scan.Findings
	if !scan.Ran {
		res.out.Reason = scan.Reason
		return res
	}
	outDir := buildOutputFolder(projectDir)
	if outDir == "" {
		res.out.Reason = "build produced no output in a standard folder (dist, build, out, .next, .output)"
		return res
	}
	files, bytes, err := buildCountOutput(outDir)
	if err != nil {
		res.out.Reason = err.Error()
		return res
	}
	res.out.Ran = true
	res.out.OutDir = outDir
	res.out.Files = files
	res.out.Bytes = bytes
	return res
}

// buildOutputFolder is the first standard build output folder that exists.
func buildOutputFolder(projectDir string) string {
	for _, name := range []string{"dist", "build", "out", ".next", ".output", ".svelte-kit", ".astro"} {
		dir := filepath.Join(projectDir, name)
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return dir
		}
	}
	return ""
}

// buildCountOutput counts every regular file under dir and their total size.
func buildCountOutput(dir string) (int, int64, error) {
	files := 0
	var bytes int64
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("carbon: read build output %s: %w", p, err)
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("carbon: read build output %s: %w", p, err)
		}
		files++
		bytes += info.Size()
		return nil
	})
	return files, bytes, err
}

// buildRoundSeconds keeps a measurement readable without pretending to a
// precision the wall clock does not have.
func buildRoundSeconds(s float64) float64 {
	return float64(int64(s*10+0.5)) / 10
}

// buildGoTarget is a Go package pattern from the profile, run from the app root
// the way the profile says its commands run.
type buildGoTarget struct {
	pattern string // as written: "./api", "."
}

// buildGoProjects builds each Go main the profile names. A main is found by
// asking the toolchain (`go list`), never guessed from a folder name.
func buildGoProjects(ctx context.Context, t *Tree, p Profile) []buildResult {
	targets := buildGoTargets(p)
	if len(targets) == 0 {
		return nil
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		out := buildResult{out: BuildOutput{Kind: "go", Dir: "", Reason: "no Go toolchain on PATH"}}
		return []buildResult{out}
	}

	var results []buildResult
	seen := map[string]bool{}
	usedNames := map[string]int{}
	for _, target := range targets {
		cwd, pattern, dir, reason := buildGoContext(t, target.pattern)
		if reason != "" {
			results = append(results, buildResult{out: BuildOutput{
				Kind: "go", Dir: dir, Command: "go list " + target.pattern, Reason: reason,
			}})
			continue
		}
		mains, listErr := buildGoList(ctx, goBin, cwd, pattern)
		if listErr != nil {
			results = append(results, buildResult{out: BuildOutput{
				Kind: "go", Dir: dir, Command: "go list " + pattern,
				Reason: "go list failed: " + listErr.Error(),
			}})
			continue
		}
		if len(mains) == 0 {
			results = append(results, buildResult{out: BuildOutput{
				Kind: "go", Dir: dir, Command: "go list " + pattern,
				Reason: fmt.Sprintf("no Go main package in %q", target.pattern),
			}})
			continue
		}
		for _, main := range mains {
			if seen[main.dir] {
				continue
			}
			seen[main.dir] = true
			results = append(results, buildGoBinary(ctx, t, goBin, main, usedNames))
		}
	}
	return results
}

// buildGoTargets collects the Go package patterns the profile names: `go build`
// and `go run` commands, and the server file protect found for a go-mux app.
func buildGoTargets(p Profile) []buildGoTarget {
	var targets []buildGoTarget
	seen := map[string]bool{}
	add := func(pattern string) {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			pattern = "."
		}
		if seen[pattern] {
			return
		}
		seen[pattern] = true
		targets = append(targets, buildGoTarget{pattern: pattern})
	}
	addCommand := func(c Command) {
		fields := strings.Fields(c.Run)
		if len(fields) == 0 || filepath.Base(fields[0]) != "go" {
			return
		}
		sub := -1
		for i := 1; i < len(fields); i++ {
			if fields[i] == "build" || fields[i] == "run" {
				sub = i
				break
			}
		}
		if sub < 0 {
			return
		}
		pattern := ""
		for _, f := range fields[sub+1:] {
			if strings.HasPrefix(f, "-") {
				continue
			}
			pattern = f
		}
		if pattern == "" {
			pattern = "."
		}
		add(pattern)
	}
	for _, c := range p.Build {
		addCommand(c)
	}
	for _, s := range p.Serve {
		addCommand(s.Command)
	}
	if p.Server == "go-mux" && p.ServerFile != "" {
		dir := buildCleanDir(filepath.Dir(p.ServerFile))
		pattern := "."
		if dir != "" {
			pattern = "./" + dir
		}
		add(pattern)
	}
	return targets
}

// buildGoMain is one main package found by go list.
type buildGoMain struct {
	importPath string
	dir        string // absolute package folder
}

// buildGoContext picks the folder a Go pattern must be run from, and says why
// it cannot be run when it cannot.
//
// A copy of a self-contained app has its go.mod inside the tree, and the
// toolchain runs there. A copy of an app that belongs to a bigger module keeps
// that module around the app folder (Snapshot extracts it), so the toolchain
// runs from the copied module root and the pattern is made relative to it. When
// the module itself was not copied (it lives above the repository), a
// working-tree measurement runs in the original module with the app's package
// path, reading the same working tree the copy was made from and writing only
// the binary into the copy. A ref measurement refuses instead of silently
// measuring the working tree as if it were the ref.
func buildGoContext(t *Tree, pattern string) (cwd, rel, dir, reason string) {
	cwd, rel, dir, found := buildGoModule(t.Dir, pattern)
	if found {
		return cwd, rel, dir, ""
	}
	if moduleRoot := buildCopyModuleAbove(t.Dir, t.tmp); moduleRoot != "" {
		if cwd, rel, ok := buildGoPatternFrom(moduleRoot, t.Dir, pattern); ok {
			return cwd, rel, dir, ""
		}
	}
	moduleRoot := buildModuleAbove(t.root)
	if moduleRoot == "" {
		// Let the toolchain report the missing module: it names the folder.
		return cwd, rel, dir, ""
	}
	if t.ref != "" {
		return "", "", dir, fmt.Sprintf(
			"the app is part of the Go module at %s; a copy of %s has no go.mod, so its Go build was not measured",
			moduleRoot, t.ref)
	}
	pkgDir := filepath.Join(t.root, filepath.FromSlash(dir))
	relToModule, err := filepath.Rel(moduleRoot, pkgDir)
	if err != nil || strings.HasPrefix(relToModule, "..") {
		return "", "", dir, fmt.Sprintf("the app is not inside the Go module at %s", moduleRoot)
	}
	return moduleRoot, "./" + filepath.ToSlash(relToModule), dir, ""
}

// buildCopyModuleAbove is the nearest go.mod folder strictly above the copy's
// app folder, without leaving the scratch tree. A working-tree copy has none;
// a ref copy of an app inside a larger module has the module root there.
func buildCopyModuleAbove(treeDir, scratch string) string {
	treeDir = filepath.Clean(treeDir)
	stop := ""
	if scratch != "" {
		stop = filepath.Clean(scratch)
	}
	for d := filepath.Dir(treeDir); ; d = filepath.Dir(d) {
		if snapshotHasGoMod(d) {
			return d
		}
		if d == filepath.Dir(d) || d == stop {
			return ""
		}
	}
}

// buildGoPatternFrom rewrites a pattern written at the app root so it can be
// run from the module root: "./api" becomes "./demo/app/api", "./..." becomes
// "./demo/app/...".
func buildGoPatternFrom(moduleRoot, appDir, pattern string) (cwd, rel string, ok bool) {
	clean := buildCleanDir(strings.TrimSuffix(pattern, "/..."))
	target := appDir
	if clean != "" {
		target = filepath.Join(appDir, filepath.FromSlash(clean))
	}
	relPath, err := filepath.Rel(moduleRoot, target)
	if err != nil || strings.HasPrefix(relPath, "..") {
		return "", "", false
	}
	rel = "."
	if relPath != "." {
		rel = "./" + filepath.ToSlash(relPath)
	}
	if strings.Contains(pattern, "...") {
		if rel == "." {
			rel = "./..."
		} else {
			rel += "/..."
		}
	}
	return moduleRoot, rel, true
}

// buildModuleAbove is the nearest folder strictly above root that holds a
// go.mod, or "".
func buildModuleAbove(root string) string {
	if root == "" {
		return ""
	}
	for d := filepath.Dir(filepath.Clean(root)); ; d = filepath.Dir(d) {
		if st, err := os.Stat(filepath.Join(d, "go.mod")); err == nil && !st.IsDir() {
			return d
		}
		if d == filepath.Dir(d) {
			return ""
		}
	}
}

// buildGoModule picks the folder a pattern must be run from: the nearest folder
// at or above the package that holds a go.mod, with the pattern made relative to
// it. found is false when neither the tree nor its parents hold a module, so the
// caller can look above the app instead.
func buildGoModule(treeDir, pattern string) (cwd, rel, dir string, found bool) {
	clean := buildCleanDir(strings.TrimSuffix(pattern, "/..."))
	if strings.Contains(pattern, "...") {
		return treeDir, pattern, clean, snapshotHasGoMod(treeDir)
	}
	target := treeDir
	if clean != "" {
		target = filepath.Join(treeDir, clean)
	}
	dir = clean
	cwd = treeDir
	found = false
	for d := target; ; d = filepath.Dir(d) {
		if snapshotHasGoMod(d) {
			cwd = d
			found = true
			break
		}
		if d == treeDir || d == filepath.Dir(d) {
			break
		}
	}
	if !found {
		return treeDir, pattern, dir, false
	}
	if cwd == treeDir {
		return cwd, pattern, dir, true
	}
	relPath, err := filepath.Rel(cwd, target)
	if err != nil || relPath == "." {
		return cwd, ".", dir, true
	}
	return cwd, "./" + filepath.ToSlash(relPath), dir, true
}

// snapshotHasGoMod reports whether dir is a Go module root.
func snapshotHasGoMod(dir string) bool {
	st, err := os.Stat(filepath.Join(dir, "go.mod"))
	return err == nil && !st.IsDir()
}

// buildGoList asks the toolchain which packages match a pattern and keeps the
// mains. A package that is not a main is not an error: it is simply not built.
func buildGoList(ctx context.Context, goBin, cwd, pattern string) ([]buildGoMain, error) {
	listCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(listCtx, goBin, "list", "-f", "{{.Name}}|{{.ImportPath}}|{{.Dir}}", pattern)
	cmd.Dir = cwd
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(buildTail(msg, 600))
	}
	var mains []buildGoMain
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.Split(strings.TrimSpace(line), "|")
		if len(parts) != 3 || parts[0] != "main" || parts[2] == "" {
			continue
		}
		mains = append(mains, buildGoMain{importPath: parts[1], dir: parts[2]})
	}
	return mains, nil
}

// buildGoBinary builds one main into the copy's .carbon-bin folder.
func buildGoBinary(ctx context.Context, t *Tree, goBin string, main buildGoMain, usedNames map[string]int) buildResult {
	dir, _ := filepath.Rel(t.Dir, main.dir)
	dir = buildCleanDir(filepath.ToSlash(dir))

	name := path.Base(main.importPath)
	if name == "." || name == "/" || name == "" {
		name = filepath.Base(main.dir)
	}
	name = buildSafeName(name)
	usedNames[name]++
	if n := usedNames[name]; n > 1 {
		name = fmt.Sprintf("%s-%d", name, n)
	}

	binDir := filepath.Join(t.Dir, ".carbon-bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return buildResult{out: BuildOutput{Kind: "go", Dir: dir, Reason: "create .carbon-bin: " + err.Error()}}
	}
	binary := filepath.Join(binDir, name)

	patternArg := "."
	if dir != "" {
		patternArg = "./" + dir
	}
	cwd, pattern, _, _ := buildGoContext(t, patternArg)
	command := fmt.Sprintf("go build -trimpath -o .carbon-bin/%s %s", name, pattern)
	start := time.Now()
	runCtx, cancel := context.WithTimeout(ctx, buildTimeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, goBin, "build", "-trimpath", "-o", binary, pattern)
	cmd.Dir = cwd
	cmd.Env = buildGoEnv()
	var tail bytes.Buffer
	cmd.Stdout, cmd.Stderr = &tail, &tail
	err := cmd.Run()
	seconds := time.Since(start).Seconds()

	out := BuildOutput{
		Kind:    "go",
		Dir:     dir,
		Command: command,
		Seconds: buildRoundSeconds(seconds),
		Binary:  binary,
	}
	if err != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			out.Reason = fmt.Sprintf("build timed out after %s", buildTimeout)
		} else {
			out.Reason = "build failed: " + buildTail(strings.TrimSpace(tail.String()), 1200)
			if out.Reason == "build failed: " {
				out.Reason = "build failed: " + err.Error()
			}
		}
		return buildResult{out: out}
	}
	st, err := os.Stat(binary)
	if err != nil {
		out.Reason = "build reported success but wrote no binary: " + err.Error()
		return buildResult{out: out}
	}
	out.Ran = true
	out.Files = 1
	out.Bytes = st.Size()
	return buildResult{out: out}
}

// buildGoEnv is the environment for a measured Go build: the caller's own, with
// CGO off so the binary is reproducible and static.
func buildGoEnv() []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, "CGO_ENABLED=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "CGO_ENABLED=0")
}

// buildSafeName keeps a binary name to portable characters.
func buildSafeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "app"
	}
	return b.String()
}

// buildTail keeps the last n bytes of a tool's output: the error is at the end.
func buildTail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}
