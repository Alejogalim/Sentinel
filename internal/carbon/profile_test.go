package carbon

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestProfileDetectsTradequoteShape is the detection contract for a Go API plus
// a Vite frontend: build both from their manifests, run the Go tests, and serve
// through the Go binary with the address and web flags it really declares.
func TestProfileDetectsTradequoteShape(t *testing.T) {
	p := Detect("testdata/scan/tradequote")

	if !profileTestHas(p.Stacks, StackWeb) || !profileTestHas(p.Stacks, StackGo) {
		t.Fatalf("stacks = %v, want web and go", p.Stacks)
	}
	if !profileTestHas(p.Languages, "ts") || !profileTestHas(p.Languages, "go") {
		t.Fatalf("languages = %v, want ts and go", p.Languages)
	}
	if !profileTestCommand(p.Build, "npm --prefix web run build") {
		t.Errorf("build = %v, want the web package's own build script", p.Build)
	}
	if !profileTestCommand(p.Build, "go build ./api") {
		t.Errorf("build = %v, want the Go api main built", p.Build)
	}
	for _, c := range p.Build {
		if strings.Contains(c.Run, "seed") || strings.Contains(c.Run, "gen") {
			t.Errorf("build includes a one-off tool: %v", c)
		}
	}
	if !profileTestCommand(p.Test, "go test ./...") {
		t.Errorf("test = %v, want the Go test command read from go.mod", p.Test)
	}

	var goServe *Serve
	for i := range p.Serve {
		if p.Serve[i].AddrFlag == "-addr" {
			goServe = &p.Serve[i]
		}
	}
	if goServe == nil {
		t.Fatalf("serve = %+v, want the Go server's -addr flag", p.Serve)
	}
	if goServe.Port != 8080 {
		t.Errorf("serve port = %d, want the 8080 flag default", goServe.Port)
	}
	if goServe.WebDir != "web/dist" {
		t.Errorf("serve webDir = %q, want the -web flag default web/dist", goServe.WebDir)
	}
	if goServe.Dir != "api" || goServe.Run != "go run ./api" {
		t.Errorf("serve = %+v, want the api main that declares the flags", goServe)
	}
	for _, s := range p.Serve {
		if s.PortFlag == "--port" {
			t.Errorf("serve also adds the web preview (%+v) while the Go server serves web/dist", s)
		}
	}
}

// TestProfileDetectsViteOnlyShape covers a frontend with no backend: the build
// script, the preview script, and the port Vite is configured to use.
func TestProfileDetectsViteOnlyShape(t *testing.T) {
	p := Detect("testdata/scan/studyforge")

	if len(p.Stacks) != 1 || p.Stacks[0] != StackWeb {
		t.Fatalf("stacks = %v, want just web", p.Stacks)
	}
	if !profileTestCommand(p.Build, "npm run build") {
		t.Errorf("build = %v, want npm run build", p.Build)
	}
	if len(p.Test) != 0 {
		t.Errorf("test = %v, want none: the package declares no test script and has no Go tests", p.Test)
	}
	var preview *Serve
	for i := range p.Serve {
		if strings.Contains(p.Serve[i].Run, "preview") {
			preview = &p.Serve[i]
		}
	}
	if preview == nil {
		t.Fatalf("serve = %+v, want the package's preview script", p.Serve)
	}
	if preview.Port != 5174 || preview.PortFlag != "--port" {
		t.Errorf("preview = %+v, want port 5174 forced with --port", preview)
	}
	if preview.WebDir != "dist" {
		t.Errorf("preview webDir = %q, want the built dist folder", preview.WebDir)
	}
}

func TestProfileUnreadableFolderStaysUsable(t *testing.T) {
	p := Detect("testdata/scan/does-not-exist")
	if p.Framework != "unknown" {
		t.Errorf("framework = %q, want unknown", p.Framework)
	}
	if p.Stacks == nil || p.Languages == nil || p.Build == nil || p.Test == nil || p.Serve == nil {
		t.Fatal("Detect returned nil slices; the UI maps over them")
	}
	if len(p.Build) != 0 || len(p.Serve) != 0 {
		t.Errorf("a missing folder produced commands: %+v / %+v", p.Build, p.Serve)
	}
}

func TestProfileCommandsComeFromManifests(t *testing.T) {
	p := Detect("testdata/scan/tradequote")
	for _, c := range append(append([]Command{}, p.Build...), p.Test...) {
		if strings.TrimSpace(c.Run) == "" {
			t.Errorf("empty command in %+v", c)
		}
		if strings.TrimSpace(c.Source) == "" {
			t.Errorf("%q has no source; every command must name the manifest it came from", c.Run)
		}
		switch {
		case strings.Contains(c.Run, "vite"), strings.Contains(c.Run, "tsc"):
			t.Errorf("%q is a build-tool invocation invented by Carbon, not a manifest script", c.Run)
		}
	}
}

func TestProfileGitHeadOutsideRepo(t *testing.T) {
	commit, dirty := GitHead(t.TempDir())
	if commit != "" || dirty {
		t.Fatalf("GitHead on a non-repo = %q,%v; want empty,false", commit, dirty)
	}
	if commit, _ := GitHead("testdata/scan/does-not-exist"); commit != "" {
		t.Fatalf("GitHead on a missing folder = %q, want empty", commit)
	}
	if ref, dirty, err := BaselineRef(t.TempDir()); ref != "" || dirty || err != nil {
		t.Fatalf("BaselineRef on a non-repo = %q,%v,%v; want empty,false,nil", ref, dirty, err)
	}
}

// TestProfileBaselineRefDirtyRepo is the scan baseline contract: a clean folder
// names HEAD, a dirty one names a commit whose archive holds the modification,
// HEAD, the index and the stash list are untouched, and the commit is pinned
// per app so Snapshot (and git gc) can still reach it.
func TestProfileBaselineRefDirtyRepo(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	measureWriteFile(t, repo, "src/pricing.ts", "export const price = 42;\n")
	measureGit(t, repo, "init", "-q")
	measureGit(t, repo, "config", "user.email", "test@example.com")
	measureGit(t, repo, "config", "user.name", "Test")
	measureGit(t, repo, "add", "-A")
	measureGit(t, repo, "commit", "-qm", "base")
	head := measureGit(t, repo, "rev-parse", "HEAD")

	ref, dirty, err := BaselineRef(repo)
	if err != nil {
		t.Fatalf("BaselineRef clean: %v", err)
	}
	if ref != head || dirty {
		t.Fatalf("BaselineRef clean = %q,%v; want %q,false", ref, dirty, head)
	}

	measureWriteFile(t, repo, "src/pricing.ts", "export const price = 99;\n")
	ref, dirty, err = BaselineRef(repo)
	if err != nil {
		t.Fatalf("BaselineRef dirty: %v", err)
	}
	if !dirty {
		t.Fatal("BaselineRef on a modified tree is not dirty")
	}
	if ref == "" || ref == head {
		t.Fatalf("BaselineRef dirty = %q, want a baseline commit, not HEAD %q", ref, head)
	}
	if pinned := measureGit(t, repo, "rev-parse", baselineRefName(".")); pinned != ref {
		t.Fatalf("pinned baseline = %q, want %q so gc keeps it", pinned, ref)
	}
	if now := measureGit(t, repo, "rev-parse", "HEAD"); now != head {
		t.Fatalf("HEAD = %q, want %q untouched", now, head)
	}
	if list := measureGit(t, repo, "stash", "list"); list != "" {
		t.Fatalf("stash list = %q, want empty: a baseline must not push a stash", list)
	}
	if cached := measureGit(t, repo, "diff", "--cached", "--name-only"); cached != "" {
		t.Fatalf("index = %q, want empty: a baseline must not stage into the user's index", cached)
	}
	body, err := os.ReadFile(filepath.Join(repo, "src", "pricing.ts"))
	if err != nil {
		t.Fatalf("read working tree: %v", err)
	}
	if !strings.Contains(string(body), "99") {
		t.Fatalf("working tree = %q, want the modification left in place", body)
	}

	// Snapshot must accept the baseline commit: that is what Verify builds from.
	tree, err := Snapshot(context.Background(), repo, ref)
	if err != nil {
		t.Fatalf("Snapshot at baseline: %v", err)
	}
	defer tree.Close()
	if tree.Commit != ref {
		t.Fatalf("tree commit = %q, want %q", tree.Commit, ref)
	}
	body, err = os.ReadFile(filepath.Join(tree.Dir, "src", "pricing.ts"))
	if err != nil {
		t.Fatalf("read baseline copy: %v", err)
	}
	if !strings.Contains(string(body), "99") {
		t.Fatalf("baseline copy = %q, want the tracked modification", body)
	}
}

// TestProfileBaselineRefUntrackedFiles is the working-tree baseline: a new
// untracked file the app's code imports is part of the commit BaselineRef names,
// ignored files are not, and the user's index, work tree and stash list are left
// exactly as they were.
func TestProfileBaselineRefUntrackedFiles(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	measureWriteFile(t, repo, "web/src/app.ts", `import { rate } from "./rate";`+"\n")
	measureGit(t, repo, "init", "-q")
	measureGit(t, repo, "config", "user.email", "test@example.com")
	measureGit(t, repo, "config", "user.name", "Test")
	measureGit(t, repo, "add", "-A")
	measureGit(t, repo, "commit", "-qm", "base")
	head := measureGit(t, repo, "rev-parse", "HEAD")

	// A staged edit and a new file the tracked edit imports, plus an ignored
	// file the baseline must not pick up.
	measureWriteFile(t, repo, "web/src/app.ts", `import { rate } from "./rate";`+"\n"+`export const app = rate;`+"\n")
	measureGit(t, repo, "add", "web/src/app.ts")
	measureWriteFile(t, repo, "web/src/rate.ts", "export const rate = 7;\n")
	measureWriteFile(t, repo, ".gitignore", "*.log\n")
	measureWriteFile(t, repo, "debug.log", "noise\n")
	indexBefore := measureGit(t, repo, "diff", "--cached", "--name-only")

	ref, dirty, err := BaselineRef(repo)
	if err != nil {
		t.Fatalf("BaselineRef: %v", err)
	}
	if !dirty || ref == "" || ref == head {
		t.Fatalf("BaselineRef = %q,%v; want a baseline commit, not HEAD %q", ref, dirty, head)
	}
	if pinned := measureGit(t, repo, "rev-parse", baselineRefName(".")); pinned != ref {
		t.Fatalf("pinned baseline = %q, want %q", pinned, ref)
	}
	if indexAfter := measureGit(t, repo, "diff", "--cached", "--name-only"); indexAfter != indexBefore {
		t.Fatalf("index = %q, want %q unchanged", indexAfter, indexBefore)
	}
	if list := measureGit(t, repo, "stash", "list"); list != "" {
		t.Fatalf("stash list = %q, want empty", list)
	}

	tree, err := Snapshot(context.Background(), repo, ref)
	if err != nil {
		t.Fatalf("Snapshot at baseline: %v", err)
	}
	defer tree.Close()
	body, err := os.ReadFile(filepath.Join(tree.Dir, "web", "src", "rate.ts"))
	if err != nil {
		t.Fatalf("baseline copy is missing the untracked file: %v", err)
	}
	if !strings.Contains(string(body), "rate = 7") {
		t.Fatalf("baseline copy rate.ts = %q", body)
	}
	body, err = os.ReadFile(filepath.Join(tree.Dir, "web", "src", "app.ts"))
	if err != nil {
		t.Fatalf("read app.ts: %v", err)
	}
	if !strings.Contains(string(body), "./rate") {
		t.Fatalf("baseline copy app.ts = %q, want the import", body)
	}
	if _, err := os.Stat(filepath.Join(tree.Dir, "debug.log")); !os.IsNotExist(err) {
		t.Fatalf("baseline copy holds an ignored file: %v", err)
	}
}

func profileTestHas(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func profileTestCommand(cmds []Command, run string) bool {
	for _, c := range cmds {
		if c.Run == run {
			return true
		}
	}
	return false
}
