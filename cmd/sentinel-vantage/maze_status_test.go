package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/maze"
)

// fixtureRepo makes a small git repository and returns its root. Only the index
// matters to the scan, so nothing has to be committed.
func fixtureRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"-C", root, "init", "-q"}, {"-C", root, "add", "-A"}} {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	return root
}

// The status repo check finds every trap route and canary the published bundle
// owns, plus hidden Unicode, and says whether .sentinel is ignored.
func TestMazeStatusRepoLeaks(t *testing.T) {
	root := fixtureRepo(t, map[string]string{
		".gitignore": ".sentinel/\n",
		"app.go": "package main\n" +
			"var trap = \"/api/_v7/ledger-alias\"\n" +
			"var mark = \"canaryAlphaV7\"\n",
		"notes.md": "clean line\nzero\u200bwidth\n",
	})

	bundle := maze.Bundle{Decoys: []maze.Decoy{{
		Route:  "/api/_v7/ledger-alias",
		Canary: "canaryAlphaV7",
	}}}
	repo := scanMazeRepo(t.Context(), root, bundle, true)
	if !repo.Checked {
		t.Fatal("a git work tree was reported as unchecked")
	}
	if !repo.Complete {
		t.Fatalf("a full scan was reported as partial: %s", repo.Reason)
	}
	if !repo.SentinelIgnored {
		t.Error(".sentinel is not reported as ignored")
	}
	leaks := repo.Leaks
	type want struct {
		file string
		line int
		what string
	}
	wants := []want{
		{"app.go", 2, "trap route /api/_v7/ledger-alias"},
		{"app.go", 3, "trap canary canaryAlphaV7"},
		{"notes.md", 2, "hidden Unicode U+200B"},
	}
	for _, w := range wants {
		found := false
		for _, leak := range leaks {
			if leak.File == w.file && leak.Line == w.line && leak.What == w.what {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing leak %+v in %+v", w, leaks)
		}
	}
}

// A folder that is not a git work tree is reported as unchecked, never as clean.
func TestMazeStatusRepoWithoutGitIsUnchecked(t *testing.T) {
	repo := scanMazeRepo(t.Context(), t.TempDir(), maze.Bundle{}, false)
	if repo.Checked {
		t.Fatal("a plain folder was reported as checked")
	}
	if repo.Complete {
		t.Fatal("a plain folder was reported as completely checked")
	}
	if len(repo.Leaks) != 0 {
		t.Fatalf("leaks = %v, want none", repo.Leaks)
	}
	if repo.SentinelIgnored {
		t.Fatal("a non-repo was reported as ignoring .sentinel")
	}
	if repo.Reason == "" {
		t.Fatal("an unchecked folder came with no reason")
	}
}

// maze_status is read-only and offered in a session with no --write root.
func TestMCPReadOnlyOffersMazeStatus(t *testing.T) {
	env := &mcpEnv{readOnly: true}
	var found bool
	for _, tool := range env.allTools() {
		if tool.Name != "maze_status" {
			continue
		}
		found = true
		if tool.Write {
			t.Error("maze_status is marked as a writing tool")
		}
		if !strings.Contains(tool.Description, "Read-only") {
			t.Errorf("maze_status description does not say it is read-only: %q", tool.Description)
		}
	}
	if !found {
		t.Fatal("a read-only session does not offer maze_status")
	}
}

// The template fallback says what actually happened: a truncated model, a model
// whose decoys failed Sentinel's checks, and a model that did not answer are
// three different sentences.
func TestMazeFallbackSentence(t *testing.T) {
	if got := mazeFallbackSentence(&ai.TruncatedError{FinishReason: "length"}); !strings.Contains(got, "ran out of room") {
		t.Errorf("truncated sentence = %q", got)
	}
	if got := mazeFallbackSentence(fmt.Errorf("wrapped: %w", maze.ErrNoUsableDecoys)); !strings.Contains(got, "did not pass Sentinel's checks") {
		t.Errorf("unusable sentence = %q", got)
	}
	if got := mazeFallbackSentence(errors.New("connection refused")); !strings.Contains(got, "did not answer") {
		t.Errorf("no-answer sentence = %q", got)
	}
}

// A scan stopped by its file budget is reported as partial, with a sentence, and
// never as a clean check.
func TestMazeStatusRepoFileBudgetIsPartial(t *testing.T) {
	old := mazeScanMaxFiles
	mazeScanMaxFiles = 1
	t.Cleanup(func() { mazeScanMaxFiles = old })

	root := fixtureRepo(t, map[string]string{
		"a.txt": "clean\n",
		"b.txt": "clean\n",
	})
	repo := scanMazeRepo(t.Context(), root, maze.Bundle{}, false)
	if !repo.Checked {
		t.Fatal("a git work tree was reported as unchecked")
	}
	if repo.Complete {
		t.Fatal("a scan stopped by its file budget was reported complete")
	}
	if !strings.Contains(repo.Reason, "not read") {
		t.Fatalf("partial reason = %q, want a plain sentence", repo.Reason)
	}
}

// A scan stopped by its byte budget is partial too, not a clean bill of health.
func TestMazeStatusRepoByteBudgetIsPartial(t *testing.T) {
	old := mazeScanMaxTotal
	mazeScanMaxTotal = 1
	t.Cleanup(func() { mazeScanMaxTotal = old })

	root := fixtureRepo(t, map[string]string{
		"a.txt": "x\n",
		"b.txt": "y\n",
	})
	repo := scanMazeRepo(t.Context(), root, maze.Bundle{}, false)
	if repo.Complete {
		t.Fatal("a scan stopped by its byte budget was reported complete")
	}
	if repo.Reason == "" {
		t.Fatal("a partial scan came with no reason")
	}
}

// A tracked symlink is skipped, never followed: a link in the repo cannot pull
// an unrelated file's text into the answer.
func TestMazeStatusRepoSkipsSymlinks(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("var mark = \"canaryAlphaV7\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := fixtureRepo(t, map[string]string{"app.go": "package main\n"})
	if err := os.Symlink(outside, filepath.Join(root, "linked.txt")); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if out, err := exec.Command("git", "-C", root, "add", "-A").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v (%s)", err, out)
	}

	bundle := maze.Bundle{Decoys: []maze.Decoy{{Canary: "canaryAlphaV7"}}}
	repo := scanMazeRepo(t.Context(), root, bundle, true)
	if !repo.Complete {
		t.Fatalf("scan was partial: %s", repo.Reason)
	}
	for _, leak := range repo.Leaks {
		if leak.File == "linked.txt" {
			t.Fatalf("a symlink was followed: %+v", leak)
		}
	}
}

// A file list that cannot be read is a partial check, never a clean one.
func TestMazeStatusRepoFileListFailureIsPartial(t *testing.T) {
	root := fixtureRepo(t, map[string]string{"a.txt": "clean\n"})
	if err := os.WriteFile(filepath.Join(root, ".git", "index"), []byte("not an index"), 0o644); err != nil {
		t.Fatal(err)
	}
	repo := scanMazeRepo(t.Context(), root, maze.Bundle{}, false)
	if !repo.Checked {
		t.Fatal("a git work tree was reported as unchecked")
	}
	if repo.Complete {
		t.Fatal("an unreadable file list was reported complete")
	}
	if repo.Reason == "" {
		t.Fatal("an unreadable file list came with no reason")
	}
}

// A configured public/protected address is accepted even locally; only a
// malformed value is dropped.
func TestMazePublicURLValidatesShape(t *testing.T) {
	accept := []string{
		"https://quotes.example.com",
		"https://quotes.example.com/path",
		"http://localhost:7701",
		"http://127.0.0.1:7701",
	}
	for _, raw := range accept {
		if got := mazePublicURL(raw); got != raw {
			t.Errorf("mazePublicURL(%q) = %q, want it accepted", raw, got)
		}
	}
	for _, raw := range []string{"", "quotes.example.com", "ftp://quotes.example.com"} {
		if got := mazePublicURL(raw); got != "" {
			t.Errorf("mazePublicURL(%q) = %q, want it rejected", raw, got)
		}
	}
}

// An app URL is only a canonical home when it is public. A loopback or private
// host is the upstream's shape, never a public address.
func TestMazeReachableAppURLRejectsPrivateHosts(t *testing.T) {
	accept := []string{
		"https://quotes.example.com",
		"https://quotes.example.com/path",
		"http://203.0.113.9:8080",
	}
	for _, raw := range accept {
		if got := mazeReachableAppURL(raw); got != raw {
			t.Errorf("mazeReachableAppURL(%q) = %q, want it accepted", raw, got)
		}
	}
	reject := []string{
		"",
		"quotes.example.com",
		"ftp://quotes.example.com",
		"http://localhost:3000",
		"http://127.0.0.1:7701",
		"http://[::1]:7701",
		"http://10.1.2.3",
		"http://172.16.4.5",
		"http://192.168.0.10",
		"http://169.254.1.1",
		"http://0.0.0.0",
		"http://app.local",
		"http://service.internal",
	}
	for _, raw := range reject {
		if got := mazeReachableAppURL(raw); got != "" {
			t.Errorf("mazeReachableAppURL(%q) = %q, want it rejected", raw, got)
		}
	}
}

// First public URL takes the configured protected address; the app URL fallback
// is a separate, stricter check.
func TestFirstPublicURLTakesConfiguredAddress(t *testing.T) {
	if got := firstPublicURL("https://quotes.example.com"); got != "https://quotes.example.com" {
		t.Errorf("firstPublicURL = %q", got)
	}
	if got := firstPublicURL("http://localhost:7701", "https://quotes.example.com"); got != "http://localhost:7701" {
		t.Errorf("firstPublicURL = %q, want the configured protected address", got)
	}
	if got := firstPublicURL("", "nonsense"); got != "" {
		t.Errorf("firstPublicURL = %q, want empty", got)
	}
}

// The screen sums decoys served and sessions flagged, skips its own self-test
// row, and dates the counts from the earliest real client.
func TestMazeResultsFromClients(t *testing.T) {
	got := mazeResultsFromClients(mazeClients{Clients: []mazeClientRow{
		{State: "watching", HonestReads: 3, DecoysServed: 2, FlaggedSessions: 1, FirstSeen: "2026-12-09T10:00:00Z"},
		{State: "stopped", HonestReads: 4, DecoysServed: 5, FlaggedSessions: 2, FirstSeen: "2026-12-08T09:00:00Z"},
		{State: "selftest", HonestReads: 99, DecoysServed: 99, FlaggedSessions: 99, FirstSeen: "2026-12-01T00:00:00Z"},
	}})
	if got.HonestReads != 7 || got.TrapsServed != 7 || got.FlaggedSessions != 3 {
		t.Fatalf("results = %+v, want 7/7/3", got)
	}
	if got.Since != "2026-12-08T09:00:00Z" {
		t.Fatalf("since = %q", got.Since)
	}
}
