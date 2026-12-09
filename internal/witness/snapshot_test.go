package witness

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const demoTradequote = "../../demo/tradequote"

// testTime is a fixed clock so a bundle built in a test is reproducible.
func testTime() time.Time {
	return time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC)
}

func newTestServer(t *testing.T, fn http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(fn)
	t.Cleanup(srv.Close)
	return srv
}

func TestSnapshotFolderTradequote(t *testing.T) {
	ctx := context.Background()
	first, err := SnapshotFolder(ctx, demoTradequote)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if first.Kind != "folder" {
		t.Errorf("kind = %q, want folder", first.Kind)
	}
	if first.Name != "tradequote" {
		t.Errorf("name = %q, want tradequote", first.Name)
	}
	if len(first.Screenshots) != 0 {
		t.Errorf("folder snapshot has %d screenshots, want none", len(first.Screenshots))
	}

	var hasPricing bool
	for _, f := range first.Files {
		if f.Path == "web/src/lib/pricing.ts" {
			hasPricing = true
		}
		// Build output and dependencies are copies of code that lives
		// elsewhere; hashing them would make the digest change per build.
		for _, seg := range strings.Split(f.Path, "/") {
			if seg == "dist" || seg == "node_modules" {
				t.Errorf("%q is build output or a dependency, it must not be witnessed", f.Path)
			}
		}
		if strings.HasPrefix(f.Path, "/") || strings.HasPrefix(f.Path, "../") {
			t.Errorf("%q is not relative to the root", f.Path)
		}
	}
	if !hasPricing {
		t.Fatal("web/src/lib/pricing.ts is missing from the snapshot")
	}

	// The same tree must fingerprint the same way twice: that is what lets a
	// later timestamp say "this is what it was".
	second, err := SnapshotFolder(ctx, demoTradequote)
	if err != nil {
		t.Fatalf("second snapshot: %v", err)
	}
	d1, err := Digest(first, nil)
	if err != nil {
		t.Fatalf("digest first: %v", err)
	}
	d2, err := Digest(second, nil)
	if err != nil {
		t.Fatalf("digest second: %v", err)
	}
	if d1 != d2 {
		t.Fatalf("digest is not stable across runs: %s != %s", d1, d2)
	}
}

func TestSnapshotDigestIgnoresFileOrder(t *testing.T) {
	subj, err := SnapshotFolder(context.Background(), demoTradequote)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if len(subj.Files) < 3 {
		t.Fatalf("fixture has only %d files, the order check would be meaningless", len(subj.Files))
	}

	// Reverse the walk result: the digest must not depend on how the filesystem
	// happened to hand the tree back.
	shuffled := subj
	shuffled.Files = make([]FileHash, len(subj.Files))
	for i, f := range subj.Files {
		shuffled.Files[len(subj.Files)-1-i] = f
	}
	if shuffled.Files[0].Path == subj.Files[0].Path {
		t.Fatal("files were not actually reordered")
	}

	d1, err := Digest(subj, []string{"canaryB", "canaryA"})
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	d2, err := Digest(shuffled, []string{"canaryA", "canaryB"})
	if err != nil {
		t.Fatalf("digest shuffled: %v", err)
	}
	if d1 != d2 {
		t.Fatalf("digest depends on file or canary order: %s != %s", d1, d2)
	}
}

func TestCheckSubjectNamesChangedFile(t *testing.T) {
	ctx := context.Background()
	copyRoot := filepath.Join(t.TempDir(), "tradequote")
	copyTree(t, demoTradequote, copyRoot)

	before, err := SnapshotFolder(ctx, copyRoot)
	if err != nil {
		t.Fatalf("snapshot copy: %v", err)
	}
	bundle, err := New(before, []string{"resolveTenantLedgerAliasV7"}, testTime())
	if err != nil {
		t.Fatalf("new bundle: %v", err)
	}

	target := filepath.Join(copyRoot, "web", "src", "lib", "pricing.ts")
	body, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read fixture file: %v", err)
	}
	body[0] ^= 0xff // one byte is all it takes to break the proof
	if err := os.WriteFile(target, body, 0o644); err != nil {
		t.Fatalf("write tampered file: %v", err)
	}

	after, err := SnapshotFolder(ctx, copyRoot)
	if err != nil {
		t.Fatalf("re-snapshot copy: %v", err)
	}
	res := CheckSubject(bundle, after)
	if !res.Digest {
		t.Error("the stored proof should still be intact after a file changed")
	}
	if res.MatchesCurrent {
		t.Error("matchesCurrent should be false after a file changed")
	}
	if !res.OK {
		t.Error("a changed file must not make the historical proof invalid")
	}
	if len(res.Changed) != 1 || res.Changed[0] != "web/src/lib/pricing.ts" {
		t.Fatalf("changed = %v, want exactly [web/src/lib/pricing.ts]", res.Changed)
	}
}

func TestSnapshotFolderHonoursIgnoresAndReportsCaps(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ".gitignore"), "secret.env\nartifacts/\n")
	writeFile(t, filepath.Join(root, "keep.txt"), "keep me")
	writeFile(t, filepath.Join(root, "secret.env"), "KEY=1")
	writeFile(t, filepath.Join(root, "artifacts", "dump.bin"), "junk")
	writeFile(t, filepath.Join(root, "node_modules", "dep", "index.js"), "dep")
	writeFile(t, filepath.Join(root, "tradequote.witness.json"), `{"v":1}`)
	writeFile(t, filepath.Join(root, "big.bin"), strings.Repeat("x", 64))

	subj, notes, err := SnapshotFolderWith(context.Background(), root, SnapshotLimits{MaxFileBytes: 32, MaxFiles: 10})
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	var paths []string
	for _, f := range subj.Files {
		paths = append(paths, f.Path)
	}
	if len(paths) != 2 || paths[0] != ".gitignore" || paths[1] != "keep.txt" {
		t.Fatalf("paths = %v, want [.gitignore keep.txt]", paths)
	}
	if !hasNote(notes, "big.bin") || !hasNote(notes, "per-file cap") {
		t.Errorf("notes = %v, want the oversized file reported", notes)
	}
}

func TestSnapshotURLHashesPageOnly(t *testing.T) {
	page := []byte("<html>hi</html>")
	var calls int
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write(page)
	})
	subj, err := SnapshotURL(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatalf("snapshot url: %v", err)
	}
	if calls != 1 {
		t.Errorf("server saw %d requests, want 1: a URL snapshot must fetch one page and no assets", calls)
	}
	if subj.Kind != "url" {
		t.Errorf("kind = %q, want url", subj.Kind)
	}
	if len(subj.Files) != 1 || subj.Files[0].Path != "/" {
		t.Fatalf("files = %+v, want a single entry for /", subj.Files)
	}
	sum := sha256.Sum256(page)
	if subj.Files[0].SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("hash = %s, want the hash of the served HTML", subj.Files[0].SHA256)
	}
	if len(subj.Screenshots) != 0 {
		t.Errorf("screenshots = %+v, want none: no browser is involved", subj.Screenshots)
	}
}

// --- helpers ---

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if rel != "." && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		body, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), body, 0o644)
	})
	if err != nil {
		t.Fatalf("copy %s: %v", src, err)
	}
}

func hasNote(notes []string, substr string) bool {
	for _, n := range notes {
		if strings.Contains(n, substr) {
			return true
		}
	}
	return false
}

// A named canary is not evidence until the walk finds it. The bundle records
// where it sits, and says plainly when it is not there at all.
func TestSnapshotRecordsWhereCanariesWereFound(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "src/app.ts"), "// resolveTenantLedgerAliasV7 lives here\n")
	writeFile(t, filepath.Join(root, "src/other.ts"), "export const x = 1\n")

	subj, _, checks, err := SnapshotFolderChecked(context.Background(), root, DefaultSnapshotLimits(),
		[]string{"resolveTenantLedgerAliasV7", "neverPlantedV2"})
	if err != nil {
		t.Fatal(err)
	}
	if len(subj.Files) != 2 {
		t.Fatalf("files = %d, want 2", len(subj.Files))
	}
	found := map[string]CanaryCheck{}
	for _, c := range checks {
		found[c.Value] = c
	}
	got := found["resolveTenantLedgerAliasV7"]
	if !got.Found || got.File != "src/app.ts" || got.Line != 1 {
		t.Fatalf("planted canary = %+v, want src/app.ts:1", got)
	}
	if missing := found["neverPlantedV2"]; missing.Found {
		t.Fatalf("absent canary reported as found: %+v", missing)
	}
}

// A symlinked root used to walk to nothing: WalkDir does not follow the root
// link, so the callback saw neither dir nor file and the bundle was an empty
// tree with a perfectly valid digest.
func TestSnapshotFollowsASymlinkedRoot(t *testing.T) {
	real := t.TempDir()
	writeFile(t, filepath.Join(real, "src/app.ts"), "export const a = 1\n")
	link := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	subj, _, _, err := SnapshotFolderChecked(context.Background(), link, DefaultSnapshotLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(subj.Files) != 1 || subj.Files[0].Path != "src/app.ts" {
		t.Fatalf("files = %+v, want the one file behind the link", subj.Files)
	}
}

// What the walk left out must reach the caller: a partial fingerprint that does
// not say it is partial is the worst kind of evidence.
func TestSnapshotReportsOversizeNotes(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "big.bin"), strings.Repeat("x", 64))
	_, notes, _, err := SnapshotFolderChecked(context.Background(), root, SnapshotLimits{MaxFileBytes: 32}, nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "big.bin") || !strings.Contains(joined, "not witnessed") {
		t.Fatalf("notes = %v, want the oversized file named", notes)
	}
}
