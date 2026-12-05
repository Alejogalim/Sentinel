package dragnet

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These tests run against the real demo apps when they are up, and skip
// otherwise, so `go test ./...` stays green on a bare checkout.

func reachable(t *testing.T, url string) {
	t.Helper()
	c := &http.Client{Timeout: 2 * time.Second}
	res, err := c.Get(url)
	if err != nil {
		t.Skipf("%s not running (%v)", url, err)
	}
	res.Body.Close()
}

func byCategory(fs []Finding) map[Category]int {
	m := map[Category]int{}
	for _, f := range fs {
		m[f.Category]++
	}
	return m
}

// The T1 pass test: StudyForge's URL scan finds the four planted leaks.
func TestScanStudyForgeURL(t *testing.T) {
	reachable(t, "http://localhost:5174/")

	rep, err := ScanURL(context.Background(), "http://localhost:5174/")
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	got := byCategory(rep.Findings)
	for _, want := range []Category{CatSecret, CatLogic, CatSourcemap, CatPrompt} {
		if got[want] == 0 {
			t.Errorf("missing %s finding; got %v", want, got)
		}
	}
	if len(rep.Findings) > 10 {
		t.Errorf("too many findings (%d): the scan should not invent leaks\n%+v", len(rep.Findings), rep.Findings)
	}
	if rep.Score >= 40 || rep.Score <= 5 {
		t.Errorf("score %d is outside the range the demo expects for four leaks", rep.Score)
	}
	t.Logf("score=%d findings=%d %v", rep.Score, len(rep.Findings), got)
	for _, f := range rep.Findings {
		t.Logf("  %s %s %s | %s", f.ID, f.Severity, f.Category, f.Evidence)
	}
}

// The other half: Tradequote's folder scan finds the pricing engine that was
// deliberately copied into the client bundle.
func TestScanTradequoteFolder(t *testing.T) {
	root := filepath.Join("..", "..", "demo", "tradequote")
	rep, err := ScanFolder(context.Background(), root)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	found := false
	for _, f := range rep.Findings {
		if f.Category == CatLogic {
			found = true
		}
	}
	if !found {
		t.Fatalf("no logic_in_client finding in %s; got %v", root, byCategory(rep.Findings))
	}
	t.Logf("score=%d findings=%d %v", rep.Score, len(rep.Findings), byCategory(rep.Findings))
}

// A folder scan must not wander into node_modules or .git.
func TestScanFolderSkipsDependencies(t *testing.T) {
	root := filepath.Join("..", "..", "demo", "studyforge")
	rep, err := ScanFolder(context.Background(), root)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, f := range rep.Findings {
		if filepath.Base(filepath.Dir(f.Location.File)) == "node_modules" {
			t.Fatalf("scanned node_modules: %s", f.Location.File)
		}
	}
	t.Logf("files=%d findings=%d", rep.Files, len(rep.Findings))
}

// A folder scan is the source-only view: build output is generated, so counting
// it would duplicate every finding and offer fixes the next build undoes.
func TestScanStudyForgeFolderIsSourceOnly(t *testing.T) {
	rep, err := ScanFolder(context.Background(), filepath.Join("..", "..", "demo", "studyforge"))
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.Location.File, "dist/") {
			t.Fatalf("build output scanned: %s", f.Location.File)
		}
	}
	got := byCategory(rep.Findings)
	for _, want := range []Category{CatSecret, CatLogic, CatPrompt} {
		if got[want] == 0 {
			t.Errorf("missing %s; got %v", want, got)
		}
	}
	t.Logf("score=%d files=%d %v", rep.Score, rep.Files, got)
}
