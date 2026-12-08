package leakbench

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

// TestRealisticLeaksOnRecordedLine checks the answer key: every realistic
// positive's planted value sits on the line the key records.
func TestRealisticLeaksOnRecordedLine(t *testing.T) {
	dir := t.TempDir()
	leaks, err := Tree(dir, 7, realistic)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range leaks {
		if l.Twin {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(l.File)))
		if err != nil {
			t.Fatalf("%s: %v", l.ID, err)
		}
		line := strings.Split(string(body), "\n")[l.LineStart-1]
		if !strings.Contains(line, l.Marker) {
			t.Errorf("%s: planted value not on recorded line %d of %s", l.ID, l.LineStart, l.File)
		}
	}
}

// TestMatchOutcomes covers every outcome with synthetic findings: a hit, a
// demoted hit below MinSeverity, a miss, a silent twin and a twin that fires.
func TestMatchOutcomes(t *testing.T) {
	leaks := []Leak{
		{ID: "secret/a/x", File: "leaks/a/k.ts", LineStart: 3, LineEnd: 3, MinSeverity: "medium"},
		{ID: "secret/b/x", File: "leaks/b/k.ts", LineStart: 1, LineEnd: 1, MinSeverity: "high"},
		{ID: "secret/c/x", File: "leaks/c/k.ts", LineStart: 1, LineEnd: 1, MinSeverity: "medium"},
		{ID: "secret-twin/a/x", File: "twins/a/k.ts", Twin: true},
		{ID: "secret-twin/b/x", File: "twins/b/k.ts", Twin: true},
	}
	findings := []dragnet.Finding{
		{Category: dragnet.CatSecret, Severity: dragnet.High, Rule: "stripe", Location: dragnet.Location{File: "leaks/a/k.ts", Line: 3}},
		{Category: dragnet.CatSecret, Severity: dragnet.Low, Rule: "entropy", Location: dragnet.Location{File: "leaks/b/k.ts", Line: 1}},
		{Category: dragnet.CatLogic, Severity: dragnet.High, Location: dragnet.Location{File: "leaks/c/k.ts", Line: 1}},
		{Category: dragnet.CatSecret, Severity: dragnet.High, Rule: "aws", Location: dragnet.Location{File: "twins/b/k.ts", Line: 2}},
	}
	want := map[string]string{
		"secret/a/x":      OutcomeHit,
		"secret/b/x":      OutcomeDemoted,
		"secret/c/x":      OutcomeMiss,
		"secret-twin/a/x": OutcomeSilent,
		"secret-twin/b/x": OutcomeFalsePos,
	}
	for _, r := range Match(leaks, findings) {
		if r.Outcome != want[r.LeakID] {
			t.Errorf("%s: outcome %q, want %q", r.LeakID, r.Outcome, want[r.LeakID])
		}
	}
}
