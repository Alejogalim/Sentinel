package dragnet

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// precisionCorpusDir holds one tree per case. Each tree has an expect.json.
const precisionCorpusDir = "testdata/precision"

// precisionCheck names a finding by file and, when set, category and severity.
// An empty Category or Severity matches any value.
type precisionCheck struct {
	File     string `json:"file"`
	Category string `json:"category,omitempty"`
	Severity string `json:"severity,omitempty"`
}

func (c precisionCheck) matches(f Finding) bool {
	return f.Location.File == c.File &&
		(c.Category == "" || string(f.Category) == c.Category) &&
		(c.Severity == "" || string(f.Severity) == c.Severity)
}

// precisionExpect is one case's expectations. Wave 2 marks a case whose
// expectations need the scan-path wiring; it runs only with
// SENTINEL_PRECISION_ALL=1.
type precisionExpect struct {
	Wave        int              `json:"wave,omitempty"`
	MustFind    []precisionCheck `json:"mustFind"`
	MustNotFind []precisionCheck `json:"mustNotFind"`
}

func TestPrecisionCorpus(t *testing.T) {
	entries, err := os.ReadDir(precisionCorpusDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		t.Run(e.Name(), func(t *testing.T) {
			dir := filepath.Join(precisionCorpusDir, e.Name())
			raw, err := os.ReadFile(filepath.Join(dir, "expect.json"))
			if err != nil {
				t.Fatal(err)
			}
			var exp precisionExpect
			if err := json.Unmarshal(raw, &exp); err != nil {
				t.Fatalf("expect.json: %v", err)
			}
			if exp.Wave == 2 && os.Getenv("SENTINEL_PRECISION_ALL") != "1" {
				t.Skip("wave 2: needs scan-path wiring; run with SENTINEL_PRECISION_ALL=1")
			}
			rep, err := ScanFolder(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range exp.MustFind {
				found := false
				for _, f := range rep.Findings {
					if c.matches(f) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("missing finding %+v", c)
				}
			}
			for _, c := range exp.MustNotFind {
				for _, f := range rep.Findings {
					if c.matches(f) {
						t.Errorf("unexpected finding %s %s at %s", f.Severity, f.Category, f.Location)
					}
				}
			}
		})
	}
}
