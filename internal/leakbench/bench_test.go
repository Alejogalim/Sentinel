package leakbench

import (
	"encoding/json"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// benchOnce shares one seed-1 run across the gate tests.
var benchOnce = sync.OnceValues(func() (Report, error) {
	return Run(Options{Seed: 1})
})

func benchReport(t *testing.T) Report {
	t.Helper()
	rep, err := benchOnce()
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return rep
}

func loadGates(t *testing.T) Gates {
	t.Helper()
	var g Gates
	readJSONFile(t, gatesFile, &g)
	return g
}

func loadKnownGaps(t *testing.T) KnownGaps {
	t.Helper()
	var k KnownGaps
	readJSONFile(t, knownGapFile, &k)
	return k
}

func readJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v (regenerate with LEAKBENCH_REGEN=1)", path, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
}

// TestRegenerateGates rewrites testdata/thresholds.json and known_gaps.json
// from a real run. It is skipped unless LEAKBENCH_REGEN=1, so the gates only
// change when someone asks for it.
func TestRegenerateGates(t *testing.T) {
	if os.Getenv("LEAKBENCH_REGEN") != "1" {
		t.Skip("set LEAKBENCH_REGEN=1 to regenerate testdata gates")
	}
	if _, err := WriteGates("testdata", 1); err != nil {
		t.Fatalf("write gates: %v", err)
	}
}

func TestInjectionRecallRealistic(t *testing.T) {
	rep := benchReport(t)
	g := loadGates(t)
	if rep.Realistic.N == 0 {
		t.Fatal("no realistic positives planted")
	}
	if rep.Realistic.Recall < g.RecallMin {
		t.Errorf("realistic recall %.3f below floor %.2f", rep.Realistic.Recall, g.RecallMin)
	}
	for _, row := range rep.ByVariant {
		v, ok := variantByID(row.Key)
		if !ok || v.Tier != TierRealistic {
			continue
		}
		if row.Recall < g.VariantRecallMin {
			t.Errorf("variant %s recall %.3f below floor %.2f", row.Key, row.Recall, g.VariantRecallMin)
		}
	}
}

func TestInjectionNegativeTwins(t *testing.T) {
	rep := benchReport(t)
	g := loadGates(t)
	if rep.Realistic.Twins == 0 {
		t.Fatal("no realistic twins planted")
	}
	if rep.Realistic.FPR > g.FPRMax {
		t.Errorf("realistic twin false-positive rate %.4f above ceiling %.2f", rep.Realistic.FPR, g.FPRMax)
	}
}

// TestKnownGapsExact pins the scanner's current misses and false positives.
// Any drift in either direction fails, so a fix shows up as an intentional
// edit to known_gaps.json rather than going unnoticed.
func TestKnownGapsExact(t *testing.T) {
	rep := benchReport(t)
	kg := loadKnownGaps(t)
	if !slices.Equal(rep.Misses, kg.Misses) {
		t.Errorf("misses drifted:\n  new:   %v\n  fixed: %v",
			diff(rep.Misses, kg.Misses), diff(kg.Misses, rep.Misses))
	}
	if !slices.Equal(rep.FalsePos, kg.FalsePositives) {
		t.Errorf("false positives drifted:\n  new:   %v\n  fixed: %v",
			diff(rep.FalsePos, kg.FalsePositives), diff(kg.FalsePositives, rep.FalsePos))
	}
}

// diff returns the elements of a that are not in b.
func diff(a, b []string) []string {
	var out []string
	for _, s := range a {
		if !slices.Contains(b, s) {
			out = append(out, s)
		}
	}
	return out
}

// TestThresholdsCurrent fails when testdata/thresholds.json no longer matches
// what the tune split derives from a fresh run.
func TestThresholdsCurrent(t *testing.T) {
	rep := benchReport(t)
	if got, want := loadGates(t), DeriveGates(rep); got != want {
		t.Errorf("thresholds.json is stale: have %+v, run derives %+v (regenerate with LEAKBENCH_REGEN=1)", got, want)
	}
}

// TestEvasionTierReportedNotGated checks the evasion tier appears in the report
// for every registered variant, and has no floor in the gates file.
func TestEvasionTierReportedNotGated(t *testing.T) {
	rep := benchReport(t)
	if rep.Evasion.N == 0 {
		t.Fatal("no evasion positives reported")
	}
	reported := map[string]bool{}
	for _, row := range rep.ByVariant {
		reported[row.Key] = true
	}
	for _, v := range allVariants() {
		if v.Tier == TierEvasion && !reported[v.ID] {
			t.Errorf("evasion variant %s missing from report", v.ID)
		}
	}
	var raw map[string]any
	readJSONFile(t, gatesFile, &raw)
	for key := range raw {
		if strings.Contains(strings.ToLower(key), "evasion") {
			t.Errorf("gates file gates the evasion tier via key %q", key)
		}
	}
}

func TestGeneratorDeterministic(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	leaksA, err := Tree(a, 7, allVariants())
	if err != nil {
		t.Fatal(err)
	}
	leaksB, err := Tree(b, 7, allVariants())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(leaksA, leaksB) {
		t.Error("same seed produced different answer keys")
	}
	if !reflect.DeepEqual(readTree(t, a), readTree(t, b)) {
		t.Error("same seed produced different files")
	}
	c := t.TempDir()
	if _, err := Tree(c, 8, allVariants()); err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(readTree(t, a), readTree(t, c)) {
		t.Error("different seeds produced identical trees")
	}
}

// readTree maps each file's root-relative path to its bytes.
func readTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		b, err := os.ReadFile(p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestWilson(t *testing.T) {
	cases := []struct {
		k, n int
		want float64
	}{
		{0, 0, 0},
		{0, 10, 0},
		{10, 10, 0.7225}, // n/(n+z^2) at k=n
		{5, 10, 0.2366},  // standard 95% Wilson value for 5/10
	}
	for _, c := range cases {
		if got := wilsonLo(c.k, c.n); math.Abs(got-c.want) > 1e-3 {
			t.Errorf("wilsonLo(%d,%d) = %.4f, want %.4f", c.k, c.n, got, c.want)
		}
	}
}

// TestNoProviderLiteralsInTestdata keeps provider-shaped credentials out of the
// committed fixtures. The planted values are built at runtime and only exist
// in scratch trees.
func TestNoProviderLiteralsInTestdata(t *testing.T) {
	shapes := []*regexp.Regexp{
		regexp.MustCompile(`sk-[A-Za-z0-9_-]{20,}`),
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`(ghp|gho|ghs|ghr|ghu)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}`),
		regexp.MustCompile(`AIza[0-9A-Za-z_-]{30,}`),
		regexp.MustCompile(`(sk|rk)_live_[A-Za-z0-9]{16,}`),
	}
	err := filepath.WalkDir("testdata", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, re := range shapes {
			if re.Match(b) {
				t.Errorf("%s contains a provider-shaped literal (%s)", p, re)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestHarnessCatchesRuleRemoval is not implemented: dragnet's secretRules is
// unexported, so this package cannot remove a rule to prove the harness notices.
func TestHarnessCatchesRuleRemoval(t *testing.T) {
	t.Skip("secretRules is unexported in dragnet; a rule-removal mutation needs a test hook there")
}
