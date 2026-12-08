package dragnet

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// copyDemoTree copies a demo folder into t.TempDir(), skipping the folders a
// scan never reads. The demo itself is never written.
func copyDemoTree(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if rel != "." && (d.Name() == "node_modules" || d.Name() == "dist" || d.Name() == ".git") {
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
		t.Fatal(err)
	}
	return dst
}

// rulesModule has four cut-offs and three distinct rates, and no keyword the
// keyword rules look for.
const rulesModule = `export function quote(qty: number, rate: number): number {
  if (qty >= 500) return rate * 0.07
  if (qty >= 100) return rate * 0.04
  if (qty >= 25) return rate * 0.015
  if (qty < 5) return rate
  return rate
}
`

func onlyLogic(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Category == CatLogic {
			out = append(out, f)
		}
	}
	return out
}

func TestDecisionTableFlagsAModuleOnce(t *testing.T) {
	root := writeTree(t, map[string]string{
		"src/rules.ts":  rulesModule,
		"src/quote.tsx": "export default function Quote() { return <b>{0.07}</b> }\n" + rulesModule,
	})
	rep, err := ScanFolder(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	got := onlyLogic(rep.Findings)
	if len(got) != 1 {
		t.Fatalf("logic findings = %+v, want exactly one (rules.ts; the .tsx is not a table)", got)
	}
	f := got[0]
	if f.Location.File != "src/rules.ts" || f.Location.Line != 2 || !f.Autofix || f.Severity != High {
		t.Fatalf("finding = %+v, want High autofix at src/rules.ts:2", f)
	}
	if f.Evidence != "decision table: 4 thresholds, 3 rates" {
		t.Fatalf("evidence = %q", f.Evidence)
	}
}

func TestDecisionTableNeedsBothBars(t *testing.T) {
	// Three cut-offs and three rates: one short of the threshold bar.
	short := "export function f(q: number) {\n  if (q >= 500) return 0.07\n  if (q >= 100) return 0.04\n  if (q >= 25) return 0.015\n  return 0\n}\n"
	if got := decisionTableFindings("src/short.ts", short, func(int) Location { return Location{} }); got != nil {
		t.Fatalf("3 thresholds flagged: %+v", got)
	}
	// Four cut-offs and two rates: one short of the rate bar.
	few := "export function f(q: number) {\n  if (q >= 500) return 0.07\n  if (q >= 100) return 0.04\n  if (q >= 25) return 1\n  if (q < 5) return 2\n  return 0\n}\n"
	if got := decisionTableFindings("src/few.ts", few, func(int) Location { return Location{} }); got != nil {
		t.Fatalf("2 rates flagged: %+v", got)
	}
	if got := decisionTableFindings("src/rules.js", "const x = 1\n", func(int) Location { return Location{} }); got != nil {
		t.Fatal("a module with no export is not a table")
	}
}

func TestDecisionTableSkipsServerAndBuildOutput(t *testing.T) {
	for _, rel := range []string{"server/rules.ts", "dist/assets/rules.js", "src/rules.min.js", "src/rules.tsx"} {
		if got := decisionTableFindings(rel, rulesModule, func(int) Location { return Location{} }); got != nil {
			t.Fatalf("%s flagged: %+v", rel, got)
		}
	}
}

func TestDecisionTableDoesNotDoubleFlagKeywordLogic(t *testing.T) {
	// The keyword pricing rule already names this file, so the table stays quiet.
	text := "const total = subtotal - discount * subtotal + freight + tax * subtotal\n" + rulesModule
	root := writeTree(t, map[string]string{"src/pricing.ts": text})
	rep, err := ScanFolder(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	got := onlyLogic(rep.Findings)
	if len(got) != 1 || got[0].Evidence != "pricing engine" {
		t.Fatalf("logic findings = %+v, want the keyword finding alone", got)
	}
}

func TestDecisionTableHookIsSwitchable(t *testing.T) {
	root := writeTree(t, map[string]string{"src/rules.ts": rulesModule})
	decisionTables = false
	t.Cleanup(func() { decisionTables = true })
	rep, err := ScanFolder(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if got := onlyLogic(rep.Findings); len(got) != 0 {
		t.Fatalf("hook off still produced %+v", got)
	}
}

// The rule must not change an existing demo's scan: StudyForge has the same
// finding count with the decision table on and off.
func TestDecisionTableLeavesStudyForgeScanUnchanged(t *testing.T) {
	root := copyDemoTree(t, filepath.Join("..", "..", "demo", "studyforge"))
	scan := func(on bool) int {
		decisionTables = on
		t.Cleanup(func() { decisionTables = true })
		rep, err := ScanFolder(context.Background(), root)
		if err != nil {
			t.Fatal(err)
		}
		return len(rep.Findings)
	}
	with, without := scan(true), scan(false)
	if with != without {
		t.Fatalf("studyforge findings: %d with the decision table, %d without", with, without)
	}
	t.Logf("MEASURE: studyforge findings with decision table %d, without %d", with, without)
}

// Test, spec and declaration files hold assertions and types, not shipped
// rules, so the table rule never flags them.
func TestDecisionTableSkipsTestAndDeclarationFiles(t *testing.T) {
	for _, rel := range []string{
		"src/rules.test.ts",
		"src/rules.spec.js",
		"src/types/rules.d.ts",
		"src/__tests__/rules.ts",
		"src/test/rules.ts",
		"src/tests/rules.js",
	} {
		if got := decisionTableFindings(rel, rulesModule, func(int) Location { return Location{} }); got != nil {
			t.Fatalf("%s flagged: %+v", rel, got)
		}
	}
	// A file that only mentions "test" in its name is still shipped logic.
	if got := decisionTableFindings("src/testing-rules.ts", rulesModule, func(int) Location { return Location{} }); got == nil {
		t.Fatal("src/testing-rules.ts is not a test file and was not flagged")
	}
}

// Seed records name the rule's words (ease, interval) beside decimal numbers, but
// they are data: the module that computes with them is the finding, not the file
// that only stores sample cards.
func TestSeedRecordsAreNotALogicRule(t *testing.T) {
	var seed strings.Builder
	seed.WriteString("export type Grade = \"again\" | \"hard\" | \"good\" | \"easy\"\nexport type Card = { interval: number; ease: number }\nconst cards: Card[] = [\n")
	for i := 0; i < 5; i++ {
		seed.WriteString("  {\n    interval: 3,\n    ease: 2.36,\n  },\n")
	}
	seed.WriteString("]\n")
	loc := func(l int) Location { return Location{File: "db.ts", Line: l} }
	if got := logicFindings(seed.String(), loc); len(got) != 0 {
		t.Errorf("seed data reported as a rule: %+v", got)
	}

	rule := "export type Grade = \"again\" | \"hard\" | \"good\" | \"easy\"\nexport function next(interval: number, ease: number) {\n  return interval * ease\n}\n"
	if got := logicFindings(rule, loc); len(got) != 1 {
		t.Errorf("the scheduling module was not reported: %+v", got)
	}
}
