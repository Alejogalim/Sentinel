package dragnet

import (
	"strings"
	"testing"
)

// A secret in a test or example file is capped at Medium, is never offered an
// automatic fix, and carries the review note exactly once.
func TestScopeSecretsCapsTestFileSecrets(t *testing.T) {
	cases := []struct {
		name string
		in   Severity
		want Severity
	}{
		{"critical is capped to medium", Critical, Medium},
		{"high is capped to medium", High, Medium},
		{"medium stays medium", Medium, Medium},
		{"low stays low", Low, Low},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := []Finding{{Category: CatSecret, Severity: tc.in, Autofix: true, Why: "A key is written in source."}}
			got := scopeSecrets(in, "src/app.test.ts")
			if len(got) != 1 {
				t.Fatalf("kept %d findings, want 1", len(got))
			}
			f := got[0]
			if f.Severity != tc.want {
				t.Errorf("severity = %s, want %s", f.Severity, tc.want)
			}
			if f.Autofix {
				t.Errorf("autofix = true, want false for a secret in a test file")
			}
			if n := strings.Count(f.Why, testFileNote); n != 1 {
				t.Errorf("review note appears %d times in Why %q, want once", n, f.Why)
			}
		})
	}
}

// Findings that are not secrets pass through a test file untouched.
func TestScopeSecretsLeavesOtherFindingsAlone(t *testing.T) {
	in := []Finding{{Category: CatDebug, Severity: High, Autofix: true, Why: "Debug output leaks internals."}}
	got := scopeSecrets(in, "src/app.test.ts")
	if len(got) != 1 {
		t.Fatalf("kept %d findings, want 1", len(got))
	}
	f := got[0]
	if f.Severity != High || !f.Autofix || f.Why != "Debug output leaks internals." {
		t.Errorf("non-secret finding changed: %+v", f)
	}
}

// Outside test and example paths a secret keeps its severity and its fix.
func TestScopeSecretsKeepsProductionSecrets(t *testing.T) {
	in := []Finding{{Category: CatSecret, Severity: Critical, Autofix: true, Why: "A key is written in source."}}
	got := scopeSecrets(in, "src/app.ts")
	if len(got) != 1 {
		t.Fatalf("kept %d findings, want 1", len(got))
	}
	f := got[0]
	if f.Severity != Critical || !f.Autofix || f.Why != "A key is written in source." {
		t.Errorf("production secret changed: %+v", f)
	}
}

// Through the real rule path, the same key is a fixable Critical in source and
// a reviewable Medium with no fix in a test file.
func TestWireTestFileSecretNeverAutofixes(t *testing.T) {
	line := `const key = "sk-proj-preview-demo-0123456789abcdef";`
	plain := analyzeFile("src/app.ts", line, KindCode, wireLoc)
	testFile := analyzeFile("src/app.test.ts", line, KindCode, wireLoc)
	if len(plain) == 0 || !plain[0].Autofix || plain[0].Severity != Critical {
		t.Fatalf("plain file: want a fixable critical secret, got %+v", plain)
	}
	if len(testFile) == 0 || wireCount(testFile, CatSecret) == 0 {
		t.Fatalf("test file: want a secret finding, got %+v", testFile)
	}
	if f := testFile[0]; f.Severity != Medium || f.Autofix {
		t.Errorf("test file secret = severity %s autofix %v, want medium and no autofix", f.Severity, f.Autofix)
	}
}
