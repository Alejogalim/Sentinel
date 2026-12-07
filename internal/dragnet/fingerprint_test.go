package dragnet

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestFingerprintHasTwelveHexChars(t *testing.T) {
	fp := Fingerprint(Finding{Category: CatSecret, Location: Location{File: "src/a.ts"}, Evidence: "x"})
	if len(fp) != 12 {
		t.Fatalf("fingerprint %q is %d chars, want 12", fp, len(fp))
	}
	for _, c := range fp {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			t.Fatalf("fingerprint %q is not lowercase hex", fp)
		}
	}
}

func TestFingerprintStableAcrossRescan(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	body := `export const OPENAI_API_KEY = "sk-proj-Xa8Kd2Lm9Qp4Rt7Vw1Yz6Nb3"` + "\n"
	if err := os.WriteFile(filepath.Join(src, "config.ts"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	ids := func() []string {
		rep, err := ScanFolder(context.Background(), root)
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Findings) == 0 {
			t.Fatal("fixture produced no findings")
		}
		out := make([]string, 0, len(rep.Findings))
		for _, f := range rep.Findings {
			out = append(out, Fingerprint(f))
		}
		return out
	}
	first, second := ids(), ids()
	if len(first) != len(second) {
		t.Fatalf("re-scan changed the finding count: %d then %d", len(first), len(second))
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("finding %d fingerprint changed across re-scan: %s then %s", i, first[i], second[i])
		}
	}
}

func TestFingerprintDiffersWhenEvidenceDiffers(t *testing.T) {
	base := Finding{Category: CatSecret, Location: Location{File: "src/a.ts", Line: 1}, Evidence: "key-one"}
	other := base
	other.Evidence = "key-two"
	if Fingerprint(base) == Fingerprint(other) {
		t.Fatal("different evidence produced the same fingerprint")
	}
	moved := base
	moved.Location.Line = 9
	if Fingerprint(base) != Fingerprint(moved) {
		t.Fatal("a line move alone changed the fingerprint; the id would not survive an edit above the leak")
	}
}
