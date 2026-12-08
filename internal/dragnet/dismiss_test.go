package dragnet

import "testing"

// TestApplyDismissalsDropsByFingerprintAndRescores: a dismissed finding leaves the
// report even when its line moved (the fingerprint has no line), survivors keep
// their F-numbers, the score is recomputed, and the input is not modified.
func TestApplyDismissalsDropsByFingerprintAndRescores(t *testing.T) {
	critical := Finding{ID: "F-001", Severity: Critical, Category: CatSecret, Location: Location{File: "src/keys.js", Line: 3}, Evidence: "AKIA…"}
	high := Finding{ID: "F-002", Severity: High, Category: CatPrompt, Location: Location{File: "src/prompt.ts", Line: 9}, Evidence: "system prompt"}
	medium := Finding{ID: "F-003", Severity: Medium, Category: CatDebug, Location: Location{File: "src/cli.ts", Line: 12}, Evidence: "console.log"}
	rep := Report{Target: "/tmp/horus", Kind: "folder", Score: Score([]Finding{critical, high, medium}), Findings: []Finding{critical, high, medium}}

	// The same high finding, reported on another line by a later scan.
	movedHigh := high
	movedHigh.Location.Line = 40
	moved := Report{Findings: []Finding{critical, movedHigh, medium}}
	dismissed := map[string]bool{Fingerprint(high): true}

	got := ApplyDismissals(moved, dismissed)
	if len(got.Findings) != 2 || got.Findings[0].ID != "F-001" || got.Findings[1].ID != "F-003" {
		t.Fatalf("kept %+v, want F-001 and F-003 with their ids", got.Findings)
	}
	if want := Score([]Finding{critical, medium}); got.Score != want {
		t.Fatalf("score = %d, want %d (scored from the survivors)", got.Score, want)
	}
	if len(moved.Findings) != 3 {
		t.Fatalf("input report was modified: %d findings", len(moved.Findings))
	}

	if none := ApplyDismissals(rep, nil); len(none.Findings) != 3 || none.Score != rep.Score {
		t.Fatalf("no dismissals changed the report: %d findings, score %d", len(none.Findings), none.Score)
	}
}
