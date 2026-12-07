package store

import (
	"context"
	"testing"
	"time"
)

func TestSaveEvidence(t *testing.T) {
	st, appID, runID := queueFixture(t)
	ctx := context.Background()

	id, err := st.SaveEvidence(ctx, Evidence{
		AppID: appID, RunID: runID, Fingerprint: "fp1",
		Baseline: "GET /s?q=abc → 200, 1247 bytes",
		Payload:  "GET /s?q=vnt' AND '1'='2 → 200, 1198 bytes",
		Delta:    "the body differs by the truth of a condition the caller wrote",
		Replay:   "curl 'http://127.0.0.1:8091/s?q=vnt%27+AND+%271%27%3D%272'",
	})
	if err != nil {
		t.Fatalf("SaveEvidence: %v", err)
	}
	if id == 0 {
		t.Fatal("no id")
	}

	got, err := st.EvidenceFor(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := got["fp1"]
	if !ok {
		t.Fatalf("evidence for fp1 missing: %+v", got)
	}
	if e.Verdict != TierFirm {
		t.Errorf("verdict = %q, want firm: proven is earned by a replay", e.Verdict)
	}
	if e.Replayed {
		t.Error("a fresh claim is marked replayed")
	}
	if e.Delta == "" || e.Replay == "" {
		t.Errorf("evidence lost its proof: %+v", e)
	}
}

// A finding without a delta is two exchanges with nothing between them.
func TestSaveEvidenceNeedsADelta(t *testing.T) {
	st, appID, runID := queueFixture(t)
	ctx := context.Background()
	for _, c := range []struct {
		why string
		e   Evidence
	}{
		{"no delta", Evidence{AppID: appID, RunID: runID, Fingerprint: "fp", Baseline: "a", Payload: "b"}},
		{"no fingerprint", Evidence{AppID: appID, RunID: runID, Delta: "x"}},
		{"no app", Evidence{RunID: runID, Fingerprint: "fp", Delta: "x"}},
		{"no run", Evidence{AppID: appID, Fingerprint: "fp", Delta: "x"}},
		{"bad verdict", Evidence{AppID: appID, RunID: runID, Fingerprint: "fp", Delta: "x", Verdict: "great"}},
	} {
		if _, err := st.SaveEvidence(ctx, c.e); err == nil {
			t.Errorf("%s: the evidence was accepted", c.why)
		}
	}
}

// Only the Verifier moves a claim to proven.
func TestSetVerdict(t *testing.T) {
	st, appID, runID := queueFixture(t)
	ctx := context.Background()
	if _, err := st.SaveEvidence(ctx, Evidence{
		AppID: appID, RunID: runID, Fingerprint: "fp",
		Baseline: "a", Payload: "b", Delta: "differs", Replay: "curl x",
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.SetVerdict(ctx, runID, "fp", TierProven, "the replay produced the same difference", true); err != nil {
		t.Fatalf("SetVerdict: %v", err)
	}
	got, _ := st.EvidenceFor(ctx, runID)
	if got["fp"].Verdict != TierProven || !got["fp"].Replayed {
		t.Errorf("evidence = %+v, want proven and replayed", got["fp"])
	}
	if got["fp"].VerifierNote == "" {
		t.Error("the Verifier's reason was not kept")
	}

	// A downgrade is the same operation: the Verifier may disagree.
	if err := st.SetVerdict(ctx, runID, "fp", TierTentative, "the replay did not reproduce it", false); err != nil {
		t.Fatal(err)
	}
	got, _ = st.EvidenceFor(ctx, runID)
	if got["fp"].Verdict != TierTentative {
		t.Errorf("verdict = %q, want tentative", got["fp"].Verdict)
	}

	if err := st.SetVerdict(ctx, runID, "fp", "great", "", false); err == nil {
		t.Error("an unknown verdict was accepted")
	}
	if err := st.SetVerdict(ctx, runID, "nope", TierProven, "", true); err == nil {
		t.Error("an unknown fingerprint was accepted")
	}
}

// The newest evidence for a fingerprint wins: a re-probe after a fix replaces
// the old proof instead of fighting it.
func TestEvidenceKeepsTheNewest(t *testing.T) {
	st, appID, runID := queueFixture(t)
	ctx := context.Background()
	for i, delta := range []string{"first", "second"} {
		if _, err := st.SaveEvidence(ctx, Evidence{
			AppID: appID, RunID: runID, Fingerprint: "fp",
			Baseline: "a", Payload: "b", Delta: delta,
			Created: time.Now().UTC().Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := st.EvidenceFor(ctx, runID)
	if got["fp"].Delta != "second" {
		t.Errorf("delta = %q, want the newest", got["fp"].Delta)
	}
}

func TestCoverage(t *testing.T) {
	st, appID, runID := queueFixture(t)
	ctx := context.Background()
	if err := st.AddCoverage(ctx, appID, runID, []Coverage{
		{Kind: "route", State: CovDiscovered, Detail: "41 routes"},
		{Kind: "route", State: CovReached, Detail: "38 routes"},
		{Kind: "route", State: CovSkipped, Detail: "3 routes behind a role we did not have"},
		{Kind: "identity", State: CovExercised, Detail: "anonymous"},
		{Kind: "identity", State: CovExercised, Detail: "user A"},
		{Kind: "identity", State: CovExercised, Detail: "user B"},
	}); err != nil {
		t.Fatalf("AddCoverage: %v", err)
	}
	got, err := st.CoverageFor(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	// One row per kind+state, counted.
	found := map[string]int{}
	for _, c := range got {
		found[c.Kind+"/"+c.State] = c.Count
	}
	if found["route/"+CovDiscovered] != 1 || found["route/"+CovReached] != 1 {
		t.Errorf("coverage = %+v", found)
	}
	if found["identity/"+CovExercised] != 3 {
		t.Errorf("identities = %d, want 3", found["identity/"+CovExercised])
	}
	// Sorted, so a report does not shuffle between runs.
	for i := 1; i < len(got); i++ {
		if got[i-1].Kind > got[i].Kind {
			t.Errorf("coverage is not sorted: %s before %s", got[i-1].Kind, got[i].Kind)
		}
	}
}

func TestAddCoverageValidates(t *testing.T) {
	st, appID, runID := queueFixture(t)
	ctx := context.Background()
	if err := st.AddCoverage(ctx, appID, runID, []Coverage{{State: CovReached}}); err == nil {
		t.Error("an entry with no kind was accepted")
	}
	if err := st.AddCoverage(ctx, appID, runID, []Coverage{{Kind: "route"}}); err == nil {
		t.Error("an entry with no state was accepted")
	}
	if err := st.AddCoverage(ctx, appID, runID, []Coverage{{Kind: "route", State: "maybe"}}); err == nil {
		t.Error("an unknown state was accepted: the ledger has a fixed vocabulary")
	}
}
