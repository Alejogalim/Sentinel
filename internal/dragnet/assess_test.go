package dragnet

import (
	"slices"
	"testing"
	"time"
)

func measuredReport(fs ...Finding) Report {
	return Assess(Report{Kind: "folder", Coverage: Coverage{Files: 3}, Findings: fs})
}

func TestAssessNoFindingsIsClean(t *testing.T) {
	rep := measuredReport()
	if rep.Exposure == nil || *rep.Exposure != 0 || rep.Score != 100 {
		t.Fatalf("clean measured scan: exposure %v score %d, want 0 and 100", rep.Exposure, rep.Score)
	}
}

func TestAssessUnmeasuredHasNoExposure(t *testing.T) {
	folder := Assess(Report{Kind: "folder", Findings: []Finding{{Severity: Critical, Category: CatSecret}}})
	if folder.Exposure != nil || folder.ExposureOpen != nil || folder.Score != 0 {
		t.Fatalf("folder with no files read: exposure %v open %v score %d, want unmeasured", folder.Exposure, folder.ExposureOpen, folder.Score)
	}
	url := Assess(Report{Kind: "url", Coverage: Coverage{Files: 2, FetchFailed: true}})
	if url.Exposure != nil || url.Score != 0 {
		t.Fatalf("url that failed to fetch: exposure %v score %d, want unmeasured", url.Exposure, url.Score)
	}
}

func TestAssessUnfetchedScriptsKeepExposure(t *testing.T) {
	fs := []Finding{{Severity: High, Category: CatLogic}}
	withGap := Assess(Report{Kind: "url", Coverage: Coverage{Files: 2, Skipped: []Skip{{What: "linked scripts", Why: "could not be fetched", Count: 1}}}, Findings: fs})
	clean := Assess(Report{Kind: "url", Coverage: Coverage{Files: 2}, Findings: fs})
	if withGap.Exposure == nil || clean.Exposure == nil || *withGap.Exposure != *clean.Exposure {
		t.Fatalf("unfetched script changed exposure: %v, want %v", withGap.Exposure, clean.Exposure)
	}
}

// Adding a finding never lowers the exposure, and the order of findings does not
// change it.
func TestAssessMonotoneAndOrderIndependent(t *testing.T) {
	fs := []Finding{
		{Severity: Critical, Category: CatSecret, Rule: "OpenAI-style API key"},
		{Severity: High, Category: CatLogic},
		{Severity: Medium, Category: CatPrompt},
		{Severity: Low, Category: CatDebug},
	}
	prev := 0
	for i := range fs {
		e := *measuredReport(fs[:i+1]...).Exposure
		if e < prev {
			t.Fatalf("exposure fell from %d to %d after adding finding %d", prev, e, i+1)
		}
		prev = e
	}

	rev := slices.Clone(fs)
	slices.Reverse(rev)
	if got, want := *measuredReport(rev...).Exposure, prev; got != want {
		t.Fatalf("reversed order exposure %d, want %d", got, want)
	}
}

// Debug noise is capped: twenty console.log lines cannot read as a leak.
func TestAssessDebugNoiseCapped(t *testing.T) {
	var fs []Finding
	for range 20 {
		fs = append(fs, Finding{Severity: Low, Category: CatDebug})
	}
	if e := *measuredReport(fs...).Exposure; e > 5 {
		t.Fatalf("twenty debug lows: exposure %d, want at most 5", e)
	}
}

// Accepted findings still count toward the exposure but not the open exposure.
func TestAssessAcceptedCountsOnlyInExposure(t *testing.T) {
	rep := measuredReport(Finding{Severity: High, Category: CatLogic, Accepted: true})
	if *rep.Exposure == 0 {
		t.Fatalf("accepted high logic finding: exposure 0, want it counted")
	}
	if *rep.ExposureOpen != 0 {
		t.Fatalf("accepted finding leaked into open exposure %d", *rep.ExposureOpen)
	}
}

// Structural findings are reported but never scored.
func TestAssessStructuralNeverScored(t *testing.T) {
	rep := measuredReport(Finding{Severity: Low, Category: CatEndpoints})
	if rep.Structural != 1 {
		t.Fatalf("endpoint low: structural %d, want 1", rep.Structural)
	}
	if *rep.Exposure != 0 || rep.Score != 100 {
		t.Fatalf("structural finding scored: exposure %d score %d, want 0 and 100", *rep.Exposure, rep.Score)
	}
}

// The StudyForge demo as the scanner reports it: one critical secret with a named
// rule, one high logic, one high prompt, one high sourcemap, three debug lows.
// Exposure 77, Score 23 (see docs/dragnet-rules.md, Scoring).
func TestAssessGoldenStudyForge(t *testing.T) {
	rep := measuredReport(
		Finding{Severity: Critical, Category: CatSecret, Rule: "OpenAI-style API key"},
		Finding{Severity: High, Category: CatLogic},
		Finding{Severity: High, Category: CatPrompt},
		Finding{Severity: High, Category: CatSourcemap},
		Finding{Severity: Low, Category: CatDebug},
		Finding{Severity: Low, Category: CatDebug},
		Finding{Severity: Low, Category: CatDebug},
	)
	if *rep.Exposure != 77 || rep.Score != 23 {
		t.Fatalf("studyforge: exposure %d score %d, want 77 and 23", *rep.Exposure, rep.Score)
	}
}

// An accepted-risk dismissal stops counting once it expires.
func TestAcceptedRiskExpires(t *testing.T) {
	logic := Finding{Severity: High, Category: CatLogic, Location: Location{File: "web/pricing.ts", Line: 4}, Evidence: "pricing engine"}
	rep := Report{Kind: "folder", Coverage: Coverage{Files: 3}, Findings: []Finding{logic}}
	key := Fingerprint(logic)

	expired := ApplyDismissals(rep, map[string]Dismissal{key: {Kind: DismissAcceptedRisk, Expires: time.Now().Add(-time.Hour)}})
	if len(expired.Findings) != 1 || expired.Findings[0].Accepted {
		t.Fatalf("expired acceptance still accepted: %+v", expired.Findings)
	}

	live := ApplyDismissals(rep, map[string]Dismissal{key: {Kind: DismissAcceptedRisk, Expires: time.Now().Add(time.Hour)}})
	if !live.Findings[0].Accepted || *live.ExposureOpen != 0 || *live.Exposure == 0 {
		t.Fatalf("live acceptance: accepted %v open %v exposure %v", live.Findings[0].Accepted, *live.ExposureOpen, *live.Exposure)
	}
}
