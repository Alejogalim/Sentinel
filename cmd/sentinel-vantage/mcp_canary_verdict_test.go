package main

import (
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// marks builds a check result of n marks, each with the statuses given in order.
func marks(mode string, ran bool, reason string, statuses ...string) tripwire.CheckResult {
	res := tripwire.CheckResult{Mode: mode, Ran: ran, Reason: reason, Total: len(statuses)}
	for i, status := range statuses {
		res.Marks = append(res.Marks, tripwire.MarkCheck{
			Value:  "mark" + string(rune('A'+i)),
			Kind:   "function",
			Status: status,
		})
		if status == tripwire.StatusShipped || status == tripwire.StatusLive {
			res.Shipped++
		}
	}
	return res
}

// TestCanaryVerdictNeedsARealRun is the rule a source search must not break:
// closed only when the check actually measured a build (or a live fetch) and every
// mark was found in it. A result that did not run is cannot_verify, never closed.
func TestCanaryVerdictNeedsARealRun(t *testing.T) {
	cases := []struct {
		name string
		res  tripwire.CheckResult
		note string
		want string
	}{
		{
			name: "a build found every mark",
			res:  marks("build", true, "", tripwire.StatusShipped, tripwire.StatusShipped),
			want: "closed",
		},
		{
			name: "a live fetch found every mark",
			res:  marks("live", true, "", tripwire.StatusLive),
			want: "closed",
		},
		{
			name: "shipped statuses with no run are not closed",
			res:  marks("source", false, "the build did not run", tripwire.StatusShipped),
			want: "cannot_verify",
		},
		{
			name: "all in source and no build is closed_source_only with the reason",
			res:  marks("source", false, "the build was not requested", tripwire.StatusInSource),
			want: "closed_source_only",
		},
		{
			name: "the build ran and left the marks in source only",
			res:  marks("build", true, "", tripwire.StatusShipped, tripwire.StatusInSource),
			want: "still_open",
		},
		{
			name: "a live fetch that found nothing is still open",
			res:  marks("live", true, "", tripwire.StatusMissing),
			want: "still_open",
		},
		{
			name: "a check that never looked cannot be verified",
			res:  tripwire.CheckResult{Mode: "live", Total: 3, Reason: "the site could not be read"},
			want: "cannot_verify",
		},
		{
			name: "a mark missing from a real build is still open",
			res:  marks("build", true, "", tripwire.StatusShipped, tripwire.StatusMissing),
			want: "still_open",
		},
		{
			name: "no marks at all is never closed",
			res:  tripwire.CheckResult{Mode: "source", Total: 0},
			want: "still_open",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			verdict, detail, err := canaryVerdict(c.res, c.note)
			if err != nil {
				t.Fatalf("canaryVerdict: %v", err)
			}
			if verdict != c.want {
				t.Fatalf("verdict = %q (%s), want %q", verdict, detail, c.want)
			}
			if detail == "" {
				t.Fatal("no detail: a verdict has to say what it means")
			}
		})
	}
}

// TestCanaryVerdictNamesWhatIsOpen is the actionable half: a still_open verdict
// names the values, and a build that ran but dropped a mark says so in those
// words rather than blaming the source.
func TestCanaryVerdictNamesWhatIsOpen(t *testing.T) {
	res := marks("build", true, "", tripwire.StatusShipped, tripwire.StatusInSource, tripwire.StatusInSource)
	verdict, detail, err := canaryVerdict(res, "")
	if err != nil {
		t.Fatal(err)
	}
	if verdict != "still_open" {
		t.Fatalf("verdict = %q, want still_open", verdict)
	}
	if !strings.Contains(detail, "built but not in the output") {
		t.Errorf("detail = %q, want it to say the build dropped them", detail)
	}
	if !strings.Contains(detail, "markB") || !strings.Contains(detail, "markC") {
		t.Errorf("detail = %q, want it to name the marks a build dropped", detail)
	}

	missing := marks("source", false, "", tripwire.StatusMissing, tripwire.StatusMissing)
	verdict, detail, err = canaryVerdict(missing, "")
	if err != nil {
		t.Fatal(err)
	}
	if verdict != "still_open" || !strings.Contains(detail, "markA") || !strings.Contains(detail, "markB") {
		t.Fatalf("verdict/detail = %q/%q, want still_open naming both marks", verdict, detail)
	}
}

// TestCanaryVerdictClosedSourceOnlyUsesTheRealReason: when the route suppressed
// the build for a reason Check cannot know, that sentence is the one reported, not
// Check's generic "not requested".
func TestCanaryVerdictClosedSourceOnlyUsesTheRealReason(t *testing.T) {
	res := marks("source", false, "the build check was not requested", tripwire.StatusInSource)
	verdict, detail, err := canaryVerdict(res, "the build was not run because this folder is not under a --write root; ")
	if err != nil {
		t.Fatal(err)
	}
	if verdict != "closed_source_only" {
		t.Fatalf("verdict = %q, want closed_source_only", verdict)
	}
	if !strings.Contains(detail, "--write root") {
		t.Errorf("detail = %q, want the real reason the build did not run", detail)
	}
	if strings.Contains(detail, "not requested") {
		t.Errorf("detail = %q carries the check's generic reason over the real one", detail)
	}
}
