package adversary

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// A finding whose payload no longer differs from the baseline is not a finding.
// This is the Verifier's whole job.
func TestVerifierDowngradesWhatDoesNotReplay(t *testing.T) {
	// The target answers the same thing to every request: a claim made against it
	// cannot reproduce.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>same</html>"))
	}))
	defer srv.Close()

	opts := Options{AllowRemote: true}
	s := newSim(Target{Kind: "url", URL: srv.URL}, opts)
	s.base = mustParse(t, srv.URL)

	f := Finding{
		Fingerprint: "fp", Title: "claim", Severity: High, Category: CatInjection,
		Location: Location{URL: srv.URL + "/s", Param: "q"}, Confidence: "confirmed",
		Inferred: true,
	}
	s.findings = []Finding{f}
	s.evidence["fp"] = Evidence{
		Baseline:   "GET /s?q=abc → 200",
		Payload:    "GET /s?q=vnt' → 200",
		Delta:      "the answers differ",
		Replay:     "curl ...",
		Verdict:    TierFirm,
		ReplayKind: ReplayGetParam,
	}

	res := s.verify(context.Background())
	if len(res) != 1 {
		t.Fatalf("verdicts = %d", len(res))
	}
	if res[0].Verdict != TierTentative {
		t.Errorf("verdict = %q, want tentative: the replay did not reproduce", res[0].Verdict)
	}
	if s.findings[0].Confidence != TierTentative {
		t.Errorf("finding confidence = %q", s.findings[0].Confidence)
	}
	if s.evidence["fp"].VerifierNote == "" {
		t.Error("the Verifier did not say why")
	}
}

// A claim whose difference still shows up keeps proven.
func TestVerifierKeepsWhatReplays(t *testing.T) {
	// A target that echoes the marker value and nothing else: the shape of a real
	// reflection, where the baseline is the same request with a benign value.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("q"), "vnt") {
			w.Write([]byte("<html>vnt<svg/onload=vnt></html>"))
			return
		}
		w.Write([]byte("<html>normal</html>"))
	}))
	defer srv.Close()

	s := newSim(Target{Kind: "url", URL: srv.URL}, Options{AllowRemote: true})
	s.base = mustParse(t, srv.URL)
	s.findings = []Finding{{
		Fingerprint: "fp", Title: "reflection", Severity: High, Category: CatInjection,
		Location: Location{URL: srv.URL + "/s?q=vnt", Param: "q"}, Confidence: "confirmed",
		Inferred: true,
	}}
	s.evidence["fp"] = Evidence{
		Baseline: "a", Payload: "b", Delta: "differs", Replay: "curl x",
		Verdict: TierFirm, ReplayKind: ReplayGetParam,
	}

	res := s.verify(context.Background())
	if res[0].Verdict != TierProven {
		t.Fatalf("verdict = %q (%s), want proven", res[0].Verdict, res[0].Note)
	}
	if !s.evidence["fp"].Replayed {
		t.Error("the evidence was not marked replayed")
	}
}

// A finding that claimed a difference but recorded no evidence cannot be
// presented as a vulnerability, however confident the check was.
func TestVerifierDowngradesAFindingWithNoEvidence(t *testing.T) {
	s := newSim(Target{Kind: "folder", Root: t.TempDir()}, Options{})
	s.findings = []Finding{{Fingerprint: "fp", Title: "static claim", Confidence: "confirmed", Inferred: true}}
	res := s.verify(context.Background())
	if res[0].Verdict != TierTentative {
		t.Errorf("verdict = %q, want tentative", res[0].Verdict)
	}
	if !strings.Contains(res[0].Note, "no differential evidence") {
		t.Errorf("note = %q", res[0].Note)
	}
}

// An observation needs no replay: reading the response once is the whole proof.
// A scanner that downgrades its own direct observations reports nothing with
// confidence, which is the same as reporting nothing.
func TestVerifierConfirmsADirectObservation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	s := newSim(Target{Kind: "url", URL: srv.URL}, Options{AllowRemote: true})
	s.base = mustParse(t, srv.URL)
	s.findings = []Finding{{
		Fingerprint: "fp", Title: "no CSP header", Confidence: TierFirm,
		Location: Location{URL: srv.URL}, Category: CatHeaders,
	}}

	res := s.verify(context.Background())
	if res[0].Verdict != TierProven {
		t.Fatalf("verdict = %q (%s), want confirmed", res[0].Verdict, res[0].Note)
	}
	if s.findings[0].Confidence != TierProven {
		t.Errorf("confidence = %q", s.findings[0].Confidence)
	}
	if res[0].Replayed {
		t.Error("an observation was marked replayed: nothing was re-sent")
	}
	if s.requests != 0 {
		t.Errorf("the Verifier spent %d request(s) on an observation", s.requests)
	}
}

// Evidence with no stated delta is a guess: the finding is tentative at birth.
func TestEvidenceNeedsADelta(t *testing.T) {
	s := newSim(Target{Kind: "url", URL: "http://127.0.0.1:1"}, Options{})
	f := Finding{Fingerprint: "fp", Title: "x", Confidence: "confirmed"}
	s.evidenceFor(&f, "a", "b", "   ", nil)
	if f.Confidence != TierTentative {
		t.Errorf("confidence = %q, want tentative", f.Confidence)
	}
	if _, ok := s.evidence["fp"]; ok {
		t.Error("evidence was recorded for a probe that stated no difference")
	}
}

// A replay must never print a credential into a report.
func TestReplayNeverPrintsTheSession(t *testing.T) {
	s := newSim(Target{Kind: "url", URL: "http://127.0.0.1:1"}, Options{
		Auth: Auth{Header: "Cookie", Value: "sid=super-secret"},
	})
	line := s.replayCurl("GET", "http://127.0.0.1:1/api", map[string]string{"Cookie": "sid=super-secret"}, "")
	if strings.Contains(line, "super-secret") {
		t.Fatalf("the replay printed the credential: %s", line)
	}
	if !strings.Contains(line, "$SENTINEL_SESSION") {
		t.Errorf("the replay does not name the session placeholder: %s", line)
	}
}

// The reserve survives a run that spends every working share: without it, a run
// ends with findings it cannot replay.
func TestRunKeepsEnoughToReplay(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>ok</html>"))
	}))
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL},
		Options{AllowRemote: true, MaxRequests: 40})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Requests > 40 {
		t.Errorf("spent %d over a cap of 40", rep.Requests)
	}
}

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
