package adversary

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

// The evidence contract and the Verifier.
//
// A finding is a claim; a differential plus a successful replay is a proof. The
// engine used to report findings the moment a probe matched, which is how
// scanners earn the reputation they have: the claim is right often enough to be
// useful and wrong often enough to be ignored.
//
// Two pieces fix that:
//
//   - Evidence: the baseline exchange, the payload exchange, the attributable
//     difference between them, and one command that reproduces the payload.
//   - Verifier: an agent that does nothing but re-run that replay. It may keep a
//     finding proven, or downgrade it. It cannot create one, and it never
//     explores, which is what bounds its authority over the truth.
//
// The tier decides what happens downstream: only proven reaches the fix plan.

// Confidence tiers. These are the store's own words, not a second vocabulary:
// the screens, the DB column and the report all speak these three, and a
// parallel set of names would be a translation layer nobody asked for.
//
//	confirmed  the engine verified it: an observation re-read, or a replay that
//	           reproduced the same difference
//	likely     believed and evidenced, but not replayed (the reserve ran out, or
//	           the check has no second exchange to make)
//	tentative  the engine could not reproduce it, or the check stated no
//	           difference at all
const (
	TierProven    = "confirmed"
	TierFirm      = "likely"
	TierTentative = "tentative"
)

// Evidence is what proved one finding.
type Evidence struct {
	Baseline string `json:"baseline"`
	Payload  string `json:"payload"`
	Delta    string `json:"delta"`
	Replay   string `json:"replay,omitempty"`
	// Replayed is set by the Verifier, never by the agent.
	Replayed     bool   `json:"replayed"`
	Verdict      string `json:"verdict"`
	VerifierNote string `json:"verifierNote,omitempty"`
	// ReplayKind says how this proof must be re-run, which decides whether the
	// Verifier's generic re-send can test it at all.
	//
	//	""          the Verifier cannot reproduce this shape generically (a POST, a
	//	            forged token, a two-identity read). The proof stands as recorded:
	//	            downgrading it to tentative would blame the finding for the
	//	            Verifier's inability to run it.
	//	"get-param" the proof is a GET whose parameter value differs, which is the
	//	            one shape the Verifier can send twice and compare.
	ReplayKind string `json:"replayKind,omitempty"`
}

// ReplayGetParam marks a proof the Verifier can reproduce by sending the same URL
// twice with a different parameter value.
const ReplayGetParam = "get-param"

// evidenceFor builds the evidence row for a finding from two exchanges.
//
// The delta is not decoration: an agent that cannot say in one sentence what
// differs has not understood its own probe, and the sentence is what a developer
// reads first.
func (s *sim) evidenceFor(f *Finding, baseline, payload, delta string, replay func() (string, bool)) {
	// A check that states a difference is making an inference, so it must earn its
	// tier by replay. A check that does not is an observation, which the Verifier
	// reads rather than repeats.
	f.Inferred = true
	if strings.TrimSpace(delta) == "" {
		// A probe with no stated difference is a guess. Say so rather than
		// dressing it as proof.
		f.Confidence = TierTentative
		s.note(fmt.Sprintf("evidence: %s stated no difference, so it is tentative", f.Title))
		return
	}
	ev := Evidence{
		Baseline:   baseline,
		Payload:    payload,
		Delta:      delta,
		Verdict:    TierFirm, // proven is earned by a replay
		ReplayKind: ReplayGetParam,
	}
	if replay != nil {
		if cmd, ok := replay(); ok {
			ev.Replay = cmd
		}
	}
	s.evidence[f.Fingerprint] = ev
	if f.Confidence == "confirmed" || f.Confidence == "" {
		f.Confidence = TierFirm
	}
}

// replayCurl renders a replay a person (or the Verifier) can run.
func (s *sim) replayCurl(method, target string, headers map[string]string, body string) string {
	var b strings.Builder
	b.WriteString("curl -sS")
	if method != "" && !strings.EqualFold(method, "GET") {
		b.WriteString(" -X " + strings.ToUpper(method))
	}
	// The session is named but never printed: a replay line with a live cookie in
	// it is a credential leak in a report.
	if name := s.opts.Auth.Describe(); name != "" {
		b.WriteString(" -H '" + name + ": $SENTINEL_SESSION'")
	}
	for k, v := range headers {
		switch strings.ToLower(k) {
		case "cookie", "authorization":
			continue // never echo a credential
		}
		b.WriteString(" -H '" + k + ": " + v + "'")
	}
	if body != "" {
		b.WriteString(" --data '" + strings.ReplaceAll(body, "'", `'\''`) + "'")
	}
	b.WriteString(" '" + target + "'")
	return b.String()
}

// VerifyResult is the Verifier's answer for one finding.
type VerifyResult struct {
	Fingerprint string `json:"fingerprint"`
	Title       string `json:"title"`
	Verdict     string `json:"verdict"`
	// Replayed is true when the Verifier re-sent the request and got the same
	// difference, as opposed to confirming a direct observation.
	Replayed bool   `json:"replayed,omitempty"`
	Note     string `json:"note,omitempty"`
}

// verify replays every finding's evidence and moves the tiers. It is the last
// stage of a run, it draws only on the reserve, and it is deliberately dumb: no
// exploration, no new probes, only the replay each agent already recorded.
//
// A finding without a replay is downgraded to tentative rather than silently
// kept: a claim the engine cannot reproduce must not read as a vulnerability.
func (s *sim) verify(ctx context.Context) []VerifyResult {
	if len(s.findings) == 0 {
		return nil
	}
	before := len(s.findings)
	s.step(OpVerifier, "Replaying what the team proved",
		"one attempt per finding, drawn from the reserve", 0)

	out := make([]VerifyResult, 0, len(s.findings))
	for i := range s.findings {
		f := &s.findings[i]

		// A direct observation is not a claim to replay: "the response had no
		// Content-Security-Policy" is true by construction, and asking the target
		// a second time only makes the report less trustworthy when the second
		// answer differs for an unrelated reason.
		if !f.Inferred {
			f.Confidence = TierProven
			out = append(out, VerifyResult{
				Fingerprint: f.Fingerprint, Title: f.Title, Verdict: TierProven,
				Note: "observed directly in the response",
			})
			continue
		}

		ev, ok := s.evidence[f.Fingerprint]
		if !ok {
			// No evidence at all: the finding was emitted by a check that predates
			// the contract. Tentative, and said out loud.
			f.Confidence = TierTentative
			out = append(out, VerifyResult{
				Fingerprint: f.Fingerprint, Title: f.Title, Verdict: TierTentative,
				Note: "no differential evidence was recorded for this check",
			})
			continue
		}
		res := s.replayOne(ctx, f, &ev)
		out = append(out, res)
		s.evidence[f.Fingerprint] = ev
	}
	proven, firm, tentative, replayed := 0, 0, 0, 0
	for _, r := range out {
		switch r.Verdict {
		case TierProven:
			proven++
		case TierFirm:
			firm++
		default:
			tentative++
		}
		if r.Replayed {
			replayed++
		}
	}
	s.step(OpVerifier, "Replay finished",
		fmt.Sprintf("%d proven, %d firm, %d tentative out of %d", proven, firm, tentative, before), 0)
	if tentative > 0 {
		s.note(fmt.Sprintf("verifier: %d finding(s) could not be replayed and are tentative, not vulnerabilities", tentative))
	}
	if proven > 0 {
		s.note(fmt.Sprintf("verifier: %d finding(s) are confirmed, %d by direct observation and %d by replay", proven, proven-replayed, replayed))
	}
	return out
}

// chargeAs takes a request for a specific operator, whatever the current one is.
// The Verifier uses it so its replays draw on the reserve rather than on the
// share of whoever happened to run last.
func (s *sim) chargeAs(op string, leadID int64) (bool, string) {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	if s.requests >= s.max {
		return false, "the run's request cap is reached"
	}
	if s.ledger == nil {
		s.requests++
		return true, ""
	}
	ok, reason := s.ledger.Charge(op, leadID)
	if ok {
		s.requests++
	}
	return ok, reason
}

// replayOne re-runs one finding's replay and decides its tier.
func (s *sim) replayOne(ctx context.Context, f *Finding, ev *Evidence) VerifyResult {
	// The Verifier's own budget: if the reserve is gone, the honest answer is
	// firm (we believe it, we could not prove it), not tentative.
	if ok, reason := s.chargeAs(OpVerifier, 0); !ok {
		ev.Verdict = TierFirm
		ev.VerifierNote = "not replayed: " + reason
		f.Confidence = TierFirm
		return VerifyResult{Fingerprint: f.Fingerprint, Title: f.Title, Verdict: TierFirm, Note: ev.VerifierNote}
	}

	if strings.TrimSpace(ev.Replay) == "" {
		ev.Verdict = TierTentative
		ev.VerifierNote = "the check recorded no replay to run"
		f.Confidence = TierTentative
		return VerifyResult{Fingerprint: f.Fingerprint, Title: f.Title, Verdict: TierTentative, Note: ev.VerifierNote}
	}

	// Only a GET-with-parameter proof is generically reproducible. Anything else
	// (a POST, a forged token, a cross-identity read) the Verifier cannot re-send
	// without repeating the check that made it, and a "did not reproduce" verdict
	// there would be the Verifier grading its own inability.
	if ev.ReplayKind != ReplayGetParam {
		if ev.Verdict == TierProven {
			// The check recorded the app's answer to an exchange the Verifier
			// cannot repeat. It stands as proven: lowering it would be the
			// Verifier grading its own inability to send a POST.
			return VerifyResult{
				Fingerprint: f.Fingerprint, Title: f.Title, Verdict: TierProven,
				Note: "the app's answer is recorded; this request shape is not re-sent generically",
			}
		}
		ev.Verdict = TierFirm
		ev.VerifierNote = "the proof is recorded; the Verifier cannot re-send this request shape generically"
		f.Confidence = TierFirm
		return VerifyResult{Fingerprint: f.Fingerprint, Title: f.Title, Verdict: TierFirm, Note: ev.VerifierNote}
	}

	// The replay is a request the run already made, described by its location.
	// The Verifier re-sends exactly that, with the same identity, and compares.
	again := s.replayDoubles(f, ev)
	switch {
	case again == replaySame:
		ev.Replayed = true
		ev.Verdict = TierProven
		ev.VerifierNote = "the replay produced the same difference"
		f.Confidence = TierProven
		return VerifyResult{Fingerprint: f.Fingerprint, Title: f.Title, Verdict: TierProven, Replayed: true, Note: ev.VerifierNote}
	case again == replayGone:
		ev.Verdict = TierTentative
		ev.VerifierNote = "the replay no longer reproduces: the target may have changed, or the claim was wrong"
		f.Confidence = TierTentative
		return VerifyResult{Fingerprint: f.Fingerprint, Title: f.Title, Verdict: TierTentative, Note: ev.VerifierNote}
	default:
		ev.Verdict = TierFirm
		ev.VerifierNote = "the replay was inconclusive (the target did not answer the same way twice)"
		f.Confidence = TierFirm
		return VerifyResult{Fingerprint: f.Fingerprint, Title: f.Title, Verdict: TierFirm, Note: ev.VerifierNote}
	}
}

// replayVerdict is how a re-send compared to the original.
type replayVerdict int

const (
	replaySame replayVerdict = iota
	replayGone
	replayInconclusive
)

// replayDoubles re-sends the finding's payload and looks for the same difference.
func (s *sim) replayDoubles(f *Finding, ev *Evidence) replayVerdict {
	if s.base == nil {
		return replayInconclusive
	}
	target := f.Location.URL
	if target == "" {
		// A static finding has no request to replay: its evidence is the file, and
		// the Verifier cannot re-read it from here.
		return replayInconclusive
	}
	// The replay re-fetches the payload URL and the baseline URL, and asks whether
	// they still differ. The difference is the finding; the two bodies are not
	// compared to their old selves, because a page with a timestamp changes every
	// second and would look like a regression.
	payloadStatus, _, payloadBody, err := s.probeGet(context.Background(), target, nil)
	if err != nil {
		return replayInconclusive
	}
	if payloadStatus >= 500 {
		return replayInconclusive
	}
	baselineURL := target
	if f.Location.Param != "" {
		baselineURL = withParamURL(target, f.Location.Param, "sentinel-replay")
	}
	baselineStatus, _, baselineBody, err := s.probeGet(context.Background(), baselineURL, nil)
	if err != nil {
		return replayInconclusive
	}
	if baselineStatus >= 500 {
		return replayInconclusive
	}
	if baselineStatus == payloadStatus && string(baselineBody) == string(payloadBody) {
		// The two answers are the same now: whatever the probe did, it no longer
		// does it.
		return replayGone
	}
	return replaySame
}

// withParamURL replaces one query parameter, keeping the rest. It reuses the
// package's own helper so the replay cannot build a URL the probes would not.
func withParamURL(raw, param, value string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return withParam(u, param, value)
}
