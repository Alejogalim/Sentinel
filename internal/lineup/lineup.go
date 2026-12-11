package lineup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// Suspect is the app being compared: a live URL, a folder on disk, a zip, a
// saved HAR, or a repository to clone. A suspect with no URL is decode-only:
// Tripwire reads the bytes, but no screen is captured.
type Suspect struct {
	URL    string `json:"url,omitempty"`
	Root   string `json:"root,omitempty"`
	Repo   string `json:"repo,omitempty"`
	Commit string `json:"commit,omitempty"`
	Path   string `json:"path,omitempty"`
}

// Step is one recorded screen, captured on both apps.
type Step struct {
	Name string `json:"name"`
	// OriginalShot and SuspectShot are file names under the report's directory;
	// empty when that side had nothing to photograph.
	OriginalShot  string `json:"originalShot"`
	SuspectShot   string `json:"suspectShot"`
	PHashDistance int    `json:"phashDistance"`
	// Status is what happened on this step: ok, missing_control (the copy has no
	// such screen) or capture_error (the flow could not look at it). Only a step
	// captured on both sides is scored; the others are reported, not averaged.
	Status string `json:"status"`
	// Error is a step failure's own message, kept so a report never reads as a
	// difference where the truth is that the capture failed.
	Error string `json:"error,omitempty"`
	// At is when the suspect side was captured; HTTPStatus and BodySHA256 are
	// the document's answer, so the bytes a mark came from are named.
	At         string `json:"at,omitempty"`
	HTTPStatus int    `json:"httpStatus,omitempty"`
	BodySHA256 string `json:"bodySHA256,omitempty"`
	// Comparable is derived from the same predicate the strength uses, so the
	// screen and the report never disagree about what was measured.
	Comparable bool `json:"comparable"`
}

// Inputs records what the comparison was told and which browser it used, so a
// stored report can be read without guessing how it was made.
type Inputs struct {
	OriginalURL string `json:"originalUrl,omitempty"`
	Browser     string `json:"browser,omitempty"`
	StartedAt   string `json:"startedAt,omitempty"`
	FinishedAt  string `json:"finishedAt,omitempty"`
}

// Coverage is what the run did and did not check: fetched steps, files the walk
// skipped, bodies cut at a cap, origins the guard refused, and plain notes.
type Coverage struct {
	Fetched        []string `json:"fetched,omitempty"`
	Skipped        []string `json:"skipped,omitempty"`
	Truncated      []string `json:"truncated,omitempty"`
	BlockedOrigins []string `json:"blockedOrigins,omitempty"`
	Notes          []string `json:"notes,omitempty"`
}

// LedgerRef names one watermark ledger that was read, with enough of its lines
// to recognise it.
type LedgerRef struct {
	Path  string `json:"path"`
	Lines int    `json:"lines"`
	Head  string `json:"head,omitempty"`
	Tail  string `json:"tail,omitempty"`
}

// Searched is how much evidence could have been found: the marks searched (and
// how many of them strong), and the ledgers read.
type Searched struct {
	Marks   int         `json:"marks"`
	Strong  int         `json:"strong"`
	Ledgers []LedgerRef `json:"ledgers,omitempty"`
}

// TripwireEvidence is what the decoder found in the suspect: the marks, the
// sessions they name (with when each was first seen), and the ambiguous
// watermarks that only suggest a session.
type TripwireEvidence struct {
	Hits       []tripwire.Hit          `json:"hits"`
	Sessions   []tripwire.SessionMatch `json:"sessions"`
	Candidates []tripwire.SessionMatch `json:"candidates"`
	// Skipped names the files the folder walk did not read (too large, or not a
	// regular file), so a clean decode is never mistaken for a folder that was
	// read whole.
	Skipped []string `json:"skipped,omitempty"`
	// ScannedFiles and ScannedBytes are what the decoder actually read on the
	// suspect's side: captured response bodies, page text and regular files in a
	// folder or clone. Zero means nothing was looked at, which the strength
	// reports as not_looked_for rather than "looked, found nothing".
	ScannedFiles int   `json:"scannedFiles,omitempty"`
	ScannedBytes int64 `json:"scannedBytes,omitempty"`
	// Ledger is the watermark ledger's own lines for the sessions above, kept
	// verbatim so the pack can carry them and a notice can point at them.
	Ledger []string `json:"ledger,omitempty"`
}

// Claim is one area of one step the vision judge compared, with the evidence
// it cited. Step and area come from fixed lists, so two runs can be matched on
// them; Feature is a short label the model chose, never a matching key.
type Claim struct {
	Step            string   `json:"step"`
	Area            string   `json:"area"`
	Feature         string   `json:"feature"`
	EvidenceNodes   []string `json:"evidence_nodes"`
	EvidenceRegions []string `json:"evidence_regions"`
	// Protectability is expression (copyrightable), mixed, or function (not).
	Protectability string  `json:"protectability"`
	Similarity     float64 `json:"similarity"`
	Rationale      string  `json:"rationale"`
}

// Stage2 is the AI judge's answer: claims both runs agreed on, and how many
// were dropped for citing nothing.
type Stage2 struct {
	Model   string  `json:"model"`
	Runs    int     `json:"runs"`
	Claims  []Claim `json:"claims"`
	Dropped int     `json:"dropped"`
	// ReplySHA256 hashes the model's raw replies, so a pack can attest what was
	// actually answered without storing the whole text.
	ReplySHA256 string `json:"replySha256,omitempty"`
	// Error records a judge that failed. The stage-1 report is still saved, so
	// the run is readable as "stage 2 failed", not as a comparison that never
	// asked for it.
	Error string `json:"error,omitempty"`
}

// Parts are the numbers the similarity is made of, so the screen can show what
// moved it.
type Parts struct {
	Pixel     float64 `json:"pixel"`
	Structure float64 `json:"structure"`
	Named     float64 `json:"named"`
}

// Verdict is the one-line answer, with the numbers it came from. Strength is
// the headline; Copied stays for callers that only ask that question.
type Verdict struct {
	Similarity float64 `json:"similarity"`
	Copied     bool    `json:"copied"`
	// Inconclusive means the comparison could not look: a side failed to
	// capture. It is not "not copied" — the run did not look, so it does not
	// say. A screen the suspect simply lacks is a difference, not a failure to
	// look, so it does not make a run inconclusive on its own.
	Inconclusive bool     `json:"inconclusive"`
	Strength     Strength `json:"strength"`
	Why          []string `json:"why,omitempty"`
	Next         []string `json:"next,omitempty"`
	Parts        Parts    `json:"parts"`
	Summary      string   `json:"summary"`
}

// WitnessRef points at the stored Witness bundle that matches the original app.
type WitnessRef struct {
	ID      int64     `json:"id"`
	Created time.Time `json:"created"`
	Digest  string    `json:"digest"`
}

// Report is one clone comparison, per the docs/archive/WORKFLOW.md contract.
type Report struct {
	ID      int64   `json:"id"`
	CaseID  int64   `json:"caseId,omitempty"`
	AppID   int64   `json:"appId"`
	App     string  `json:"app"`
	V       int     `json:"v"`
	Inputs  Inputs  `json:"inputs"`
	Suspect Suspect `json:"suspect"`
	Created string  `json:"created"`
	Steps   []Step  `json:"steps"`
	// A11y is the mean of the named and structural readings, kept for callers
	// that read the one number; the split is what the strength uses.
	A11y           float64          `json:"a11yJaccard"`
	A11yNamed      float64          `json:"a11yNamed"`
	A11yStructural float64          `json:"a11yStructural"`
	Tripwire       TripwireEvidence `json:"tripwire"`
	Stage2         *Stage2          `json:"stage2"`
	Verdict        Verdict          `json:"verdict"`
	// Strength, Why and Next mirror Verdict's fields for readers that ask the
	// report directly; the verdict is still the one place they are computed.
	Strength Strength    `json:"strength"`
	Why      []string    `json:"why,omitempty"`
	Next     []string    `json:"next,omitempty"`
	Witness  *WitnessRef `json:"witness"`
	Searched Searched    `json:"searched"`
	Coverage Coverage    `json:"coverage"`
	// Legacy marks a stored report written before ReportVersion; its strength
	// was computed from its stored hits and sessions only, never rescored from
	// its similarity.
	Legacy bool `json:"legacy,omitempty"`
}

// Options is one comparison.
type Options struct {
	App store.App
	// CaseID ties the report to the tracked case; zero is a bare comparison.
	CaseID  int64
	Suspect Suspect
	// Store persists the report and its row; screenshots go beside it.
	Store *store.Store
	// Marks are the original app family's marks (active and retired), with the
	// kinds that decide whether a hit can prove copying.
	Marks []Mark
	// Ledger is the Perimeter watermark ledger (JSONL); "" decodes marks only.
	Ledger string
	// Ledgers are the other watermark ledgers to read with Ledger: the local
	// gateway's plus the copy synced from each remote Perimeter target. A run
	// that only read one file would miss the sessions another gateway served.
	Ledgers []string
	// Client, when set, runs stage 2. Model names what it is on the report.
	Client ai.Client
	Model  string
	// OriginalURL is the original app's live address when the app is a folder
	// with no URL of its own: a folder is what Tripwire decodes, but the flow
	// still has to be walked in a browser.
	OriginalURL string
	// Chromium overrides the browser binary (tests, unusual installs).
	Chromium string
	Now      time.Time
}

// ledgerPaths is every watermark ledger a comparison reads, in order: Ledger
// (kept for callers that pass one path), then Ledgers, without blanks or
// duplicates.
func (o Options) ledgerPaths() []string {
	out := []string{}
	seen := map[string]bool{}
	for _, p := range append([]string{o.Ledger}, o.Ledgers...) {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// markValues is the values the decoder looks for; the kinds stay in Marks and
// are re-applied to each hit, so a weak kind is never lost at the decoder.
func (o Options) markValues() []string {
	out := make([]string, 0, len(o.Marks))
	for _, m := range o.Marks {
		if v := strings.TrimSpace(m.Value); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// ErrNoURL is the comparison's own refusal: the flow has to be walked on the
// original app, so a folder app needs its live address as well as its root.
var ErrNoURL = errors.New("lineup: the app has no url to capture; give it one or pass the original's url")

// ErrSameOrigin refuses a comparison of an app with itself: an app cloned onto
// its own address measures 100% and proves nothing, and a mistyped suspect URL
// that points at the original is the likeliest way to do it.
var ErrSameOrigin = errors.New("lineup: the suspect has the original's origin; compare it with a copy, not with itself")

// runSlots is a semaphore of one: a run launches up to two Chromium instances, so
// two concurrent runs on one machine measure the machine's load, not the apps'.
// It is a channel rather than a mutex so a caller whose request was cancelled
// leaves the queue instead of starting a browser nobody is waiting for.
var runSlots = make(chan struct{}, 1)

// Run compares the original with the suspect. With a suspect URL it captures
// both apps and scores the screens; with only a folder, zip, HAR or repo it is
// decode-only: Tripwire reads the bytes and no screen is compared.
func Run(ctx context.Context, opts Options) (Report, error) {
	if opts.Store == nil {
		return Report{}, errors.New("lineup: no store")
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	started := time.Now().UTC()
	if opts.Suspect.URL == "" && opts.Suspect.Root == "" && opts.Suspect.Repo == "" {
		return Report{}, errors.New("lineup: the suspect needs a url, a root or a repo")
	}

	// Resolve a folder, zip or repository before anything else: a mistyped root
	// or a failed clone is the caller's error, and reporting it as "no mark
	// found" would give bytes nobody read a clean bill of health.
	root, cleanup, notes, err := resolveSuspect(ctx, opts.Suspect)
	if err != nil {
		return Report{}, err
	}
	if cleanup != nil {
		defer cleanup()
	}
	// Name the exact revision a folder or clone is at, so a report (and a
	// GitHub notice) can carry the commit even when the caller passed only a
	// folder.
	if root != "" && opts.Suspect.Commit == "" {
		if info, statErr := os.Stat(root); statErr == nil && info.IsDir() {
			opts.Suspect.Commit = gitHEAD(ctx, root)
		}
	}

	rep := Report{
		CaseID:  opts.CaseID,
		AppID:   opts.App.ID,
		App:     opts.App.Name,
		V:       ReportVersion,
		Suspect: opts.Suspect,
		Created: opts.Now.UTC().Format(time.RFC3339),
	}
	rep.Inputs.StartedAt = started.Format(time.RFC3339)
	rep.Inputs.OriginalURL = strings.TrimSpace(opts.App.URL)
	if rep.Inputs.OriginalURL == "" {
		rep.Inputs.OriginalURL = strings.TrimSpace(opts.OriginalURL)
	}
	rep.Coverage.Notes = append(rep.Coverage.Notes, notes...)
	rep.Searched = searchedOf(opts)

	if strings.TrimSpace(opts.Suspect.URL) == "" {
		// Decode-only: no address to walk, so the evidence is the bytes.
		rep.Coverage.Notes = append(rep.Coverage.Notes, "screens not compared (no address)")
		rep.Steps = []Step{}
		if strings.TrimSpace(root) != "" {
			ev, err := decodeSuspect(root, nil, opts.markValues(), opts.ledgerPaths())
			if err != nil {
				return Report{}, fmt.Errorf("lineup: suspect: %w", err)
			}
			applyMarks(&ev, opts.Marks)
			rep.Tripwire = ev
			rep.Tripwire.Ledger = ledgerExcerpt(opts.ledgerPaths(), rep.Tripwire.Sessions, rep.Tripwire.Candidates)
			rep.Coverage.Skipped = append(rep.Coverage.Skipped, ev.Skipped...)
		}
		rep.Inputs.FinishedAt = time.Now().UTC().Format(time.RFC3339)
		finalize(&rep)
		if err := persist(ctx, opts.Store, &rep, nil); err != nil {
			return Report{}, err
		}
		return rep, nil
	}

	// URL mode: the original must have an address, and the suspect must not be
	// the original.
	originalURL := rep.Inputs.OriginalURL
	if originalURL == "" {
		return Report{}, ErrNoURL
	}
	origOrigin, err := originOf(originalURL)
	if err != nil {
		return Report{}, fmt.Errorf("lineup: original: %w", err)
	}
	suspectOrigin, err := originOf(opts.Suspect.URL)
	if err != nil {
		return Report{}, fmt.Errorf("lineup: suspect: %w", err)
	}
	if suspectOrigin == origOrigin {
		return Report{}, ErrSameOrigin
	}

	// One comparison at a time: it is the heaviest thing the app does, and a
	// queue is a better answer than two browsers fighting for the same cores.
	select {
	case runSlots <- struct{}{}:
		defer func() { <-runSlots }()
	case <-ctx.Done():
		return Report{}, ctx.Err()
	}

	bin, err := chromiumPath(opts.Chromium)
	if err != nil {
		return Report{}, fmt.Errorf("lineup: original: %w", err)
	}
	rep.Inputs.Browser = bin

	// The flow is derived from the original: its home page plus each item in its
	// top navigation. The suspect is walked through exactly the same steps, so a
	// missing screen is itself a difference.
	flow, err := captureFlow(ctx, origOrigin, opts.Chromium)
	if err != nil {
		return Report{}, fmt.Errorf("lineup: original: %w", err)
	}
	guard := &guardLog{}
	original, err := runFlow(ctx, origOrigin, flow, opts.Chromium, guard)
	if err != nil {
		return Report{}, fmt.Errorf("lineup: original: %w", err)
	}
	// A flow that captured nothing on the original measured nothing: refusing is
	// the honest answer, and it keeps a dead original from writing a report that
	// says "no copying found".
	if capturedSteps(original, stepOK) == 0 {
		return Report{}, fmt.Errorf("lineup: original: no step could be captured at %s%s", origOrigin, firstStepError(original))
	}
	suspect, err := runFlow(ctx, suspectOrigin, flow, opts.Chromium, guard)
	if err != nil {
		return Report{}, fmt.Errorf("lineup: suspect: %w", err)
	}

	shots := map[string][]byte{}
	for i := range flow {
		step := Step{Name: flow[i].Name, Status: stepOK}
		var a, b []byte
		if i < len(original) && original[i].png != nil {
			step.OriginalShot = shotName(i, "original")
			shots[step.OriginalShot] = original[i].png
			a = original[i].png
		}
		if i < len(suspect) && suspect[i].png != nil {
			step.SuspectShot = shotName(i, "suspect")
			shots[step.SuspectShot] = suspect[i].png
			b = suspect[i].png
		}
		if i < len(suspect) {
			step.At = suspect[i].at
			step.HTTPStatus = suspect[i].httpStatus
			step.BodySHA256 = suspect[i].bodySHA
		}
		// The step's status is the worse of the two sides: a failure to look is
		// not a difference, and a screen the copy lacks is not a match either.
		for _, side := range []struct {
			shots []stepShot
			index int
		}{{original, i}, {suspect, i}} {
			if side.index >= len(side.shots) || side.shots[side.index].status == "" {
				continue
			}
			if side.shots[side.index].status != stepOK {
				step.Status = side.shots[side.index].status
				step.Error = side.shots[side.index].err
			}
		}
		// A screen only one side has is not a screen that matches: it counts as
		// the far end of the scale, not as zero distance. A step whose capture
		// failed, or whose pixels would not decode, is incomparable rather than
		// "identical": the distance is left at the far end and the verdict
		// refuses to average it in.
		switch {
		case a == nil || b == nil:
			step.PHashDistance = maxPHashDistance
			if step.Status == stepOK {
				step.Status = stepMissingControl
			}
		default:
			if d, err := pHashDistance(a, b); err == nil {
				step.PHashDistance = d
			} else {
				step.PHashDistance = maxPHashDistance
				step.Status = stepCaptureError
				step.Error = err.Error()
			}
		}
		step.Comparable = Comparable(step)
		if !step.Comparable {
			rep.Coverage.Skipped = append(rep.Coverage.Skipped, fmt.Sprintf("%s: not comparable (%s)", step.Name, stepReason(step)))
		}
		rep.Steps = append(rep.Steps, step)
	}
	rep.A11yNamed = jaccard(shingles(nodesOf(original)), shingles(nodesOf(suspect)))
	rep.A11yStructural = jaccard(shingles(structuralOf(original)), shingles(structuralOf(suspect)))
	rep.A11y = (rep.A11yNamed + rep.A11yStructural) / 2
	rep.Coverage.Fetched = fetchedSteps(flow, origOrigin, suspectOrigin)
	for _, s := range suspect {
		if s.truncated {
			rep.Coverage.Truncated = append(rep.Coverage.Truncated, "suspect body at step "+s.name)
		}
	}
	rep.Coverage.BlockedOrigins = guard.blocked()

	// Stage 1, Tripwire: the suspect's folder if it has one, every JSON/HTML
	// response the browser received, and the page text the flow rendered.
	// The flow's bodies are bytes the browser already returned, so a body that
	// will not decode is skipped by the decoder rather than failing the run: only
	// the folder's own read is an error, and that was answered before the browser
	// started.
	flowEv, _ := decodeSuspect("", suspect, opts.markValues(), opts.ledgerPaths())
	applyMarks(&flowEv, opts.Marks)
	if strings.TrimSpace(root) != "" {
		folderEv, err := decodeSuspect(root, nil, opts.markValues(), opts.ledgerPaths())
		if err != nil {
			return Report{}, fmt.Errorf("lineup: suspect folder: %w", err)
		}
		applyMarks(&folderEv, opts.Marks)
		rep.Tripwire = mergeEvidence(folderEv, flowEv)
	} else {
		rep.Tripwire = flowEv
	}
	rep.Coverage.Skipped = append(rep.Coverage.Skipped, rep.Tripwire.Skipped...)
	rep.Tripwire.Ledger = ledgerExcerpt(opts.ledgerPaths(), rep.Tripwire.Sessions, rep.Tripwire.Candidates)

	if opts.Client != nil {
		stage2, err := judge(ctx, opts.Client, opts.Model, flow, original, suspect)
		if err != nil {
			// A judge that failed does not throw the comparison away: stage 1 is
			// already captured and measured, so the report records the error and
			// is stored with it.
			rep.Stage2 = &Stage2{Model: opts.Model, Error: err.Error()}
		} else {
			rep.Stage2 = &stage2
		}
	}
	rep.Inputs.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	finalize(&rep)
	if err := persist(ctx, opts.Store, &rep, shots); err != nil {
		return Report{}, err
	}
	return rep, nil
}

// finalize fills the verdict from everything gathered and mirrors its headline
// on the report. The Witness bundle is filled by persist, which has the store.
func finalize(rep *Report) {
	rep.Verdict = verdictOf(*rep)
	rep.Strength = rep.Verdict.Strength
	rep.Why = rep.Verdict.Why
	rep.Next = rep.Verdict.Next
}

// persist stores the report and its screenshots, with the Witness ref taken at
// the moment of the run so a bundle created later cannot enter this report.
func persist(ctx context.Context, st *store.Store, rep *Report, shots map[string][]byte) error {
	rep.Witness = WitnessFor(ctx, st, rep.AppID)
	body, err := json.Marshal(*rep)
	if err != nil {
		return err
	}
	root := rep.Suspect.Root
	if root == "" {
		root = rep.Suspect.Repo
	}
	id, err := st.SaveLineupReport(ctx, store.LineupRecord{
		AppID:       rep.AppID,
		CaseID:      rep.CaseID,
		Strength:    string(rep.Verdict.Strength),
		SuspectURL:  rep.Suspect.URL,
		SuspectRoot: root,
		Created:     time.Now().UTC(),
		Similarity:  rep.Verdict.Similarity,
		Hits:        len(rep.Tripwire.Hits),
		Body:        body,
	})
	if err != nil {
		return err
	}
	rep.ID = id
	// A write removes the directory first: a reused id must not inherit the
	// previous report's screenshots, which ReadShots would then pack as this
	// run's evidence.
	if err := writeShots(id, shots); err != nil {
		_ = st.DeleteLineupReport(context.Background(), id)
		_ = os.RemoveAll(reportDir(id))
		return err
	}
	// The case's headline is the newest report's strength, so the desk row and
	// the case page never disagree with the report they open.
	if rep.CaseID != 0 {
		s := string(rep.Verdict.Strength)
		if _, err := st.UpdateLineupCase(ctx, rep.CaseID, store.LineupCasePatch{Strength: &s}); err != nil {
			return err
		}
	}
	return nil
}

// verdictOf scores the comparison. Weights: the screenshots carry most of it
// because they are what a person looking at two apps would compare; the
// accessibility tree is structure; stage 2 is a model's opinion and weighs the
// least. With no stage 2 the two stage-1 signals split the weight.
//
// Only comparable steps are averaged: a step the flow could not capture is not
// a difference to measure, and counting it as one would report a hung page as a
// clean copy. Only a capture that failed — the flow could not look — makes the
// verdict inconclusive.
func verdictOf(rep Report) Verdict {
	comparable := comparableSteps(rep.Steps)
	sum := 0
	for _, s := range comparable {
		sum += s.PHashDistance
	}
	var pixel float64
	havePixel := len(comparable) > 0
	if havePixel {
		pixel = 1 - float64(sum)/float64(len(comparable)*pHashScale)
		if pixel < 0 {
			pixel = 0
		}
	}
	named, structural := rep.A11yNamed, rep.A11yStructural
	if named == 0 && structural == 0 {
		named, structural = rep.A11y, rep.A11y
	}
	similarity := (named + structural) / 2
	if havePixel {
		similarity = 0.5*pixel + 0.5*((named+structural)/2)
	}
	if claims := weighableClaims(rep.Stage2); len(claims) > 0 && havePixel {
		total := 0.0
		for _, c := range claims {
			total += c.Similarity
		}
		similarity = 0.4*pixel + 0.3*((named+structural)/2) + 0.3*total/float64(len(claims))
	}
	if similarity > 1 {
		similarity = 1
	}
	v := Verdict{
		Similarity:   similarity,
		Inconclusive: failedSteps(rep.Steps) > 0,
		Parts:        Parts{Pixel: pixel, Structure: structural, Named: named},
	}
	v.Strength = strengthOf(rep)
	v.Copied = v.Strength == StrengthProof || v.Strength == StrengthStrong
	rep.Verdict = v
	v.Why = whyOf(rep)
	v.Next = nextOf(rep)
	if len(v.Why) > 0 {
		v.Summary = v.Why[0]
	} else {
		v.Summary = strengthSentence(rep, v.Strength)
	}
	return v
}

// weighableClaims is the judge's claims that carry copyright weight: a feature
// the model itself called pure function is not expression, and averaging it in
// would drag a strong claim down with one nobody could enforce.
func weighableClaims(s *Stage2) []Claim {
	if s == nil || s.Error != "" {
		return nil
	}
	out := make([]Claim, 0, len(s.Claims))
	for _, c := range s.Claims {
		if c.Protectability != "function" {
			out = append(out, c)
		}
	}
	return out
}

// capturedSteps counts the steps a side captured with the given status.
func capturedSteps(shots []stepShot, status string) int {
	n := 0
	for _, s := range shots {
		if s.status == status || (status == stepOK && s.status == "") {
			n++
		}
	}
	return n
}

// firstStepError names the first failure a side recorded, so a refusal says
// what went wrong instead of only that nothing was captured.
func firstStepError(shots []stepShot) string {
	for _, s := range shots {
		if s.err != "" {
			return ": " + oneLine(s.err, 160)
		}
	}
	return ""
}

// stepReason explains why a step was not comparable.
func stepReason(s Step) string {
	switch {
	case s.Status == stepCaptureError:
		return "capture failed"
	case s.Status == stepMissingControl:
		return "a screen exists on one side only"
	case s.OriginalShot == "" || s.SuspectShot == "":
		return "no screenshot"
	default:
		return "screens do not decode"
	}
}

// maxPHashDistance is the distance pHash itself can report, and the value a
// step carries when there was nothing to compare.
const maxPHashDistance = 64

// pHashScale is the distance at which two screenshots are treated as unrelated.
// pHash has a floor of its own: two unrelated images sit about 32 bits apart, so
// dividing by 64 gave an unrelated pair a baseline of 0.5 and made a copy look
// half-made. Rescaling to 32 puts "nothing in common" at 0.
const pHashScale = 32

// WitnessFor names the newest stored bundle for the original app, so the report
// and its pack can carry the proof that the original existed first. It is
// exported because a report loaded later fills the same field.
func WitnessFor(ctx context.Context, st *store.Store, appID int64) *WitnessRef {
	records, err := st.ListWitness(ctx, appID)
	if err != nil || len(records) == 0 {
		return nil
	}
	r := records[0]
	return &WitnessRef{ID: r.ID, Created: r.Created, Digest: r.Digest}
}

// shotName is deterministic so the same flow always names its files the same.
func shotName(i int, side string) string {
	return fmt.Sprintf("step-%02d-%s.png", i+1, side)
}

// writeShots puts the comparison's images in lineup/<id>/. The directory is
// emptied first and removed on failure: ids can be reused after a failed run,
// and ReadShots packs every .png it finds, so a leftover shot would be exported
// as this run's evidence.
func writeShots(id int64, shots map[string][]byte) error {
	dir := reportDir(id)
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("lineup: clear %s: %w", dir, err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("lineup: create %s: %w", dir, err)
	}
	for name, body := range shots {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			_ = os.RemoveAll(dir)
			return fmt.Errorf("lineup: write %s: %w", name, err)
		}
	}
	return nil
}

// ShotPath resolves one screenshot name for serving. Only the flat names a run
// wrote are accepted, so an id and a name cannot walk out of the directory.
func ShotPath(id int64, name string) (string, error) {
	if name == "" || name != filepath.Base(name) || strings.ContainsAny(name, `/\`) {
		return "", errors.New("lineup: bad screenshot name")
	}
	if !strings.HasSuffix(name, ".png") {
		return "", errors.New("lineup: bad screenshot name")
	}
	if id <= 0 {
		return "", errors.New("lineup: bad report id")
	}
	return filepath.Join(reportDir(id), name), nil
}

// RemoveShots deletes a report's screenshot directory. It is what the DELETE
// case route calls for each report the store removed.
func RemoveShots(id int64) error {
	if id <= 0 {
		return errors.New("lineup: bad report id")
	}
	return os.RemoveAll(reportDir(id))
}

// ReadShots loads every screenshot of a report, keyed by file name.
func ReadShots(id int64) (map[string][]byte, error) {
	dir := reportDir(id)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string][]byte{}, nil
		}
		return nil, fmt.Errorf("lineup: read %s: %w", dir, err)
	}
	out := make(map[string][]byte, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".png") {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("lineup: read %s: %w", e.Name(), err)
		}
		out[e.Name()] = body
	}
	return out, nil
}

// reportDir is where one report's images live: $SENTINEL_DATA_DIR (else the
// store's directory) / lineup / <id>.
func reportDir(id int64) string {
	return filepath.Join(dataDir(), "lineup", strconv.FormatInt(id, 10))
}

// dataDir follows the store's convention: $SENTINEL_DATA_DIR when set,
// otherwise the directory the database lives in, so $SENTINEL_DB moves the
// screenshots with the database a test or a user points at.
func dataDir() string {
	if d := strings.TrimSpace(os.Getenv("SENTINEL_DATA_DIR")); d != "" {
		return d
	}
	return filepath.Dir(store.DefaultPath())
}

// oneLine flattens text to a single sentence-ish line of at most n runes.
func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > n {
		return strings.TrimSpace(string(r[:n])) + "…"
	}
	return s
}

// Load decodes a stored report body. A body written before ReportVersion is
// labelled legacy and its strength comes only from its stored hits and
// sessions: a percentage from an older formula is never rescored into proof.
func Load(body []byte) (Report, error) {
	var rep Report
	if err := json.Unmarshal(body, &rep); err != nil {
		return Report{}, fmt.Errorf("lineup: report body: %w", err)
	}
	if rep.V == 0 {
		rep.Legacy = true
		rep.Verdict.Strength = legacyStrength(rep)
		rep.Verdict.Copied = rep.Verdict.Strength == StrengthProof || rep.Verdict.Strength == StrengthStrong
		rep.Verdict.Why = legacyWhy(rep)
		rep.Verdict.Next = nextOf(rep)
		rep.Verdict.Summary = legacySummary(rep)
	} else if rep.Verdict.Strength == "" {
		rep.Verdict = verdictOf(rep)
	}
	rep.Strength = rep.Verdict.Strength
	rep.Why = rep.Verdict.Why
	rep.Next = rep.Verdict.Next
	for i := range rep.Steps {
		rep.Steps[i].Comparable = Comparable(rep.Steps[i])
	}
	return rep, nil
}

// legacyStrength scores an old report from what it stored: hits and sessions
// only, plus whether anything was comparable at all.
func legacyStrength(rep Report) Strength {
	if hasStrongHit(rep) || len(rep.Tripwire.Sessions) > 0 {
		return StrengthProof
	}
	if len(rep.Tripwire.Hits) > 0 || len(rep.Tripwire.Candidates) > 0 {
		return StrengthSupport
	}
	if len(comparableSteps(rep.Steps)) > 0 {
		return StrengthNotEnough
	}
	return StrengthNotLookedFor
}

// legacyWhy explains a legacy score in the same plain sentences a v2 report
// uses, without claiming a measurement the old formula did not make.
func legacyWhy(rep Report) []string {
	why := []string{legacySummary(rep)}
	if len(rep.Tripwire.Hits) > 0 {
		why = append(why, fmt.Sprintf("The stored report holds %d mark hit(s).", len(rep.Tripwire.Hits)))
	}
	for _, s := range rep.Tripwire.Sessions {
		why = append(why, "Stored session "+s.Session+" matched the watermark.")
		if len(why) >= 4 {
			break
		}
	}
	return why
}

// legacySummary is the one-line reading of a legacy report.
func legacySummary(rep Report) string {
	switch rep.Verdict.Strength {
	case StrengthProof:
		if h := firstStrongHit(rep); h != nil {
			return fmt.Sprintf("Found %s in the stored copy.", markLabel(*h))
		}
		return "A stored Perimeter session matches the copy."
	case StrengthSupport:
		return "The stored report holds marks or a suggested session; that supports, it does not prove."
	case StrengthNotLookedFor:
		return "Older report: nothing was checked (no marks searched and no comparable screen)."
	default:
		return "Older report: it looked and found nothing that points to copying."
	}
}
