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

// Suspect is the app being compared: a live URL or a folder on disk. A folder
// is decoded (Tripwire reads the built files); the flow still needs a running
// URL, which is the suspect's own.
type Suspect struct {
	URL  string `json:"url,omitempty"`
	Root string `json:"root,omitempty"`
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
	// Error records a judge that failed. The stage-1 report is still saved, so
	// the run is readable as "stage 2 failed", not as a comparison that never
	// asked for it.
	Error string `json:"error,omitempty"`
}

// Verdict is the one-line answer, with the numbers it came from.
type Verdict struct {
	Similarity float64 `json:"similarity"`
	Copied     bool    `json:"copied"`
	// Inconclusive means the comparison could not look: a side failed to
	// capture. It is not "not copied" — the run did not look, so it does not
	// say. A screen the suspect simply lacks is a difference, not a failure to
	// look, so it does not make a run inconclusive on its own.
	Inconclusive bool   `json:"inconclusive"`
	Summary      string `json:"summary"`
}

// WitnessRef points at the stored Witness bundle that matches the original app.
type WitnessRef struct {
	ID      int64     `json:"id"`
	Created time.Time `json:"created"`
	Digest  string    `json:"digest"`
}

// Report is one clone comparison, per the WORKFLOW.md contract.
type Report struct {
	ID       int64            `json:"id"`
	AppID    int64            `json:"appId"`
	App      string           `json:"app"`
	Suspect  Suspect          `json:"suspect"`
	Created  string           `json:"created"`
	Steps    []Step           `json:"steps"`
	A11y     float64          `json:"a11yJaccard"`
	Tripwire TripwireEvidence `json:"tripwire"`
	Stage2   *Stage2          `json:"stage2"`
	Verdict  Verdict          `json:"verdict"`
	Witness  *WitnessRef      `json:"witness"`
}

// Options is one comparison.
type Options struct {
	App     store.App
	Suspect Suspect
	// Store persists the report and its row; screenshots go beside it.
	Store *store.Store
	// Canaries are the original app's marks (active and retired).
	Canaries []string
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

// ErrNoURL is the comparison's own refusal: the flow has to be walked on the
// original app, so a folder app needs its live address as well as its root.
var ErrNoURL = errors.New("lineup: the app has no url to capture; give it one or pass the original's url")

// ErrSuspectNoURL is the same refusal for the other side: a folder on disk is
// what Tripwire decodes, but the flow cannot be walked on it without an address.
var ErrSuspectNoURL = errors.New("lineup: a suspect folder needs its running url to capture")

// ErrSameOrigin refuses a comparison of an app with itself: an app cloned onto
// its own address measures 100% and proves nothing, and a mistyped suspect URL
// that points at the original is the likeliest way to do it.
var ErrSameOrigin = errors.New("lineup: the suspect has the original's origin; compare it with a copy, not with itself")

// runSlots is a semaphore of one: a run launches up to two Chromium instances, so
// two concurrent runs on one machine measure the machine's load, not the apps'.
// It is a channel rather than a mutex so a caller whose request was cancelled
// leaves the queue instead of starting a browser nobody is waiting for.
var runSlots = make(chan struct{}, 1)

// Run captures the original and the suspect, scores stage 1, decodes Tripwire,
// optionally asks the vision judge, and stores the report with its screenshots.
func Run(ctx context.Context, opts Options) (Report, error) {
	if opts.Store == nil {
		return Report{}, errors.New("lineup: no store")
	}
	originalURL := strings.TrimSpace(opts.App.URL)
	if originalURL == "" {
		originalURL = strings.TrimSpace(opts.OriginalURL)
	}
	if originalURL == "" {
		return Report{}, ErrNoURL
	}
	if strings.TrimSpace(opts.Suspect.URL) == "" && strings.TrimSpace(opts.Suspect.Root) == "" {
		return Report{}, errors.New("lineup: the suspect needs a url or a root")
	}
	// Both refusals come before a browser starts: a request that cannot be
	// captured should not launch one to find out.
	if strings.TrimSpace(opts.Suspect.URL) == "" {
		return Report{}, ErrSuspectNoURL
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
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

	// The suspect's folder is decoded before a browser starts: a mistyped root is
	// the caller's error, and reporting it as "no mark found" would give a folder
	// nobody read a clean bill of health.
	folderEv, err := decodeSuspect(opts.Suspect.Root, nil, opts.Canaries, opts.ledgerPaths())
	if err != nil {
		return Report{}, fmt.Errorf("lineup: suspect folder: %w", err)
	}

	// One comparison at a time: it is the heaviest thing the app does, and a
	// queue is a better answer than two browsers fighting for the same cores.
	select {
	case runSlots <- struct{}{}:
		defer func() { <-runSlots }()
	case <-ctx.Done():
		return Report{}, ctx.Err()
	}

	// The flow is derived from the original: its home page plus each item in its
	// top navigation. The suspect is walked through exactly the same steps, so a
	// missing screen is itself a difference.
	flow, err := captureFlow(ctx, origOrigin, opts.Chromium)
	if err != nil {
		return Report{}, fmt.Errorf("lineup: original: %w", err)
	}
	original, err := runFlow(ctx, origOrigin, flow, opts.Chromium)
	if err != nil {
		return Report{}, fmt.Errorf("lineup: original: %w", err)
	}
	// A flow that captured nothing on the original measured nothing: refusing is
	// the honest answer, and it keeps a dead original from writing a report that
	// says "no copying found".
	if capturedSteps(original, stepOK) == 0 {
		return Report{}, fmt.Errorf("lineup: original: no step could be captured at %s%s", origOrigin, firstStepError(original))
	}
	suspect, err := runFlow(ctx, suspectOrigin, flow, opts.Chromium)
	if err != nil {
		return Report{}, fmt.Errorf("lineup: suspect: %w", err)
	}

	rep := Report{
		AppID:   opts.App.ID,
		App:     opts.App.Name,
		Suspect: opts.Suspect,
		Created: opts.Now.UTC().Format(time.RFC3339),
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
			step.PHashDistance = 64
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
		rep.Steps = append(rep.Steps, step)
	}
	rep.A11y = a11yJaccard(nodesOf(original), nodesOf(suspect))

	// Stage 1, Tripwire: the suspect's folder if it has one, every JSON/HTML
	// response the browser received, and the page text the flow rendered.
	// The flow's bodies are bytes the browser already returned, so a body that
	// will not decode is skipped by the decoder rather than failing the run: only
	// the folder's own read is an error, and that was answered before the browser
	// started.
	flowEv, _ := decodeSuspect("", suspect, opts.Canaries, opts.ledgerPaths())
	rep.Tripwire = mergeEvidence(folderEv, flowEv)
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
	rep.Verdict = verdictOf(rep)
	// The Witness bundle is part of the report, not of the export: the screen
	// shows it and the pack carries it, and both read what the run recorded.
	rep.Witness = WitnessFor(ctx, opts.Store, rep.AppID)

	// Persist: the body is stored without its row id (the loader fills it in),
	// then the screenshots land in the directory named after that id. A failed
	// write removes the row rather than leaving a report whose images are named
	// but absent.
	body, err := json.Marshal(rep)
	if err != nil {
		return Report{}, err
	}
	id, err := opts.Store.SaveLineupReport(ctx, store.LineupRecord{
		AppID:       rep.AppID,
		SuspectURL:  rep.Suspect.URL,
		SuspectRoot: rep.Suspect.Root,
		Created:     opts.Now.UTC(),
		Similarity:  rep.Verdict.Similarity,
		Hits:        len(rep.Tripwire.Hits),
		Body:        body,
	})
	if err != nil {
		return Report{}, err
	}
	// A write removes the directory first: a reused id must not inherit the
	// previous report's screenshots, which ReadShots would then pack as this
	// run's evidence.
	if err := writeShots(id, shots); err != nil {
		_ = opts.Store.DeleteLineupReport(context.Background(), id)
		_ = os.RemoveAll(reportDir(id))
		return Report{}, err
	}
	rep.ID = id
	return rep, nil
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

// maxPHashDistance is the distance pHash itself can report, and the value a
// step carries when there was nothing to compare.
const maxPHashDistance = 64

// pHashScale is the distance at which two screenshots are treated as unrelated.
// pHash has a floor of its own: two unrelated images sit about 32 bits apart, so
// dividing by 64 gave an unrelated pair a baseline of 0.5 and made a copy look
// half-made. Rescaling to 32 puts "nothing in common" at 0.
const pHashScale = 32

// verdictOf scores the comparison. Weights: the screenshots carry most of it
// because they are what a person looking at two apps would compare; the
// accessibility tree is structure; stage 2 is a model's opinion and weighs the
// least. With no stage 2 the two stage-1 signals split the weight.
//
// Only steps captured on both sides are averaged: a step the flow could not
// capture is not a difference to measure, and counting it as one would report a
// hung page as a clean copy. Only a capture that failed — the flow could not
// look — makes the verdict inconclusive. A screen the suspect simply lacks is a
// difference, so with no Tripwire hit at all the report says "not copied" no
// matter how much of the original the suspect leaves out: nothing was found, and
// a missing screen is not evidence of copying.
func verdictOf(rep Report) Verdict {
	var compared, failed int
	sum := 0
	for _, s := range rep.Steps {
		switch s.Status {
		case "", stepOK:
			// Only a step measured on both sides counts: the sentinel distance
			// is what marks a step incomparable, and a stored report from before
			// the status field carries 64 for exactly the same cases.
			if s.PHashDistance < maxPHashDistance {
				compared++
				sum += s.PHashDistance
			}
		case stepMissingControl:
			continue // the copy has no such screen: a difference, not a measurement
		default:
			failed++
		}
	}
	// pixel is the screenshot score over what was actually comparable. With no
	// comparable step the pixel reading is absent, and the verdict cannot claim
	// one.
	var pixel float64
	havePixel := compared > 0
	if havePixel {
		pixel = 1 - float64(sum)/float64(compared*pHashScale)
		if pixel < 0 {
			pixel = 0
		}
	}
	// Only a capture failure makes the run inconclusive: the flow could not look
	// at a screen. A screen the suspect lacks is measured as a difference (see
	// stepMissingControl above), not as a failure to look.
	inconclusive := failed > 0

	similarity := rep.A11y
	if havePixel {
		similarity = 0.5*pixel + 0.5*rep.A11y
	}
	if claims := weighableClaims(rep.Stage2); len(claims) > 0 && havePixel {
		total := 0.0
		for _, c := range claims {
			total += c.Similarity
		}
		similarity = 0.4*pixel + 0.3*rep.A11y + 0.3*total/float64(len(claims))
	}
	if similarity > 1 {
		similarity = 1
	}
	return Verdict{
		Similarity: similarity,
		// A Tripwire hit is proof on its own; a similarity score is only a claim
		// when the comparison was conclusive.
		Copied:       len(rep.Tripwire.Hits) > 0 || (!inconclusive && havePixel && similarity >= 0.75),
		Inconclusive: inconclusive,
		Summary:      summaryOf(rep, similarity, inconclusive),
	}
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

// summaryOf names the strongest evidence there is, in the order a lawyer would
// trust it: a Tripwire mark with a session, then a model's feature claim, then
// the measurements. An inconclusive run says so before anything else: it did not
// look long enough to answer, which is a different statement from "not copied".
func summaryOf(rep Report, similarity float64, inconclusive bool) string {
	if hit := rep.Tripwire.Hits; len(hit) > 0 {
		h := hit[0]
		where := h.Where
		if where == "" {
			where = "the suspect"
		}
		mark := h.Canary
		if h.Mark != "" {
			mark += "-" + h.Mark
		}
		msg := fmt.Sprintf("Tripwire mark %s found in %s", mark, where)
		for _, s := range rep.Tripwire.Sessions {
			msg += fmt.Sprintf("; served to session %s", s.Session)
			if s.FirstSeen != "" {
				msg += " first seen " + s.FirstSeen
			}
			break
		}
		msg += "."
		if inconclusive {
			msg += " The screen comparison itself was inconclusive."
		}
		return msg
	}
	if inconclusive {
		return fmt.Sprintf("Inconclusive: %s, so the comparison could not look at every screen and does not say whether the app was copied.",
			whatFailed(rep.Steps))
	}
	if claims := weighableClaims(rep.Stage2); len(claims) > 0 {
		best := claims[0]
		for _, c := range claims {
			if c.Similarity > best.Similarity {
				best = c
			}
		}
		return fmt.Sprintf("Stage 2: %q is %s and %.0f%% similar — %s.",
			best.Feature, best.Protectability, best.Similarity*100, oneLine(best.Rationale, 160))
	}
	if similarity >= 0.75 {
		return fmt.Sprintf("Screenshots and accessibility structure match closely (%.0f%%); no Tripwire mark was found in what was captured.", similarity*100)
	}
	// A screen the suspect lacks is a difference the run did see. Saying so keeps
	// "not copied" honest when most of the original has no counterpart, rather
	// than reading as though every screen was compared and differed.
	if missing := missingScreens(rep.Steps); missing > 0 {
		return fmt.Sprintf("No Tripwire mark was found: %d screen(s) exist on one side only, and what was compared differs (%.0f%% similar).", missing, similarity*100)
	}
	return fmt.Sprintf("No Tripwire mark was found and the two apps differ (%.0f%% similar).", similarity*100)
}

// missingScreens counts the steps the suspect had no screen for.
func missingScreens(steps []Step) int {
	n := 0
	for _, s := range steps {
		if s.Status == stepMissingControl {
			n++
		}
	}
	return n
}

// whatFailed says why a comparison measured too little, counting the two kinds
// of step failure apart: a capture error means the flow could not look, a
// missing control means the copy has no such screen.
func whatFailed(steps []Step) string {
	var failed, missing int
	for _, s := range steps {
		switch s.Status {
		case stepCaptureError:
			failed++
		case stepMissingControl:
			missing++
		}
	}
	switch {
	case failed > 0 && missing > 0:
		return fmt.Sprintf("%d step(s) could not be captured and %d screen(s) exist on one side only", failed, missing)
	case failed > 0:
		return fmt.Sprintf("%d step(s) could not be captured", failed)
	case missing > 0:
		return fmt.Sprintf("%d screen(s) exist on one side only", missing)
	default:
		return "too few steps were captured on both sides"
	}
}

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
