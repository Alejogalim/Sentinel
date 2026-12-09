package lineup

import (
	"bytes"
	"context"

	"encoding/base64"

	"encoding/json"
	"errors"
	"fmt"
	"html"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"os"
	"path/filepath"

	"strconv"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/evidence"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// DraftedNotice is one notice the user asked for, as the pack writes it. It is
// deliberately not internal/notice's Draft: that package reads a report, so
// importing it here would make the two packages each other's dependency.
type DraftedNotice struct {
	Channel   string
	Recipient string
	Subject   string
	Body      string
}

// ExportOptions is what a pack needs besides the report itself. Everything is
// optional: a report and its screenshots on disk are enough to build the zip.
type ExportOptions struct {
	// Ctx bounds the store reads (the Witness bundle). Nil means background.
	Ctx context.Context
	// Store reads the Witness bundle the report pinned. Nil means the pack
	// cites the digest but carries no bundle.
	Store *store.Store
	// Shots overrides the screenshots on disk, for tests and for a caller that
	// already has them in memory.
	Shots map[string][]byte
	// Notices are the drafts to include as notices/<channel>.md. The pack never
	// drafts one on its own: a notice exists because the user asked for it.
	Notices []DraftedNotice
	// Now overrides the pack's creation time (tests, reproducibility).
	Now time.Time
}

// Export builds the signed case file: the report as a printable page, the same
// report as JSON, the marks with their source excerpts and byte hashes, the
// screenshots, the watermark ledger's chain state, the notices that were
// drafted, the Witness bundle only when it predates the comparison, and the
// limitations that bound all of it.
//
// The zip is sealed by internal/evidence: every file hashed into a manifest,
// the manifest signed with the install's Ed25519 key, and VERIFY.txt says how a
// reader reproduces both without Sentinel. It carries no admin token, no raw
// visitor address (the ledger's address field is removed, its keyed hash stays)
// and no absolute home path.
func Export(rep Report, opts ExportOptions) ([]byte, error) {
	ctx := opts.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}

	shots := opts.Shots
	if shots == nil {
		var err error
		if shots, err = ReadShots(rep.ID); err != nil {
			return nil, err
		}
	}

	var notes []string
	chain := ledgerChain(rep, &notes)
	witness, witnessNote := contemporaneousWitness(ctx, rep, opts.Store)
	if witnessNote != "" {
		notes = append(notes, witnessNote)
	}
	limitations := packLimitations(rep, witness != nil, chain, notes)

	var files []evidence.BundleFile
	seen := map[string]bool{}
	add := func(name, kind, note string, body []byte) {
		if seen[name] {
			return
		}
		seen[name] = true
		// Every body is scrubbed, not only the rendered pages: a stored hit's
		// path, a ledger head or a notice draft can carry the user's home
		// directory just as easily as report.json can.
		files = append(files, evidence.BundleFile{Name: name, Kind: kind, Notes: note, Body: []byte(scrubHome(string(body)))})
	}

	reportJSON, err := packReportJSON(rep)
	if err != nil {
		return nil, err
	}
	add("report.json", "report", "the comparison exactly as it was recorded", reportJSON)
	add("report.html", "report", "the comparison as a printable page, strongest evidence first",
		[]byte(renderHTML(rep, shots, limitations, chain, witness != nil)))
	add("marks.json", "marks", "the marks found, the sessions they name, and what was searched",
		mustJSON(map[string]any{
			"app":      rep.App,
			"suspect":  sanitiseSuspect(rep.Suspect),
			"created":  rep.Created,
			"searched": sanitiseSearched(rep.Searched),
			"hits":     rep.Tripwire.Hits,
			"sessions": rep.Tripwire.Sessions,
		}))
	if ledger := packLedger(rep.Tripwire.Ledger); len(ledger) > 0 {
		add("ledger.jsonl", "ledger", "the watermark ledger's own lines for the sessions above, with the raw address removed", ledger)
	}
	add("chain.json", "chain", "the watermark ledger's hash chain at export time", mustJSON(chain))

	// One excerpt per hit, number for number, so a notice's "excerpts/3.txt"
	// always points at the third hit in marks.json. A hit stored before the
	// comparison kept excerpts says so rather than vanishing.
	for i, h := range rep.Tripwire.Hits {
		add(fmt.Sprintf("excerpts/%d.txt", i+1), "excerpt", "the bytes around hit "+strconv.Itoa(i+1), excerptFile(i+1, h))
	}

	// Every screenshot a step names, once, under screens/. Two steps can share
	// a name when a flow revisits a page.
	for _, s := range rep.Steps {
		for _, name := range []string{s.OriginalShot, s.SuspectShot} {
			if name == "" {
				continue
			}
			body, ok := shots[name]
			if !ok || len(body) == 0 {
				continue
			}
			add("screens/"+name, "screenshot", "screenshot "+name, body)
		}
	}

	if witness != nil {
		add("witness.json", "witness", "the app as witnessed before this copy was compared", witness.Body)
	}
	// One file per channel. The store returns the case's notices oldest first,
	// so a later draft of the same channel replaces the earlier one: the pack
	// carries what the user last wrote.
	noticeAt := map[string]int{}
	for _, d := range opts.Notices {
		name := "notices/" + noticeFile(d.Channel)
		file := evidence.BundleFile{Name: name, Kind: "notice", Notes: "drafted notice for " + d.Channel, Body: []byte(scrubHome(string(noticeFileBody(d))))}
		if at, ok := noticeAt[name]; ok {
			files[at] = file
			continue
		}
		noticeAt[name] = len(files)
		files = append(files, file)
		seen[name] = true
	}
	add("limitations.md", "limitations", "what this pack does not prove", []byte(renderLimitations(rep, witness != nil, chain, limitations)))
	add("VERIFY.txt", "verify", "how to check the hashes and the signature offline", []byte(verifyText))

	claim := packClaimOf(rep, chain, witness)
	sealed, err := evidence.Seal(evidence.Bundle{
		Kind:        evidence.KindLineup,
		Created:     now,
		AppID:       rep.AppID,
		AppName:     rep.App,
		AppURL:      rep.Inputs.OriginalURL,
		Claim:       claim,
		Files:       files,
		Chain:       chain,
		Witness:     witnessRef(witness),
		Limitations: limitations,
		Warnings:    notes,
	})
	if err != nil {
		return nil, err
	}
	return sealed.Zip, nil
}

// EvidencePack is the older entry point: a case file built straight from the
// report and the store, with no drafted notices. It stays because the CLI and
// the export route call it; the route that has notices uses Export.
func EvidencePack(ctx context.Context, rep Report, st *store.Store) ([]byte, error) {
	return Export(rep, ExportOptions{Ctx: ctx, Store: st})
}

// witnessData is the bundle the pack carries, with the fields the claim cites.
type witnessData struct {
	Body    []byte
	ID      int64
	Digest  string
	Created time.Time
	TSA     bool
	Rekor   bool
}

// contemporaneousWitness returns the bundle the report was compared against —
// or the newest one that already existed when the comparison ran. A bundle made
// after the copy was found proves nothing about who was first, so it is left out
// and the pack says why.
func contemporaneousWitness(ctx context.Context, rep Report, st *store.Store) (*witnessData, string) {
	started, err := reportStarted(rep)
	if err != nil {
		return nil, "the report's own start time is unreadable, so no witness bundle is cited as contemporaneous"
	}
	if st == nil {
		if rep.Witness != nil {
			return nil, "the witness bundle this report pinned is not included: the export was built without the store"
		}
		return nil, ""
	}
	records, err := st.ListWitness(ctx, rep.AppID)
	if err != nil {
		return nil, "the witness bundles could not be read: " + oneLine(err.Error(), 160)
	}
	if len(records) == 0 {
		if rep.Witness != nil {
			return nil, "the witness bundle this report pinned (digest " + rep.Witness.Digest + ") is no longer stored"
		}
		return nil, ""
	}

	chosen := records[0]
	if rep.Witness != nil {
		found := false
		for _, r := range records {
			if r.ID == rep.Witness.ID {
				chosen, found = r, true
				break
			}
		}
		if !found {
			return nil, "the witness bundle this report pinned (id " + strconv.FormatInt(rep.Witness.ID, 10) + ") is no longer stored"
		}
	}
	var b struct {
		Created time.Time `json:"created"`
		Digest  string    `json:"digest"`
		TSA     any       `json:"tsa"`
		Rekor   any       `json:"rekor"`
	}
	if err := json.Unmarshal(chosen.Bundle, &b); err != nil {
		return nil, "the stored witness bundle does not parse, so it is left out"
	}
	if !b.Created.IsZero() && b.Created.After(started) {
		return nil, fmt.Sprintf("no contemporaneous authorship snapshot: the stored witness bundle was created %s, after this comparison started %s",
			b.Created.UTC().Format(time.RFC3339), started.UTC().Format(time.RFC3339))
	}
	created := chosen.Created
	if !b.Created.IsZero() {
		created = b.Created
	}
	return &witnessData{
		Body:    chosen.Bundle,
		ID:      chosen.ID,
		Digest:  chosen.Digest,
		Created: created,
		TSA:     b.TSA != nil,
		Rekor:   b.Rekor != nil,
	}, ""
}

// reportStarted is when the comparison began: the recorded start, else the
// report's own creation string.
func reportStarted(rep Report) (time.Time, error) {
	for _, s := range []string{rep.Inputs.StartedAt, rep.Created} {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		for _, layout := range []string{time.RFC3339, "2006-01-02 15:04", "2006-01-02T15:04:05"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t.UTC(), nil
			}
		}
	}
	return time.Time{}, errors.New("lineup: no usable start time on the report")
}

// witnessRef turns the chosen bundle into the manifest's citation.
func witnessRef(w *witnessData) *evidence.WitnessRef {
	if w == nil {
		return nil
	}
	created := ""
	if !w.Created.IsZero() {
		created = w.Created.UTC().Format(time.RFC3339)
	}
	return &evidence.WitnessRef{Digest: w.Digest, Created: created, TSA: w.TSA, Rekor: w.Rekor}
}

// ledgerChain reads each ledger the report names and reports its chain state.
// A mismatch with the line count or tail hash recorded at comparison time is a
// problem worth a reader's attention: it says the file changed since the run.
func ledgerChain(rep Report, notes *[]string) tripwire.ChainReport {
	out := tripwire.ChainReport{OK: true}
	if len(rep.Searched.Ledgers) == 0 {
		return out
	}
	for _, ref := range rep.Searched.Ledgers {
		path := strings.TrimSpace(ref.Path)
		if path == "" {
			continue
		}
		entries, err := tripwire.ReadLedger(path)
		if err != nil {
			*notes = append(*notes, "the watermark ledger "+relativise(filepath.Base(path))+" was not readable at export; its chain state is quoted as recorded at comparison time")
			continue
		}
		r := tripwire.VerifyChain(entries)
		out.Lines += r.Lines
		out.Chained += r.Chained
		out.Legacy += r.Legacy
		if out.FirstHash == "" {
			out.FirstHash = r.FirstHash
		}
		if r.LastHash != "" {
			out.LastHash = r.LastHash
		}
		for _, p := range r.Problems {
			out.Problems = append(out.Problems, relativise(p))
		}
		if !r.OK {
			out.OK = false
		}
		if ref.Lines > 0 && r.Lines != ref.Lines {
			out.Problems = append(out.Problems, fmt.Sprintf("%s had %d line(s) at comparison time and %d at export", relativise(filepath.Base(path)), ref.Lines, r.Lines))
		}
		if ref.Tail != "" && r.LastHash != "" && ref.Tail != r.LastHash {
			out.Problems = append(out.Problems, relativise(filepath.Base(path))+" ends at a different hash than the one the report recorded")
		}
	}
	return out
}

// packLimitations is the honest ceiling of this pack: the limits of the method,
// then the ones this particular run added.
func packLimitations(rep Report, withWitness bool, chain tripwire.ChainReport, notes []string) []string {
	out := []string{
		"An address identifies a network, not a person. Naming the person behind it needs a subpoena or a platform takedown; this pack is what makes either worth filing.",
		"A similar screen is not by itself infringement. Similarity is a measurement of pixels and structure; originality, fair use and substantial similarity are legal questions this pack does not decide.",
		"The AI judge is a lead, not an expert report: a model's opinion of what looks alike is not evidence that a person copied it.",
		"A mark being present proves that a value travelled, not who copied what. The mark, the bytes it was served in and the time together are the evidence.",
		"Sending a notice you cannot support can create liability. In the US, 17 U.S.C. §512(f) allows damages for a knowing material misrepresentation, and a counter-notice can restore the material in 10-14 business days unless you file a court action.",
		"This pack may contain personal data. Addresses and user agents can be personal data; share only what the recipient needs and keep it no longer than necessary.",
	}
	switch rep.Verdict.Strength {
	case StrengthProof:
		out = append(out, "Sentinel graded this comparison proof: a strong mark was found, or the watermark ledger asserts a session. That is Sentinel's strongest level, not a court's finding.")
	case StrengthStrong:
		out = append(out, "Sentinel graded this comparison strong: several screens are near-identical and the report's own words say why. It is not a finding of infringement.")
	case StrengthSupport:
		out = append(out, "Sentinel found likeness but graded it support: not enough to send a notice. The Next steps in the report are what would raise it.")
	case StrengthNotEnough:
		out = append(out, "Sentinel looked and found nothing that points to copying in what it could see.")
	case StrengthNotLookedFor:
		out = append(out, "Nothing could be checked: no bytes of the copy could be read and no screen was compared. This is not evidence of innocence.")
	}
	if len(rep.Searched.Ledgers) > 0 && chain.Lines == 0 {
		out = append(out, "The watermark ledger files could not be re-read at export (0 line(s) found), so the pack quotes the chain state the report recorded and cannot re-verify it.")
	}
	if !withWitness {
		out = append(out, "No contemporaneous authorship snapshot is included, so this pack does not by itself prove the work existed before the copy.")
	}
	if rep.Legacy {
		out = append(out, "This report was scored by an older version of Sentinel. Its strength was computed only from the hits and sessions it stored, never rescored from its similarity number.")
	}
	for _, n := range notes {
		out = append(out, n)
	}
	return out
}

// packClaimOf is the machine-readable claim the signature covers. It is a
// summary, not a copy of the report: enough to know what was compared and what
// was found without opening the HTML.
func packClaimOf(rep Report, chain tripwire.ChainReport, witness *witnessData) map[string]any {
	claim := map[string]any{
		"kind":       "lineup",
		"reportId":   rep.ID,
		"caseId":     rep.CaseID,
		"v":          rep.V,
		"legacy":     rep.Legacy,
		"app":        rep.App,
		"appId":      rep.AppID,
		"created":    rep.Created,
		"strength":   rep.Verdict.Strength,
		"why":        rep.Verdict.Why,
		"next":       rep.Verdict.Next,
		"searched":   sanitiseSearched(rep.Searched),
		"coverage":   rep.Coverage,
		"suspect":    sanitiseSuspect(rep.Suspect),
		"inputs":     rep.Inputs,
		"hits":       len(rep.Tripwire.Hits),
		"strongHits": countStrong(rep.Tripwire.Hits),
		"sessions":   sessionIDs(rep.Tripwire.Sessions),
		"steps": map[string]any{
			"total":      len(rep.Steps),
			"comparable": len(comparableSteps(rep.Steps)),
		},
		"chain": map[string]any{
			"ok":      chain.OK,
			"lines":   chain.Lines,
			"chained": chain.Chained,
			"legacy":  chain.Legacy,
		},
	}
	if witness != nil {
		claim["witness"] = map[string]any{
			"id":        witness.ID,
			"digest":    witness.Digest,
			"created":   witness.Created.UTC().Format(time.RFC3339),
			"digestAt":  "included as witness.json",
			"verifyTxt": "VERIFY.txt",
		}
	}
	if rep.Stage2 != nil {
		claim["judge"] = map[string]any{
			"model":  rep.Stage2.Model,
			"runs":   rep.Stage2.Runs,
			"claims": len(rep.Stage2.Claims),
			"reply":  rep.Stage2.ReplySHA256,
			"error":  rep.Stage2.Error,
		}
	}
	return claim
}

func countStrong(hits []tripwire.Hit) int {
	n := 0
	for _, h := range hits {
		if strongHit(h) {
			n++
		}
	}
	return n
}

func sessionIDs(sessions []tripwire.SessionMatch) []string {
	out := make([]string, 0, len(sessions))
	for _, s := range sessions {
		if s.Session != "" {
			out = append(out, s.Session)
		}
	}
	return out
}

// packReportJSON is the report as the pack carries it: the raw address of a
// visitor removed, absolute home paths turned into ~, everything else verbatim.
func packReportJSON(rep Report) ([]byte, error) {
	clean := rep
	clean.Suspect = sanitiseSuspect(rep.Suspect)
	clean.Searched = sanitiseSearched(rep.Searched)
	if len(rep.Tripwire.Ledger) > 0 {
		clean.Tripwire = rep.Tripwire
		clean.Tripwire.Ledger = sanitiseLedgerLines(rep.Tripwire.Ledger)
	}
	body, err := json.MarshalIndent(clean, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("lineup: marshal report: %w", err)
	}
	return []byte(scrubHome(string(body)) + "\n"), nil
}

func sanitiseSuspect(s Suspect) Suspect {
	s.Root = relativise(s.Root)
	s.Path = relativise(s.Path)
	return s
}

func sanitiseSearched(s Searched) Searched {
	out := s
	out.Ledgers = make([]LedgerRef, len(s.Ledgers))
	for i, ref := range s.Ledgers {
		ref.Path = relativise(ref.Path)
		out.Ledgers[i] = ref
	}
	return out
}

// sanitiseLedgerLines removes the raw address from each ledger line and keeps
// every other field as the ledger wrote it. The keyed hash of the address
// remains, which is what a reader needs to recognise a client after retention
// removed the address.
func sanitiseLedgerLines(lines []string) []string {
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			out = append(out, line)
			continue
		}
		delete(fields, "ip")
		clean, err := json.Marshal(fields)
		if err != nil {
			out = append(out, line)
			continue
		}
		out = append(out, string(clean))
	}
	return out
}

// packLedger is the ledger excerpt as bytes, redacted, one JSON object per line.
func packLedger(lines []string) []byte {
	clean := sanitiseLedgerLines(lines)
	if len(clean) == 0 {
		return nil
	}
	return []byte(strings.Join(clean, "\n") + "\n")
}

// scrubHome removes the user's home directory from any string in the pack, so a
// recipient opening report.json does not learn the sender's account name.
func scrubHome(s string) string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return s
	}
	return strings.ReplaceAll(s, home, "~")
}

// relativise is scrubHome for one value that is meant to stay readable.
func relativise(s string) string {
	return scrubHome(s)
}

// excerptFile is one hit's source: where it was, what kind of value it is, the
// hash of the exact bytes, and the bytes around the match.
func excerptFile(n int, h tripwire.Hit) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "hit %d\n", n)
	fmt.Fprintf(&b, "mark: %s\n", h.Canary)
	if h.Mark != "" {
		fmt.Fprintf(&b, "value: %s\n", h.Mark)
	}
	fmt.Fprintf(&b, "kind: %s\n", fallback(h.Kind, "unclassified"))
	if strongHit(h) {
		b.WriteString("strength: strong (this value can prove copying on its own)\n")
	} else {
		b.WriteString("strength: weak (evidence that the copy is related, not proof)\n")
	}
	fmt.Fprintf(&b, "where: %s\n", h.Where)
	if h.SHA256 != "" {
		fmt.Fprintf(&b, "sha256: %s\n", h.SHA256)
	}
	if h.Session != "" {
		fmt.Fprintf(&b, "session: %s\n", h.Session)
		if h.FirstSeen != "" {
			fmt.Fprintf(&b, "first seen: %s\n", h.FirstSeen)
		}
	}
	b.WriteString("\n--- excerpt ---\n")
	if strings.TrimSpace(h.Excerpt) == "" {
		b.WriteString("(the comparison did not store an excerpt for this hit)\n")
	} else {
		b.WriteString(scrubHome(h.Excerpt))
		if !strings.HasSuffix(h.Excerpt, "\n") {
			b.WriteString("\n")
		}
	}
	return []byte(b.String())
}

// noticeFile is the file name for a channel, kept inside notices/ whatever the
// channel string holds.
func noticeFile(channel string) string {
	channel = strings.ToLower(strings.TrimSpace(channel))
	var b strings.Builder
	for _, r := range channel {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), "-")
	if name == "" {
		name = "notice"
	}
	return name + ".md"
}

// noticeFileBody puts the addressing on the file so it reads on its own, and
// keeps the draft's own words below it.
func noticeFileBody(d DraftedNotice) []byte {
	var b strings.Builder
	if d.Recipient != "" {
		fmt.Fprintf(&b, "To: %s\n", d.Recipient)
	}
	if d.Subject != "" {
		fmt.Fprintf(&b, "Subject: %s\n", d.Subject)
	}
	b.WriteString("\n")
	b.WriteString(d.Body)
	if !strings.HasSuffix(d.Body, "\n") {
		b.WriteString("\n")
	}
	return []byte(b.String())
}

// renderLimitations writes the Markdown page a reader opens next to the report.
func renderLimitations(rep Report, withWitness bool, chain tripwire.ChainReport, limitations []string) string {
	var b strings.Builder
	b.WriteString("# Limitations\n\n")
	b.WriteString("This pack is evidence, not a legal opinion. It records what Sentinel saw and nothing it did not see.\n\n")
	b.WriteString("## What this record does not prove\n\n")
	for _, l := range limitations {
		b.WriteString("- " + l + "\n")
	}
	b.WriteString("\n## What this run covered\n\n")
	fmt.Fprintf(&b, "- Marks searched: %d (%d of them strong).\n", rep.Searched.Marks, rep.Searched.Strong)
	fmt.Fprintf(&b, "- Watermark ledgers read: %d; chain %s.\n", len(rep.Searched.Ledgers), chainWords(chain))
	fmt.Fprintf(&b, "- Screens compared on both sides: %d of %d.\n", len(comparableSteps(rep.Steps)), len(rep.Steps))
	if rep.Inputs.OriginalURL != "" {
		fmt.Fprintf(&b, "- Original captured at: %s.\n", rep.Inputs.OriginalURL)
	}
	if !withWitness {
		b.WriteString("- Authorship snapshot: none contemporaneous with this comparison.\n")
	}
	for _, v := range coverageGaps(rep.Coverage) {
		b.WriteString("- " + v + "\n")
	}
	b.WriteString("\n## Where the numbers come from\n\n")
	b.WriteString("A screenshot's pHash distance runs from 0 (identical) to 32 (unrelated); a distance of 64 or a missing screenshot means no comparable capture and is never averaged in. ")
	b.WriteString("Structure is the accessibility-tree overlap, computed on the layout reading with data cells masked. ")
	if rep.Stage2 != nil {
		fmt.Fprintf(&b, "The AI judge's replies are hashed as %s.\n", fallback(rep.Stage2.ReplySHA256, "not recorded"))
	} else {
		b.WriteString("The AI judge did not run for this comparison.\n")
	}
	b.WriteString("\nThis pack was prepared by Sentinel; it is not legal advice.\n")
	return b.String()
}

// coverageGaps is the run's own list of what it did not read, as sentences.
func coverageGaps(c Coverage) []string {
	var out []string
	for _, s := range c.Skipped {
		out = append(out, "Skipped: "+s)
	}
	for _, s := range c.Truncated {
		out = append(out, "Truncated: "+s)
	}
	for _, s := range c.BlockedOrigins {
		out = append(out, "Blocked origin: "+s)
	}
	for _, s := range c.Notes {
		out = append(out, s)
	}
	return out
}

// chainWords states the chain result in plain words.
func chainWords(r tripwire.ChainReport) string {
	switch {
	case len(r.Problems) > 0 && r.Lines > 0:
		return fmt.Sprintf("verifies over %d line(s), with %d problem(s) recorded in chain.json", r.Lines, len(r.Problems))
	case !r.OK:
		return "does not verify (an entry was edited or removed)"
	case r.Lines == 0:
		return "nothing to verify"
	case r.Legacy > 0:
		return fmt.Sprintf("verifies (%d chained, %d written before chaining)", r.Chained, r.Legacy)
	default:
		return fmt.Sprintf("verifies end to end over %d line(s)", r.Lines)
	}
}

// verifyText is shipped alongside the pack. It explains the two checks that
// need no Sentinel installation, and the third that needs an Ed25519 library.
const verifyText = `How to verify this pack
=======================

This zip is a signed record. Two files at its root make it checkable:

  pack.json    the manifest: every file and its SHA-256, the claim, the signer
  signed.json  the exact bytes the signature covers

1. Every file matches the manifest
   ---------------------------------
   Extract the zip and run:

     jq -r '.items[] | "\(.sha256)  \(.name)"' pack.json | sha256sum -c -

   Every line must say OK. A file that changed after the pack was built fails.

2. The manifest matches its digest
   ---------------------------------
   signed.json is the manifest with the signer and digest cleared, byte for
   byte as it was signed. Its hash is the digest:

     sha256sum signed.json

   The result must equal the "digest" field in pack.json.

   (signed.json is not listed among the items on purpose: a file cannot contain
   its own hash. It is the digest's input.)

3. The signature
   ---------------
   The signature is Ed25519 over the 32 raw bytes of the digest — not over the
   file text. Reproduce the digest bytes, then verify with any Ed25519 library.
   With Go installed, this program does both steps:

     // verify.go — go run verify.go pack.json signed.json
     package main

     import (
     	"crypto/ed25519"
     	"crypto/sha256"
     	"crypto/x509"
     	"encoding/hex"
     	"encoding/json"
     	"encoding/pem"
     	"fmt"
     	"os"
     )

     func main() {
     	var m struct {
     		Digest string ` + "`json:\"digest\"`" + `
     		Signer struct {
     			PublicKey string ` + "`json:\"publicKey\"`" + `
     			Signature string ` + "`json:\"signature\"`" + `
     		} ` + "`json:\"signer\"`" + `
     	}
     	raw, err := os.ReadFile(os.Args[1])
     	if err != nil {
     		panic(err)
     	}
     	if err := json.Unmarshal(raw, &m); err != nil {
     		panic(err)
     	}
     	signed, err := os.ReadFile(os.Args[2])
     	if err != nil {
     		panic(err)
     	}
     	sum := sha256.Sum256(signed)
     	if hex.EncodeToString(sum[:]) != m.Digest {
     		fmt.Println("digest mismatch")
     		os.Exit(1)
     	}
     	block, _ := pem.Decode([]byte(m.Signer.PublicKey))
     	key, err := x509.ParsePKIXPublicKey(block.Bytes)
     	if err != nil {
     		panic(err)
     	}
     	sig, err := hex.DecodeString(m.Signer.Signature)
     	if err != nil {
     		panic(err)
     	}
     	fmt.Println("signature valid:", ed25519.Verify(key.(ed25519.PublicKey), sum[:], sig))
     }

   Any Ed25519 implementation works: verify the signature against the 32 bytes
   of the digest, not against signed.json's text.

4. What a valid pack proves
   -------------------------
   That these files, with these hashes, were assembled together by someone
   holding this install's Ed25519 key, and that the manifest's claim — the
   strength, the marks, the sessions, the chain state — is the one that was
   signed. The signature is what stops the recorded verdict being swapped for a
   friendlier one.

5. What it does not prove
   -----------------------
   That the claim is true, or that a named person copied anything. The pack's
   limitations.md lists what the method cannot show; the signature only proves
   that the record was not altered after it was signed.

Sentinel was not installed on the machine that checks this, and does not need to
be. This text is part of the signed pack.
`

// renderHTML is the printable report: strength first, then the proof timeline,
// then the marks, the screens and the coverage. Self-contained (images inline,
// no script, no network) so it opens on any machine the zip reaches.
func renderHTML(rep Report, shots map[string][]byte, limitations []string, chain tripwire.ChainReport, withWitness bool) string {
	var b strings.Builder
	b.WriteString("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n")
	b.WriteString(`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'">` + "\n")
	b.WriteString("<title>Lineup evidence — " + html.EscapeString(rep.App) + "</title>\n")
	b.WriteString(`<style>
:root { color-scheme: dark; }
body { margin: 0; background: #0a0a0a; color: #ece7dd; font: 15px/1.55 ui-sans-serif, system-ui, sans-serif; }
main { max-width: 960px; margin: 0 auto; padding: 40px 24px 64px; }
h1, h2, h3 { color: #f5efe0; font-weight: 600; letter-spacing: -0.01em; }
h1 { font-size: 28px; margin: 0 0 4px; }
h2 { font-size: 18px; margin: 36px 0 10px; border-bottom: 1px solid #262320; padding-bottom: 6px; }
.meta { color: #a9a29a; font-size: 13px; }
.gold { color: #d8b45a; }
.ember { color: #e2693d; }
.pill { display: inline-block; border: 1px solid #3a352d; border-radius: 999px; padding: 2px 10px; font-size: 12px; }
.proof { border-color: #e2693d; color: #e2693d; }
.strong { border-color: #d8b45a; color: #d8b45a; }
table { border-collapse: collapse; width: 100%; margin: 8px 0 4px; }
th, td { text-align: left; border-bottom: 1px solid #262320; padding: 7px 8px; font-size: 13px; vertical-align: top; }
th { color: #a9a29a; font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: .08em; }
code { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; color: #d8b45a; }
.timeline { list-style: none; padding: 0; margin: 0; }
.timeline li { border-left: 2px solid #3a352d; padding: 4px 0 14px 14px; margin: 0; }
.timeline li b { display: block; }
.steps article { border: 1px solid #262320; border-radius: 8px; padding: 12px; margin: 12px 0; }
.shots { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
figure { margin: 0; }
figcaption { font-size: 10px; text-transform: uppercase; letter-spacing: .1em; color: #a9a29a; margin-bottom: 4px; }
img { width: 100%; border: 1px solid #262320; border-radius: 4px; display: block; background: #000; }
.muted { color: #a9a29a; }
.footer { margin-top: 48px; border-top: 1px solid #262320; padding-top: 12px; font-size: 12px; color: #a9a29a; }
@media print { :root { color-scheme: light; } body { background: #fff; color: #111; } h1, h2, h3, code { color: #111; } .muted, .meta { color: #555; } }
</style></head><body><main>
`)
	strength := rep.Verdict.Strength
	if strength == "" {
		strength = StrengthNotEnough
	}
	fmt.Fprintf(&b, "<h1>%s</h1>\n", html.EscapeString(fallback(rep.App, "Unnamed app")))
	fmt.Fprintf(&b, "<p class=\"meta\">Compared with %s · %s · report %d</p>\n",
		html.EscapeString(suspectLabel(sanitiseSuspect(rep.Suspect))), html.EscapeString(rep.Created), rep.ID)
	fmt.Fprintf(&b, "<p>%s <span class=\"pill %s\">%s</span></p>\n",
		html.EscapeString(strengthSentenceHTML(rep)), strengthClass(strength), html.EscapeString(strengthName(strength)))
	if rep.Verdict.Summary != "" {
		fmt.Fprintf(&b, "<p>%s</p>\n", html.EscapeString(rep.Verdict.Summary))
	}
	if len(rep.Verdict.Why) > 0 {
		b.WriteString("<ul>\n")
		for _, w := range rep.Verdict.Why {
			b.WriteString("<li>" + html.EscapeString(w) + "</li>\n")
		}
		b.WriteString("</ul>\n")
	}
	if rep.Legacy {
		b.WriteString("<p class=\"muted\">This report was scored by an older version of Sentinel; its strength comes only from the hits and sessions it stored.</p>\n")
	}

	// The proof timeline: the order the evidence happened in, which is more
	// convincing than any one number.
	b.WriteString("<h2>Proof timeline</h2>\n<ul class=\"timeline\">\n")
	timeline := proofTimeline(rep, withWitness)
	for _, t := range timeline {
		fmt.Fprintf(&b, "<li><b>%s</b><span class=\"meta\">%s</span><br>%s</li>\n",
			html.EscapeString(t.Title), html.EscapeString(t.When), html.EscapeString(t.Detail))
	}
	b.WriteString("</ul>\n")

	// What would raise this result, when it is not already the strongest.
	if len(rep.Verdict.Next) > 0 {
		b.WriteString("<h2>What would raise this</h2>\n<ul>\n")
		for _, n := range rep.Verdict.Next {
			b.WriteString("<li>" + html.EscapeString(n) + "</li>\n")
		}
		b.WriteString("</ul>\n")
	}

	b.WriteString("<h2>Marks found</h2>\n")
	if len(rep.Tripwire.Hits) == 0 {
		if rep.Searched.Marks == 0 {
			b.WriteString("<p class=\"muted\">No mark existed to search for: the app had no Tripwire marks when this comparison ran. That is not the same as the copy being clean.</p>\n")
		} else {
			fmt.Fprintf(&b, "<p class=\"muted\">None of the %d mark(s) searched (%d strong) was found in what the suspect served or stored.</p>\n", rep.Searched.Marks, rep.Searched.Strong)
		}
	} else {
		b.WriteString("<table><thead><tr><th>Mark</th><th>Kind</th><th>Strength</th><th>Where</th><th>Session</th><th>First seen</th></tr></thead><tbody>\n")
		for _, h := range rep.Tripwire.Hits {
			strengthWord := "<span class=\"muted\">weak</span>"
			if strongHit(h) {
				strengthWord = "<span class=\"ember\">strong</span>"
			}
			value := h.Mark
			if value == "" {
				value = "—"
			}
			session, first := hitSession(rep, h)
			detail := ""
			if strings.TrimSpace(h.Excerpt) != "" {
				detail = "<details><summary class=\"muted\">excerpt</summary><pre>" + html.EscapeString(scrubHome(h.Excerpt)) + "</pre></details>"
			}
			if h.SHA256 != "" {
				detail += "<br><span class=\"meta\">sha256 <code>" + html.EscapeString(clipHash(h.SHA256)) + "</code></span>"
			}
			fmt.Fprintf(&b, "<tr><td><code>%s</code><br><span class=\"meta\">%s</span>%s</td><td>%s</td><td>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td></tr>\n",
				html.EscapeString(h.Canary), html.EscapeString(value), detail,
				html.EscapeString(fallback(h.Kind, "unclassified")), strengthWord,
				html.EscapeString(h.Where), html.EscapeString(session), html.EscapeString(first))
		}
		b.WriteString("</tbody></table>\n")
	}
	if len(rep.Tripwire.Sessions) > 0 {
		b.WriteString("<h3>Sessions the marks point to</h3><table><thead><tr><th>Session</th><th>First seen</th><th>Client</th><th>Evidence</th></tr></thead><tbody>\n")
		for _, s := range rep.Tripwire.Sessions {
			client := "the ledger recorded no client for this session"
			if s.Client != nil {
				parts := []string{}
				if s.Client.UALabel != "" {
					parts = append(parts, s.Client.UALabel)
				}
				if s.Client.IPHash != "" {
					parts = append(parts, "address hash "+clipHash(s.Client.IPHash))
				}
				if s.Client.Records > 0 {
					parts = append(parts, fmt.Sprintf("%d record(s)", s.Client.Records))
				}
				if len(parts) > 0 {
					client = strings.Join(parts, " · ")
				}
			}
			fmt.Fprintf(&b, "<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
				html.EscapeString(s.Session), html.EscapeString(s.FirstSeen), html.EscapeString(client),
				html.EscapeString(strings.Join(s.Evidence, "; ")))
		}
		b.WriteString("</tbody></table>\n")
	}
	if len(rep.Tripwire.Candidates) > 0 {
		b.WriteString("<p class=\"muted\">Possible sessions the watermark only suggests: ")
		names := make([]string, 0, len(rep.Tripwire.Candidates))
		for _, s := range rep.Tripwire.Candidates {
			names = append(names, s.Session)
		}
		b.WriteString(html.EscapeString(strings.Join(names, ", ")))
		b.WriteString(". An ambiguous mark is not proof.</p>\n")
	}
	if len(rep.Tripwire.Ledger) > 0 {
		fmt.Fprintf(&b, "<p class=\"muted\">The watermark ledger's own lines for these sessions are in the pack as <code>ledger.jsonl</code> (%d line(s)), with the raw address removed and its keyed hash kept.</p>\n", len(rep.Tripwire.Ledger))
	}
	for _, s := range rep.Tripwire.Skipped {
		fmt.Fprintf(&b, "<p class=\"muted\">The folder walk did not read <code>%s</code>, so a mark in it is not evidence either way.</p>\n", html.EscapeString(relativise(s)))
	}

	b.WriteString("<h2>Screens</h2>\n")
	b.WriteString("<p class=\"muted\">The same flow run on both apps. A distance under 9 reads as near-identical, under 13 as similar. Only screens captured on both sides are compared; a missing control or a failed capture is shown as that and never averaged in.</p>\n")
	b.WriteString("<div class=\"steps\">\n")
	for i, s := range rep.Steps {
		fmt.Fprintf(&b, "<article><h3>%s</h3><p class=\"meta\">%s</p><div class=\"shots\">",
			html.EscapeString(fallback(s.Name, fmt.Sprintf("Step %d", i+1))), html.EscapeString(screenWord(s)))
		writeShot := func(name, label string) {
			fmt.Fprintf(&b, "<figure><figcaption>%s</figcaption>", html.EscapeString(label))
			body, ok := shots[name]
			if !ok || len(body) == 0 {
				b.WriteString(`<p class="muted">No screenshot for this step</p>`)
			} else {
				fmt.Fprintf(&b, `<img alt="%s screenshot at %s" src="data:%s;base64,%s">`,
					html.EscapeString(label), html.EscapeString(s.Name), imageMime(body), base64.StdEncoding.EncodeToString(body))
			}
			b.WriteString("</figure>")
		}
		writeShot(s.OriginalShot, "Original")
		writeShot(s.SuspectShot, "Suspect")
		b.WriteString("</div>")
		if s.At != "" || s.HTTPStatus != 0 || s.BodySHA256 != "" {
			var prov []string
			if s.At != "" {
				prov = append(prov, "captured "+s.At)
			}
			if s.HTTPStatus != 0 {
				prov = append(prov, fmt.Sprintf("HTTP %d", s.HTTPStatus))
			}
			if s.BodySHA256 != "" {
				prov = append(prov, "document sha256 "+clipHash(s.BodySHA256))
			}
			fmt.Fprintf(&b, "<p class=\"meta\">%s</p>", html.EscapeString(strings.Join(prov, " · ")))
		}
		b.WriteString("</article>\n")
	}
	b.WriteString("</div>\n")

	if rep.Stage2 != nil {
		b.WriteString("<h2>AI judge</h2>\n")
		fmt.Fprintf(&b, "<p class=\"meta\">Model <code>%s</code> · %d runs with the sides swapped · %d claim(s) dropped for citing nothing",
			html.EscapeString(rep.Stage2.Model), rep.Stage2.Runs, rep.Stage2.Dropped)
		if rep.Stage2.Error != "" {
			fmt.Fprintf(&b, " · failed: <code>%s</code>", html.EscapeString(oneLine(rep.Stage2.Error, 300)))
		}
		b.WriteString("</p>\n")
		if len(rep.Stage2.Claims) == 0 {
			b.WriteString("<p class=\"muted\">The judge cited nothing both runs agreed on.</p>\n")
		} else {
			b.WriteString("<table><thead><tr><th>Feature</th><th>Protectability</th><th>Similarity</th><th>Evidence</th></tr></thead><tbody>\n")
			for _, c := range rep.Stage2.Claims {
				evidence := append(append([]string{}, c.EvidenceNodes...), c.EvidenceRegions...)
				fmt.Fprintf(&b, "<tr><td>%s<br><span class=\"muted\">%s · %s</span></td><td>%s</td><td>%.0f%%</td><td>%s<br><span class=\"muted\">%s</span></td></tr>\n",
					html.EscapeString(c.Feature), html.EscapeString(c.Step), html.EscapeString(c.Area),
					html.EscapeString(c.Protectability), c.Similarity*100,
					html.EscapeString(strings.Join(evidence, "; ")), html.EscapeString(c.Rationale))
			}
			b.WriteString("</tbody></table>\n")
		}
	}

	b.WriteString("<h2>Coverage</h2>\n")
	fmt.Fprintf(&b, "<p>Marks searched: <strong>%d</strong> (%d strong). Watermark ledgers: %d; chain %s.</p>\n",
		rep.Searched.Marks, rep.Searched.Strong, len(rep.Searched.Ledgers), html.EscapeString(chainWords(chain)))
	if len(rep.Coverage.Fetched) > 0 {
		b.WriteString("<p class=\"muted\">Fetched: " + html.EscapeString(strings.Join(rep.Coverage.Fetched, ", ")) + "</p>\n")
	}
	for _, gap := range coverageGaps(rep.Coverage) {
		b.WriteString("<p class=\"muted\">" + html.EscapeString(scrubHome(gap)) + "</p>\n")
	}

	if rep.Inputs.Browser != "" || rep.Inputs.StartedAt != "" {
		b.WriteString("<h2>Provenance</h2>\n")
		fmt.Fprintf(&b, "<p class=\"muted\">%s</p>\n", html.EscapeString(strings.Join(nonEmpty(
			"original "+rep.Inputs.OriginalURL,
			"browser "+rep.Inputs.Browser,
			"started "+rep.Inputs.StartedAt,
			"finished "+rep.Inputs.FinishedAt), " · ")))
	}

	b.WriteString("<h2>Limitations</h2>\n<ul>\n")
	for _, l := range limitations {
		b.WriteString("<li>" + html.EscapeString(l) + "</li>\n")
	}
	b.WriteString("</ul>\n")
	b.WriteString("<p class=\"footer\">Built by Sentinel Lineup. This pack is evidence, not a legal opinion. Nothing here was sent anywhere. VERIFY.txt explains how to check the hashes and the signature offline.</p>\n")
	b.WriteString("</main></body></html>\n")
	return b.String()
}

// clipHash keeps a hash recognisable without flooding a table cell.
func clipHash(h string) string {
	if len(h) <= 16 {
		return h
	}
	return h[:16] + "…"
}

// nonEmpty joins the parts that have content.
func nonEmpty(parts ...string) []string {
	out := []string{}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		// "browser " with nothing after it is noise.
		if i := strings.Index(p, " "); i == len(p)-1 {
			continue
		}
		if p != "" {
			out = append(out, relativise(p))
		}
	}
	return out
}

// timelineEntry is one dated fact in the proof timeline.
type timelineEntry struct {
	Title  string
	When   string
	Detail string
}

// proofTimeline orders the facts the way they happened: the work existed, then
// someone took data, then the marks appear in the copy, then this comparison.
// The authorship step is only shown when the pack actually carries a bundle
// that predates the comparison.
func proofTimeline(rep Report, withWitness bool) []timelineEntry {
	var out []timelineEntry
	if rep.Witness != nil && withWitness {
		out = append(out, timelineEntry{
			Title:  "Your work was recorded",
			When:   rep.Witness.Created.UTC().Format("2 January 2006"),
			Detail: "A timestamped snapshot of " + fallback(rep.App, "the app") + " was taken before this comparison. Digest " + clipHash(rep.Witness.Digest) + ".",
		})
	}
	for _, s := range rep.Tripwire.Sessions {
		detail := "The watermark ledger recorded this session receiving data from your app."
		if s.Client != nil {
			var parts []string
			if s.Client.UALabel != "" {
				parts = append(parts, "client "+s.Client.UALabel)
			}
			if s.Client.Records > 0 {
				parts = append(parts, fmt.Sprintf("%d record(s)", s.Client.Records))
			}
			if s.Client.IPHash != "" {
				parts = append(parts, "address hash "+clipHash(s.Client.IPHash))
			}
			if len(parts) > 0 {
				detail = "The watermark ledger recorded " + strings.Join(parts, ", ") + " receiving data from your app."
			}
		}
		out = append(out, timelineEntry{Title: "A visitor took data", When: s.FirstSeen, Detail: detail})
	}
	if hits := len(rep.Tripwire.Hits); hits > 0 {
		strong := countStrong(rep.Tripwire.Hits)
		out = append(out, timelineEntry{
			Title:  fmt.Sprintf("Your marks appear in their copy (%d)", hits),
			When:   rep.Created,
			Detail: fmt.Sprintf("%d mark(s) planted in your work were found in the suspect, %d of them strong enough to prove copying on their own.", hits, strong),
		})
	}
	out = append(out, timelineEntry{
		Title:  "This comparison",
		When:   rep.Created,
		Detail: fmt.Sprintf("Sentinel captured %d screen(s) from both apps; %d were comparable. Strength: %s.", len(rep.Steps), len(comparableSteps(rep.Steps)), strengthName(strengthOf(rep))),
	})
	return out
}

// strengthName is the word a reader understands, not the code.
func strengthName(s Strength) string {
	switch s {
	case StrengthProof:
		return "Proof"
	case StrengthStrong:
		return "Strong"
	case StrengthSupport:
		return "Support"
	case StrengthNotLookedFor:
		return "Not looked for"
	default:
		return "Not enough"
	}
}

func strengthClass(s Strength) string {
	switch s {
	case StrengthProof:
		return "proof"
	case StrengthStrong:
		return "strong"
	default:
		return ""
	}
}

// strengthSentenceHTML is the one line under the headline.
func strengthSentenceHTML(rep Report) string {
	switch rep.Verdict.Strength {
	case StrengthProof:
		return "The copy carries marks that were served to a visitor, or a session the ledger asserts: this is Sentinel's strongest evidence."
	case StrengthStrong:
		n := len(comparableSteps(rep.Steps))
		if n == 0 {
			return "The two apps' expression is aligned at Sentinel's strong level."
		}
		return fmt.Sprintf("%d screen(s) captured from both apps are near-identical.", n)
	case StrengthSupport:
		return "There is likeness, but not enough to prove copying."
	case StrengthNotLookedFor:
		return "Nothing could be checked: no bytes of the copy could be read and no screen was compared."
	default:
		return "Sentinel looked and found nothing that points to copying."
	}
}

// screenWord names what two screenshots show, never a raw distance.
func screenWord(s Step) string {
	switch {
	case s.Status == "capture_error":
		return "capture failed"
	case s.Status == "missing_control":
		return "missing on their side"
	case s.OriginalShot == "":
		return "missing on your side"
	case s.SuspectShot == "":
		return "missing on their side"
	case s.PHashDistance >= maxPHashDistance:
		return "no comparable capture"
	case s.PHashDistance <= 8:
		return fmt.Sprintf("near-identical (distance %d)", s.PHashDistance)
	case s.PHashDistance <= 12:
		return fmt.Sprintf("similar (distance %d)", s.PHashDistance)
	default:
		return fmt.Sprintf("different (distance %d)", s.PHashDistance)
	}
}

// hitSession ties a hit to its session, preferring the link the run recorded
// and falling back to the evidence text, so a report stored before hits carried
// their session still ties.
func hitSession(rep Report, h tripwire.Hit) (session, firstSeen string) {
	if h.Session != "" {
		return h.Session, h.FirstSeen
	}
	return sessionForHit(h, rep.Tripwire.Sessions)
}

// sessionForHit finds the one session whose evidence names this hit's mark. A
// mark that appears in several sessions proves none of them by itself.
func sessionForHit(h tripwire.Hit, sessions []tripwire.SessionMatch) (string, string) {
	want := []string{h.Mark, h.Canary}
	var found, first string
	n := 0
	for _, s := range sessions {
		for _, e := range s.Evidence {
			matched := false
			for _, w := range want {
				if w != "" && strings.Contains(e, w) {
					matched = true
					break
				}
			}
			if matched {
				found, first = s.Session, s.FirstSeen
				n++
				break
			}
		}
	}
	if n != 1 {
		return "", ""
	}
	return found, first
}

// imageMime names the type of an embedded screenshot, so a data URI is honest
// about what it carries.
func imageMime(body []byte) string {
	if _, format, err := image.DecodeConfig(bytes.NewReader(body)); err == nil {
		switch format {
		case "jpeg":
			return "image/jpeg"
		case "png":
			return "image/png"
		}
	}
	return "image/png"
}

func suspectLabel(s Suspect) string {
	switch {
	case s.URL != "" && s.Root != "":
		return s.URL + " (" + s.Root + ")"
	case s.URL != "":
		return s.URL
	case s.Repo != "" && strings.HasPrefix(s.Repo, "http"):
		return s.Repo
	case s.Repo != "":
		return "https://github.com/" + s.Repo
	case s.Root != "":
		return s.Root
	default:
		return "an unnamed suspect"
	}
}

func fallback(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

func mustJSON(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return []byte("{}\n")
	}
	return append(b, '\n')
}

// ledgerExcerpt returns the watermark ledger's own lines for the sessions the
// comparison matched or only suggested, verbatim and bounded. It is stored with
// the report, so a pack built later carries the lines the run was judged against
// rather than whatever the ledger says at export time. The pack's copy has the
// raw address removed; this is the run's own record.
func ledgerExcerpt(paths []string, sessions, candidates []tripwire.SessionMatch) []string {
	want := map[string]bool{}
	for _, list := range [][]tripwire.SessionMatch{sessions, candidates} {
		for _, s := range list {
			if s.Session != "" {
				want[s.Session] = true
			}
		}
	}
	if len(want) == 0 {
		return nil
	}
	var out []string
	for _, path := range paths {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		body, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if len(body) > 8<<20 {
			body = body[:8<<20]
		}
		for _, line := range strings.Split(string(body), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var entry struct {
				Session string `json:"session"`
			}
			if err := json.Unmarshal([]byte(line), &entry); err != nil || !want[entry.Session] {
				continue
			}
			out = append(out, line)
			if len(out) >= 200 {
				return out
			}
		}
	}
	return out
}

// ContemporaneousWitness returns the digest of the bundle the pack would carry,
// or "" when no stored bundle predates the comparison. A notice must name a
// witness only when the pack it points at really contains one, so the notice
// route asks this rather than reading rep.Witness directly.
func ContemporaneousWitness(ctx context.Context, rep Report, st *store.Store) string {
	w, _ := contemporaneousWitness(ctx, rep, st)
	if w == nil {
		return ""
	}
	return w.Digest
}
