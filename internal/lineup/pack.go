package lineup

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// noticeBanner is the line every draft notice starts with. It is the whole point
// of calling them drafts: nothing here is legal advice and nothing is sent.
const noticeBanner = "DRAFT — review and send it yourself; this is not legal advice"

// EvidencePack builds the zip a lawyer, an app store reviewer or a DMCA agent
// can open: the report as HTML with its screenshots embedded, the same report as
// JSON, the Tripwire hits alone, the matching Witness bundle, and two drafted
// notices.
//
// Everything comes from the stored report and the store, so an export months
// later produces the same pack as the run.
func EvidencePack(ctx context.Context, rep Report, st *store.Store) ([]byte, error) {
	shots, err := ReadShots(rep.ID)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	add := func(name string, body []byte) error {
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		_, err = w.Write(body)
		return err
	}

	reportJSON, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := add("report.json", append(reportJSON, '\n')); err != nil {
		return nil, err
	}

	if err := add("report.html", []byte(renderHTML(rep, shots))); err != nil {
		return nil, err
	}

	hits, err := json.MarshalIndent(map[string]any{
		"app":      rep.App,
		"suspect":  rep.Suspect,
		"created":  rep.Created,
		"tripwire": rep.Tripwire,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := add("tripwire-hits.json", append(hits, '\n')); err != nil {
		return nil, err
	}

	// The ledger's own lines for the matched sessions, verbatim. The DMCA draft
	// points at this file, so the sentence about the ledger is checkable here.
	if len(rep.Tripwire.Ledger) > 0 {
		ledger := strings.Join(rep.Tripwire.Ledger, "\n") + "\n"
		if err := add("tripwire-ledger.jsonl", []byte(ledger)); err != nil {
			return nil, err
		}
	}

	// The matching Witness bundle is the proof the original existed first. Its
	// absence is not an error: an app that was never witnessed still exports.
	if st != nil {
		if bundle, name, err := witnessBundle(ctx, rep, st); err == nil && bundle != nil {
			if err := add(name, bundle); err != nil {
				return nil, err
			}
		}
	}

	if err := add("notice-dmca.md", []byte(renderDMCA(rep))); err != nil {
		return nil, err
	}
	if err := add("notice-appstore-5.2.md", []byte(renderAppStore(rep))); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// witnessBundle returns the newest stored bundle for the report's app, or nil
// when the app was never witnessed.
func witnessBundle(ctx context.Context, rep Report, st *store.Store) ([]byte, string, error) {
	records, err := st.ListWitness(ctx, rep.AppID)
	if err != nil {
		return nil, "", err
	}
	if len(records) == 0 {
		return nil, "", nil
	}
	// The report pins the bundle it ran against; a newer one is not the proof
	// the comparison was made with.
	chosen := records[0]
	if rep.Witness != nil {
		for _, r := range records {
			if r.ID == rep.Witness.ID {
				chosen = r
				break
			}
		}
	}
	name := fmt.Sprintf("witness-%d.json", chosen.ID)
	return chosen.Bundle, name, nil
}

// renderHTML is the self-contained report: black and gold, images inline as
// data URIs so the file opens anywhere with no folder beside it.
func renderHTML(rep Report, shots map[string][]byte) string {
	var b strings.Builder
	b.WriteString("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n")
	// The report is a local file opened by a person: no script, no network, only
	// the inline stylesheet and the embedded screenshots.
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
.pill { display: inline-block; border: 1px solid #3a352d; border-radius: 999px; padding: 2px 10px; font-size: 12px; }
.copied { border-color: #d8b45a; color: #d8b45a; }
table { border-collapse: collapse; width: 100%; margin: 8px 0 4px; }
th, td { text-align: left; border-bottom: 1px solid #262320; padding: 7px 8px; font-size: 13px; vertical-align: top; }
th { color: #a9a29a; font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: .08em; }
code { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; color: #d8b45a; }
.steps article { border: 1px solid #262320; border-radius: 8px; padding: 12px; margin: 12px 0; }
.shots { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
figure { margin: 0; }
figcaption { font-size: 10px; text-transform: uppercase; letter-spacing: .1em; color: #a9a29a; margin-bottom: 4px; }
img { width: 100%; border: 1px solid #262320; border-radius: 4px; display: block; background: #000; }
.muted { color: #a9a29a; }
.footer { margin-top: 48px; border-top: 1px solid #262320; padding-top: 12px; font-size: 12px; color: #a9a29a; }
</style></head><body><main>
`)
	fmt.Fprintf(&b, "<h1>Clone comparison — %s</h1>\n", html.EscapeString(rep.App))
	fmt.Fprintf(&b, "<p class=\"meta\">Compared with %s · %s · report %d</p>\n",
		html.EscapeString(suspectLabel(rep.Suspect)), html.EscapeString(rep.Created), rep.ID)

	badge := `<span class="pill">no copying found</span>`
	switch {
	case rep.Verdict.Copied:
		badge = `<span class="pill copied">copying found</span>`
	case rep.Verdict.Inconclusive:
		badge = `<span class="pill">inconclusive</span>`
	}
	fmt.Fprintf(&b, "<p>Similarity <strong class=\"gold\">%.0f%%</strong> %s</p>\n", rep.Verdict.Similarity*100, badge)
	fmt.Fprintf(&b, "<p>%s</p>\n", html.EscapeString(rep.Verdict.Summary))
	fmt.Fprintf(&b, "<p class=\"meta\">%s</p>\n", html.EscapeString(weightsSentence(rep)))

	// The strongest evidence first, in the order it was found.
	b.WriteString("<h2>Tripwire</h2>\n")
	if len(rep.Tripwire.Hits) == 0 {
		b.WriteString("<p class=\"muted\">No canary mark was found in the suspect's files, pages or responses.</p>\n")
	} else {
		b.WriteString("<table><thead><tr><th>Canary</th><th>Kind</th><th>Mark</th><th>Where</th><th>Session</th><th>First seen</th></tr></thead><tbody>\n")
		for _, h := range rep.Tripwire.Hits {
			session, first := sessionForHit(h, rep.Tripwire.Sessions)
			fmt.Fprintf(&b, "<tr><td><code>%s</code></td><td>%s</td><td><code>%s</code></td><td>%s</td><td><code>%s</code></td><td>%s</td></tr>\n",
				html.EscapeString(h.Canary), html.EscapeString(h.Kind), html.EscapeString(h.Mark),
				html.EscapeString(h.Where), html.EscapeString(session), html.EscapeString(first))
		}
		b.WriteString("</tbody></table>\n")
	}
	if len(rep.Tripwire.Sessions) > 0 {
		b.WriteString("<h3>Matched sessions</h3><table><thead><tr><th>Session</th><th>First seen</th><th>Evidence</th></tr></thead><tbody>\n")
		for _, s := range rep.Tripwire.Sessions {
			fmt.Fprintf(&b, "<tr><td><code>%s</code></td><td>%s</td><td>%s</td></tr>\n",
				html.EscapeString(s.Session), html.EscapeString(s.FirstSeen), html.EscapeString(strings.Join(s.Evidence, "; ")))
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
		fmt.Fprintf(&b, "<p class=\"muted\">The watermark ledger's lines for the matched sessions are in this pack as <code>tripwire-ledger.jsonl</code> (%d line(s)).</p>\n", len(rep.Tripwire.Ledger))
	}
	if len(rep.Tripwire.Skipped) > 0 {
		b.WriteString("<p class=\"muted\">The folder walk skipped files too large to decode: ")
		b.WriteString(html.EscapeString(strings.Join(rep.Tripwire.Skipped, ", ")))
		b.WriteString(". They were not read, so a mark in them is not evidence either way.</p>\n")
	}

	b.WriteString("<h2>Steps</h2>\n<p class=\"muted\">The same flow run on both apps. The pHash distance compares the screenshots: 0 is identical, 32 unrelated. Only steps both sides captured are scored; a step whose control was missing or whose capture failed is shown as such and left out of the score.</p>\n")
	b.WriteString("<div class=\"steps\">\n")
	for i, s := range rep.Steps {
		distance := fmt.Sprintf(`pHash distance <span class="gold">%d</span>`, s.PHashDistance)
		switch {
		case s.Status == "capture_error":
			distance = `<span class="muted">capture failed</span>`
		case s.Status == "missing_control":
			distance = `<span class="muted">control not found</span>`
		case noCapture(s):
			distance = `<span class="muted">no capture</span>`
		}
		if s.Error != "" {
			distance += ` <span class="muted">(` + html.EscapeString(oneLine(s.Error, 160)) + `)</span>`
		}
		fmt.Fprintf(&b, "<article><h3>%s</h3><p class=\"meta\">%s</p><div class=\"shots\">",
			html.EscapeString(fallback(s.Name, fmt.Sprintf("Step %d", i+1))), distance)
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
		b.WriteString("</div></article>\n")
	}
	b.WriteString("</div>\n")

	fmt.Fprintf(&b, "<h2>Page structure</h2>\n<p>Accessibility trees overlap <strong class=\"gold\">%.0f%%</strong> (3-shingle Jaccard over role, name and depth, named and structural readings averaged).</p>\n", rep.A11y*100)

	if rep.Stage2 != nil {
		b.WriteString("<h2>Stage 2 — AI judge</h2>\n")
		fmt.Fprintf(&b, "<p class=\"meta\">Model <code>%s</code> · %d runs with the sides swapped · %d claim(s) dropped for no evidence</p>\n",
			html.EscapeString(rep.Stage2.Model), rep.Stage2.Runs, rep.Stage2.Dropped)
		if rep.Stage2.Error != "" {
			fmt.Fprintf(&b, "<p class=\"muted\">The judge failed: <code>%s</code>. The stage-1 comparison above was still captured and recorded.</p>\n", html.EscapeString(oneLine(rep.Stage2.Error, 400)))
		}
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

	if rep.Witness != nil {
		fmt.Fprintf(&b, "<h2>Witness</h2>\n<p>The original app was snapshotted <span class=\"meta\">%s</span>; bundle <code>%d</code>, digest <code>%s</code>. The bundle is in this pack.</p>\n",
			html.EscapeString(rep.Witness.Created.UTC().Format(time.RFC3339)), rep.Witness.ID, html.EscapeString(rep.Witness.Digest))
	}

	b.WriteString("<p class=\"footer\">Built by Sentinel Lineup. This pack is evidence, not a legal opinion. Nothing here was sent anywhere.</p>\n")
	b.WriteString("</main></body></html>\n")
	return b.String()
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

// sessionForHit ties a hit to a session only when its mark appears in exactly
// one session's evidence.
func sessionForHit(h tripwire.Hit, sessions []tripwire.SessionMatch) (string, string) {
	if h.Mark == "" {
		return "", ""
	}
	var found string
	var first string
	n := 0
	for _, s := range sessions {
		for _, e := range s.Evidence {
			if strings.Contains(e, h.Mark) {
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

func suspectLabel(s Suspect) string {
	switch {
	case s.URL != "" && s.Root != "":
		return s.URL + " (" + s.Root + ")"
	case s.URL != "":
		return s.URL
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

// renderDMCA drafts a 17 U.S.C. §512(c)(3) notice. Every field a sender must be
// able to state honestly is left as a bracketed blank: inventing a legal name,
// an address or a good-faith statement would make the draft dangerous to send.
func renderDMCA(rep Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "> %s\n\n", noticeBanner)
	b.WriteString("# DMCA takedown notice (draft)\n\n")
	b.WriteString("Send to the host's designated DMCA agent (the host publishes it in the Copyright Office directory), not to the site's general contact. Keep a copy and the transmission record.\n\n")
	b.WriteString("---\n\n")
	b.WriteString("To the Designated Copyright Agent:\n\n")
	b.WriteString("1. I am the owner, or an agent authorised to act on behalf of the owner, of the copyright in the work identified below.\n\n")
	fmt.Fprintf(&b, "2. The copyrighted work is the application %s, which I first published on [date] and have offered continuously since [date].\n", mdCode(rep.App))
	if rep.Witness != nil {
		fmt.Fprintf(&b, "   A timestamped record of the work as it stood, digest `%s` (bundle `%d`), is included in this pack as `witness-%d.json` and can be verified independently.\n",
			rep.Witness.Digest, rep.Witness.ID, rep.Witness.ID)
	} else {
		b.WriteString("   [Attach or reference your own proof of first publication: repository history, app store listing, dated screenshots.]\n")
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "3. The infringing material is at %s, which reproduces the protected expression of that work.\n\n", mdCode(suspectLabel(rep.Suspect)))
	b.WriteString("4. The evidence:\n\n")
	b.WriteString(evidenceLines(rep))
	b.WriteString("\n")
	b.WriteString("5. I have a good faith belief that the use of the material described above is not authorised by the copyright owner, its agent, or the law.\n\n")
	b.WriteString("6. I swear, under penalty of perjury, that the information in this notice is accurate and that I am the copyright owner or am authorised to act on the owner's behalf.\n\n")
	b.WriteString("7. My contact details:\n\n")
	b.WriteString("   - Name: [your full legal name]\n")
	b.WriteString("   - Address: [postal address]\n")
	b.WriteString("   - Telephone: [number]\n")
	b.WriteString("   - Email: [address]\n\n")
	b.WriteString("Signature: [your signature]\n\n")
	b.WriteString("---\n\n")
	b.WriteString("Before sending: remove anything you cannot state honestly under penalty of perjury, and have a lawyer read it if the copy is close enough that you are unsure. A false or bad-faith notice carries its own liability.\n")
	return b.String()
}

// renderAppStore drafts an App Store Review Guidelines 5.2 notice: the claim
// that a submitted app copies yours.
func renderAppStore(rep Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "> %s\n\n", noticeBanner)
	b.WriteString("# App Store Guideline 5.2 notice (draft)\n\n")
	b.WriteString("Guideline 5.2 covers intellectual property: an app that copies another's name, interface or content can be rejected. Send this through App Store Connect's \"Report a Problem\" for the app, or to Apple's legal team; it is read by a reviewer, not a court.\n\n")
	b.WriteString("---\n\n")
	b.WriteString("To App Review:\n\n")
	fmt.Fprintf(&b, "I am the developer of %s, published since [date and listing URL].\n\n", mdCode(rep.App))
	b.WriteString("A competing app, **[name and App Store URL of the suspected copy]**, appears to reproduce my app's interface and content rather than only its idea:\n\n")
	b.WriteString(evidenceLines(rep))
	b.WriteString("\n")
	b.WriteString("I am not claiming that similar functionality or a similar category is infringement. The claim is that the following protectable expression was copied:\n\n")
	if rep.Stage2 != nil && len(rep.Stage2.Claims) > 0 {
		for _, c := range rep.Stage2.Claims {
			if c.Protectability == "function" {
				continue // an idea Apple's reviewers are right not to police
			}
			fmt.Fprintf(&b, "- %s (%s, %.0f%% similar): %s\n", mdCode(c.Feature), c.Protectability, c.Similarity*100, mdText(c.Rationale))
		}
	} else {
		b.WriteString("- [name the screens, copy and artwork that were reproduced, with the screenshots in this pack as reference]\n")
	}
	b.WriteString("\nThe attached pack contains the side-by-side screenshots, the accessibility-structure comparison and the evidence above. I can supply anything else App Review needs.\n\n")
	b.WriteString("Contact: [your name, email, and the Apple ID of your developer account]\n\n")
	b.WriteString("---\n\n")
	b.WriteString("Reviewer-facing writing works best short and factual: drop any claim the evidence in the pack does not show.\n")
	return b.String()
}

// evidenceLines renders the findings both notices quote: marks first, then the
// measurements, each as a short bullet. Anything the model or the suspect
// supplied is escaped, so a notice cannot be reformatted by the app it accuses.
func evidenceLines(rep Report) string {
	var b strings.Builder
	if len(rep.Tripwire.Hits) > 0 {
		b.WriteString("Tripwire canary marks planted in the original app were found in the suspect:\n\n")
		for _, h := range rep.Tripwire.Hits {
			mark := h.Canary
			if h.Mark != "" {
				mark += "-" + h.Mark
			}
			fmt.Fprintf(&b, "- %s at %s", mdCode(mark), mdCode(h.Where))
			if s, first := sessionForHit(h, rep.Tripwire.Sessions); s != "" {
				fmt.Fprintf(&b, ", served to session %s", mdCode(s))
				if first != "" {
					fmt.Fprintf(&b, " first seen %s", mdText(first))
				}
			}
			b.WriteString("\n")
		}
		if len(rep.Tripwire.Ledger) > 0 {
			fmt.Fprintf(&b, "\nThe watermark ledger's lines for the matched session(s) are in this pack as `tripwire-ledger.jsonl` (%d line(s)); each line is the ledger's own record of the session and when the mark was served.\n", len(rep.Tripwire.Ledger))
		} else {
			b.WriteString("\nNo watermark ledger excerpt was available for this run, so no ledger line is quoted here.\n")
		}
	} else {
		b.WriteString("- No Tripwire mark was found; the claim rests on the comparison below.\n")
	}
	fmt.Fprintf(&b, "\n- Accessibility structure overlap: %.0f%%.\n", rep.A11y*100)
	var distances []string
	for _, s := range rep.Steps {
		if s.Status == "" || s.Status == "ok" {
			distances = append(distances, strconv.Itoa(s.PHashDistance))
		}
	}
	if len(distances) > 0 {
		fmt.Fprintf(&b, "- Screenshot pHash distances over %d comparable screen(s) (0 identical, 32 unrelated): %s.\n",
			len(distances), strings.Join(distances, ", "))
	}
	word := verdictWord(rep.Verdict.Copied)
	if rep.Verdict.Inconclusive {
		word = "inconclusive"
	}
	fmt.Fprintf(&b, "- Overall similarity %.0f%%; Sentinel's verdict: %s.\n", rep.Verdict.Similarity*100, word)
	return b.String()
}

// noCapture reports a step one side has no screenshot for. A screen the copy
// dropped is a real difference, but printing a pHash distance would read as a
// measurement of pixels that were never taken.
func noCapture(s Step) bool {
	return s.OriginalShot == "" || s.SuspectShot == "" || s.PHashDistance >= 64
}

// protectiveClaims keeps the claims copyright could protect. A function claim
// is a feature the judge itself said is not protected, so it must not move the
// similarity score.
func protectiveClaims(claims []Claim) []Claim {
	out := make([]Claim, 0, len(claims))
	for _, c := range claims {
		if c.Protectability != "function" {
			out = append(out, c)
		}
	}
	return out
}

// weightsSentence states the formula the verdict actually used. With stage 2
// the three signals weigh 40/30/30, counting only claims the judge called
// protectable; without a usable stage 2 the two stage-1 signals split the
// weight evenly, and "40% and 30%" would leave the reader to wonder where the
// rest went.
func weightsSentence(rep Report) string {
	comparable := 0
	for _, s := range rep.Steps {
		if s.Status == "" || s.Status == "ok" {
			comparable++
		}
	}
	if comparable == 0 {
		return "No step was captured on both sides, so similarity is the accessibility overlap alone; it is not a copying verdict."
	}
	if rep.Stage2 == nil {
		return "Similarity weighs screenshots 50% and page structure 50%; the AI judge did not run."
	}
	if rep.Stage2.Error != "" {
		return "Similarity weighs screenshots 50% and page structure 50%; the AI judge failed, and its error is recorded in this report."
	}
	if len(rep.Stage2.Claims) == 0 {
		return "Similarity weighs screenshots 50% and page structure 50%; the AI judge cited nothing it could stand behind."
	}
	if len(protectiveClaims(rep.Stage2.Claims)) == 0 {
		return "Similarity weighs screenshots 50% and page structure 50%; every AI judge claim was function, which the verdict does not weigh."
	}
	return "Similarity weighs screenshots 40%, page structure 30% and the AI judge's protectable features 30%."
}

func verdictWord(copied bool) string {
	if copied {
		return "copying found"
	}
	return "no copying found"
}

// mdCode renders one line of untrusted text as a Markdown code span, so a model
// claim, an app name or a suspect's file name cannot inject formatting into a
// notice.
func mdCode(s string) string {
	s = oneLine(s, 300)
	s = strings.ReplaceAll(s, "`", "'")
	return "`" + s + "`"
}

// mdText escapes the characters Markdown would read as formatting, for
// untrusted prose that reads better outside a code span.
func mdText(s string) string {
	return markdownEscaper.Replace(oneLine(s, 600))
}

var markdownEscaper = strings.NewReplacer(
	"\\", "\\\\", "`", "\\`", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]",
	"<", "\\<", ">", "\\>", "#", "\\#", "|", "\\|", "!", "\\!",
)

// ledgerExcerpt returns the watermark ledger's own lines for the sessions the
// comparison matched or only suggested, verbatim and bounded. It is stored with
// the report, so a pack built later carries the lines the run was judged against
// rather than whatever the ledger says at export time.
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
