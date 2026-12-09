package notice

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Alejogalim/sentinel/internal/lineup"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// Compile writes the notice for one channel from a comparison report.
//
// It refuses below a strong comparison: a draft that asserts infringement from
// a likeness score is the user's liability under §512(f), so the preflight is a
// refusal, not a warning (market report §5.6, rule 1). What it returns is a
// draft with the profile values it has and bracketed blanks for the ones it
// does not; Missing says which blanks the user can fill in Settings.
func Compile(ch Channel, in Input) (Draft, []Missing, error) {
	if _, ok := Lookup(ch.ID); !ok {
		return Draft{}, nil, fmt.Errorf("%w: %q", ErrUnknownChannel, ch.ID)
	}
	if err := preflight(in.Report); err != nil {
		return Draft{}, nil, err
	}

	var missing []Missing
	for _, f := range ch.Fields {
		if f.Required && in.value(f.Key) == "" {
			missing = append(missing, Missing{Key: f.Key, Label: f.Label})
		}
	}

	render, ok := renderers[ch.ID]
	if !ok {
		return Draft{}, nil, fmt.Errorf("%w: %q has no draft", ErrUnknownChannel, ch.ID)
	}
	draft := render(ch, in)
	draft.Channel = ch.ID
	draft.Attachments = attachments(in)
	if ch.ID == AWS {
		// AWS will not open attachments, so the draft must not tell the user to
		// attach one.
		draft.Attachments = nil
	}
	return draft, missing, nil
}

// preflight is the line between "a copy is likely" and "I will sign this".
func preflight(rep lineup.Report) error {
	switch rep.Verdict.Strength {
	case lineup.StrengthProof, lineup.StrengthStrong:
		return nil
	default:
		return &NotEnoughError{Strength: rep.Verdict.Strength, Next: rep.Verdict.Next}
	}
}

// renderers maps a channel to its letter. Each one writes only what the report
// proves: the marks found, the sessions that received them, and the screens
// that were actually captured on both sides.
var renderers = map[string]func(Channel, Input) Draft{
	DMCA:       renderDMCA,
	GitHubDMCA: renderGitHub,
	Vercel:     func(ch Channel, in Input) Draft { return renderHostPlatform(ch, in, platformPreamble(in)) },
	Netlify:    func(ch Channel, in Input) Draft { return renderHostPlatform(ch, in, netlifyPreamble(in)) },
	Cloudflare: func(ch Channel, in Input) Draft { return renderHostPlatform(ch, in, cloudflarePreamble(in)) },
	AWS:        func(ch Channel, in Input) Draft { return renderHostPlatform(ch, in, awsPreamble(in)) },
	HostAbuse:  renderHostAbuse,
	AppleStore: renderApple,
	GooglePlay: renderGooglePlay,
}

// draftHead is the banner and the addressing block every draft starts with.
func draftHead(to string) string {
	var b strings.Builder
	b.WriteString(DraftBanner + "\n\n")
	if to = oneLine(to, 200); to != "" {
		b.WriteString(to + "\n\n")
	}
	return b.String()
}

// draftFoot closes the letter with the list of files and then the required
// sentence: the disclaimer is the last thing any recipient reads.
func draftFoot(in Input) string {
	var b strings.Builder
	if names := attachments(in); len(names) > 0 {
		clean := make([]string, 0, len(names))
		for _, name := range names {
			clean = append(clean, quote(name))
		}
		b.WriteString("\nAttached: " + strings.Join(clean, ", ") + "\n")
	}
	b.WriteString("\n" + Disclaimer + "\n")
	return b.String()
}

// renderDMCA is 17 U.S.C. §512(c)(3): the six elements a host checks, in the
// order the Copyright Office lists them (market report §2.1, lines 141-158).
func renderDMCA(ch Channel, in Input) Draft {
	var b strings.Builder
	b.WriteString(draftHead("To the Designated Copyright Agent:"))
	b.WriteString("Re: Notice of claimed infringement under 17 U.S.C. §512(c)(3)\n\n")
	b.WriteString("(i) I am the owner, or an agent authorised to act on behalf of the owner, of the copyright in the work identified below.\n\n")
	fmt.Fprintf(&b, "(ii) The copyrighted work is %s, first published [date].", workName(in))
	writeWitness(&b, in)
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "(iii) The infringing material is at %s. %s\n\n", suspectAddress(in), strengthSentence(in))
	b.WriteString("(iv) The evidence:\n\n")
	b.WriteString(evidenceBlock(in))
	b.WriteString("\n(v) I have a good faith belief that the use of the material described above is not authorised by the copyright owner, its agent, or the law.\n\n")
	b.WriteString("(vi) I swear, under penalty of perjury, that the information in this notice is accurate and that I am the copyright owner or am authorised to act on the owner's behalf.\n\n")
	b.WriteString(contactBlock(in))
	b.WriteString(draftFoot(in))
	return Draft{
		Recipient: "Designated copyright agent of " + oneLine(firstNonEmpty(in.Case.Host, "the host"), 160),
		Subject:   "Notice of claimed infringement under 17 U.S.C. §512(c)(3): " + workName(in),
		Body:      b.String(),
	}
}

// renderGitHub names the repository, the commit and the exact files: the
// repository is the unit GitHub acts on (market report §5.4, "GitHub").
func renderGitHub(ch Channel, in Input) Draft {
	repo := oneLine(in.value(FieldRepoURL), 200)
	var b strings.Builder
	b.WriteString(draftHead("To GitHub's copyright claims team:"))
	b.WriteString("Re: Notice of claimed infringement under 17 U.S.C. §512(c)(3)\n\n")
	fmt.Fprintf(&b, "Repository: https://github.com/%s\n", oneLine(strings.TrimPrefix(strings.TrimPrefix(repo, "https://github.com/"), "github.com/"), 200))
	commit := oneLine(firstNonEmpty(in.Case.Commit, in.Report.Suspect.Commit), 64)
	if commit == "" {
		commit = "[the commit compared]"
	}
	fmt.Fprintf(&b, "Commit: %s\n\n", commit)
	b.WriteString("Files that contain the copied material:\n\n")
	paths := hitPaths(in.Report)
	if len(paths) == 0 {
		b.WriteString("- [the files you compared]\n")
	} else {
		for _, p := range paths {
			fmt.Fprintf(&b, "- %s\n", quote(p))
		}
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "The work: %s.", workName(in))
	writeWitness(&b, in)
	b.WriteString("\n\n")
	b.WriteString(strengthSentence(in) + "\n\n")
	b.WriteString(evidenceBlock(in))
	b.WriteString("\nI have a good faith belief that the use of the material described above is not authorised by the copyright owner, its agent, or the law. I swear, under penalty of perjury, that the information in this notice is accurate and that I am the copyright owner or am authorised to act on the owner's behalf. Forks of this repository are not covered by this notice; I have reviewed the ones named in the attached pack.\n\n")
	b.WriteString(contactBlock(in))
	b.WriteString("\nGitHub may publish this notice. It contains no address of any third party.\n")
	b.WriteString(draftFoot(in))
	return Draft{
		Recipient: "GitHub copyright claims",
		Subject:   "DMCA notice: " + repoLabel(repo) + " reproduces " + workName(in),
		Body:      b.String(),
	}
}

// renderHostPlatform is the letter to a platform's abuse or DMCA desk. The
// preamble says what that platform's policy adds — prior contact for Vercel,
// the guide statement for Netlify, forwarding for Cloudflare, plaintext for AWS
// (market report §2.2, lines 171-174).
func renderHostPlatform(ch Channel, in Input, preamble string) Draft {
	var b strings.Builder
	b.WriteString(draftHead("To " + ch.Name + "'s abuse team:"))
	fmt.Fprintf(&b, "Re: Copyright claim against %s\n\n", suspectAddress(in))
	b.WriteString(preamble + "\n\n")
	fmt.Fprintf(&b, "The work: %s.", workName(in))
	writeWitness(&b, in)
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "The material: %s. %s\n\n", suspectAddress(in), strengthSentence(in))
	b.WriteString(evidenceBlock(in))
	b.WriteString("\nI have a good faith belief that the use of the material described above is not authorised by the copyright owner, its agent, or the law. I swear, under penalty of perjury, that the information in this notice is accurate and that I am the copyright owner or am authorised to act on the owner's behalf.\n\n")
	b.WriteString(contactBlock(in))
	b.WriteString("\n" + ch.Notes + "\n")
	if ch.ID == AWS {
		// AWS refuses attachments outright, so the letter must stand alone and
		// must not pretend a file travels with it.
		b.WriteString("\nNo file accompanies this message. Every fact above is in the body, and anything further can be reproduced on request.\n")
		b.WriteString("\n" + Disclaimer + "\n")
	} else {
		b.WriteString(draftFoot(in))
	}
	return Draft{
		Recipient: ch.Where,
		Subject:   "Copyright claim: " + suspectAddress(in) + " reproduces " + workName(in),
		Body:      b.String(),
	}
}

// platformPreamble is Vercel's extra requirement: the owner must have been
// asked first.
func platformPreamble(in Input) string {
	return "Before filing, I contacted the site's owner or administrator about this copy on [date you contacted them] by [email or form], and received no response. I am filing with Vercel because the material is still served from " + suspectAddress(in) + "."
}

func netlifyPreamble(in Input) string {
	return "I have read and understand Netlify's Guide to Filing a DMCA Notice. I understand that Netlify may publish this notice and share it with Lumen, and this notice contains no personal data beyond my own contact details."
}

func cloudflarePreamble(in Input) string {
	host := oneLine(firstNonEmpty(in.Case.Host, "the site's hosting provider"), 160)
	return "I understand that Cloudflare may not host this content. Please forward this report to the site operator and to " + host + ", and tell me which host serves the origin, so the takedown reaches the party that can remove the material."
}

func awsPreamble(in Input) string {
	return "This notice is plain text in the body of the message because AWS does not accept attachments. Every file it refers to is listed at the end so AWS can request it if needed."
}

// renderHostAbuse is the non-copyright route: the host's acceptable-use policy.
func renderHostAbuse(ch Channel, in Input) Draft {
	host := oneLine(firstNonEmpty(in.Case.Host, "the hosting provider"), 160)
	contact := oneLine(firstNonEmpty(in.Case.AbuseContact, "[the host's abuse contact]"), 160)
	var b strings.Builder
	b.WriteString(draftHead("To the abuse team at " + host + " (" + contact + "):"))
	fmt.Fprintf(&b, "Re: Abuse report - %s - copied application\n\n", suspectAddress(in))
	fmt.Fprintf(&b, "URL: %s\n\n", suspectAddress(in))
	fmt.Fprintf(&b, "What is hosted there: an application that reproduces my work %s.\n\n", workName(in))
	fmt.Fprintf(&b, "Why this is abuse: %s\n\n", strengthSentence(in))
	b.WriteString(evidenceBlock(in))
	b.WriteString("\nI am asking you to act under your acceptable-use policy. The copyright claim in this material is mine; this report is not a §512(c)(3) notice unless your team treats it as one.\n\n")
	fmt.Fprintf(&b, "Contact: %s", oneLine(firstNonEmpty(in.Profile.Name, "[your full legal name]"), 140))
	if e := in.value(FieldEmail); e != "" {
		fmt.Fprintf(&b, ", %s", oneLine(e, 160))
	}
	b.WriteString("\n")
	b.WriteString(draftFoot(in))
	return Draft{
		Recipient: contact,
		Subject:   "Abuse report: " + suspectAddress(in) + " reproduces " + workName(in),
		Body:      b.String(),
	}
}

// renderApple is App Review Guideline 5.2 (market report §5.4, "Apple 5.2").
func renderApple(ch Channel, in Input) Draft {
	var b strings.Builder
	b.WriteString(draftHead("To App Review:"))
	b.WriteString("Re: Guideline 5.2 claim against an app that reproduces my app's protected expression\n\n")
	fmt.Fprintf(&b, "My app: %s, first published [date].\n\n", workName(in))
	fmt.Fprintf(&b, "The app I am reporting: %s\n\n", suspectAddress(in))
	fmt.Fprintf(&b, "Guideline 5.2 covers intellectual property. The reported app reproduces protectable expression from my app, not merely its idea or function: %s\n\n", strengthSentence(in))
	b.WriteString(evidenceBlock(in))
	b.WriteString("\nI am not claiming that a similar category or similar functionality is infringement. The claim is limited to the expression listed above.\n\n")
	b.WriteString("I represent, under penalty of perjury, that I am the rights holder or am authorised to act for the rights holder.\n\n")
	b.WriteString(contactBlock(in))
	b.WriteString(draftFoot(in))
	return Draft{
		Recipient: ch.Where,
		Subject:   "Guideline 5.2: " + suspectAddress(in) + " reproduces " + workName(in),
		Body:      b.String(),
	}
}

// renderGooglePlay is Google's copyright procedure (market report §5.4).
func renderGooglePlay(ch Channel, in Input) Draft {
	var b strings.Builder
	b.WriteString(draftHead("To the Google Play copyright team:"))
	b.WriteString("Re: Copyright claim against an app on Google Play\n\n")
	fmt.Fprintf(&b, "My app: %s", workName(in))
	if p := in.value(FieldHostedPackage); p != "" {
		fmt.Fprintf(&b, " (%s)", oneLine(p, 120))
	}
	b.WriteString(".\n\n")
	fmt.Fprintf(&b, "The app I am reporting: %s\n\n", suspectAddress(in))
	b.WriteString("Basis: copyright in the work identified above.\n\n")
	b.WriteString(strengthSentence(in) + "\n\n")
	b.WriteString(evidenceBlock(in))
	b.WriteString("\nI have a good faith belief that the use of the material described above is not authorised by the copyright owner, its agent, or the law. I swear, under penalty of perjury, that the information in this notice is accurate and that I am the copyright owner or am authorised to act on the owner's behalf.\n\n")
	b.WriteString(contactBlock(in))
	b.WriteString(draftFoot(in))
	return Draft{
		Recipient: ch.Where,
		Subject:   "Copyright claim: " + suspectAddress(in) + " reproduces " + workName(in),
		Body:      b.String(),
	}
}

// workName names the work from the comparison report alone: the app's own name
// and the address it is published at. The case title is never used — an auto
// title embeds the suspect's own text, and this name is quoted in a notice
// signed under penalty of perjury — and every part is flattened to one line and
// wrapped in quotes so a value cannot become a second sentence.
func workName(in Input) string {
	app := oneLine(strings.TrimSpace(in.Report.App), 140)
	original := oneLine(firstNonEmpty(in.OriginalURL, in.Report.Inputs.OriginalURL), 300)
	switch {
	case app != "" && original != "":
		return quote(app) + ", published at " + quote(original)
	case app != "":
		return quote(app)
	case original != "":
		return "the work published at " + quote(original)
	default:
		return "[your work's name]"
	}
}

// writeWitness appends the timestamp sentence when there is one, so a draft
// never carries an empty sentence or a doubled space.
func writeWitness(b *strings.Builder, in Input) {
	if s := witnessSentence(in); s != "" {
		b.WriteString(" " + s)
	}
}

// suspectAddress is the single address a host can act on. A folder or a local
// clone path is never printed as the location of the copy.
func suspectAddress(in Input) string {
	if v := oneLine(in.value(FieldSuspectURL), 300); v != "" && !looksLocal(v) {
		return v
	}
	if repo := oneLine(in.value(FieldRepoURL), 200); repo != "" {
		return "https://github.com/" + repo
	}
	if v := oneLine(in.value(FieldSuspectURL), 300); v != "" {
		return v
	}
	return "[the address of the copy]"
}

// looksLocal reports a folder or a loopback address, which a host cannot act on.
func looksLocal(s string) bool {
	return strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~") ||
		strings.Contains(s, "127.0.0.1") || strings.Contains(s, "localhost")
}

// witnessSentence cites the timestamped record or says there is none. A notice
// must not imply a proof it cannot attach.
func witnessSentence(in Input) string {
	if in.WitnessDigest == "" {
		return ""
	}
	return "A timestamped record of the work as it stood, digest " + quote(in.WitnessDigest) + ", is included in this pack as witness.json."
}

// strengthSentence states exactly what the comparison proved, and nothing the
// report did not find.
func strengthSentence(in Input) string {
	rep := in.Report
	strong := strongHits(rep)
	steps := comparableSteps(rep)
	switch rep.Verdict.Strength {
	case lineup.StrengthProof:
		switch {
		case len(strong) > 0 && len(rep.Tripwire.Sessions) > 0:
			return fmt.Sprintf("%d mark(s) that Sentinel planted in my work were found in that material, and my gateway's ledger records that they were served to %d visitor session(s).", len(strong), len(rep.Tripwire.Sessions))
		case len(rep.Tripwire.Sessions) > 0:
			return fmt.Sprintf("My gateway's ledger records that this material contains records served to %d visitor session(s), which is how data copied from my app carries proof with it.", len(rep.Tripwire.Sessions))
		case len(strong) > 0:
			return fmt.Sprintf("%d mark(s) that Sentinel planted in my work were found in that material.", len(strong))
		}
		return "The comparison reached Sentinel's strongest evidence level."
	case lineup.StrengthStrong:
		near := 0
		for _, s := range steps {
			if s.PHashDistance <= 8 {
				near++
			}
		}
		if near > 0 {
			return fmt.Sprintf("%d of %d screen(s) captured from both apps are near-identical (pHash distance at most 8, where 0 is identical and 32 unrelated).", near, len(steps))
		}
		return "The screens captured from both apps are similar, and the AI judge cited the copied areas both of its runs agreed on."
	}
	// Unreachable through Compile, which refuses anything below strong; a
	// caller that bypasses the preflight still gets an honest sentence.
	return "Sentinel's comparison of the two apps is below the level it requires before drafting a notice."
}

// evidenceBlock lists what was actually found: strong marks first, then the
// sessions they point at, then the screens measured on both sides.
func evidenceBlock(in Input) string {
	rep := in.Report
	var lines []string
	for _, h := range strongHits(rep) {
		line := "mark " + quote(h.Canary)
		if h.Mark != "" {
			line += " (value " + quote(h.Mark) + ")"
		}
		line += " found in " + quote(h.Where)
		if s := firstNonEmpty(h.Session, sessionFor(rep, h)); s != "" {
			line += ", served to session " + quote(s)
		}
		if h.SHA256 != "" {
			line += ", file SHA-256 " + oneLine(h.SHA256, 80)
		}
		lines = append(lines, line)
	}
	if weak := len(rep.Tripwire.Hits) - len(strongHits(rep)); weak > 0 {
		lines = append(lines, fmt.Sprintf("%d weaker mark(s) also matched; they are in the pack but they are not what this notice rests on.", weak))
	}
	for _, s := range rep.Tripwire.Sessions {
		line := "the copy contains records served to session " + quote(s.Session)
		if s.FirstSeen != "" {
			line += ", first seen " + oneLine(s.FirstSeen, 64)
		}
		lines = append(lines, line)
	}
	if steps := comparableSteps(rep); len(steps) > 0 {
		distances := make([]string, 0, len(steps))
		others := 0
		for _, s := range steps {
			if s.PHashDistance > 12 {
				others++
				continue
			}
			distances = append(distances, fmt.Sprintf("%s %d", quote(fallback(s.Name, "step")), s.PHashDistance))
		}
		sort.Strings(distances)
		if len(distances) > 0 {
			lines = append(lines, "screens captured from both apps (pHash distance, 0 identical to 32 unrelated): "+strings.Join(distances, "; "))
		}
		if others > 0 {
			lines = append(lines, fmt.Sprintf("%d further screen(s) were captured but look different; they are in the pack and are not part of this claim.", others))
		}
	}
	if len(lines) == 0 {
		return "- No mark or comparable screen is listed in this report.\n"
	}
	var b strings.Builder
	for _, l := range lines {
		b.WriteString("- " + l + "\n")
	}
	return b.String()
}

// contactBlock is the sender's own details, filled where the profile has them.
// Sentinel never invents these (market report §5.6, rule 5).
func contactBlock(in Input) string {
	or := func(v, blank string) string {
		if strings.TrimSpace(v) == "" {
			return blank
		}
		return oneLine(v, 200)
	}
	var b strings.Builder
	b.WriteString("My contact details:\n\n")
	fmt.Fprintf(&b, "Name: %s\n", or(in.Profile.Name, "[your full legal name]"))
	if in.Profile.Company != "" {
		fmt.Fprintf(&b, "Company: %s\n", oneLine(in.Profile.Company, 200))
	}
	fmt.Fprintf(&b, "Address: %s\n", or(in.Profile.Address, "[your postal address]"))
	fmt.Fprintf(&b, "Telephone: %s\n", or(in.Profile.Phone, "[your phone]"))
	fmt.Fprintf(&b, "Email: %s\n\n", or(in.Profile.Email, "[your email]"))
	fmt.Fprintf(&b, "Signature: %s\n", or(in.Profile.Signature, "[your signature]"))
	b.WriteString("Date: [date]\n")
	return b.String()
}

// attachments is the pack's evidence, listed in the order a reader needs it.
func attachments(in Input) []string {
	if len(in.Evidence) > 0 {
		return in.Evidence
	}
	out := []string{"report.html", "report.json", "marks.json", "limitations.md"}
	if in.WitnessDigest != "" {
		out = append(out, "witness.json")
	}
	return out
}

// repoLabel shortens a repository reference for a subject line.
func repoLabel(repo string) string {
	repo = oneLine(strings.TrimSuffix(strings.TrimPrefix(repo, "https://github.com/"), ".git"), 200)
	if repo == "" {
		return "repository"
	}
	return repo
}

// hitPaths returns the distinct places a mark was found, sorted and bounded, so
// a GitHub notice names files rather than repeating the same path per mark.
func hitPaths(rep lineup.Report) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range rep.Tripwire.Hits {
		where := strings.TrimSpace(h.Where)
		if where == "" || seen[where] {
			continue
		}
		seen[where] = true
		out = append(out, where)
		if len(out) == 25 {
			break
		}
	}
	sort.Strings(out)
	return out
}

// strongHits are the hits that can carry a claim: a mark whose kind makes it
// unlikely to collide, as the report judged it. A hit with a known weak kind is
// never included, even if an older build recorded it as strong.
func strongHits(rep lineup.Report) []tripwire.Hit {
	var out []tripwire.Hit
	for _, h := range rep.Tripwire.Hits {
		if h.Kind != "" {
			if tripwire.StrongValue(h.Kind, h.Canary) {
				out = append(out, h)
			}
			continue
		}
		if h.Strong || tripwire.StrongValue("", h.Canary) {
			out = append(out, h)
		}
	}
	return out
}

// comparableSteps are the screens both sides captured, by the one predicate the
// whole product shares.
func comparableSteps(rep lineup.Report) []lineup.Step {
	var out []lineup.Step
	for _, s := range rep.Steps {
		if lineup.Comparable(s) {
			out = append(out, s)
		}
	}
	return out
}

// sessionFor reproduces the hit-to-session tie for a report that did not fill
// Hit.Session: a hit whose mark appears in exactly one session's evidence.
func sessionFor(rep lineup.Report, h tripwire.Hit) string {
	var found string
	n := 0
	for _, s := range rep.Tripwire.Sessions {
		for _, e := range s.Evidence {
			if h.Canary != "" && strings.Contains(e, h.Canary) && (h.Mark == "" || strings.Contains(e, h.Mark)) {
				found = s.Session
				n++
				break
			}
		}
	}
	if n != 1 {
		return ""
	}
	return found
}

// quote wraps untrusted text so a page's own file name or mark cannot turn into
// a second sentence that reads as the sender's claim.
func quote(s string) string {
	s = oneLine(s, 160)
	return "\"" + strings.ReplaceAll(s, "\"", "'") + "\""
}

// fallback returns s, or def when s is blank.
func fallback(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
