package lineup

import (
	"fmt"
	"strings"

	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// ReportVersion is the scoring version every new report is written with. A
// stored report without it was scored by an older formula and is shown as
// legacy, never rescored from its similarity.
const ReportVersion = 2

// Strength is how much a comparison proves, strongest first. It replaces the
// single similarity percentage as the headline of a report.
type Strength string

const (
	// StrengthProof: a strong mark in the copy, or a Perimeter session the
	// ledger asserts took the data.
	StrengthProof Strength = "proof"
	// StrengthStrong: near-identical screens across several comparable steps,
	// or judge claims cited on the suspect's side backed by close screens.
	StrengthStrong Strength = "strong"
	// StrengthSupport: some likeness, a weak mark or a candidate session.
	StrengthSupport Strength = "support"
	// StrengthNotEnough: Sentinel looked and found nothing that points to copying.
	StrengthNotEnough Strength = "not_enough"
	// StrengthNotLookedFor: nothing could be checked (no marks searched and no
	// comparable screen).
	StrengthNotLookedFor Strength = "not_looked_for"
)

// Mark is one Tripwire canary a comparison searches for, with its kind so a
// weak value (a plain number, a common word) never proves copying alone.
type Mark struct {
	Value string `json:"value"`
	Kind  string `json:"kind"`
	AppID int64  `json:"appId"`
}

// StrongMark reports whether a mark can prove copying on its own. Record and
// seed ids, served record ids and random-looking values are strong; a plain
// number, a common word or a CSS/config token is weak and only supports.
func StrongMark(m Mark) bool {
	return tripwire.StrongValue(m.Kind, m.Value)
}

// Comparable reports whether a step was captured on both sides and can be
// scored. It is the one predicate the strength, the summary, the HTML pack,
// the notices and the UI all use.
func Comparable(s Step) bool {
	return (s.Status == "ok" || s.Status == "") && s.OriginalShot != "" && s.SuspectShot != "" && s.PHashDistance < 64
}

// Thresholds for the two measured strengths. They are the contract's numbers:
// three near-identical screens prove strong likeness; judge claims need two
// cited screens inside the wider distance plus two comparable screens at all.
const (
	nearIdenticalDistance = 8
	closeDistance         = 12
	strongScreens         = 3
	strongClaimScreens    = 2
)

// strengthOf scores a report. Evidence order is the contract's: a strong mark
// or an asserted session is proof; near-identical screens or cited judge claims
// are strong; any likeness is support; nothing found is not_enough; nothing
// looked for is not_looked_for.
func strengthOf(rep Report) Strength {
	if hasStrongHit(rep) || len(rep.Tripwire.Sessions) > 0 {
		return StrengthProof
	}
	comparable := comparableSteps(rep.Steps)
	if nearIdentical(comparable) >= strongScreens || judgeStrong(rep, comparable) {
		return StrengthStrong
	}
	if likeness(rep, comparable) {
		return StrengthSupport
	}
	if len(rep.Tripwire.Candidates) > 0 {
		return StrengthSupport
	}
	// Nothing was actually read on the suspect's side (every capture failed, a
	// symlink root decoded to nothing) and no screen could be compared: the run
	// did not look, so it must not report "looked, found nothing".
	if rep.Tripwire.ScannedFiles == 0 && len(comparable) == 0 {
		return StrengthNotLookedFor
	}
	if rep.Searched.Marks == 0 && len(comparable) == 0 {
		return StrengthNotLookedFor
	}
	return StrengthNotEnough
}

// strongHit is what can carry a claim on its own: the kind decides when it is
// known, so a stored CSS, meta or config hit an older build called strong is not
// proof; a hit with no kind at all falls back to its recorded Strong flag.
func strongHit(h tripwire.Hit) bool {
	if h.Kind != "" {
		return tripwire.StrongValue(h.Kind, h.Canary)
	}
	return h.Strong || tripwire.StrongValue("", h.Canary)
}

// hasStrongHit reports whether a hit can prove copying on its own.
func hasStrongHit(rep Report) bool {
	for _, h := range rep.Tripwire.Hits {
		if strongHit(h) {
			return true
		}
	}
	return false
}

// comparableSteps is the steps the comparison actually measured on both sides.
func comparableSteps(steps []Step) []Step {
	out := make([]Step, 0, len(steps))
	for _, s := range steps {
		if Comparable(s) {
			out = append(out, s)
		}
	}
	return out
}

// nearIdentical counts the comparable screens at or below the near-identical
// distance.
func nearIdentical(comparable []Step) int {
	n := 0
	for _, s := range comparable {
		if s.PHashDistance <= nearIdenticalDistance {
			n++
		}
	}
	return n
}

// judgeStrong is the judge half of the strong rule: expression or mixed claims
// that survived citation on at least two screens, backed by at least two
// comparable screens inside the close distance.
func judgeStrong(rep Report, comparable []Step) bool {
	if rep.Stage2 == nil || rep.Stage2.Error != "" {
		return false
	}
	cited := map[string]bool{}
	for _, c := range rep.Stage2.Claims {
		if c.Protectability == "function" {
			continue
		}
		cited[strings.ToLower(strings.TrimSpace(c.Step))] = true
	}
	if len(cited) < strongClaimScreens {
		return false
	}
	closeScreens := 0
	for _, s := range comparable {
		if s.PHashDistance <= closeDistance {
			closeScreens++
		}
	}
	return closeScreens >= strongClaimScreens
}

// likeness reports whether there is any positive sign of similarity: a
// comparable screen at or below the close distance, or a hit of any kind.
func likeness(rep Report, comparable []Step) bool {
	for _, s := range comparable {
		if s.PHashDistance <= closeDistance {
			return true
		}
	}
	return len(rep.Tripwire.Hits) > 0
}

// strengthSentence is the one-line answer shown above the bullets.
func strengthSentence(rep Report, st Strength) string {
	switch st {
	case StrengthProof:
		if h := firstStrongHit(rep); h != nil {
			where := h.Where
			if where == "" {
				where = "their copy"
			}
			msg := fmt.Sprintf("Found %s in %s.", markLabel(*h), oneLine(where, 120))
			if s := sessionOfHit(rep, *h); s != nil {
				msg = strings.TrimSuffix(msg, ".") + fmt.Sprintf(" It was served to Perimeter session %s", s.Session)
				if s.FirstSeen != "" {
					msg += " first seen " + s.FirstSeen
				}
				msg += "."
			}
			return msg
		}
		if len(rep.Tripwire.Sessions) > 0 {
			s := rep.Tripwire.Sessions[0]
			msg := fmt.Sprintf("Perimeter session %s took the data that is in their copy.", s.Session)
			if s.Client != nil && s.Client.Records > 0 {
				msg += fmt.Sprintf(" It read %d records.", s.Client.Records)
			}
			return msg
		}
		return "A strong mark from your app is in their copy."
	case StrengthStrong:
		if n := nearIdentical(comparableSteps(rep.Steps)); n >= strongScreens {
			return fmt.Sprintf("%d screens are near-identical to yours (%d bits or less apart).", n, nearIdenticalDistance)
		}
		return "The AI judge cited copied areas on several screens that also look close."
	case StrengthSupport:
		switch {
		case len(rep.Tripwire.Hits) > 0:
			return fmt.Sprintf("Found %d mark(s), but they are values other apps use too; that supports, it does not prove.", len(rep.Tripwire.Hits))
		case len(rep.Tripwire.Candidates) > 0:
			return "A watermark suggests a Perimeter session, but one ambiguous match is not proof."
		default:
			return "Some screens look alike, but not enough to call it copied."
		}
	case StrengthNotLookedFor:
		if len(rep.Steps) == 0 && rep.Suspect.URL == "" {
			return "No screens were compared (the suspect has no address), and no bytes of the copy could be read."
		}
		return "Nothing could be checked: no bytes of the copy could be read and no screen could be compared."
	default:
		if rep.Searched.Marks > 0 && len(comparableSteps(rep.Steps)) == 0 {
			return fmt.Sprintf("Searched %d mark(s); no screen could be compared. Nothing points to copying.", rep.Searched.Marks)
		}
		return fmt.Sprintf("Searched %d mark(s) and compared %d screen(s); nothing points to copying.", rep.Searched.Marks, len(comparableSteps(rep.Steps)))
	}
}

// whyOf builds the plain sentences behind the strength, strongest first, at
// most four. A failed capture is named before the measurement: it explains why
// the looked-for evidence is missing, and an inconclusive run must not read as
// a comparison that looked and found nothing.
func whyOf(rep Report) []string {
	var why []string
	if failed := failedSteps(rep.Steps); failed > 0 {
		why = append(why, fmt.Sprintf("Inconclusive: %d screen(s) could not be captured, so the comparison could not look at them.", failed))
	}
	if s := strengthSentence(rep, rep.Verdict.Strength); s != "" {
		why = append(why, s)
	}
	for _, h := range rep.Tripwire.Hits {
		if len(why) >= 4 {
			break
		}
		if strongHit(h) {
			line := fmt.Sprintf("%s (%s) found in %s.", markLabel(h), kindLabel(h.Kind), oneLine(h.Where, 120))
			why = appendUnique(why, line)
		}
	}
	if len(rep.Tripwire.Hits) > 0 && len(why) < 4 {
		weak := 0
		for _, h := range rep.Tripwire.Hits {
			if !strongHit(h) {
				weak++
			}
		}
		if weak > 0 {
			why = append(why, fmt.Sprintf("%d weak mark hit(s): values ordinary apps also contain, so they support but do not prove.", weak))
		}
	}
	for _, s := range rep.Tripwire.Sessions {
		if len(why) >= 4 {
			break
		}
		line := fmt.Sprintf("Perimeter session %s matches the watermark", s.Session)
		if s.Client != nil {
			if s.Client.UALabel != "" {
				line += " (" + s.Client.UALabel
				if s.Client.Records > 0 {
					line += fmt.Sprintf(", %d records", s.Client.Records)
				}
				line += ")"
			}
			if s.Client.IPHash != "" {
				line += fmt.Sprintf(", client %s", shortHash(s.Client.IPHash))
			}
		}
		why = appendUnique(why, line+".")
	}
	if len(rep.Tripwire.Candidates) > 0 && len(why) < 4 {
		names := make([]string, 0, len(rep.Tripwire.Candidates))
		for _, c := range rep.Tripwire.Candidates {
			names = append(names, c.Session)
		}
		why = append(why, "Possible session(s) the watermark only suggests: "+strings.Join(names, ", ")+".")
	}
	comparable := comparableSteps(rep.Steps)
	if n := nearIdentical(comparable); n > 0 && len(why) < 4 {
		why = append(why, fmt.Sprintf("%d of %d compared screens are near-identical (%d bits or less).", n, len(comparable), nearIdenticalDistance))
	} else if len(comparable) > 0 && len(why) < 4 {
		why = append(why, fmt.Sprintf("%d screen(s) compared; the closest is %d bits apart.", len(comparable), closest(comparable)))
	}
	if rep.Stage2 != nil && rep.Stage2.Error != "" && len(why) < 4 {
		why = append(why, "The AI judge failed: "+oneLine(rep.Stage2.Error, 160))
	}
	if rep.Searched.Marks == 0 && len(why) < 4 {
		why = append(why, "No marks were searched: the app has no Tripwire marks, or none were passed to this run.")
	}
	return why
}

// nextOf names what would raise the strength, in the contract's order, and only
// what is actually missing. A proof report needs nothing more.
func nextOf(rep Report) []string {
	if rep.Verdict.Strength == StrengthProof {
		return nil
	}
	out := []string{}
	strongMark := rep.Searched.Strong > 0
	if !strongMark {
		out = append(out, "Put record marks in your data with Tripwire")
	}
	if len(rep.Tripwire.Sessions) == 0 && len(rep.Tripwire.Candidates) == 0 {
		out = append(out, "Put Perimeter in front of your app")
	}
	if rep.Suspect.Root == "" && rep.Suspect.Repo == "" {
		out = append(out, "Compare their code folder or repo")
	}
	if rep.Stage2 == nil {
		out = append(out, "Ask the AI judge")
	}
	return out
}

// failedSteps counts captures that failed (not screens the copy lacks).
func failedSteps(steps []Step) int {
	n := 0
	for _, s := range steps {
		if s.Status == stepCaptureError {
			n++
		}
	}
	return n
}

// closest is the smallest distance among comparable steps; all are comparable,
// so the slice is never empty.
func closest(steps []Step) int {
	best := 64
	for _, s := range steps {
		if s.PHashDistance < best {
			best = s.PHashDistance
		}
	}
	return best
}

// firstStrongHit returns the first hit that can prove copying, or nil.
func firstStrongHit(rep Report) *tripwire.Hit {
	for i := range rep.Tripwire.Hits {
		h := &rep.Tripwire.Hits[i]
		if strongHit(*h) {
			return h
		}
	}
	return nil
}

// sessionOfHit binds a hit to its session: the hit's own Session when the
// decoder set it, else a session whose evidence names the hit's mark or its
// served id.
func sessionOfHit(rep Report, h tripwire.Hit) *tripwire.SessionMatch {
	for i := range rep.Tripwire.Sessions {
		s := &rep.Tripwire.Sessions[i]
		if s.Session == h.Session {
			return s
		}
		if h.Mark != "" && strings.Contains(strings.Join(s.Evidence, " "), h.Mark) {
			return s
		}
		if h.Canary != "" && strings.Contains(strings.Join(s.Evidence, " "), h.Canary) {
			return s
		}
	}
	return nil
}

// markLabel names a hit the way a person reads it: the value plus its mark
// suffix when one travelled with it.
func markLabel(h tripwire.Hit) string {
	if h.Mark != "" {
		return h.Canary + "-" + h.Mark
	}
	return h.Canary
}

// kindLabel names a kind for a sentence, falling back to the raw kind.
func kindLabel(kind string) string {
	switch kind {
	case tripwire.KindRecord:
		return "record id"
	case tripwire.KindSeed:
		return "seed id"
	case tripwire.KindCopy:
		return "copied text"
	case tripwire.KindConfig:
		return "displayed value"
	case tripwire.KindCSS:
		return "CSS token"
	case tripwire.KindMeta:
		return "page tag"
	case tripwire.KindStorage:
		return "storage key"
	case tripwire.KindError:
		return "error sentence"
	case tripwire.KindRoute, tripwire.KindEndpoint:
		return "route"
	case "":
		return "mark"
	default:
		return kind
	}
}

// shortHash keeps enough of an address hash to recognise it across lines
// without printing the whole digest.
func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12] + "…"
}
