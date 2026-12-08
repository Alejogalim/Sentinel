package dragnet

// ApplyDismissals returns rep without the findings whose fingerprint is in
// dismissed, with the score recomputed from what is left. Survivors keep their
// F-numbers: the ids an agent saw in an earlier scan must still name the same
// leak, so nothing is renumbered. rep's own slice is not modified.
func ApplyDismissals(rep Report, dismissed map[string]bool) Report {
	kept := make([]Finding, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		if !dismissed[Fingerprint(f)] {
			kept = append(kept, f)
		}
	}
	rep.Findings = kept
	rep.Score = Score(kept)
	return rep
}
