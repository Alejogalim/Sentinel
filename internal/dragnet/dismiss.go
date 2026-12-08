package dragnet

import "time"

// Dismissal kinds. A false positive is dropped. A structural finding is real
// but not part of the copyable asset: kept for the record, never scored. An
// accepted risk still counts toward Exposure, and stops counting toward
// ExposureOpen until it expires.
const (
	DismissFalsePositive = "false_positive"
	DismissStructural    = "structural"
	DismissAcceptedRisk  = "accepted_risk"
)

// Dismissal is one user decision about a finding, keyed by its fingerprint.
// A zero Expires never expires. Only accepted_risk reads Expires.
type Dismissal struct {
	Kind    string
	Expires time.Time
}

// ApplyDismissals returns rep with the dismissed findings handled, and then
// assessed again. Survivors keep their F-numbers: the ids an agent saw in an
// earlier scan must still name the same leak, so nothing is renumbered. An
// accepted risk whose Expires has passed is open again. Accepted and Class are
// set from ds on every call, so a report can be dismissed again after an
// earlier dismissal was removed. rep's own slice is not modified.
func ApplyDismissals(rep Report, ds map[string]Dismissal) Report {
	now := time.Now()
	kept := make([]Finding, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		d, dismissed := ds[Fingerprint(f)]
		f.Accepted, f.Class = false, ""
		if dismissed {
			switch d.Kind {
			case DismissFalsePositive:
				continue
			case DismissStructural:
				f.Class = classStructural
			case DismissAcceptedRisk:
				f.Accepted = d.Expires.IsZero() || now.Before(d.Expires)
			}
		}
		kept = append(kept, f)
	}
	rep.Findings = kept
	return Assess(rep)
}
