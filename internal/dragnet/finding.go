// Package dragnet finds what an app leaks to whoever opens it: secrets in the
// bundle, logic that should have stayed on the server, source maps, endpoint
// maps, prompts and debug leftovers.
//
// Findings follow the docs/archive/WORKFLOW.md contract exactly; the UI, Witness and Lineup
// all read this shape.
package dragnet

import (
	"sync/atomic"
	"time"
)

// Severity is how badly one finding hurts.
type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
)

// Category is what kind of leak it is (docs/archive/WORKFLOW.md contract).
type Category string

const (
	CatSecret    Category = "secret"
	CatLogic     Category = "logic_in_client"
	CatSourcemap Category = "sourcemap"
	CatEndpoints Category = "endpoint_map"
	CatPrompt    Category = "prompt_leak"
	CatDebug     Category = "debug_artifact"
)

// Location is where a finding was seen. URL and File are mutually exclusive:
// URL for URL scans, File for folder scans. Line is 1-based and 0 when unknown.
type Location struct {
	URL  string `json:"url,omitempty"`
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
}

// String renders the location for logs and evidence lines.
func (l Location) String() string {
	switch {
	case l.URL != "" && l.Line > 0:
		return l.URL + ":" + itoa(l.Line)
	case l.URL != "":
		return l.URL
	case l.File != "" && l.Line > 0:
		return l.File + ":" + itoa(l.Line)
	default:
		return l.File
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// Finding is one leak, in the shared contract.
type Finding struct {
	ID       string   `json:"id"`
	Severity Severity `json:"severity"`
	Category Category `json:"category"`
	Location Location `json:"location"`
	Evidence string   `json:"evidence"`
	Why      string   `json:"why"`
	Fix      string   `json:"fix"`
	Autofix  bool     `json:"autofix"`
	// Rule names the rule that produced the finding: a secret rule name,
	// "entropy", or a signal name. Empty when the producer did not name one.
	Rule string `json:"rule,omitempty"`
	// Class is "exposure" when the finding counts toward Exposure, or
	// "structural" when it is kept for the record and never scored. Set by Assess.
	Class string `json:"class,omitempty"`
	// Confidence is "confirmed", "likely" or "possible". Set by Assess.
	Confidence string `json:"confidence,omitempty"`
	// Accepted is true when the user accepted the risk. An accepted finding
	// still counts toward Exposure but not toward ExposureOpen.
	Accepted bool `json:"accepted,omitempty"`
	// Atoms are content hashes that identify what leaked. Not serialized.
	Atoms []Atom `json:"-"`
	// Fp is the finding's fingerprint, fixed by Assess. It travels in the JSON
	// because a secret's fingerprint hashes its value atom, which does not: a
	// report decoded from the API must name the same leak as the scan that made it.
	Fp string `json:"fp,omitempty"`
}

// Atom is one content hash of a leaked value: the thing the ledger matches
// across scans. Kind is secret, prompt, logic, sourcemap or route.
type Atom struct {
	Kind string
	Hash string
}

// Skip records something the scan did not read or did not report, with a
// reason, so the report shows its blind spots.
type Skip struct {
	What  string `json:"what"`
	Why   string `json:"why"`
	Count int    `json:"count"`
}

// Coverage says how much of the target the scan actually looked at.
type Coverage struct {
	Rules       int    `json:"rules"`
	Files       int    `json:"files"`
	Bytes       int64  `json:"bytes"`
	Skipped     []Skip `json:"skipped"`
	Truncated   bool   `json:"truncated"`
	FetchFailed bool   `json:"fetchFailed"`
	AITriage    bool   `json:"aiTriage"`
	Suppressed  struct {
		Inline     int `json:"inline"`
		IgnoreFile int `json:"ignoreFile"`
	} `json:"suppressed"`
}

// inlineSuppressed counts findings dropped by sentinel:ignore comments across
// every rule pass in the process. A scan reads it before and after its passes
// and keeps the difference (preview.go, scan.go). Scans that run at the same
// time can see each other's drops, so the count is an upper bound then.
var inlineSuppressed atomic.Int64

// Report is the result of one scan.
type Report struct {
	Target   string `json:"target"`
	Kind     string `json:"kind"`     // "url" | "folder"
	Score    int    `json:"score"`    // 100 - Exposure; 0 when not measured
	Exposure *int   `json:"exposure"` // nil when not measured
	// ExposureOpen is Exposure without the findings the user accepted.
	ExposureOpen *int `json:"exposureOpen"`
	// Structural counts findings kept for the record that are never scored.
	Structural int           `json:"structural"`
	Model      int           `json:"model"`
	Findings   []Finding     `json:"findings"`
	ScannedAt  time.Time     `json:"scannedAt"`
	Files      int           `json:"files"`
	Bytes      int64         `json:"bytes"`
	Duration   time.Duration `json:"duration"`
	Notes      []string      `json:"notes,omitempty"` // detected stack, skipped assets, AI consent
	Coverage   Coverage      `json:"coverage"`
}

// number assigns stable IDs (F-001…) after sorting.
func number(fs []Finding) {
	for i := range fs {
		fs[i].ID = "F-" + pad3(i+1)
	}
}

func pad3(n int) string {
	s := itoa(n)
	for len(s) < 3 {
		s = "0" + s
	}
	return s
}
