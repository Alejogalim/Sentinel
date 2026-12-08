// Package dragnet finds what an app leaks to whoever opens it: secrets in the
// bundle, logic that should have stayed on the server, source maps, endpoint
// maps, prompts and debug leftovers.
//
// Findings follow the WORKFLOW.md contract exactly; the UI, Witness and Lineup
// all read this shape.
package dragnet

import "time"

// Severity is how badly one finding hurts.
type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
)

// Category is what kind of leak it is (WORKFLOW.md contract).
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
}

// Report is the result of one scan.
type Report struct {
	Target    string        `json:"target"`
	Kind      string        `json:"kind"` // "url" | "folder"
	Score     int           `json:"score"`
	Findings  []Finding     `json:"findings"`
	ScannedAt time.Time     `json:"scannedAt"`
	Files     int           `json:"files"`
	Bytes     int64         `json:"bytes"`
	Duration  time.Duration `json:"duration"`
	Notes     []string      `json:"notes,omitempty"` // detected stack, skipped assets, AI consent
}

// penalty is how much each severity costs the copyability score. Tuned so the
// StudyForge demo (key + scheduler + sourcemap + prompt) lands near 23/100.
func penalty(s Severity) int {
	switch s {
	case Critical:
		return 26
	case High:
		return 16
	case Medium:
		return 8
	default:
		return 3
	}
}

// debugPenaltyCap bounds what debug_artifact findings cost in total. Console
// calls and leftover debugger statements are hygiene, not a copyable asset.
const debugPenaltyCap = 9

// Score turns findings into the 0–100 "how copyable am I" number the UI shows.
// 100 = nothing found; lower is worse.
func Score(findings []Finding) int {
	score := 100
	debug := 0
	for _, f := range findings {
		if f.Category == CatDebug {
			debug += penalty(f.Severity)
			continue
		}
		score -= penalty(f.Severity)
	}
	score -= min(debug, debugPenaltyCap)
	if score < 0 {
		return 0
	}
	return score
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
