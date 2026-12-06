package carbon

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Row is one line of the before/after table: a metric measured on the plain
// build and on the hardened one, aggregated over every stored run of that
// (kind, target, model, tool versions) group. Reruns accumulate, so N grows as
// the harness is rerun and the spread fields keep the noise visible.
type Row struct {
	Kind   string `json:"kind"`   // "go" | "js"
	Target string `json:"target"` // e.g. "sentinel-perimeter"
	Metric string `json:"metric"` // display name, e.g. "Binary size"
	// Model names the JS model that did the reconstruction; empty for Go. Rows
	// are grouped by it so two models are never averaged into one claim.
	Model string `json:"model,omitempty"`
	// The build tool that produced each side, e.g. "garble v0.18.0". Part of the
	// group key for the same reason as Model.
	PlainTool    string  `json:"plainTool,omitempty"`
	HardenedTool string  `json:"hardenedTool,omitempty"`
	Plain        float64 `json:"plain"`
	Hardened     float64 `json:"hardened"`
	// N is every counted run for the pair, both variants; PlainN/HardenedN are
	// the per-variant counts (a row only exists when both are non-zero).
	N           int     `json:"n"`
	PlainN      int     `json:"plainN"`
	HardenedN   int     `json:"hardenedN"`
	Unit        string  `json:"unit"`
	Better      string  `json:"better"` // "lower" | "higher": the direction that favours the defender
	PlainMin    float64 `json:"plainMin"`
	PlainMax    float64 `json:"plainMax"`
	HardenedMin float64 `json:"hardenedMin"`
	HardenedMax float64 `json:"hardenedMax"`
	// JS only: the token budget the reconstruction ran under, and how many runs
	// on each side hit it. A capped run's TokensOut is a lower bound (the model
	// was cut off before it finished), which the UI must render as "≥".
	MaxTokens      int `json:"maxTokens,omitempty"`
	PlainCapped    int `json:"plainCapped,omitempty"`
	HardenedCapped int `json:"hardenedCapped,omitempty"`
	// Go only: names and string literals dropped because a dependencies-only
	// build already contains them, so they say nothing about the module's own
	// code. Reported as a methodology line, never as a recovered count.
	BaselineExcluded int `json:"baselineExcluded,omitempty"`
}

// RunBrief is the compact view of one stored run, newest first, for the screen's
// "what was measured" list.
type RunBrief struct {
	Kind     string    `json:"kind"`
	Target   string    `json:"target"`
	Variant  string    `json:"variant"`
	N        int       `json:"n"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Seconds  float64   `json:"seconds"`
	Tool     string    `json:"tool"`
	Error    string    `json:"error,omitempty"`
}

// LoadLogs reads every *.json RunLog under dir. Anything that is not a *.json
// file is skipped; a file that cannot be read or decoded is collected and
// reported, and the logs that did decode are still returned, so one bad file
// never hides the good ones. Logs older than V=2 predate the review fixes and
// say nothing the table can use, so they are skipped. A missing directory is an
// empty result, not an error: no measurement has been run yet is a normal state.
func LoadLogs(dir string) ([]RunLog, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("carbon: read %s: %w", dir, err)
	}

	logs := make([]RunLog, 0, len(entries))
	var problems []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		path := filepath.Join(dir, name)
		b, err := os.ReadFile(path)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		var l RunLog
		if err := json.Unmarshal(b, &l); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		if l.Kind != "go" && l.Kind != "js" {
			problems = append(problems, fmt.Sprintf("%s: unknown kind %q", name, l.Kind))
			continue
		}
		if l.V < 2 {
			continue
		}
		logs = append(logs, l)
	}
	if len(problems) > 0 {
		return logs, fmt.Errorf("carbon: %d unreadable log(s): %s", len(problems), strings.Join(problems, "; "))
	}
	return logs, nil
}

// CountErrors reports how many V=2 logs a run could not measure. Those logs are
// stored (so the gap is visible) but never counted in a row.
func CountErrors(logs []RunLog) int {
	n := 0
	for _, l := range logs {
		if l.V >= 2 && l.Error != "" {
			n++
		}
	}
	return n
}

// Briefs returns one compact line per stored V=2 log, newest first.
func Briefs(logs []RunLog) []RunBrief {
	out := make([]RunBrief, 0, len(logs))
	for _, l := range logs {
		if l.V < 2 {
			continue
		}
		seconds := l.Finished.Sub(l.Started).Seconds()
		if seconds < 0 {
			seconds = 0
		}
		out = append(out, RunBrief{
			Kind:     l.Kind,
			Target:   l.Target,
			Variant:  l.Variant,
			N:        l.N,
			Started:  l.Started,
			Finished: l.Finished,
			Seconds:  roundRow(seconds, "s"),
			Tool:     l.Tool.Name,
			Error:    l.Error,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Started.Equal(out[j].Started) {
			return out[i].Started.After(out[j].Started)
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		if out[i].Variant != out[j].Variant {
			return out[i].Variant < out[j].Variant
		}
		return out[i].N < out[j].N
	})
	return out
}

// metricDef is one row definition: which number to take from a log, in what
// unit, and which direction is good for the defender.
type metricDef struct {
	name   string
	unit   string
	better string
	value  func(RunLog) (float64, bool)
}

// goMetrics are the Go before/after rows, in table order. Names recovered and
// strings recovered are percentages of what the module's own source declared
// (with anything a deps-only baseline already contains excluded), so a bigger
// binary does not flatter the result. nm symbols is not a row any more: the
// plain build is stripped too, so the count says more about the build flags
// than about what an attacker recovers.
var goMetrics = []metricDef{
	{"Binary size", "MB", "lower", func(l RunLog) (float64, bool) {
		if l.Go == nil {
			return 0, false
		}
		return float64(l.Go.SizeBytes) / 1e6, true
	}},
	{"Source names recovered", "%", "lower", func(l RunLog) (float64, bool) {
		if l.Go == nil || l.Go.SourceNames <= 0 {
			return 0, false
		}
		return percent(l.Go.NamesRecovered, l.Go.SourceNames), true
	}},
	{"String literals recovered", "%", "lower", func(l RunLog) (float64, bool) {
		if l.Go == nil || l.Go.SourceStrings <= 0 {
			return 0, false
		}
		return percent(l.Go.StringsRecovered, l.Go.SourceStrings), true
	}},
	{"Build time", "s", "lower", func(l RunLog) (float64, bool) {
		if l.Go == nil {
			return 0, false
		}
		return l.Go.BuildSeconds, true
	}},
}

// jsMetrics are the rows for the model reconstruction. Fewer successes and
// fewer exact vectors are better for the defender; more tokens in and more
// seconds are the cost the obfuscation adds, which is also better. Tokens out
// is a lower bound for a capped run, so the UI renders "≥" and the cap counts.
var jsMetrics = []metricDef{
	{"Reconstruction success", "%", "lower", func(l RunLog) (float64, bool) {
		if l.JS == nil {
			return 0, false
		}
		if l.JS.Success {
			return 100, true
		}
		return 0, true
	}},
	{"Vectors passed", "of 50", "lower", func(l RunLog) (float64, bool) {
		if l.JS == nil {
			return 0, false
		}
		return float64(l.JS.Passed), true
	}},
	{"Tokens in", "tokens", "higher", func(l RunLog) (float64, bool) {
		if l.JS == nil {
			return 0, false
		}
		return float64(l.JS.TokensIn), true
	}},
	{"Tokens out", "tokens", "higher", func(l RunLog) (float64, bool) {
		if l.JS == nil {
			return 0, false
		}
		return float64(l.JS.TokensOut), true
	}},
	{"Rebuild time", "s", "higher", func(l RunLog) (float64, bool) {
		if l.JS == nil {
			return 0, false
		}
		return l.JS.Seconds, true
	}},
}

// series is the accumulating statistics for one metric on one side.
type series struct {
	sum float64
	min float64
	max float64
	n   int
}

func (s *series) add(v float64) {
	if s.n == 0 {
		s.min, s.max = v, v
	} else {
		s.min = math.Min(s.min, v)
		s.max = math.Max(s.max, v)
	}
	s.sum += v
	s.n++
}

func (s *series) mean() float64 {
	if s.n == 0 {
		return 0
	}
	return s.sum / float64(s.n)
}

// bucketKey groups runs that were measured the same way: the same kind, target,
// model and tool version, on one variant. The variant is in the key so the two
// sides are collected separately before being paired.
type bucketKey struct {
	kind, target, model, tool, variant string
}

// runBucket accumulates one side of one group.
type runBucket struct {
	key       bucketKey
	metrics   map[string]*series
	maxTokens int
	capped    int
	baseSum   int
	baseN     int
}

func (b *runBucket) add(l RunLog) {
	if b.metrics == nil {
		b.metrics = map[string]*series{}
	}
	defs := goMetrics
	if l.Kind == "js" {
		defs = jsMetrics
	}
	for _, def := range defs {
		v, ok := def.value(l)
		if !ok {
			continue
		}
		s := b.metrics[def.name]
		if s == nil {
			s = &series{}
			b.metrics[def.name] = s
		}
		s.add(v)
	}
	if l.Go != nil {
		b.baseSum += l.Go.BaselineExcluded
		b.baseN++
	}
	if l.JS != nil {
		if l.JS.MaxTokens > b.maxTokens {
			b.maxTokens = l.JS.MaxTokens
		}
		if l.JS.BudgetExhausted {
			b.capped++
		}
	}
}

func (b *runBucket) mean(metric string) (series, bool) {
	s := b.metrics[metric]
	if s == nil || s.n == 0 {
		return series{}, false
	}
	return *s, true
}

// triple is the part of the group key the two variants share.
type triple struct{ kind, target, model string }

// Summarize aggregates every stored V=2 run into the before/after table. Logs a
// run marked with Error are skipped (they measured nothing) and logs of another
// version or kind are ignored. Runs are grouped by kind, target, model and tool
// version, then a plain bucket is paired with a hardened bucket of the same
// group; a metric row exists only when both sides have at least one counted
// run, because a half-measured pair would read as a change it is not. Rows are
// grouped Go first, then JS, each sorted by target, model and tool versions.
func Summarize(logs []RunLog) []Row {
	buckets := map[bucketKey]*runBucket{}
	for _, l := range logs {
		if l.V < 2 || l.Error != "" {
			continue
		}
		if l.Variant != "plain" && l.Variant != "hardened" {
			continue
		}
		if l.Kind != "go" && l.Kind != "js" {
			continue
		}
		key := bucketKey{
			kind:    l.Kind,
			target:  l.Target,
			tool:    strings.TrimSpace(l.Tool.Name + " " + l.Tool.Version),
			variant: l.Variant,
		}
		if l.Kind == "js" && l.JS != nil {
			key.model = l.JS.Model
		}
		b := buckets[key]
		if b == nil {
			b = &runBucket{key: key}
			buckets[key] = b
		}
		b.add(l)
	}

	// Split by group and variant, then pair plain with hardened. Within a group
	// more than one tool version is possible; pairing them in sorted order keeps
	// the result deterministic instead of crossing every pair.
	groups := map[triple][]*runBucket{}
	for _, b := range buckets {
		t := triple{b.key.kind, b.key.target, b.key.model}
		groups[t] = append(groups[t], b)
	}
	var keys []triple
	for t := range groups {
		keys = append(keys, t)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.kind != b.kind {
			return a.kind < b.kind // "go" before "js"
		}
		if a.target != b.target {
			return a.target < b.target
		}
		return a.model < b.model
	})

	var rows []Row
	for _, t := range keys {
		var plain, hardened []*runBucket
		for _, b := range groups[t] {
			if b.key.variant == "plain" {
				plain = append(plain, b)
			} else {
				hardened = append(hardened, b)
			}
		}
		byTool := func(list []*runBucket) {
			sort.Slice(list, func(i, j int) bool { return list[i].key.tool < list[j].key.tool })
		}
		byTool(plain)
		byTool(hardened)
		pairs := len(plain)
		if len(hardened) < pairs {
			pairs = len(hardened)
		}
		for i := 0; i < pairs; i++ {
			rows = append(rows, pairRows(t, plain[i], hardened[i])...)
		}
	}
	return rows
}

// pairRows turns one plain/hardened bucket pair into its metric rows.
func pairRows(t triple, p, h *runBucket) []Row {
	defs := goMetrics
	if t.kind == "js" {
		defs = jsMetrics
	}
	baseline := 0
	if p.baseN+h.baseN > 0 {
		baseline = int(math.Round(float64(p.baseSum+h.baseSum) / float64(p.baseN+h.baseN)))
	}
	maxTokens := p.maxTokens
	if h.maxTokens > maxTokens {
		maxTokens = h.maxTokens
	}
	var rows []Row
	for _, def := range defs {
		ps, ok := p.mean(def.name)
		if !ok {
			continue
		}
		hs, ok := h.mean(def.name)
		if !ok {
			continue
		}
		rows = append(rows, Row{
			Kind:             t.kind,
			Target:           t.target,
			Metric:           def.name,
			Model:            t.model,
			PlainTool:        p.key.tool,
			HardenedTool:     h.key.tool,
			Plain:            roundRow(ps.mean(), def.unit),
			Hardened:         roundRow(hs.mean(), def.unit),
			N:                ps.n + hs.n,
			PlainN:           ps.n,
			HardenedN:        hs.n,
			Unit:             def.unit,
			Better:           def.better,
			PlainMin:         roundRow(ps.min, def.unit),
			PlainMax:         roundRow(ps.max, def.unit),
			HardenedMin:      roundRow(hs.min, def.unit),
			HardenedMax:      roundRow(hs.max, def.unit),
			MaxTokens:        maxTokens,
			PlainCapped:      p.capped,
			HardenedCapped:   h.capped,
			BaselineExcluded: baseline,
		})
	}
	return rows
}

func percent(part, whole int) float64 {
	if whole <= 0 {
		return 0
	}
	v := 100 * float64(part) / float64(whole)
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

// roundRow keeps a stable number of digits per unit: one decimal for a
// percentage, MB, second or vector count, none for token counts.
func roundRow(v float64, unit string) float64 {
	switch unit {
	case "%", "MB", "s", "of 50":
		return math.Round(v*10) / 10
	default:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0
		}
		return math.Round(v)
	}
}
