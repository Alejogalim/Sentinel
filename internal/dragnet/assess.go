package dragnet

import (
	"math"
	"slices"
	"sort"
	"strings"
)

// The exposure model (version 2). Every finding carries a weight
//
//	w = G × V × C × H
//
// where G is the gain of its category (how much a copier gets from it), V its
// severity, C its confidence and H the shipping factor. Within a category the
// weights combine as independent risks, and the category total is capped by its
// ceiling so that hygiene cannot outweigh a leak. Exposure is what is left after
// the categories are combined:
//
//	B_k        = min(ceiling_k, 1 - Π(1 - w_i))   over findings i in category k
//	Exposure   = round(100 × (1 - Π_k (1 - B_k)))
//	Score      = 100 - Exposure
//
// Structural findings (see Assess) are never part of the product.
const modelVersion = 2

// Classes a finding can have.
const (
	classExposure   = "exposure"
	classStructural = "structural"
)

// gainBy is G: how much a copier gains from each category.
var gainBy = map[Category]float64{
	CatSecret:    0.60,
	CatLogic:     0.45,
	CatSourcemap: 0.40,
	CatPrompt:    0.30,
	CatEndpoints: 0.15,
	CatDebug:     0.20,
}

// desktopGain is G for the debug_artifact findings that are desktop shell
// settings or hidden Unicode: they say more about what the app exposes than a
// console call does.
const desktopGain = 0.40

// desktopRulePrefixes name the rules whose debug_artifact findings get desktopGain.
var desktopRulePrefixes = []string{"electron.", "tauri.", "unicode."}

// ceilings bound the combined weight of a category. Hygiene (debug) and route
// lists (endpoint maps) cannot push Exposure up on their own.
var ceilings = map[Category]float64{
	CatDebug:     0.05,
	CatEndpoints: 0.15,
}

// Confidence levels and their C weight.
const (
	confirmed = "confirmed"
	likely    = "likely"
	possible  = "possible"
)

func confidenceWeight(c string) float64 {
	switch c {
	case confirmed:
		return 1.0
	case likely:
		return 0.8
	default:
		return 0.4
	}
}

func severityWeight(s Severity) float64 {
	switch s {
	case Critical:
		return 1.0
	case High:
		return 0.75
	case Medium:
		return 0.45
	default:
		return 0.15
	}
}

// gain is G for one finding.
func gain(f Finding) float64 {
	if f.Category == CatDebug && hasAnyPrefix(f.Rule, desktopRulePrefixes) {
		return desktopGain
	}
	return gainBy[f.Category]
}

// shipping is H: secrets found in server, tooling or test code do not reach a
// browser, so they count half. Every other finding is taken as shipped.
func shipping(f Finding) float64 {
	if f.Category != CatSecret || f.Location.URL != "" {
		return 1
	}
	switch classifyPath(f.Location.File) {
	case ClassServer, ClassTooling, ClassTest:
		return 0.5
	default:
		return 1
	}
}

// confidenceOf is C's label. A URL finding is seen in the shipped response, so
// it is confirmed. A folder finding is confirmed by its rule only when the rule
// is named; entropy and unnamed secrets are guesses.
func confidenceOf(f Finding) string {
	switch {
	case f.Location.URL != "":
		return confirmed
	case f.Category == CatEndpoints, f.Category == CatDebug:
		return possible
	case f.Category == CatSecret:
		if f.Rule == "" || f.Rule == "entropy" {
			return possible
		}
		return likely
	default:
		return likely
	}
}

// weight is w = G × V × C × H for one finding.
func weight(f Finding) float64 {
	return gain(f) * severityWeight(f.Severity) * confidenceWeight(f.Confidence) * shipping(f)
}

// classOf is "structural" for endpoint-map findings at low severity and for
// anything already marked structural (a structural dismissal, see
// ApplyDismissals); everything else is exposure.
func classOf(f Finding) string {
	if f.Class == classStructural {
		return classStructural
	}
	if f.Category == CatEndpoints && f.Severity == Low {
		return classStructural
	}
	return classExposure
}

// Assess fills in the exposure model for rep: Class and Confidence on every
// finding, Structural, Exposure, ExposureOpen, Score and Model. Accepted is left
// as it is. It is pure: it works on a copy of the findings and the result does
// not depend on their order. A report that was not measured (see measured) has
// nil Exposure and Score 0.
func Assess(rep Report) Report {
	fs := slices.Clone(rep.Findings)
	structural := 0
	for i := range fs {
		if fs[i].Fp == "" {
			fs[i].Fp = computeFingerprint(fs[i])
		}
		fs[i].Class = classOf(fs[i])
		fs[i].Confidence = confidenceOf(fs[i])
		if fs[i].Class == classStructural {
			structural++
		}
	}
	rep.Findings = fs
	rep.Model = modelVersion
	rep.Structural = structural
	rep.Exposure, rep.ExposureOpen, rep.Score = nil, nil, 0
	if measured(rep) {
		e := exposureOf(fs, true)
		o := exposureOf(fs, false)
		rep.Exposure = &e
		rep.ExposureOpen = &o
		rep.Score = 100 - e
	}
	return rep
}

// measured says whether the scan looked at enough to score it. A scan with no
// files read, or whose page could not be fetched, is not a clean result: it is
// unmeasured. Scripts that could not be fetched are reported as skipped, and the
// score still counts what was read.
func measured(rep Report) bool {
	return rep.Coverage.Files > 0 && !rep.Coverage.FetchFailed
}

// exposureOf runs the product over the scored findings. withAccepted decides
// whether findings the user accepted still count.
func exposureOf(fs []Finding, withAccepted bool) int {
	byCat := map[Category][]float64{}
	for _, f := range fs {
		if f.Class == classStructural || (f.Accepted && !withAccepted) {
			continue
		}
		byCat[f.Category] = append(byCat[f.Category], weight(f))
	}
	cats := make([]Category, 0, len(byCat))
	for c := range byCat {
		cats = append(cats, c)
	}
	sort.Slice(cats, func(i, j int) bool { return cats[i] < cats[j] })

	clean := 1.0
	for _, c := range cats {
		ws := byCat[c]
		// Multiply in a fixed order so the result does not depend on finding order.
		sort.Float64s(ws)
		survive := 1.0
		for _, w := range ws {
			survive *= 1 - w
		}
		b := 1 - survive
		if ceil, ok := ceilings[c]; ok && b > ceil {
			b = ceil
		}
		clean *= 1 - b
	}
	e := int(math.Round(100 * (1 - clean)))
	return min(max(e, 0), 100)
}

// detectorFamilies counts the detector families that are not tables: the
// entropy pass, the source map pointer, the endpoint route pattern, the six
// exposure detectors (public env, browser provider calls, hidden routes, source
// maps, introspection, hidden Unicode), the seven prompt shapes (messages,
// system param, system instruction, LangChain template and message, Responses
// instructions, prompt files), client entitlement checks, embedded datasets,
// the decode pass, the asar reader and the wasm string pass.
const detectorFamilies = 21

// RuleCount is the number of rules a scan runs, for Coverage.Rules: one per
// secret rule, debug pattern, logic signal, deployed-site probe and desktop
// config rule, plus the detector families above.
func RuleCount() int {
	n := len(secretRules) + len(debugRes) + len(logicSignals) + len(probeSpecs)
	n += len(expElectronRules) + len(expTauriRules) + len(expTauriConfRules) + len(expTauriV1Rules)
	return n + detectorFamilies
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
