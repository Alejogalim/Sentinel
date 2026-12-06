package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/adversary"
)

// ciFinding is a finding with the identity the engine assigns, so a baseline
// can be keyed on something stable.
func ciFinding(sev adversary.Severity, cat adversary.Category, title string, loc adversary.Location) adversary.Finding {
	fs := []adversary.Finding{{Severity: sev, Category: cat, Title: title, Location: loc, Evidence: title, Confidence: "confirmed"}}
	adversary.AssignFingerprints(fs)
	return fs[0]
}

func ciReport(fs ...adversary.Finding) adversary.Report {
	return adversary.Report{
		Target:   "http://127.0.0.1:8091",
		Kind:     "url",
		Findings: fs,
		Finished: time.Now().UTC(),
	}
}

func TestParseFailOn(t *testing.T) {
	for _, c := range []struct {
		in   string
		want int
		bad  bool
	}{
		{"", 0, false}, {"none", 0, false}, {"OFF", 0, false},
		{"low", 1, false}, {"Medium", 2, false}, {"high", 3, false}, {"critical", 4, false},
		{"high ", 3, false},
		{"severe", 0, true}, {"1", 0, true},
	} {
		got, err := parseFailOn(c.in)
		if c.bad {
			if err == nil {
				t.Errorf("parseFailOn(%q) succeeded, want an error", c.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseFailOn(%q): %v", c.in, err)
		}
		if got != c.want {
			t.Errorf("parseFailOn(%q) = %d, want %d", c.in, got, c.want)
		}
	}
}

// The gate is the whole point of CI mode: a low finding fails nothing, a high
// one fails the build.
func TestGateFailsOnlyAtThreshold(t *testing.T) {
	low := ciFinding(adversary.Low, adversary.CatRateLimit, "No rate limit", adversary.Location{URL: "http://127.0.0.1:8091/api"})
	high := ciFinding(adversary.High, adversary.CatCookies, "Cookie is readable", adversary.Location{URL: "http://127.0.0.1:8091"})
	rep := ciReport(low, high)

	if res := gate(rep, 0, baselineFile{}); res.Failed || res.Count != 0 {
		t.Errorf("gate none = %+v, want no failure", res)
	}
	if res := gate(rep, 3, baselineFile{}); !res.Failed || res.Count != 1 || res.Worst != adversary.High {
		t.Errorf("gate high = %+v, want one failure at high", res)
	}
	if res := gate(rep, 4, baselineFile{}); res.Failed {
		t.Errorf("gate critical failed on a high finding: %+v", res)
	}
	if res := gate(rep, 1, baselineFile{}); !res.Failed || res.Count != 2 {
		t.Errorf("gate low = %+v, want both findings to fail", res)
	}
}

// A baselined finding is accepted: it does not fail the build, and it is not
// hidden from the report either.
func TestGateHonoursTheBaseline(t *testing.T) {
	known := ciFinding(adversary.High, adversary.CatCookies, "Cookie is readable", adversary.Location{URL: "http://127.0.0.1:8091"})
	fresh := ciFinding(adversary.High, adversary.CatHeaders, "Missing headers", adversary.Location{URL: "http://127.0.0.1:8091"})
	base := newBaseline(ciReport(known))
	base.index()

	res := gate(ciReport(known), 3, base)
	if res.Failed || res.Baseline != 1 {
		t.Errorf("a wholly baselined run = %+v, want accepted and passing", res)
	}

	res = gate(ciReport(known, fresh), 3, base)
	if !res.Failed || res.Count != 1 || res.Baseline != 1 {
		t.Errorf("a run with one new finding = %+v, want 1 failing and 1 accepted", res)
	}
}

// A baseline is keyed on identity, so the same weakness on a different port,
// after an edit that moved the line, is still recognized.
func TestBaselineSurvivesRerunNoise(t *testing.T) {
	a := ciFinding(adversary.Medium, adversary.CatDebug, "Debug logging left in", adversary.Location{File: "web/src/lib/api.ts", Line: 88})
	base := newBaseline(ciReport(a))
	base.index()

	b := a
	b.Location.Line = 143 // somebody added an import above it
	if !base.accepted(b) {
		t.Error("a finding whose line moved is no longer accepted by the baseline")
	}

	c := a
	c.Location.URL = "http://127.0.0.1:9999"
	c.Location.File = ""
	if !base.accepted(c) {
		t.Error("a finding on another loopback port is no longer accepted")
	}

	ds := []adversary.Finding{a}
	ds[0].Title = "Something else entirely"
	adversary.AssignFingerprints(ds)
	if base.accepted(ds[0]) {
		t.Error("a different finding is accepted by the baseline")
	}
}

func TestBaselineFileRoundTrips(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vantage-baseline.json")
	f := ciFinding(adversary.High, adversary.CatHeaders, "Missing headers", adversary.Location{URL: "http://a.test/"})
	if err := writeBaseline(path, newBaseline(ciReport(f))); err != nil {
		t.Fatalf("writeBaseline: %v", err)
	}
	got, err := loadBaseline(path)
	if err != nil {
		t.Fatalf("loadBaseline: %v", err)
	}
	if len(got.Accepted) != 1 || !got.accepted(f) {
		t.Fatalf("round trip lost the finding: %+v", got.Accepted)
	}
	if got.Version != 1 || got.Target == "" || got.Generated == "" {
		t.Errorf("baseline header = %+v, want version, target and time", got)
	}

	// A baseline from a future format is refused rather than misread.
	if err := os.WriteFile(path, []byte(`{"version":9,"accepted":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadBaseline(path); err == nil {
		t.Error("an unsupported baseline version was accepted")
	}
	// A corrupt file is an error, not an empty baseline: silently treating it as
	// empty would fail every build for the wrong reason.
	if err := os.WriteFile(path, []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadBaseline(path); err == nil {
		t.Error("a corrupt baseline was read as valid")
	}
}

func TestSARIFShape(t *testing.T) {
	src := ciFinding(adversary.High, adversary.CatDebug, "Debug logging left in", adversary.Location{File: "web/src/lib/api.ts", Line: 88})
	url := ciFinding(adversary.Medium, adversary.CatHeaders, "Missing headers", adversary.Location{URL: "http://127.0.0.1:8091"})
	src.CWE = "CWE-532"
	log := buildSARIF(ciReport(src, url), baselineFile{}, "0.1.0")

	if log.Version != "2.1.0" || log.Schema == "" {
		t.Fatalf("log header = %+v", log)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(log.Runs))
	}
	run := log.Runs[0]
	if run.Tool.Driver.Name != "Sentinel Vantage" || run.Tool.Driver.Version != "0.1.0" {
		t.Errorf("driver = %+v", run.Tool.Driver)
	}
	if len(run.Results) != 2 {
		t.Fatalf("results = %d, want 2", len(run.Results))
	}
	if len(run.Tool.Driver.Rules) != 2 {
		t.Errorf("rules = %d, want one per category", len(run.Tool.Driver.Rules))
	}

	byRule := map[string]sarifResult{}
	for _, r := range run.Results {
		byRule[r.RuleID] = r
	}
	dbg := byRule["debug_artifact"]
	if dbg.Level != "error" {
		t.Errorf("a high finding has level %q, want error", dbg.Level)
	}
	if got := dbg.Locations[0].PhysicalLocation.ArtifactLocation.URI; got != "web/src/lib/api.ts" {
		t.Errorf("source URI = %q", got)
	}
	if dbg.Locations[0].PhysicalLocation.Region == nil || dbg.Locations[0].PhysicalLocation.Region.StartLine != 88 {
		t.Errorf("region = %+v, want the line", dbg.Locations[0].PhysicalLocation.Region)
	}
	if dbg.PartialFingerprints["vantageFingerprint"] != src.Fingerprint {
		t.Error("the exact identity is not carried as a partial fingerprint")
	}

	hdr := byRule["headers"]
	if hdr.Level != "warning" {
		t.Errorf("a medium finding has level %q, want warning", hdr.Level)
	}
	if got := hdr.Locations[0].PhysicalLocation.ArtifactLocation.URI; got != "http://127.0.0.1:8091" {
		t.Errorf("url URI = %q", got)
	}
	if hdr.Locations[0].PhysicalLocation.Region != nil {
		t.Error("a URL finding has a line region")
	}
	if hdr.Properties["cwe"] != nil {
		t.Error("a finding without a CWE got one")
	}
}

func TestSARIFMarksBaselineAccepted(t *testing.T) {
	f := ciFinding(adversary.High, adversary.CatHeaders, "Missing headers", adversary.Location{URL: "http://a.test/"})
	base := newBaseline(ciReport(f))
	base.index()
	log := buildSARIF(ciReport(f), base, "0.1.0")
	props := log.Runs[0].Results[0].Properties
	if props["baseline"] != "accepted" {
		t.Errorf("baseline property = %v, want accepted", props["baseline"])
	}
	if props["baselineReason"] == "" {
		t.Error("no reason carried from the baseline entry")
	}
}

func TestSARIFLevels(t *testing.T) {
	for _, c := range []struct {
		sev  adversary.Severity
		want string
	}{
		{adversary.Critical, "error"},
		{adversary.High, "error"},
		{adversary.Medium, "warning"},
		{adversary.Low, "note"},
	} {
		if got := sarifLevel(c.sev); got != c.want {
			t.Errorf("sarifLevel(%s) = %q, want %q", c.sev, got, c.want)
		}
	}
}

// The written file must be valid JSON a consumer can parse, and stdout mode
// must emit only the document.
func TestWriteSARIF(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.sarif")
	f := ciFinding(adversary.Low, adversary.CatRateLimit, "No rate limit", adversary.Location{URL: "http://a.test/"})
	if err := writeSARIF(path, buildSARIF(ciReport(f), baselineFile{}, "0.1.0"), nil); err != nil {
		t.Fatalf("writeSARIF: %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("the written SARIF is not JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Errorf("version = %v", parsed["version"])
	}

	var sb strings.Builder
	if err := writeSARIF("-", buildSARIF(ciReport(f), baselineFile{}, "0.1.0"), &sb); err != nil {
		t.Fatalf("writeSARIF(-): %v", err)
	}
	if !json.Valid([]byte(sb.String())) {
		t.Error("stdout mode did not emit a single JSON document")
	}
}

func TestSummarizeGateSaysWhatHappened(t *testing.T) {
	high := ciFinding(adversary.High, adversary.CatCookies, "Cookie", adversary.Location{URL: "http://a.test/"})
	if got := summarizeGate(gate(ciReport(high), 3, baselineFile{}), 3); !strings.Contains(got, "1 finding(s) at or above high") {
		t.Errorf("failing summary = %q", got)
	}
	if got := summarizeGate(gate(ciReport(high), 3, newBaseline(ciReport(high))), 3); !strings.Contains(got, "accepted by the baseline") {
		t.Errorf("baselined summary = %q", got)
	}
	if got := summarizeGate(gate(ciReport(high), 0, baselineFile{}), 0); !strings.Contains(got, "does not judge") {
		t.Errorf("none summary = %q", got)
	}
}
