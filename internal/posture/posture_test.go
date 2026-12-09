package posture

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/store"
)

// fixture is a Reader backed by values, so these tests check the arithmetic
// rather than a database.
type fixture struct {
	app      store.App
	runs     []store.VantageSummary
	findings []store.VantageFinding
	canaries []store.Canary
	hits     []store.NightscopeHit
	leaks    []dragnet.Finding
	report   store.VantageRecord
	witness  []store.WitnessRecord
}

func (f fixture) GetApp(context.Context, int64) (store.App, error) { return f.app, nil }
func (f fixture) ListApps(context.Context) ([]store.App, error)    { return []store.App{f.app}, nil }
func (f fixture) ListVantageRuns(context.Context, int64, int) ([]store.VantageSummary, error) {
	return f.runs, nil
}
func (f fixture) ListVantageFindings(context.Context, int64, string) ([]store.VantageFinding, error) {
	return f.findings, nil
}
func (f fixture) ListCanaries(context.Context, int64) ([]store.Canary, error) { return f.canaries, nil }
func (f fixture) ListNightscopeHits(context.Context, int64, int) ([]store.NightscopeHit, error) {
	return f.hits, nil
}
func (f fixture) ListWitness(context.Context, int64) ([]store.WitnessRecord, error) {
	return f.witness, nil
}
func (f fixture) LoadReport(context.Context, int64) (dragnet.Report, bool, error) {
	return dragnet.Report{Findings: f.leaks}, true, nil
}
func (f fixture) LoadVantageRun(context.Context, int64) (store.VantageRecord, error) {
	if f.report.ID == 0 {
		return store.VantageRecord{}, errors.New("no report")
	}
	return f.report, nil
}

func baseFixture() fixture {
	body, _ := json.Marshal(map[string]any{"mode": "deep"})
	return fixture{
		app: store.App{ID: 1, Name: "tradequote"},
		runs: []store.VantageSummary{
			{ID: 7, AppID: 1, Score: 60, Findings: 5, Created: time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)},
		},
		report: store.VantageRecord{ID: 7, Body: body},
	}
}

func TestBuildWithNothingMeasured(t *testing.T) {
	f := fixture{app: store.App{ID: 1, Name: "fresh"}}
	s, err := Build(context.Background(), f, 1, GatewayCounts{})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if s.Exposure != nil {
		t.Errorf("exposure = %d with nothing measured, want nil", *s.Exposure)
	}
	if s.Defense != nil {
		t.Errorf("defense = %d with nothing defended, want nil", *s.Defense)
	}
	if s.Pressure == "" || !contains(s.Pressure, "Nothing has measured") {
		t.Errorf("pressure = %q", s.Pressure)
	}
}

func TestBuildUsesTheRunsOwnScore(t *testing.T) {
	f := baseFixture()
	s, err := Build(context.Background(), f, 1, GatewayCounts{})
	if err != nil {
		t.Fatal(err)
	}
	if s.Inputs.Attack == nil || s.Inputs.Attack.Score != 60 {
		t.Fatalf("attack input = %+v", s.Inputs.Attack)
	}
	if s.Inputs.Attack.Mode != "deep" {
		t.Errorf("mode = %q, want deep from the stored report", s.Inputs.Attack.Mode)
	}
	if s.Exposure == nil || *s.Exposure != 60 {
		t.Errorf("exposure = %v, want the run's own score", s.Exposure)
	}
}

// A leak in the source costs on top of the attack score: the run never read the
// source, so the two measurements are separate.
func TestLeaksCostOnTopOfTheAttackScore(t *testing.T) {
	f := baseFixture()
	f.leaks = []dragnet.Finding{
		{ID: "F-1", Severity: dragnet.Critical},
		{ID: "F-2", Severity: dragnet.High},
	}
	s, err := Build(context.Background(), f, 1, GatewayCounts{})
	if err != nil {
		t.Fatal(err)
	}
	if s.Inputs.Leaks.Total != 2 {
		t.Fatalf("leaks = %+v", s.Inputs.Leaks)
	}
	// 60 - (18 + 10) = 32
	if s.Exposure == nil || *s.Exposure != 32 {
		t.Errorf("exposure = %v, want 32", s.Exposure)
	}
}

func TestExposureFloorsAtZero(t *testing.T) {
	f := baseFixture()
	for i := 0; i < 10; i++ {
		f.leaks = append(f.leaks, dragnet.Finding{ID: "F", Severity: dragnet.Critical})
	}
	s, _ := Build(context.Background(), f, 1, GatewayCounts{})
	if s.Exposure == nil || *s.Exposure != 0 {
		t.Errorf("exposure = %v, want 0", s.Exposure)
	}
}

// An accepted leak still costs exposure, and a structural finding (a route map
// entry, not a leak) costs nothing.
func TestLeaksCountAcceptedAndSkipStructural(t *testing.T) {
	f := baseFixture()
	f.leaks = []dragnet.Finding{
		{ID: "F-1", Severity: dragnet.Critical, Accepted: true},
		{ID: "F-2", Severity: dragnet.High, Class: "structural"},
	}
	s, err := Build(context.Background(), f, 1, GatewayCounts{})
	if err != nil {
		t.Fatal(err)
	}
	if s.Inputs.Leaks.Total != 1 || s.Inputs.Leaks.Critical != 1 {
		t.Fatalf("leaks = %+v, want one critical", s.Inputs.Leaks)
	}
	// 60 - 18 = 42
	if s.Exposure == nil || *s.Exposure != 42 {
		t.Errorf("exposure = %v, want 42", s.Exposure)
	}
}

// With no attack, a static scan is still a measurement.
func TestStaticOnlyIsMeasured(t *testing.T) {
	f := fixture{app: store.App{ID: 1, Name: "s"}, leaks: []dragnet.Finding{{ID: "F", Severity: dragnet.Medium}}}
	s, _ := Build(context.Background(), f, 1, GatewayCounts{})
	if s.Exposure == nil || *s.Exposure != 96 {
		t.Errorf("exposure = %v, want 96 (100 - 4)", s.Exposure)
	}
	if s.Inputs.Attack != nil {
		t.Error("an attack input appeared with no run")
	}
}

func TestDefenseNeedsSomethingToDefend(t *testing.T) {
	f := baseFixture()
	s, _ := Build(context.Background(), f, 1, GatewayCounts{})
	if s.Defense != nil {
		t.Errorf("defense = %d with no gateway, canary or clone", *s.Defense)
	}

	s, _ = Build(context.Background(), f, 1, GatewayCounts{Total: 40, Blocked: 30})
	if s.Defense == nil {
		t.Fatal("no defense score with gateway traffic")
	}
	// 100 - (10 unchecked / 10) = 99
	if *s.Defense != 99 {
		t.Errorf("defense = %d, want 99", *s.Defense)
	}
}

func TestDefenseIsCappedAtThirtyPointsLost(t *testing.T) {
	f := baseFixture()
	s, _ := Build(context.Background(), f, 1, GatewayCounts{Total: 1000, Blocked: 0})
	if s.Defense == nil || *s.Defense != 70 {
		t.Errorf("defense = %v, want 70 (the cap)", s.Defense)
	}
}

// A canary found in someone else's copy is the defense working, not a failure.
func TestAFoundCanaryIsADefense(t *testing.T) {
	f := baseFixture()
	f.hits = []store.NightscopeHit{{Kind: "canary", URL: "http://x/", Canary: "c"}}
	s, _ := Build(context.Background(), f, 1, GatewayCounts{})
	if s.Defense == nil {
		t.Fatal("a found canary did not count as a defense")
	}
	if *s.Defense != 100 {
		t.Errorf("defense = %d, want 100: finding the canary cost nothing", *s.Defense)
	}
	if s.Inputs.CanariesSeen != 1 {
		t.Errorf("canariesSeen = %d", s.Inputs.CanariesSeen)
	}
}

func TestPressureOrdering(t *testing.T) {
	cases := []struct {
		why  string
		f    fixture
		gw   GatewayCounts
		want string
	}{
		{"nothing measured", fixture{app: store.App{ID: 1}}, GatewayCounts{}, "Nothing has measured"},
		{"critical open", func() fixture {
			f := baseFixture()
			f.findings = []store.VantageFinding{{Severity: "critical"}}
			return f
		}(), GatewayCounts{}, "critical finding"},
		{"high open", func() fixture {
			f := baseFixture()
			f.findings = []store.VantageFinding{{Severity: "high"}}
			return f
		}(), GatewayCounts{}, "high finding"},
		{"a clone", func() fixture {
			f := baseFixture()
			f.hits = []store.NightscopeHit{{Kind: "lookalike", URL: "http://x/"}}
			return f
		}(), GatewayCounts{}, "lookalike"},
		{"no canary", func() fixture {
			f := baseFixture()
			f.canaries = nil
			return f
		}(), GatewayCounts{}, "No canary is planted"},
	}
	for _, c := range cases {
		s, err := Build(context.Background(), c.f, 1, c.gw)
		if err != nil {
			t.Fatalf("%s: %v", c.why, err)
		}
		if !contains(s.Pressure, c.want) {
			t.Errorf("%s: pressure = %q, want it to mention %q", c.why, s.Pressure, c.want)
		}
	}
}

func TestCanariesIgnoringRetired(t *testing.T) {
	f := baseFixture()
	f.canaries = []store.Canary{{Value: "a"}, {Value: "b", Retired: true}}
	s, _ := Build(context.Background(), f, 1, GatewayCounts{})
	if s.Inputs.Canaries != 1 {
		t.Errorf("canaries = %d, want the active one only", s.Inputs.Canaries)
	}
}

func TestTimelineIsNewestFirst(t *testing.T) {
	f := baseFixture()
	f.hits = []store.NightscopeHit{
		{Kind: "lookalike", URL: "http://clone/", FirstSeen: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)},
		{Kind: "canary", URL: "http://leak/", FirstSeen: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)},
	}
	f.leaks = []dragnet.Finding{{ID: "F", Severity: dragnet.High}}
	got, err := Timeline(context.Background(), f, 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) < 3 {
		t.Fatalf("timeline = %d entries, want attack + 2 hits + leaks", len(got))
	}
	for i := 1; i < len(got); i++ {
		if got[i].At.After(got[i-1].At) {
			t.Errorf("entry %d is newer than entry %d", i, i-1)
		}
	}
	// A found canary is good; a lookalike is bad.
	for _, e := range got {
		if e.Kind == "clone" && contains(e.Detail, "canary") && !e.Good {
			t.Errorf("a found canary is marked bad: %+v", e)
		}
		if e.Kind == "clone" && contains(e.Detail, "lookalike") && !e.Bad {
			t.Errorf("a lookalike is not marked bad: %+v", e)
		}
	}
}

func TestTimelineRespectsTheLimit(t *testing.T) {
	f := baseFixture()
	for i := 0; i < 20; i++ {
		f.runs = append(f.runs, store.VantageSummary{ID: int64(100 + i), Created: time.Now().Add(time.Duration(i) * time.Hour)})
	}
	got, err := Timeline(context.Background(), f, 1, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) > 5 {
		t.Errorf("timeline = %d entries, want at most 5", len(got))
	}
}

func TestCountGateway(t *testing.T) {
	evs := []events.Event{
		{Kind: events.KindRequest, Level: 0},
		{Kind: events.KindRequest, Level: 3},
		{Kind: events.KindTarpit, Level: 3},
		{Kind: events.KindAttack, Level: 1},
		{Kind: events.KindScore, Level: 1},
	}
	c := CountGateway(evs)
	if c.Total != 4 {
		t.Errorf("total = %d, want 4 (requests, tarpit, attack)", c.Total)
	}
	if c.Blocked != 3 {
		t.Errorf("blocked = %d, want 3", c.Blocked)
	}
}

func TestFindingCountsPenalty(t *testing.T) {
	var c FindingCounts
	for _, s := range []string{"critical", "high", "medium", "low", "low"} {
		c.Add(s)
	}
	if c.Total != 5 {
		t.Fatalf("total = %d", c.Total)
	}
	if got := c.ExposurePenalty(); got != 18+10+4+1+1 {
		t.Errorf("penalty = %d, want %d", got, 18+10+4+1+1)
	}
}

func contains(hay, needle string) bool {
	return len(hay) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(hay); i++ {
			if hay[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}

func TestBuildSeesAWitnessProof(t *testing.T) {
	f := fixture{
		app:     store.App{ID: 1, Name: "tradequote"},
		witness: []store.WitnessRecord{{ID: 4, AppID: 1, Created: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)}},
	}
	snap, err := Build(context.Background(), f, 1, GatewayCounts{})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if !snap.Inputs.Witnessed {
		t.Fatal("a stored witness bundle must count as a proof")
	}
}
