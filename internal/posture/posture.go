// Package posture turns the features' separate reports into one answer.
//
// Sentinel ships eight screens that each prove something true about an app:
// what it leaks (Dragnet), whether it can be attacked (Vantage), what it leaks to
// a copier (Nightscope), whether a clone exists (Lineup), whether a canary was
// lifted (Tripwire), whether the operator can prove they were first (Witness),
// whether the gateway held (Perimeter), whether a build got heavier or slower
// (Carbon). Eight reports is not a product. A developer's question is one:
//
//	Is this app safer than it was last week, and what should I fix first?
//
// This package answers that question from what the features already recorded. It
// adds no new probing: it reads the store and the live event bus, derives two
// numbers and a list, and says plainly where each number came from.
//
// Two scores, because they measure different things and merging them would hide
// a regression in one behind an improvement in the other:
//
//   - Exposure is what the app gives away: the inverse of the attack surface a
//     Red Team run could reach, with the leaks a static scan found counting
//     against it.
//   - Defense is what the app did about it: whether the gateway pushed back, a
//     canary has been lifted, or a clone has been named.
//
// A single number would have to weight those against each other, and the weight
// would be a guess. Two numbers, each honest about its inputs, is the answer a
// person can act on.
package posture

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/store"
)

// Snapshot is one app's posture at one moment.
type Snapshot struct {
	AppID   int64  `json:"appId"`
	AppName string `json:"appName"`
	// Exposure is 100 for an app the Red Team got nothing from and Dragnet found no
	// leaks in, and it falls as findings accumulate: higher is better. It starts
	// from the latest Red Team score and subtracts the leak penalty. It is nil
	// when nothing has measured the app: "not measured" and "perfect" are
	// different answers.
	Exposure *int `json:"exposure"`
	// Defense is 100 minus what the defenses took, or nil when nothing has
	// defended yet (no gateway traffic, no canary, no clone named).
	Defense *int `json:"defense"`
	// Inputs is exactly what each number was computed from, so a reader can
	// check the arithmetic instead of trusting it.
	Inputs Inputs `json:"inputs"`
	// Pressure is the most urgent item, phrased as an action.
	Pressure string `json:"pressure,omitempty"`
	// Taken is when the snapshot was read.
	Taken time.Time `json:"taken"`
}

// Inputs is the evidence behind a Snapshot.
type Inputs struct {
	// Attack is the latest Red Team run's own numbers.
	Attack *AttackInput `json:"attack,omitempty"`
	// OpenFindings is the app's lifetime list, by severity.
	OpenFindings FindingCounts `json:"openFindings"`
	// Leaks is Dragnet's last report, counted by severity.
	Leaks    FindingCounts `json:"leaks"`
	Canaries int           `json:"canaries"`
	// CanariesSeen is how many were found in someone else's copy: that is a
	// defense number, not an exposure one, because it means the canary worked.
	CanariesSeen int `json:"canariesSeen"`
	// Clones is how many lookalikes Nightscope named.
	Clones int `json:"clones"`
	// GatewayEvents is how many requests the gateway judged in the window.
	GatewayEvents int `json:"gatewayEvents"`
	// GatewayBlocked is how many it refused or trapped.
	GatewayBlocked int `json:"gatewayBlocked"`
	// Witnessed is whether the operator holds a proof they were first.
	Witnessed bool `json:"witnessed"`
	// LastRun is when the app was last attacked, and LastLeak when its source was
	// last read. Both are zero when never.
	LastRun  time.Time `json:"lastRun,omitempty"`
	LastLeak time.Time `json:"lastLeak,omitempty"`
}

// AttackInput is the last attack's own summary, so the snapshot can cite it.
type AttackInput struct {
	RunID    int64     `json:"runId"`
	Score    int       `json:"score"`
	Mode     string    `json:"mode"`
	Findings int       `json:"findings"`
	At       time.Time `json:"at"`
}

// FindingCounts is a severity tally.
type FindingCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// Add counts one finding.
func (c *FindingCounts) Add(severity string) {
	switch severity {
	case "critical":
		c.Critical++
	case "high":
		c.High++
	case "medium":
		c.Medium++
	default:
		c.Low++
	}
	c.Total++
}

// ExposurePenalty is what one leak costs the exposure score. A source leak is
// cheaper than a proved vulnerability: a secret in a bundle is a mistake to
// rotate, an IDOR is a bug to fix.
func (c FindingCounts) ExposurePenalty() int {
	return c.Critical*18 + c.High*10 + c.Medium*4 + c.Low*1
}

// TimelineEntry is one thing that happened to the app, from any feature.
type TimelineEntry struct {
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"` // attack | leak | clone | canary | gateway | witness
	Detail string    `json:"detail"`
	// Bad marks an event that made the app worse; Good one that made it better.
	Bad  bool `json:"bad,omitempty"`
	Good bool `json:"good,omitempty"`
}

// Reader is the narrow view of the store this package needs. It exists so a test
// can hand over a fixture instead of a database, and so the dependency is one
// interface rather than twenty method calls.
type Reader interface {
	GetApp(ctx context.Context, id int64) (store.App, error)
	ListApps(ctx context.Context) ([]store.App, error)
	ListVantageRuns(ctx context.Context, appID int64, limit int) ([]store.VantageSummary, error)
	ListVantageFindings(ctx context.Context, appID int64, status string) ([]store.VantageFinding, error)
	ListCanaries(ctx context.Context, appID int64) ([]store.Canary, error)
	ListNightscopeHits(ctx context.Context, appID int64, limit int) ([]store.NightscopeHit, error)
	ListWitness(ctx context.Context, appID int64) ([]store.WitnessRecord, error)
	// LoadReport is Dragnet's stored report: what the shipped code leaks.
	LoadReport(ctx context.Context, appID int64) (dragnet.Report, bool, error)
	// LoadVantageRun is one stored report, for its mode.
	LoadVantageRun(ctx context.Context, id int64) (store.VantageRecord, error)
}

// Build reads one app's posture. It never starts a probe: it is a read.
func Build(ctx context.Context, r Reader, appID int64, gateway GatewayCounts) (Snapshot, error) {
	app, err := r.GetApp(ctx, appID)
	if err != nil {
		return Snapshot{}, err
	}
	snap := Snapshot{AppID: app.ID, AppName: app.Name, Taken: time.Now().UTC()}

	// Attack: the latest run is the proof of what the app gives away.
	runs, err := r.ListVantageRuns(ctx, appID, 1)
	if err != nil {
		return Snapshot{}, fmt.Errorf("posture: attack runs: %w", err)
	}
	if len(runs) > 0 {
		last := runs[0]
		snap.Inputs.LastRun = last.Created
		mode := "standard"
		if rec, err := r.LoadVantageRun(ctx, last.ID); err == nil {
			var rep struct {
				Mode string `json:"mode"`
			}
			if json.Unmarshal(rec.Body, &rep) == nil && rep.Mode != "" {
				mode = rep.Mode
			}
		}
		snap.Inputs.Attack = &AttackInput{
			RunID: last.ID, Score: last.Score, Mode: mode,
			Findings: last.Findings, At: last.Created,
		}
	}

	// The lifetime list: what is still standing, which is what a person fixes.
	open, err := r.ListVantageFindings(ctx, appID, store.StatusOpen)
	if err != nil {
		return Snapshot{}, fmt.Errorf("posture: open findings: %w", err)
	}
	for _, f := range open {
		snap.Inputs.OpenFindings.Add(f.Severity)
	}

	// Dragnet's stored findings: what the shipped code leaks.
	leaks, err := leakFindings(ctx, r, appID)
	if err != nil {
		return Snapshot{}, fmt.Errorf("posture: dragnet findings: %w", err)
	}
	for _, f := range leaks {
		snap.Inputs.Leaks.Add(string(f.Severity))
	}
	if snap.Inputs.Attack != nil {
		snap.Inputs.LastLeak = snap.Inputs.Attack.At
	}

	// The defenses.
	cans, err := r.ListCanaries(ctx, appID)
	if err != nil {
		return Snapshot{}, fmt.Errorf("posture: canaries: %w", err)
	}
	for _, c := range cans {
		if !c.Retired {
			snap.Inputs.Canaries++
		}
	}
	hits, err := r.ListNightscopeHits(ctx, appID, 200)
	if err != nil {
		return Snapshot{}, fmt.Errorf("posture: nightscope hits: %w", err)
	}
	for _, h := range hits {
		switch h.Kind {
		case "canary":
			snap.Inputs.CanariesSeen++
		case "lookalike":
			snap.Inputs.Clones++
		}
	}

	snap.Inputs.GatewayEvents = gateway.Total
	snap.Inputs.GatewayBlocked = gateway.Blocked

	// A witness proof is an app-level fact: one recorded version is enough to
	// say the operator holds a timestamped proof.
	proofs, err := r.ListWitness(ctx, appID)
	if err != nil {
		return Snapshot{}, fmt.Errorf("posture: witness proofs: %w", err)
	}
	snap.Inputs.Witnessed = len(proofs) > 0

	snap.Exposure = exposure(snap.Inputs)
	snap.Defense = defense(snap.Inputs)
	snap.Pressure = pressure(snap.Inputs)
	return snap, nil
}

// exposure is the app's grade on what it gives away. It is nil when nothing has
// measured it, which is not the same as a perfect score.
func exposure(in Inputs) *int {
	if in.Attack == nil && in.Leaks.Total == 0 {
		return nil
	}
	score := 100
	if in.Attack != nil {
		// The attack score is already the inverse of what a run proved; use it as
		// the base rather than re-deriving it, so the two screens cannot disagree.
		score = in.Attack.Score
		// Findings the run could not have seen (an older deep finding, a leak in
		// the source) are not in that score, so they cost on top of it.
		extra := in.Leaks.ExposurePenalty()
		score -= extra
	} else {
		// No attack yet: a static scan is still a measurement.
		score -= in.Leaks.ExposurePenalty()
	}
	if score < 0 {
		score = 0
	}
	return &score
}

// defense is 100 minus what the defenses took, or nil when nothing has defended.
func defense(in Inputs) *int {
	if in.GatewayEvents == 0 && in.CanariesSeen == 0 && in.Clones == 0 {
		return nil
	}
	score := 100
	// A clone found is not a defense failure, it is the defense working: the
	// detection cost nothing. A canary lifted the same way. What a defense can
	// lose points for is a gateway that let traffic through unchecked.
	if in.GatewayEvents > 0 {
		bad := in.GatewayEvents - in.GatewayBlocked
		if bad < 0 {
			bad = 0
		}
		// One unchecked request is not a crisis; a stream of them is.
		score -= minInt(bad/10, 30)
	}
	if score < 0 {
		score = 0
	}
	return &score
}

// pressure names the most urgent thing, as an action.
func pressure(in Inputs) string {
	switch {
	case in.Attack == nil && in.Leaks.Total == 0:
		return "Nothing has measured this app yet. Run the Red Team."
	case in.OpenFindings.Critical > 0:
		return fmt.Sprintf("%d critical finding%s open: fix today", in.OpenFindings.Critical, plural(in.OpenFindings.Critical))
	case in.OpenFindings.High > 0:
		return fmt.Sprintf("%d high finding%s open: fix this week", in.OpenFindings.High, plural(in.OpenFindings.High))
	case in.Clones > 0:
		return fmt.Sprintf("%d lookalike%s found: review Nightscope", in.Clones, plural(in.Clones))
	case in.CanariesSeen > 0:
		return "A canary was found in someone else's copy: the clone is traced, the leak is not fixed"
	case in.Leaks.Critical > 0 || in.Leaks.High > 0:
		return "The source leaks secrets a copier can use: run Dragnet's fixes"
	case in.Canaries == 0:
		return "No canary is planted: a copy would be untraceable"
	case !in.Witnessed:
		return "No proof of authorship on record: run Witness before a clone appears"
	case in.GatewayEvents == 0:
		return "The gateway has seen no traffic: put Perimeter in front of the app"
	}
	return "Nothing urgent is open. Re-run the Red Team after the next deploy."
}

// Timeline merges the features' events for one app into one ordered story.
func Timeline(ctx context.Context, r Reader, appID int64, limit int) ([]TimelineEntry, error) {
	if limit <= 0 {
		limit = 30
	}
	out := []TimelineEntry{}

	runs, err := r.ListVantageRuns(ctx, appID, limit)
	if err != nil {
		return nil, fmt.Errorf("posture: timeline runs: %w", err)
	}
	for _, run := range runs {
		out = append(out, TimelineEntry{
			At:   run.Created,
			Kind: "attack",
			Detail: fmt.Sprintf("Red Team run: score %d/100, %d finding%s",
				run.Score, run.Findings, plural(run.Findings)),
			Bad: run.Findings > 0,
		})
	}

	hits, err := r.ListNightscopeHits(ctx, appID, limit)
	if err != nil {
		return nil, fmt.Errorf("posture: timeline hits: %w", err)
	}
	for _, h := range hits {
		detail := "Nightscope: " + h.Kind + " at " + h.URL
		if h.Repo != "" {
			detail = "Nightscope: " + h.Kind + " in " + h.Repo
		}
		out = append(out, TimelineEntry{
			At: h.FirstSeen, Kind: "clone", Detail: detail,
			// A canary found is the defense working; a lookalike is a problem.
			Good: h.Kind == "canary",
			Bad:  h.Kind != "canary",
		})
	}

	proofs, err := r.ListWitness(ctx, appID)
	if err != nil {
		return nil, fmt.Errorf("posture: timeline witness: %w", err)
	}
	if len(proofs) > 0 {
		out = append(out, TimelineEntry{
			At: proofs[0].Created, Kind: "witness",
			Detail: "Witness recorded a timestamped proof",
			Good:   true,
		})
	}

	leaks, err := leakFindings(ctx, r, appID)
	if err != nil {
		return nil, fmt.Errorf("posture: timeline leaks: %w", err)
	}
	if len(leaks) > 0 {
		var c FindingCounts
		for _, f := range leaks {
			c.Add(string(f.Severity))
		}
		// Dragnet's table keeps the findings, not when the scan ran; the newest
		// attack is the closest timestamp there is, and saying so is better than
		// inventing one.
		at := time.Time{}
		if snap, err := Build(ctx, r, appID, GatewayCounts{}); err == nil && snap.Inputs.Attack != nil {
			at = snap.Inputs.Attack.At
		}
		out = append(out, TimelineEntry{
			At: at, Kind: "leak",
			Detail: fmt.Sprintf("Dragnet read the shipped code: %d leak%s", c.Total, plural(c.Total)),
			Bad:    c.Total > 0,
		})
	}

	sort.SliceStable(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// GatewayCounts is what the gateway has done, which only the live core can know.
type GatewayCounts struct {
	Total   int
	Blocked int
}

// CountGateway tallies a window of events: how many the gateway judged, and how
// many it refused or trapped.
func CountGateway(evs []events.Event) GatewayCounts {
	var c GatewayCounts
	for _, e := range evs {
		switch e.Kind {
		case events.KindRequest:
			c.Total++
			if e.Level >= 2 {
				c.Blocked++
			}
		case events.KindAttack, events.KindTarpit, events.KindLadder:
			c.Total++
			c.Blocked++
		}
	}
	return c
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// leakFindings returns the stored Dragnet findings that count as leaks. The store
// drops false positives when it loads a report. The stored findings do not carry
// their class, so the report is assessed again here, which keeps a structural
// finding (a route map entry) from counting as a leak.
func leakFindings(ctx context.Context, r Reader, appID int64) ([]dragnet.Finding, error) {
	rep, ok, err := r.LoadReport(ctx, appID)
	if err != nil || !ok {
		return nil, err
	}
	var out []dragnet.Finding
	for _, f := range dragnet.Assess(rep).Findings {
		if f.Class != "structural" {
			out = append(out, f)
		}
	}
	return out, nil
}
