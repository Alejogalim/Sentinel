package adversary

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Every handle in the engine has a roster entry, so no step is anonymous and the
// team strip has no gaps.
func TestEveryOperatorIsOnTheRoster(t *testing.T) {
	handles := []string{OpScout, OpProfiler, OpBreaker, OpFlow, OpCartographer, OpVerifier, OpJudge}
	byHandle := TeamByHandle()
	for _, h := range handles {
		m, ok := byHandle[h]
		if !ok {
			t.Errorf("%s is not on the roster", h)
			continue
		}
		if m.Name == "" || m.Role == "" || m.Does == "" || m.Voice == "" {
			t.Errorf("%s has an incomplete identity: %+v", h, m)
		}
		if m.Name == h {
			t.Errorf("%s has no name: a handle is not a name", h)
		}
	}
	if len(Team) != len(handles) {
		t.Errorf("roster has %d members for %d handles", len(Team), len(handles))
	}
}

// The names are ordinary and short, because that is the point: a report reads
// like a team, not a product announcement.
func TestTeamNamesAreShortAndDistinct(t *testing.T) {
	seen := map[string]bool{}
	for _, m := range Team {
		if len(m.Name) > 8 {
			t.Errorf("%s's name %q is too long to read in a transcript", m.Handle, m.Name)
		}
		if seen[m.Name] {
			t.Errorf("two operators are named %q", m.Name)
		}
		seen[m.Name] = true
	}
}

// Before a run, work is nothing: adding up every operator's share cannot exceed
// the spendable budget. A roster whose shares sum past the cap is a plan that
// cannot be executed.
func TestRosterSharesFitTheBudget(t *testing.T) {
	sum := 0.0
	for _, v := range Shares {
		sum += v
	}
	if sum+reserveShare > 1.0001 {
		t.Errorf("shares sum to %.3f with a %.2f reserve: the plan is over budget", sum, reserveShare)
	}
	// Every working operator with a share is on the roster, or its budget is
	// unreachable.
	for op := range Shares {
		if _, ok := TeamByHandle()[op]; !ok {
			t.Errorf("%s has a share but is not on the roster", op)
		}
	}
}

// A step names its operator. The UI colours the strip by agent, and the
// transcript reads "Dana (Configuration) closed ...".
func TestStepsCarryNames(t *testing.T) {
	s := newSim(Target{Kind: "folder", Root: t.TempDir()}, Options{})
	s.step(OpProfiler, "Read the response surface", "headers and cookies", 2)
	if len(s.steps) != 1 {
		t.Fatalf("steps = %d", len(s.steps))
	}
	st := s.steps[0]
	if st.Name != "Dana" || st.Role != "Configuration" {
		t.Errorf("step carries name=%q role=%q, want Dana / Configuration", st.Name, st.Role)
	}
	if st.Agent != OpProfiler {
		t.Errorf("the handle was lost: %q", st.Agent)
	}
}

// Telemetry follows the roster's order and counts what each operator did.
func TestTelemetryFollowsTheRoster(t *testing.T) {
	leads := []LeadRow{
		{Operator: OpBreaker, Status: LeadReported},
		{Operator: OpBreaker, Status: LeadNoIssue},
		{Operator: OpScout, Status: LeadReported},
		{Operator: OpFlow, Status: "unfinished"},
	}
	ledger := []LedgerRow{
		{Operator: OpBreaker, Spent: 30, Cap: 81},
		{Operator: OpScout, Spent: 12, Cap: 50},
	}
	team := buildTelemetry(leads, ledger)
	if len(team) != len(Team) {
		t.Fatalf("telemetry has %d rows for %d roster members", len(team), len(Team))
	}
	for i := 1; i < len(team); i++ {
		if team[i].Order < team[i-1].Order {
			t.Errorf("telemetry is out of roster order at %d", i)
		}
	}
	byHandle := map[string]Telemetry{}
	for _, r := range team {
		byHandle[r.Handle] = r
	}
	if got := byHandle[OpBreaker]; got.Filed != 2 || got.Closed != 2 || got.Proven != 1 || got.Outcome != "worked" {
		t.Errorf("breaker = %+v", got)
	}
	if got := byHandle[OpFlow]; got.Filed != 1 || got.Closed != 0 {
		t.Errorf("flow = %+v: an unfinished lead is filed and not closed", got)
	}
	if got := byHandle[OpCartographer]; got.Filed != 0 || got.Outcome != "idle" {
		t.Errorf("cartographer = %+v, want idle", got)
	}
}

// The phrasebook exists for every handle, and a phrase is never "I proved it"
// unless the work reported something.
func TestPhrasebookIsComplete(t *testing.T) {
	for _, m := range Team {
		p, ok := Phrasebook[m.Handle]
		if !ok {
			t.Errorf("%s has no phrasebook", m.Handle)
			continue
		}
		if p.Opened == "" || p.Found == "" || p.Nothing == "" || p.Blocked == "" || p.ProvedIt == "" {
			t.Errorf("%s has an incomplete phrasebook: %+v", m.Handle, p)
		}
	}
	// An empty lead must not say something was found.
	if heard := phraseFor(OpBreaker, LeadNoIssue); strings.Contains(strings.ToLower(heard), "proved") {
		t.Errorf("an empty lead says %q", heard)
	}
	// An exhausted lead must say it ran out, not that the app was clean.
	if heard := phraseFor(OpBreaker, LeadBudgetExhaust); !strings.Contains(strings.ToLower(heard), "ran out") {
		t.Errorf("an exhausted lead says %q", heard)
	}
}

// A finished run carries the roster and a telemetry row per operator.
func TestReportCarriesTeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rep, err := Run(ctx, Target{Kind: "folder", Root: t.TempDir()}, Options{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(rep.Roster) == 0 {
		t.Error("the report carries no roster")
	}
	if len(rep.Team) != len(Team) {
		t.Errorf("team strip has %d rows for %d roster members", len(rep.Team), len(Team))
	}
}
