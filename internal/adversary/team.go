package adversary

// The team: who each operator is, and how it talks.
//
// The handles (scout, breaker, flow) travel on the wire, because a name is a
// label and a handle is an identifier. But a report with five anonymous agents is
// a scanner with extra steps. This file gives each operator a person's name, the
// one job it does, and the way it says what it found - so a reader can follow a
// run the way they would follow a team, and the UI has something to show in a
// team strip instead of five grey bars.
//
// Two rules keep this honest:
//
//   - The name is decoration; the finding is not. Nothing here changes what a
//     check proves. A name is what makes the transcript readable, never evidence.
//   - The phrase is written per operator, in its own voice, from the facts the
//     operator already produced. An operator that says "I proved it" only says
//     that when the Verifier replayed it; otherwise it says what it did instead.

import "fmt"

// TeamMember is one operator's identity.
type TeamMember struct {
	// Handle is the wire name: what the report, the ledger and the queue carry.
	Handle string `json:"handle"`
	// Name is what a person reads.
	Name string `json:"name"`
	// Role is the one job this operator does, in three words or fewer.
	Role string `json:"role"`
	// Does is the sentence a new user reads first.
	Does string `json:"does"`
	// Voice is how this operator speaks in the transcript.
	Voice string `json:"voice"`
	// Order is where it sits in the team strip: the order work reaches it.
	Order int `json:"order"`
	// Lead is the queue class this operator owns.
	Lead string `json:"lead"`
}

// Team is the roster, in the order the team strip shows it.
//
// The names are short and ordinary on purpose: a report says "Dana found the
// cookie flags" and a reader keeps reading. A team of "V3R1FY-agents" is a
// demonstration of a team, not a team.
var Team = []TeamMember{
	{
		Handle: OpScout, Name: "Steve", Role: "Scout", Order: 1, Lead: ClassSurface,
		Does:  "Maps the app: what it serves, what it links, what its bundle calls.",
		Voice: "Short. Names routes and counts, never speculates.",
	},
	{
		Handle: OpFlow, Name: "Marcus", Role: "Access", Order: 2, Lead: ClassAuthz,
		Does:  "Finds the login, gets in, and holds the identities the rest of the team acts as.",
		Voice: "Speaks in sessions and refusals: what was accepted, what was turned away.",
	},
	{
		Handle: OpCartographer, Name: "Alice", Role: "Access map", Order: 3, Lead: ClassAuthz,
		Does:  "Builds the matrix: which identity can reach which record, and which one should not.",
		Voice: "Reads out the matrix row by row, and says when two answers are the same for the wrong reason.",
	},
	{
		Handle: OpProfiler, Name: "Dana", Role: "Configuration", Order: 4, Lead: ClassConfig,
		Does:  "Reads the response itself: headers, cookies, banner, TLS.",
		Voice: "Lists what a response carried and what it did not.",
	},
	{
		Handle: OpBreaker, Name: "Peter", Role: "Injection", Order: 5, Lead: ClassInjection,
		Does:  "Sends the payloads: injection, SSRF, host header, CRLF, CSRF.",
		Voice: "Says what it sent and what came back, in that order.",
	},
	{
		Handle: OpVerifier, Name: "Raj", Role: "Replay", Order: 6, Lead: "",
		Does:  "Re-runs what the team claims and downgrades what does not reproduce.",
		Voice: "One line per claim: reproduced, or did not.",
	},
	{
		Handle: OpJudge, Name: "Nora", Role: "Report", Order: 7, Lead: "",
		Does:  "Turns the proof into the plan a person (or an agent) executes.",
		Voice: "Ordered by risk, names finding ids, never invents one.",
	},
}

// Member returns a team member by handle, or a fallback for an unknown one.
func Member(handle string) TeamMember {
	for _, m := range Team {
		if m.Handle == handle {
			return m
		}
	}
	return TeamMember{Handle: handle, Name: handle, Role: "Agent", Does: "An operator outside the roster.", Order: 99}
}

// TeamByHandle indexes the roster.
func TeamByHandle() map[string]TeamMember {
	out := make(map[string]TeamMember, len(Team))
	for _, m := range Team {
		out[m.Handle] = m
	}
	return out
}

// Telemetry is how many leads an operator filed, closed and proved in one run.
// It is what a team strip shows: work done, not a percentage of nothing.
type Telemetry struct {
	Handle string `json:"handle"`
	Name   string `json:"name"`
	Role   string `json:"role"`
	Order  int    `json:"order"`
	Filed  int    `json:"filed"`
	Closed int    `json:"closed"`
	Proven int    `json:"proven"`
	Spent  int    `json:"spent"`
	Budget int    `json:"budget"`
	// Outcome is the one-word state the strip colours: "worked", "idle",
	// "blocked".
	Outcome string `json:"outcome"`
}

// buildTelemetry folds the run's leads and ledger into one row per operator.
func buildTelemetry(leads []LeadRow, ledger []LedgerRow) []Telemetry {
	byHandle := map[string]*Telemetry{}
	for _, m := range Team {
		byHandle[m.Handle] = &Telemetry{
			Handle: m.Handle, Name: m.Name, Role: m.Role, Order: m.Order,
			Outcome: "idle",
		}
	}
	for _, l := range leads {
		t, ok := byHandle[l.Operator]
		if !ok {
			continue
		}
		t.Filed++
		if l.Status != "unfinished" {
			t.Closed++
		}
		if l.Status == LeadReported {
			t.Proven++
		}
	}
	for _, row := range ledger {
		t, ok := byHandle[row.Operator]
		if !ok {
			continue
		}
		t.Spent = row.Spent
		t.Budget = row.Cap
	}
	out := make([]Telemetry, 0, len(byHandle))
	for _, t := range byHandle {
		switch {
		case t.Closed > 0:
			t.Outcome = "worked"
		case t.Budget > 0 && t.Spent >= t.Budget:
			t.Outcome = "blocked"
		}
		out = append(out, *t)
	}
	// The strip follows the roster, not map order.
	sortTelemetry(out)
	return out
}

// sortTelemetry orders by the roster's order, which is the order work reaches
// each operator.
func sortTelemetry(ts []Telemetry) {
	for i := 1; i < len(ts); i++ {
		for j := i; j > 0 && ts[j].Order < ts[j-1].Order; j-- {
			ts[j], ts[j-1] = ts[j-1], ts[j]
		}
	}
}

// speaker is how a step line names its operator: "Dana (Configuration)".
func speaker(handle string) string {
	m := Member(handle)
	if m.Role == "" {
		return m.Name
	}
	return fmt.Sprintf("%s (%s)", m.Name, m.Role)
}

// Phrasebook is what each operator says, derived from what it actually did.
//
// The phrases exist so a transcript reads like a team talking, but every one of
// them is selected from a fact the operator produced: a lead that closed reported
// something, a lead that closed empty found nothing, and a lead that was not
// dispatched says so. None of them is "I proved it" unless the Verifier replayed
// the finding, which is the one claim this engine is built not to fake.
var Phrasebook = map[string]struct {
	Opened   string
	Found    string
	Nothing  string
	Blocked  string
	ProvedIt string
}{
	OpScout: {
		Opened:   "I'll start by mapping what the app serves.",
		Found:    "I found routes worth testing.",
		Nothing:  "The app has no surface I could map.",
		Blocked:  "I ran out of room before finishing the map.",
		ProvedIt: "I found the route; Raj is the one who proved it.",
	},
	OpFlow: {
		Opened:   "I'm looking for the door: a login, a register, a session.",
		Found:    "I'm in. I have identities for the others to use.",
		Nothing:  "No login I could reach, so the team acts anonymous.",
		Blocked:  "I couldn't get in before my budget ran out.",
		ProvedIt: "I held the session; the proof is not mine to claim.",
	},
	OpCartographer: {
		Opened:   "I'm building the matrix: who can reach what.",
		Found:    "One identity reached a record it should not have.",
		Nothing:  "Every record I tried held its owner check.",
		Blocked:  "No second identity, so the cross-account rows are blank.",
		ProvedIt: "Three answers agreed. That is the proof.",
	},
	OpProfiler: {
		Opened:   "I'm reading the responses themselves: headers and cookies.",
		Found:    "The response is missing controls it should carry.",
		Nothing:  "The response carries the hardening I look for.",
		Blocked:  "I didn't get to the response before the budget ran out.",
		ProvedIt: "The header is absent. Re-reading can't change that.",
	},
	OpBreaker: {
		Opened:   "I'm sending the payloads.",
		Found:    "The app answered a payload differently than a benign value.",
		Nothing:  "Every payload came back the same as the baseline.",
		Blocked:  "I ran out of requests before the payloads landed.",
		ProvedIt: "Raj re-sent it and got the same difference.",
	},
	OpVerifier: {
		Opened:   "I replay what the team claims, and I downgrade what does not.",
		Found:    "What reproduced is confirmed.",
		Nothing:  "Nothing to replay.",
		Blocked:  "The reserve was gone; I confirmed only what was direct.",
		ProvedIt: "It reproduced. That is what confirmed means.",
	},
	OpJudge: {
		Opened:   "I'm ordering the proof into a plan.",
		Found:    "The plan is written, worst risk first.",
		Nothing:  "Nothing to plan.",
		Blocked:  "I wrote the plan from the proof I had.",
		ProvedIt: "I don't prove. I order what was proved.",
	},
}

// phraseFor picks the sentence an operator says for an outcome.
func phraseFor(handle, outcome string) string {
	p, ok := Phrasebook[handle]
	if !ok {
		return ""
	}
	switch outcome {
	case LeadReported:
		return p.Found
	case LeadNoIssue, LeadRuledOut:
		return p.Nothing
	case LeadBudgetExhaust, "unfinished":
		return p.Blocked
	default:
		return p.Opened
	}
}
