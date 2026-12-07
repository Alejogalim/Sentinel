package adversary

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// queueApp is a small app with a login, a private collection and a public page:
// enough that several operators have work to do.
func queueApp() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/users", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[{"id":11,"email":"ada@example.com","role":"admin"}]`)
	})
	mux.HandleFunc("/api/users/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "12") {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"id":12,"email":"grace@example.com","role":"user"}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "'") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, `<html><p>%s</p></html>`, q)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><a href="/api/users">users</a>
<form method="POST" action="/api/notes"><input name="name"><textarea name="content"></textarea></form>
<form method="POST" action="/api/login"><input name="email"><input name="password"></form></html>`)
	})
	return mux
}

// Every lead the run files must end in a terminal state that the report carries.
// An open lead is a promise the report would be making on the engine's behalf,
// and this is the test that keeps the queue from making it.
func TestEveryLeadCloses(t *testing.T) {
	srv := httptest.NewServer(queueApp())
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(rep.Leads) == 0 {
		t.Fatal("no leads were filed: the run is still a pipeline")
	}

	terminal := map[string]bool{
		LeadReported: true, LeadNoIssue: true, LeadRuledOut: true,
		LeadBudgetExhaust: true, "unfinished": true,
	}
	owners := map[string]bool{}
	for _, l := range rep.Leads {
		if !terminal[l.Status] {
			t.Errorf("lead %d (%s) closed as %q, which is not a terminal state", l.ID, l.Title, l.Status)
		}
		if l.Operator == "" {
			t.Errorf("lead %d (%s) has no owner: work with no owner is work nobody did", l.ID, l.Title)
		}
		if l.Class == "" {
			t.Errorf("lead %d (%s) has no class", l.ID, l.Title)
		}
		owners[l.Operator] = true
	}
	if len(owners) < 2 {
		t.Errorf("only %d operator(s) did work: the run is not a team: %v", len(owners), owners)
	}
	// Nothing may be silently dropped: every lead is in the report either way.
	if len(rep.Leads) < 4 {
		t.Errorf("only %d lead(s) filed; the roster should dispatch more", len(rep.Leads))
	}
}

// A run must not spend one operator's share twice: the second check that owner
// holds has to get its own room, or the deep checks behind the first never fire.
func TestOneOperatorsLeadDoesNotStarveTheNext(t *testing.T) {
	srv := httptest.NewServer(queueApp())
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	deepTitles := []string{
		"Forced browsing for unlinked routes",
		"Object enumeration across identifiers",
		"Boolean blind SQL injection",
	}
	closed := map[string]string{}
	for _, l := range rep.Leads {
		closed[l.Title] = l.Status
	}
	for _, want := range deepTitles {
		status, ok := closed[want]
		if !ok {
			t.Errorf("the queue never filed %q", want)
			continue
		}
		if status == LeadBudgetExhaust {
			t.Errorf("%q ran out of budget while its operator still had a share to spend", want)
		}
	}
	// The run reached the exploitation work at all: a 200 page with a private
	// collection is enough for the object check to have something to try.
	if !sawFinding(rep, CatAuthz) {
		t.Errorf("no authz finding on an app with an anonymous user table: %v", titles(rep.Findings))
	}
}

// The ledger the report carries must add up: each operator's spend is at most its
// share, and the reserve is never touched by the working shares.
func TestReportLedgerAddsUp(t *testing.T) {
	srv := httptest.NewServer(queueApp())
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(rep.Ledger) == 0 {
		t.Fatal("the report carried no ledger: a reader cannot tell a thorough run from an exhausted one")
	}
	total := 0
	for _, row := range rep.Ledger {
		if row.Spent > row.Cap {
			t.Errorf("%s spent %d against a cap of %d", row.Operator, row.Spent, row.Cap)
		}
		total += row.Spent
	}
	if total > rep.Requests {
		t.Errorf("the ledger counts %d request(s) but the run made %d", total, rep.Requests)
	}
}

// Coverage must say what was reached, not just what was found.
func TestCoverageIsReported(t *testing.T) {
	srv := httptest.NewServer(queueApp())
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	seen := map[string]bool{}
	for _, c := range rep.Coverage {
		seen[c.Kind] = true
	}
	if !seen["route"] {
		t.Errorf("coverage does not mention routes: %v", rep.Coverage)
	}
	if !seen["queue"] {
		t.Errorf("coverage does not mention the queue: %v", rep.Coverage)
	}
}

func sawFinding(rep Report, cat Category) bool {
	for _, f := range rep.Findings {
		if f.Category == cat {
			return true
		}
	}
	return false
}

// Every finding that claimed a differential carries its proof into the report.
// A panel that has to open another document to show the two exchanges is a
// verdict, not evidence.
func TestFindingsCarryTheirProof(t *testing.T) {
	srv := httptest.NewServer(queueApp())
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	withProof := 0
	for _, f := range rep.Findings {
		if f.Inferred {
			if f.Proof == nil {
				t.Errorf("%s is inferred and carries no proof: %s", f.ID, f.Title)
				continue
			}
			if f.Proof.Delta == "" {
				t.Errorf("%s carries a proof with no stated difference", f.ID)
			}
			withProof++
		}
	}
	// The fixture has at least the IDOR and the SQL injection, so a run that
	// carries no proof at all means the attachment step never ran.
	if withProof == 0 {
		t.Error("no finding carried a proof, even though the fixture has inferences")
	}
}
