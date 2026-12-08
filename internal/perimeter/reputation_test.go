package perimeter

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func repEntry(now time.Time, session string, level int, ipHash, ua string) ReputationEntry {
	return ReputationEntry{
		Session: session, IPHash: ipHash, UA: ua, Level: level,
		LastSeen: now, Signals: []string{"reputation"},
	}
}

func TestReputationGraduatesByHowMuchItRecognises(t *testing.T) {
	now := time.Now()
	rep := NewReputation(7*24*time.Hour, 24*time.Hour)
	rep.Load([]ReputationEntry{repEntry(now, "s_known", 3, "h1", "opencode/1")}, now)

	// Same session: the level it left at.
	if lvl, _, _ := rep.Floor("s_known", "h1", "opencode/1", "", now); lvl != 3 {
		t.Fatalf("session match = %d, want 3", lvl)
	}
	// Same address and same client signature: at least level 2.
	if lvl, _, _ := rep.Floor("s_new", "h1", "opencode/1", "", now); lvl < 2 {
		t.Fatalf("client match = %d, want at least 2", lvl)
	}
	// Same address, different client: level 1 and no more. An office or a mobile
	// carrier must not be condemned because one of its users was a copier.
	if lvl, _, _ := rep.Floor("s_new", "h1", "Mozilla/5.0 Chrome/124", "", now); lvl != 1 {
		t.Fatalf("address match = %d, want exactly 1", lvl)
	}
	// Nothing shared: nothing remembered.
	if lvl, _, _ := rep.Floor("s_new", "h2", "opencode/1", "", now); lvl != 0 {
		t.Fatalf("unknown client = %d, want 0", lvl)
	}
	// A user agent is only half a signature: no address, no match.
	if lvl, _, _ := rep.Floor("s_new", "", "opencode/1", "", now); lvl != 0 {
		t.Fatalf("user agent alone = %d, want 0", lvl)
	}
}

func TestReputationForgivesSilenceAndExpires(t *testing.T) {
	now := time.Now()
	rep := NewReputation(7*24*time.Hour, 24*time.Hour)
	rep.Load([]ReputationEntry{repEntry(now.Add(-3*24*time.Hour), "s_known", 3, "h1", "opencode/1")}, now)

	// Three quiet days forgive three levels: there is nothing left to hold.
	if lvl, _, _ := rep.Floor("s_known", "h1", "opencode/1", "", now); lvl != 0 {
		t.Fatalf("after 3 quiet days = %d, want 0", lvl)
	}

	// One quiet day forgives exactly one level.
	rep.Load([]ReputationEntry{repEntry(now.Add(-24*time.Hour), "s_known_2", 3, "h2", "opencode/1")}, now)
	if lvl, _, _ := rep.Floor("s_known", "h2", "opencode/1", "", now); lvl != 2 {
		t.Fatalf("after 1 quiet day = %d, want 2", lvl)
	}

	// Past the age, the entry is gone even if its level had not decayed.
	old := repEntry(now.Add(-8*24*time.Hour), "s_known_3", 3, "h3", "opencode/1")
	rep.Load([]ReputationEntry{old}, now)
	if lvl, _, _ := rep.Floor("s_known", "h3", "opencode/1", "", now); lvl != 0 {
		t.Fatalf("expired entry = %d, want 0", lvl)
	}
}

func TestReputationAllowClearsEverythingForAnAddress(t *testing.T) {
	now := time.Now()
	rep := NewReputation(7*24*time.Hour, 24*time.Hour)
	rep.Load([]ReputationEntry{repEntry(now, "s_known", 3, "h1", "opencode/1")}, now)
	rep.Allow("h1", now.Add(time.Hour))

	if lvl, _, _ := rep.Floor("s_known", "h1", "opencode/1", "", now); lvl != 0 {
		t.Fatalf("allowed address still floors at %d", lvl)
	}
	if n := rep.Len(); n != 0 {
		t.Fatalf("entries after allow = %d, want none for that address", n)
	}
	// The allowlist expires like everything else.
	if lvl, _, _ := rep.Floor("s_known", "h1", "opencode/1", "", now.Add(2*time.Hour)); lvl != 0 {
		t.Fatalf("expired allowlist still floors at %d", lvl)
	}
}

// The gateway's memory is only useful if a *new* session actually starts higher.
func TestNewSessionInheritsReputation(t *testing.T) {
	now := time.Now()
	g := testGateway(t, testConfig("http://up.example"), nil)
	g.SetReputation(NewReputation(7*24*time.Hour, 24*time.Hour))

	// Seed memory with the client this request will look like.
	seed := []ReputationEntry{{
		Session: "s_previous", IPHash: g.hashIP("203.0.113.9"), UA: "opencode/latest/2.4.5/cli",
		Level: 3, LastSeen: now,
	}}
	g.rep.Load(seed, now)

	facts := requestFacts{
		ip:  "203.0.113.9",
		req: Request{Path: "/api/materials", T: now},
		ua:  "opencode/latest/2.4.5/cli",
	}
	obs := g.observe("s_returning", facts, g.config())
	if obs.level < 2 {
		t.Fatalf("returning client started at level %d, want at least 2", obs.level)
	}
	if g.sessions["s_returning"].hasSignal("reputation") != true {
		t.Fatal("the session does not say why it was raised")
	}

	// A different client on the same address is level 1, not 2.
	other := requestFacts{ip: "203.0.113.9", req: Request{Path: "/api/materials", T: now}, ua: "Mozilla/5.0 Chrome/124"}
	if o := g.observe("s_human", other, g.config()); o.level != 1 {
		t.Fatalf("same address, other client = %d, want 1", o.level)
	}
}

// A gateway with no reputation must behave exactly as it did before: nothing
// remembered, nothing raised.
func TestNoReputationMeansNoFloor(t *testing.T) {
	now := time.Now()
	g := testGateway(t, testConfig("http://up.example"), nil)
	facts := requestFacts{ip: "203.0.113.9", req: Request{Path: "/api/materials", T: now}, ua: "opencode/1"}
	if obs := g.observe("s_fresh", facts, g.config()); obs.level != 0 {
		t.Fatalf("level with no reputation = %d, want 0", obs.level)
	}
}

// The admin route must accept a raw address and answer with the hash the store
// can then clear.
func TestAdminAllowReturnsTheHash(t *testing.T) {
	g := testGateway(t, testConfig("http://up.example"), nil)
	g.SetReputation(NewReputation(7*24*time.Hour, 24*time.Hour))

	srv := httptest.NewServer(g.Admin())
	defer srv.Close()
	req, err := http.NewRequest("POST", srv.URL+"/allow", strings.NewReader(`{"ip":"203.0.113.9"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "127.0.0.1:7701"
	req.Header.Set("Content-Type", "application/json")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("allow = %d", res.StatusCode)
	}
	if lvl, _, _ := g.rep.Floor("s_x", g.hashIP("203.0.113.9"), "opencode/1", "", time.Now()); lvl != 0 {
		t.Fatalf("allowed address floors at %d", lvl)
	}
}
