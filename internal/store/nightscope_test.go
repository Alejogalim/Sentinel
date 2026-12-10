package store

import (
	"context"
	"testing"
	"time"
)

// TestNightscopeHitRoundTrip is the schema's promise: a hit keeps its fields,
// and upserting the same (app, source, url, canary) bumps last_seen instead of
// adding a row.
func TestNightscopeHitRoundTrip(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	ctx := context.Background()
	app, err := st.CreateApp(ctx, App{Name: "Tradequote", Kind: "web", URL: "http://localhost:8080/"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	first := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	hit := NightscopeHit{
		AppID: app.ID, Source: "github", Kind: "canary", Canary: "mark-1",
		URL: "https://github.com/x/clone/blob/main/a.ts", Title: "x/clone",
		Repo: "x/clone", Path: "a.ts", Snippet: "function mark() {}",
		FirstSeen: first, LastSeen: first,
	}
	if err := st.UpsertNightscopeHits(ctx, []NightscopeHit{hit}); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	later := first.Add(6 * time.Hour)
	hit.LastSeen = later
	hit.Snippet = ""
	if err := st.UpsertNightscopeHits(ctx, []NightscopeHit{hit}); err != nil {
		t.Fatalf("Upsert again: %v", err)
	}

	hits, err := st.ListNightscopeHits(ctx, app.ID, 0)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("hits = %d, want 1 (upsert must not duplicate)", len(hits))
	}
	got := hits[0]
	if got.Canary != "mark-1" || got.Repo != "x/clone" || got.Path != "a.ts" {
		t.Fatalf("hit = %+v", got)
	}
	if !got.FirstSeen.Equal(first) {
		t.Fatalf("firstSeen = %v, want %v (an upsert keeps the first sighting)", got.FirstSeen, first)
	}
	if !got.LastSeen.Equal(later) {
		t.Fatalf("lastSeen = %v, want %v", got.LastSeen, later)
	}
	// A later report of the same hit keeps the snippet it already had.
	if got.Snippet != "function mark() {}" {
		t.Fatalf("snippet = %q, want the stored one kept", got.Snippet)
	}

	// A lookalike has no canary: the empty-string default is what makes its
	// uniqueness behave, since SQLite treats NULLs as distinct.
	like := NightscopeHit{AppID: app.ID, Source: "itunes", Kind: "lookalike",
		URL: "https://apps.apple.com/app/id1", Title: "Trade Quote Pro", Score: 0.75,
		FirstSeen: first, LastSeen: first}
	if err := st.UpsertNightscopeHits(ctx, []NightscopeHit{like}); err != nil {
		t.Fatalf("Upsert lookalike: %v", err)
	}
	if err := st.UpsertNightscopeHits(ctx, []NightscopeHit{like}); err != nil {
		t.Fatalf("Upsert lookalike again: %v", err)
	}
	hits, _ = st.ListNightscopeHits(ctx, app.ID, 0)
	if len(hits) != 2 {
		t.Fatalf("hits = %d, want 2 (one canary, one lookalike)", len(hits))
	}
	// Canary hits come first: that is the one worth acting on.
	if hits[0].Kind != "canary" {
		t.Fatalf("order = %q first, want canary", hits[0].Kind)
	}
}

// TestNightscopeRunAndSettingsRoundTrip covers the run row and the one settings
// row, including the empty-string default the schema relies on.
func TestNightscopeRunAndSettingsRoundTrip(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	ctx := context.Background()
	app, err := st.CreateApp(ctx, App{Name: "Tradequote", Kind: "web", URL: "http://localhost:8080/"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	started := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second)
	id, err := st.SaveNightscopeRun(ctx, NightscopeRun{
		AppID: app.ID, Started: started, Finished: started.Add(time.Minute),
		Status: "ok", NewHits: 2, TotalHits: 5,
		Sources: []byte(`[{"name":"github","enabled":true,"hits":2}]`),
	})
	if err != nil {
		t.Fatalf("SaveRun: %v", err)
	}
	if id == 0 {
		t.Fatal("run id = 0")
	}
	runs, err := st.ListNightscopeRuns(ctx, app.ID, 0)
	if err != nil {
		t.Fatalf("ListRuns: %v", err)
	}
	if len(runs) != 1 || runs[0].NewHits != 2 || runs[0].Status != "ok" {
		t.Fatalf("runs = %+v", runs)
	}
	last, err := st.LastNightscopeRuns(ctx)
	if err != nil {
		t.Fatalf("LastRuns: %v", err)
	}
	if _, ok := last[app.ID]; !ok {
		t.Fatalf("last runs = %+v, missing app %d", last, app.ID)
	}

	if _, found, err := st.LoadNightscopeSettings(ctx); err != nil || found {
		t.Fatalf("first-run settings: found=%t err=%v", found, err)
	}
	trial := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	if err := st.SaveNightscopeSettings(ctx, NightscopeSettings{
		WebhookURL:    "https://hooks.slack.com/services/x",
		IgnoreRepos:   "Alejogalim/sentinel,other/repo",
		WatchRepos:    "base/app,other/fork",
		Sources:       "github,itunes",
		IntervalHours: 6,
		TrialStarted:  trial,
	}); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	set, found, err := st.LoadNightscopeSettings(ctx)
	if err != nil || !found {
		t.Fatalf("LoadSettings: found=%t err=%v", found, err)
	}
	if set.WebhookURL != "https://hooks.slack.com/services/x" || set.IntervalHours != 6 ||
		set.Sources != "github,itunes" || set.IgnoreRepos != "Alejogalim/sentinel,other/repo" ||
		set.WatchRepos != "base/app,other/fork" || !set.TrialStarted.Equal(trial) {
		t.Fatalf("settings = %+v", set)
	}

	// Deleting the app cascades: no orphan hits or runs.
	if err := st.DeleteApp(ctx, app.ID); err != nil {
		t.Fatalf("DeleteApp: %v", err)
	}
	var n int
	if err := st.DB.QueryRow(`SELECT COUNT(*) FROM nightscope_runs`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("runs after cascade = %d", n)
	}
}
