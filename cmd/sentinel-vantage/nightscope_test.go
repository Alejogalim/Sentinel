package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/store"
)

// TestNightscopeSettingsNeverReturnWebhook is the credential rule: the settings
// routes answer hasWebhook and the host, never the URL (whose path is the
// secret), and an empty save keeps the stored one.
func TestNightscopeSettingsNeverReturnWebhook(t *testing.T) {
	srv, _ := newCore(t)
	const secret = "https://discord.com/api/webhooks/123/SECRET-TOKEN"

	res, payload := call(t, srv, http.MethodPut, "/api/nightscope/settings", map[string]any{
		"webhookURL":  secret,
		"ignoreRepos": []string{"Alejogalim/sentinel"},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("PUT status = %d: %s", res.StatusCode, payload)
	}
	if strings.Contains(string(payload), "SECRET-TOKEN") {
		t.Fatalf("PUT leaked the webhook secret: %s", payload)
	}
	var view struct {
		WebhookHost   string   `json:"webhookHost"`
		HasWebhook    bool     `json:"hasWebhook"`
		IgnoreRepos   []string `json:"ignoreRepos"`
		IntervalHours int      `json:"intervalHours"`
	}
	if err := json.Unmarshal(payload, &view); err != nil {
		t.Fatal(err)
	}
	if !view.HasWebhook || view.WebhookHost != "discord.com" {
		t.Fatalf("view = %+v", view)
	}
	if view.IntervalHours != 6 {
		t.Fatalf("default interval = %d, want 6", view.IntervalHours)
	}

	// GET must not leak it either.
	res, payload = call(t, srv, http.MethodGet, "/api/nightscope/settings", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET status = %d", res.StatusCode)
	}
	if strings.Contains(string(payload), "SECRET-TOKEN") {
		t.Fatalf("GET leaked the webhook secret: %s", payload)
	}

	// A save without a webhook keeps the stored one (the screen has nothing to
	// echo back).
	res, payload = call(t, srv, http.MethodPut, "/api/nightscope/settings", map[string]any{
		"intervalHours": 3,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("PUT status = %d: %s", res.StatusCode, payload)
	}
	if !strings.Contains(string(payload), `"hasWebhook":true`) {
		t.Fatalf("empty save dropped the webhook: %s", payload)
	}

	// Clear is explicit.
	res, payload = call(t, srv, http.MethodPut, "/api/nightscope/settings", map[string]any{
		"clearWebhook": true,
	})
	if res.StatusCode != http.StatusOK || !strings.Contains(string(payload), `"hasWebhook":false`) {
		t.Fatalf("clear: %d %s", res.StatusCode, payload)
	}
}

// TestNightscopeSettingsRejectsBadWebhook: only http(s) may be stored, so a
// settings write cannot become a file: request.
func TestNightscopeSettingsRejectsBadWebhook(t *testing.T) {
	srv, _ := newCore(t)
	for _, bad := range []string{"file:///etc/passwd", "gopher://x/", "not a url"} {
		res, payload := call(t, srv, http.MethodPut, "/api/nightscope/settings", map[string]any{
			"webhookURL": bad,
		})
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("%q accepted: %d %s", bad, res.StatusCode, payload)
		}
	}
}

// TestNightscopeHitsAndRunsRoutes reads back what the radar stored.
func TestNightscopeHitsAndRunsRoutes(t *testing.T) {
	srv, st := newCore(t)
	app, err := st.CreateApp(context.Background(), store.App{Name: "Tradequote", Kind: "web", URL: "http://localhost:8080/"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNightscopeHits(context.Background(), []store.NightscopeHit{{
		AppID: app.ID, Source: "github", Kind: "canary", Canary: "mark-1",
		URL: "https://github.com/x/clone/blob/main/a.ts", Repo: "x/clone",
	}}); err != nil {
		t.Fatal(err)
	}

	res, payload := call(t, srv, http.MethodGet, "/api/nightscope/hits?appId=1", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("hits status = %d: %s", res.StatusCode, payload)
	}
	var hits []store.NightscopeHit
	if err := json.Unmarshal(payload, &hits); err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].Canary != "mark-1" {
		t.Fatalf("hits = %+v", hits)
	}

	res, payload = call(t, srv, http.MethodGet, "/api/nightscope/runs?appId=1", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("runs status = %d: %s", res.StatusCode, payload)
	}
	if !strings.HasPrefix(strings.TrimSpace(string(payload)), "[") {
		t.Fatalf("runs payload = %s", payload)
	}

	// An unknown app is an empty list, not an error: the screen loads before
	// the first sweep.
	res, payload = call(t, srv, http.MethodGet, "/api/nightscope/hits?appId=99", nil)
	if res.StatusCode != http.StatusOK || strings.TrimSpace(string(payload)) != "[]" {
		t.Fatalf("unknown app: %d %s", res.StatusCode, payload)
	}
}

// TestOpenInLineupRejectsBadRepo: the clone path is built from the stored repo
// name, so a hostile one must be refused before git or the filesystem sees it.
func TestOpenInLineupRejectsBadRepo(t *testing.T) {
	srv, st := newCore(t)
	app, err := st.CreateApp(context.Background(), store.App{Name: "Tradequote", Kind: "web", URL: "http://localhost:8080/"})
	if err != nil {
		t.Fatal(err)
	}

	for _, repo := range []string{"../../etc", "owner/../../etc", "owner", "a/b/c", "ow ner/x", "owner/.."} {
		if err := st.UpsertNightscopeHits(context.Background(), []store.NightscopeHit{{
			AppID: app.ID, Source: "github", Kind: "canary", Canary: "m",
			URL: "https://github.com/" + repo, Repo: repo,
		}}); err != nil {
			t.Fatal(err)
		}
	}

	hits, err := st.ListNightscopeHits(context.Background(), app.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hits {
		res, payload := call(t, srv, http.MethodPost, "/api/nightscope/open-in-lineup", map[string]any{"hitId": h.ID})
		if res.StatusCode != http.StatusBadGateway {
			t.Fatalf("repo %q: status = %d, want 502: %s", h.Repo, res.StatusCode, payload)
		}
		if !strings.Contains(string(payload), "repo") {
			t.Fatalf("repo %q: message = %s", h.Repo, payload)
		}
	}

	// A web hit needs no clone: it answers its URL as the suspect.
	if err := st.UpsertNightscopeHits(context.Background(), []store.NightscopeHit{{
		AppID: app.ID, Source: "web", Kind: "canary", Canary: "m", URL: "https://example.com/copied",
	}}); err != nil {
		t.Fatal(err)
	}
	hits, _ = st.ListNightscopeHits(context.Background(), app.ID, 0)
	var webID int64
	for _, h := range hits {
		if h.Source == "web" {
			webID = h.ID
		}
	}
	res, payload := call(t, srv, http.MethodPost, "/api/nightscope/open-in-lineup", map[string]any{"hitId": webID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("web hit: %d %s", res.StatusCode, payload)
	}
	if !strings.Contains(string(payload), "example.com/copied") {
		t.Fatalf("web suspect = %s", payload)
	}
}

// TestNightscopeRunWithNucleusDown answers 502 with a sentence naming the
// process, not a bare connection error.
func TestNightscopeRunWithNucleusDown(t *testing.T) {
	// A closed port: bind one, then close it.
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	t.Setenv("SENTINEL_NUCLEUS_URL", deadURL)

	srv, st := newCore(t)
	app, err := st.CreateApp(context.Background(), store.App{Name: "Tradequote", Kind: "web", URL: "http://localhost:8080/"})
	if err != nil {
		t.Fatal(err)
	}
	res, payload := call(t, srv, http.MethodPost, "/api/nightscope/run", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502: %s", res.StatusCode, payload)
	}
	if !strings.Contains(string(payload), "Nucleus") {
		t.Fatalf("message = %s", payload)
	}
}

// TestNightscopeStatusRelaysNucleus checks the core passes Nucleus' own status
// through unchanged: one process decides which sources are enabled.
func TestNightscopeStatusRelaysNucleus(t *testing.T) {
	nucleus := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/nightscope/status" {
			t.Errorf("path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sources":[{"name":"github","enabled":false,"reason":"set SENTINEL_GITHUB_TOKEN"}],"intervalHours":6}`))
	}))
	defer nucleus.Close()
	t.Setenv("SENTINEL_NUCLEUS_URL", nucleus.URL)

	srv, _ := newCore(t)
	res, payload := call(t, srv, http.MethodGet, "/api/nightscope/status", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %s", res.StatusCode, payload)
	}
	if !strings.Contains(string(payload), "SENTINEL_GITHUB_TOKEN") {
		t.Fatalf("payload = %s", payload)
	}
}

// TestNightscopeSettingsValidatesSourcesAndInterval: a source name is stored
// and matched by name, so an unknown one is refused instead of silently never
// running; the interval must be at least an hour.
func TestNightscopeSettingsValidatesSourcesAndInterval(t *testing.T) {
	srv, _ := newCore(t)
	cases := []struct {
		body map[string]any
		want int
	}{
		{map[string]any{"sources": []string{"github", "nonsense"}}, http.StatusBadRequest},
		{map[string]any{"sources": []string{}}, http.StatusBadRequest},
		{map[string]any{"intervalHours": 0}, http.StatusBadRequest},
		{map[string]any{"sources": []string{"github", "itunes"}, "intervalHours": 2}, http.StatusOK},
	}
	for _, c := range cases {
		res, payload := call(t, srv, http.MethodPut, "/api/nightscope/settings", c.body)
		if res.StatusCode != c.want {
			t.Fatalf("%v: status = %d, want %d (%s)", c.body, res.StatusCode, c.want, payload)
		}
	}
}

// TestNightscopeSettingsCapsInterval: a year is the longest interval a typo can
// not exceed; both ends are refused.
func TestNightscopeSettingsCapsInterval(t *testing.T) {
	srv, _ := newCore(t)
	for _, hours := range []int{-1, 0, 8761} {
		res, payload := call(t, srv, http.MethodPut, "/api/nightscope/settings", map[string]any{
			"intervalHours": hours,
		})
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("hours=%d: status = %d (%s)", hours, res.StatusCode, payload)
		}
	}
	res, payload := call(t, srv, http.MethodPut, "/api/nightscope/settings", map[string]any{
		"intervalHours": 8760,
	})
	if res.StatusCode != http.StatusOK || !strings.Contains(string(payload), `"intervalHours":8760`) {
		t.Fatalf("hours=8760: %d %s", res.StatusCode, payload)
	}
}

// TestNightscopeSettingsRoundTripsOwnListings: the app's own store listings are
// part of the saved configuration and come back to the screen.
func TestNightscopeSettingsRoundTripsOwnListings(t *testing.T) {
	srv, _ := newCore(t)
	res, payload := call(t, srv, http.MethodPut, "/api/nightscope/settings", map[string]any{
		"ownListings": []string{"123456789", "Acme Studios"},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("PUT status = %d: %s", res.StatusCode, payload)
	}
	if !strings.Contains(string(payload), "Acme Studios") {
		t.Fatalf("ownListings missing: %s", payload)
	}
}
