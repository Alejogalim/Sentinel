package nightscope

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
)

// newStore opens an in-memory store with one app and returns both, so each test
// exercises the real schema (including 0008's UNIQUE constraint).
func newStore(t *testing.T) (*store.Store, store.App) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	app, err := st.CreateApp(context.Background(), store.App{Name: "Tradequote", Kind: "web", URL: "http://localhost:8080/"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	return st, app
}

// fakeSource is a Source with a fixed answer, so Run's dedupe and notification
// can be checked without any network.
type fakeSource struct {
	name string
	hits []Hit
	err  error
	// ready/why make the source conditional, as GitHub's token check is.
	ready *bool
	why   string
	calls int
}

func (f *fakeSource) Name() string { return f.name }

func (f *fakeSource) Search(context.Context, store.App, []string) ([]Hit, error) {
	f.calls++
	return f.hits, f.err
}

func (f *fakeSource) Ready() (bool, string) {
	if f.ready == nil {
		return true, ""
	}
	return *f.ready, f.why
}

// fakeNotifier records what a run told it.
type fakeNotifier struct {
	mu   sync.Mutex
	hits []store.NightscopeHit
	err  error
}

func (n *fakeNotifier) Notify(_ context.Context, _ store.App, hits []store.NightscopeHit) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.hits = append(n.hits, hits...)
	return n.err
}

// TestGitHubSearchParsesTextMatch checks the fields the UI shows: the repo, the
// file, the link and the fragment GitHub matched.
func TestGitHubSearchParsesTextMatch(t *testing.T) {
	var gotPath, gotQuery, gotAccept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.Query().Get("q")
		gotAccept = r.Header.Get("Accept")
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"items":[
			{"name":"copied.ts","path":"src/copied.ts","html_url":"https://github.com/x/clone/blob/main/src/copied.ts",
			 "repository":{"full_name":"x/clone"},
			 "text_matches":[{"fragment":"function sampleCanaryAliasV9() {}"}]},
			{"name":"own.ts","path":"a.ts","html_url":"https://github.com/Alejogalim/sentinel/blob/main/a.ts",
			 "repository":{"full_name":"Alejogalim/sentinel"}}
		]}`)
	}))
	defer srv.Close()

	g := &GitHub{BaseURL: srv.URL, Client: srv.Client(), Token: "test-token",
		Ignore: []string{"Alejogalim/sentinel"}, Pace: time.Millisecond}
	hits, err := g.Search(context.Background(), store.App{Name: "Tradequote"}, []string{"sampleCanaryAliasV9"})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if gotPath != "/search/code" {
		t.Errorf("path = %q, want /search/code", gotPath)
	}
	if gotQuery != `"sampleCanaryAliasV9"` {
		t.Errorf("q = %q", gotQuery)
	}
	if !strings.Contains(gotAccept, "text-match") {
		t.Errorf("Accept = %q", gotAccept)
	}
	// The ignored repo is dropped, so exactly one hit survives.
	if len(hits) != 1 {
		t.Fatalf("hits = %d, want 1: %+v", len(hits), hits)
	}
	h := hits[0]
	if h.Source != SourceGitHub || h.Kind != KindCanary || h.Canary != "sampleCanaryAliasV9" {
		t.Errorf("hit = %+v", h)
	}
	if h.Repo != "x/clone" || h.Path != "src/copied.ts" || !strings.Contains(h.Snippet, "sampleCanaryAliasV9") {
		t.Errorf("hit fields = %+v", h)
	}
}

// TestGitHubDisabledWithoutToken is the one state the UI must explain: no
// token, no search, and a sentence a person can act on.
func TestGitHubDisabledWithoutToken(t *testing.T) {
	g := &GitHub{BaseURL: "http://127.0.0.1:1", Client: http.DefaultClient}
	ok, reason := Ready(g)
	if ok {
		t.Fatal("Ready = true without a token")
	}
	if !strings.Contains(reason, "GitHub token") {
		t.Fatalf("reason = %q", reason)
	}
	if _, err := g.Search(context.Background(), store.App{}, []string{"x"}); err == nil {
		t.Fatal("Search succeeded without a token")
	}
}

// TestGitHubRateLimitHonouredOnce checks the retry contract: a 429 with
// Retry-After is retried exactly once, and a second 429 is an error rather than
// a loop.
func TestGitHubRateLimitHonouredOnce(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		// A 403 is a rate limit only when the budget is exhausted; without the
		// header the new code would (correctly) call it a permission refusal.
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	g := &GitHub{BaseURL: srv.URL, Client: srv.Client(), Token: "t", Pace: time.Millisecond}
	_, err := g.Search(context.Background(), store.App{}, []string{"mark"})
	if err == nil {
		t.Fatal("Search = nil error on a repeated refusal")
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2 (one retry, no loop)", calls)
	}
	if !isRateLimited(err) {
		t.Fatalf("err = %v, want a rate-limit error", err)
	}
}

// TestGitHubForbiddenSurfacesError: a 403 with the API's message must reach the
// operator, not be swallowed as "no hits".
func TestGitHubForbiddenSurfacesError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"message":"API rate limit exceeded"}`)
	}))
	defer srv.Close()

	g := &GitHub{BaseURL: srv.URL, Client: srv.Client(), Token: "t", Pace: time.Millisecond}
	_, err := g.Search(context.Background(), store.App{}, []string{"mark"})
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v, want the 403 surfaced", err)
	}
}

// TestITunesKeepsOnlySimilarNames: a store answer full of unrelated apps must
// produce only the listing that resembles the app.
func TestITunesKeepsOnlySimilarNames(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("term") != "Tradequote" {
			t.Errorf("term = %q", r.URL.Query().Get("term"))
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"results":[
			{"trackName":"Trade Quote Pro","sellerName":"Acme","trackId":1,"trackViewUrl":"https://apps.apple.com/app/id1","primaryGenreName":"Finance","sellerUrl":"https://acme.example"},
			{"trackName":"Tradeqoute","sellerName":"Other","trackId":2,"trackViewUrl":"https://apps.apple.com/app/id2","primaryGenreName":"Finance"},
			{"trackName":"Weather Now","sellerName":"Nobody","trackViewUrl":"https://apps.apple.com/app/id3","primaryGenreName":"Weather"}
		]}`)
	}))
	defer srv.Close()

	src := &ITunes{BaseURL: srv.URL, Client: srv.Client(), MinScore: 0.55}
	hits, err := src.Search(context.Background(), store.App{Name: "Tradequote"}, nil)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(hits) != 2 {
		t.Fatalf("hits = %d, want 2: %+v", len(hits), hits)
	}
	for _, h := range hits {
		if h.Kind != KindLookalike || h.Source != SourceITunes {
			t.Errorf("hit = %+v", h)
		}
	}
	if hits[0].Score < hits[1].Score {
		t.Errorf("hits not ordered by score: %+v", hits)
	}
	// The app's own listings are never reported as lookalikes of themselves —
	// by track name, by seller, or by track id.
	for _, own := range []string{"Trade Quote Pro", "Acme", "1"} {
		hits, _ = (&ITunes{BaseURL: srv.URL, Client: srv.Client(), MinScore: 0.55, Own: []string{own}}).
			Search(context.Background(), store.App{Name: "Tradequote"}, nil)
		if len(hits) != 1 {
			t.Fatalf("own=%q: hits = %d, want the one lookalike: %+v", own, len(hits), hits)
		}
	}
}

// TestRunDedupesAndNotifiesOnlyNew is the radar's core promise: the second run
// over the same repo adds no row and sends no second alert.
func TestRunDedupesAndNotifiesOnlyNew(t *testing.T) {
	st, app := newStore(t)
	src := &fakeSource{name: SourceGitHub, hits: []Hit{{
		Source: SourceGitHub, Kind: KindCanary, Canary: "mark-1",
		URL: "https://github.com/x/clone/blob/main/a.ts", Repo: "x/clone", Path: "a.ts",
	}}}
	notifier := &fakeNotifier{}

	first, err := Run(context.Background(), st, app.ID, []Source{src}, notifier)
	if err != nil {
		t.Fatalf("first Run: %v", err)
	}
	if first.NewHits != 1 || len(first.Hits) != 1 || first.Total != 1 {
		t.Fatalf("first run = %+v", first)
	}
	if first.Status != "ok" || first.RunID == 0 {
		t.Fatalf("first run status = %q id = %d", first.Status, first.RunID)
	}
	if len(notifier.hits) != 1 || !first.Notified {
		t.Fatalf("notifier got %d hits, notified=%t", len(notifier.hits), first.Notified)
	}

	second, err := Run(context.Background(), st, app.ID, []Source{src}, notifier)
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if second.NewHits != 0 || len(second.Hits) != 0 || second.Total != 1 {
		t.Fatalf("second run = %+v", second)
	}
	if len(notifier.hits) != 1 {
		t.Fatalf("notifier called again for a known hit: %d", len(notifier.hits))
	}

	runs, err := st.ListNightscopeRuns(context.Background(), app.ID, 0)
	if err != nil {
		t.Fatalf("ListRuns: %v", err)
	}
	if len(runs) != 2 {
		t.Fatalf("runs = %d, want 2", len(runs))
	}
	var sources []SourceStatus
	if err := json.Unmarshal(runs[0].Sources, &sources); err != nil {
		t.Fatalf("sources JSON: %v", err)
	}
	if len(sources) != 1 || sources[0].Name != SourceGitHub || sources[0].Hits != 1 {
		t.Fatalf("sources = %+v", sources)
	}
}

// TestRunDisabledSourceIsReportedNotFailed: a source with no key is a state, not
// an error, and the run still succeeds.
func TestRunDisabledSourceIsReportedNotFailed(t *testing.T) {
	st, app := newStore(t)
	no := false
	off := &fakeSource{name: SourceWeb, ready: &no, why: "set SENTINEL_BRAVE_KEY"}
	on := &fakeSource{name: SourceGitHub, hits: []Hit{{Source: SourceGitHub, Kind: KindCanary, Canary: "m", URL: "https://github.com/a/b"}}}

	res, err := Run(context.Background(), st, app.ID, []Source{off, on}, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status != "ok" {
		t.Fatalf("status = %q", res.Status)
	}
	if off.calls != 0 {
		t.Fatalf("disabled source was searched (%d calls)", off.calls)
	}
	if len(res.Sources) != 2 || res.Sources[0].Enabled || res.Sources[0].Reason == "" {
		t.Fatalf("sources = %+v", res.Sources)
	}
}

// TestRunAllSourcesFailedIsAnErrorStatus keeps a night where every source broke
// from looking like a night with no hits.
func TestRunAllSourcesFailedIsAnErrorStatus(t *testing.T) {
	st, app := newStore(t)
	bad := &fakeSource{name: SourceGitHub, err: context.DeadlineExceeded}
	res, err := Run(context.Background(), st, app.ID, []Source{bad}, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status != "error" {
		t.Fatalf("status = %q, want error", res.Status)
	}
	if res.Sources[0].Error == "" {
		t.Fatal("source error not recorded")
	}
}

// TestWebhookPayloadShape checks the two payloads a single settings field has to
// speak: Discord wants content+embeds, Slack wants text.
func TestWebhookPayloadShape(t *testing.T) {
	var mu sync.Mutex
	got := make(map[string]map[string]any)
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var v map[string]any
		if err := json.Unmarshal(body, &v); err != nil {
			t.Errorf("payload: %v", err)
		}
		mu.Lock()
		got[r.URL.Path] = v
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	app := store.App{Name: "Tradequote"}
	hits := []store.NightscopeHit{{
		Source: SourceGitHub, Kind: KindCanary, Canary: "mark-1",
		URL: "https://github.com/x/clone/blob/main/a.ts", Title: "x/clone",
	}}
	// A Discord-shaped host would be discord.com; the fake server is the target,
	// so the payload builders are checked directly for the host choice and the
	// HTTP path is checked with each builder's output.
	discord, err := webhookBody("https://discord.com/api/webhooks/1/tok", app, hits)
	if err != nil {
		t.Fatalf("discord body: %v", err)
	}
	var d map[string]any
	if err := json.Unmarshal(discord, &d); err != nil {
		t.Fatal(err)
	}
	if _, ok := d["content"]; !ok {
		t.Fatalf("discord body has no content: %s", discord)
	}
	if embeds, ok := d["embeds"].([]any); !ok || len(embeds) != 1 {
		t.Fatalf("discord embeds = %#v", d["embeds"])
	}

	slack, err := webhookBody("https://hooks.slack.com/services/x", app, hits)
	if err != nil {
		t.Fatalf("slack body: %v", err)
	}
	var s map[string]any
	if err := json.Unmarshal(slack, &s); err != nil {
		t.Fatal(err)
	}
	if _, ok := s["text"]; !ok {
		t.Fatalf("slack body has no text: %s", slack)
	}
	if _, ok := s["content"]; ok {
		t.Fatal("slack body carries discord's content field")
	}
	if !strings.Contains(s["text"].(string), "mark-1") {
		t.Fatalf("alert does not name the mark: %s", slack)
	}

	// Both shapes actually post.
	if err := (&Webhook{URL: srv.URL + "/discord", Client: srv.Client()}).post(context.Background(), discord); err != nil {
		t.Fatalf("post discord: %v", err)
	}
	if err := (&Webhook{URL: srv.URL + "/slack", Client: srv.Client()}).post(context.Background(), slack); err != nil {
		t.Fatalf("post slack: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("posted to %v", paths)
	}
}

// TestWebhookCapsList keeps a repo discovery spree from becoming a wall of text.
func TestWebhookCapsList(t *testing.T) {
	hits := make([]store.NightscopeHit, 0, 14)
	for i := range 14 {
		hits = append(hits, store.NightscopeHit{Source: SourceGitHub, Kind: KindCanary, Canary: "m",
			URL: "https://github.com/x/clone/blob/main/f" + string(rune('a'+i)) + ".ts"})
	}
	body, err := webhookBody("https://hooks.slack.com/services/x", store.App{Name: "Tradequote"}, hits)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if n := strings.Count(text, "• "); n != 10 {
		t.Fatalf("listed %d hits, want 10 in:\n%s", n, text)
	}
	if !strings.Contains(text, "4 more") {
		t.Fatalf("no overflow note: %s", text)
	}
}

// TestWebhookMissingURL: a test alert with nothing configured is a specific
// refusal, which the core answers with 409.
func TestWebhookMissingURL(t *testing.T) {
	w := NewWebhook("  ")
	if err := w.NotifyText(context.Background(), "hi"); err != ErrNoWebhook {
		t.Fatalf("err = %v, want ErrNoWebhook", err)
	}
}

// TestMaskWebhookURLHidesPath is the settings contract: the host may be shown,
// the path (the credential) never.
func TestMaskWebhookURLHidesPath(t *testing.T) {
	raw := "https://discord.com/api/webhooks/123/secret-token"
	masked := MaskWebhookURL(raw)
	if masked != "discord.com" {
		t.Fatalf("masked = %q", masked)
	}
	if strings.Contains(masked, "secret") {
		t.Fatal("masked value leaks the token")
	}
	if MaskWebhookURL("") != "" {
		t.Fatal("empty URL should mask to empty")
	}
}

// TestNewGitHubUsesGivenToken: the constructor takes the value the shared
// credential store resolved; it must not go looking at the environment again.
func TestNewGitHubUsesGivenToken(t *testing.T) {
	t.Setenv("SENTINEL_GITHUB_TOKEN", "")
	t.Setenv("GITHUB_TOKEN", "env-token")
	g := NewGitHub(nil, "stored-token")
	if g.Token != "stored-token" {
		t.Fatalf("Token = %q", g.Token)
	}
}

// TestSimilarity covers the two shapes a lookalike name takes.
func TestSimilarity(t *testing.T) {
	cases := []struct {
		a, b string
		min  float64
	}{
		{"Tradequote", "Trade Quote Pro", 0.55},
		{"Tradequote", "Tradeqoute", 0.55},
		{"StudyForge", "Study Forge Lite", 0.55},
		{"Tradequote", "Weather Now", 0},
	}
	for _, c := range cases {
		got := Similarity(c.a, c.b)
		if got < c.min {
			t.Errorf("Similarity(%q, %q) = %.2f, want >= %.2f", c.a, c.b, got, c.min)
		}
		if got > 1 {
			t.Errorf("Similarity(%q, %q) = %.2f, want <= 1", c.a, c.b, got)
		}
	}
}

// TestDue is the scheduler's rule: never run, run when the interval passed.
func TestDue(t *testing.T) {
	now := time.Now().UTC()
	if !Due(nil, now, 6) {
		t.Fatal("an app with no run is not due")
	}
	recent := &store.NightscopeRun{Started: now.Add(-time.Hour)}
	if Due(recent, now, 6) {
		t.Fatal("an app run an hour ago is due after 6h")
	}
	old := &store.NightscopeRun{Started: now.Add(-7 * time.Hour)}
	if !Due(old, now, 6) {
		t.Fatal("an app run 7h ago is not due after 6h")
	}
}

// TestWebhookErrorsNeverCarryTheURL: the webhook path is the credential, and a
// transport error quotes the whole URL. The reported reason must not.
func TestWebhookErrorsNeverCarryTheURL(t *testing.T) {
	const secret = "http://127.0.0.1:1/api/webhooks/1/SECRET-TOKEN"
	w := NewWebhook(secret)
	w.Client = &http.Client{Timeout: time.Second}
	err := w.NotifyText(context.Background(), "hi")
	if err == nil {
		t.Skip("connection unexpectedly succeeded")
	}
	if strings.Contains(err.Error(), "SECRET-TOKEN") || strings.Contains(err.Error(), "/api/webhooks/") {
		t.Fatalf("error leaks the webhook path: %v", err)
	}
	// A malformed URL is a request-build error, and it quotes the URL too.
	bad := NewWebhook("http://exa mple.com/api/webhooks/1/SECRET-TOKEN")
	bad.Client = &http.Client{}
	if err := bad.NotifyText(context.Background(), "hi"); err != nil &&
		strings.Contains(err.Error(), "SECRET-TOKEN") {
		t.Fatalf("request-build error leaks the webhook path: %v", err)
	}
}

// TestWebhookSanitizesMentions: a repo named "everyone" must not ping a channel,
// and a long description must stay under Discord's embed cap.
func TestWebhookSanitizesMentions(t *testing.T) {
	hits := []store.NightscopeHit{
		{Source: SourceGitHub, Kind: KindCanary, Canary: "@everyone",
			URL: "https://github.com/<here>/x/blob/HEAD/a.ts", Title: "@everyone|pipe<tag>"},
	}
	hits = append(hits, store.NightscopeHit{
		Source: SourceGitHub, Kind: KindCanary, Canary: "m",
		URL:   "https://github.com/x/clone/blob/HEAD/" + strings.Repeat("a", 600) + ".ts",
		Title: strings.Repeat("t", 600),
	})
	body, err := webhookBody("https://discord.com/api/webhooks/1/tok", store.App{Name: "@here app"}, hits)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, bad := range []string{"@everyone", "@here", "<tag>", "|pipe"} {
		if strings.Contains(text, bad) {
			t.Fatalf("payload kept %q: %s", bad, text)
		}
	}
	if !strings.Contains(text, `"allowed_mentions":{"parse":[]}`) {
		t.Fatalf("payload has no allowed_mentions: %s", text)
	}
	var payload struct {
		Embeds []struct {
			Description string `json:"description"`
		} `json:"embeds"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Embeds) != 1 {
		t.Fatalf("embeds = %d", len(payload.Embeds))
	}
	if n := len([]rune(payload.Embeds[0].Description)); n > 4096 {
		t.Fatalf("description = %d runes, over Discord's 4096", n)
	}
}

// TestRunQueuesUnsentAlerts: hits past the alert cap, or a failed post, stay
// unnotified and go out on the next run — nothing is lost.
func TestRunQueuesUnsentAlerts(t *testing.T) {
	st, app := newStore(t)
	var hits []Hit
	for i := range 13 {
		hits = append(hits, Hit{Source: SourceGitHub, Kind: KindCanary, Canary: "m",
			URL: "https://github.com/x/clone/blob/HEAD/f" + string(rune('a'+i)) + ".ts"})
	}
	src := &fakeSource{name: SourceGitHub, hits: hits}
	notifier := &fakeNotifier{}

	if _, err := Run(context.Background(), st, app.ID, []Source{src}, notifier); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(notifier.hits) != alertCap {
		t.Fatalf("alert listed %d hits, want the cap of %d", len(notifier.hits), alertCap)
	}
	// A second run sends the three that did not fit, not the ten already sent.
	notifier.hits = nil
	if _, err := Run(context.Background(), st, app.ID, []Source{src}, notifier); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(notifier.hits) != 3 {
		t.Fatalf("second alert listed %d hits, want the 3 left over", len(notifier.hits))
	}
	// A third run has nothing left to say.
	notifier.hits = nil
	if _, err := Run(context.Background(), st, app.ID, []Source{src}, notifier); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(notifier.hits) != 0 {
		t.Fatalf("third alert listed %d hits, want none", len(notifier.hits))
	}

	// A failed post marks nothing, and the run row says why.
	blown := &fakeNotifier{err: errors.New("webhook unreachable")}
	res, err := Run(context.Background(), st, app.ID, []Source{&fakeSource{name: SourceGitHub, hits: []Hit{{
		Source: SourceGitHub, Kind: KindCanary, Canary: "n", URL: "https://github.com/x/clone/blob/HEAD/z.ts",
	}}}}, blown)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Notified || res.Notify == "" {
		t.Fatalf("result = %+v", res)
	}
	runs, _ := st.ListNightscopeRuns(context.Background(), app.ID, 1)
	if len(runs) != 1 || runs[0].NotifyError == "" {
		t.Fatalf("run row lost the notify error: %+v", runs)
	}
	// The hit that could not be sent is still queued.
	queued, err := st.UnnotifiedCanaryHits(context.Background(), app.ID)
	if err != nil || len(queued) != 1 {
		t.Fatalf("queued = %+v (%v)", queued, err)
	}
}

// TestRunSkippedWhenNoSourceCanRun: nothing asked is not a sweep, so the app
// stays due and the run row says "skipped".
func TestRunSkippedWhenNoSourceCanRun(t *testing.T) {
	st, app := newStore(t)
	no := false
	res, err := Run(context.Background(), st, app.ID,
		[]Source{&fakeSource{name: SourceWeb, ready: &no, why: "no key"}, &fakeSource{name: SourceGitHub, ready: &no, why: "no token"}}, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status != "skipped" {
		t.Fatalf("status = %q, want skipped", res.Status)
	}
	if !Due(&store.NightscopeRun{Started: time.Now(), Status: "skipped"}, time.Now(), 6) {
		t.Fatal("a skipped run counts as swept")
	}
}

// TestRunPartialKeepsHits: a source that half-worked reports "partial" and the
// hits it did return are still stored and alerted.
func TestRunPartialKeepsHits(t *testing.T) {
	st, app := newStore(t)
	good := &fakeSource{name: SourceGitHub, hits: []Hit{{Source: SourceGitHub, Kind: KindCanary, Canary: "m", URL: "https://github.com/x/c/blob/HEAD/a.ts"}}}
	bad := &fakeSource{name: SourceITunes, err: errors.New("itunes: 503")}
	res, err := Run(context.Background(), st, app.ID, []Source{good, bad}, &fakeNotifier{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status != "partial" || res.NewHits != 1 || !res.Notified {
		t.Fatalf("result = %+v", res)
	}
}

// TestWebOnlyKeepsPagesCarryingTheMark: a Brave answer matches loosely, so a
// result whose text does not contain the canary is not a hit.
func TestWebOnlyKeepsPagesCarryingTheMark(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"web":{"results":[
			{"title":"mark-1 in a paste","url":"https://paste.example/1","description":"contains mark-1 here"},
			{"title":"unrelated","url":"https://else.example/2","description":"nothing"}
		]}}`)
	}))
	defer srv.Close()
	src := &Web{BaseURL: srv.URL, Client: srv.Client(), Key: "k"}
	hits, err := src.Search(context.Background(), store.App{Name: "x"}, []string{"mark-1"})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(hits) != 1 || !strings.Contains(hits[0].URL, "paste.example") {
		t.Fatalf("hits = %+v", hits)
	}
}

// TestGitHubCanonicalURLAndDedup: the same file answered under two commits is
// one hit, stored against HEAD so the link survives the next commit.
func TestGitHubCanonicalURLAndDedup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"items":[
			{"path":"src/a.ts","html_url":"https://github.com/x/clone/blob/aaa/src/a.ts","repository":{"full_name":"x/clone"}},
			{"path":"src/a.ts","html_url":"https://github.com/x/clone/blob/bbb/src/a.ts","repository":{"full_name":"x/clone"}}
		]}`)
	}))
	defer srv.Close()
	g := &GitHub{BaseURL: srv.URL, Client: srv.Client(), Token: "t", Pace: time.Millisecond}
	hits, err := g.Search(context.Background(), store.App{}, []string{"mark-1"})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("hits = %d, want one per (repo, path, canary)", len(hits))
	}
	if hits[0].URL != "https://github.com/x/clone/blob/HEAD/src/a.ts" {
		t.Fatalf("url = %q", hits[0].URL)
	}
}

// tarEntry is one file in a fake repo tarball.
type tarEntry struct {
	name string
	data []byte
}

// makeTarball builds the gzip+tar body GitHub serves from /repos/{o}/{r}/tarball.
func makeTarball(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{
			Name: e.name, Mode: 0o644, Size: int64(len(e.data)),
			Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar header %s: %v", e.name, err)
		}
		if _, err := tw.Write(e.data); err != nil {
			t.Fatalf("tar write %s: %v", e.name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

// TestGitHubReposTarballFindsCanary covers the whole transport: repository
// search, the API's redirect to codeload, gzip+tar streaming, the binary and
// oversize filters, and the canonical blob URL.
func TestGitHubReposTarballFindsCanary(t *testing.T) {
	body := makeTarball(t,
		tarEntry{name: "x-clone-abc123/src/copied.ts", data: []byte("export const secret = 'mark-123'\n")},
		tarEntry{name: "x-clone-abc123/logo.bin", data: append([]byte{0, 1, 2}, []byte("mark-123")...)},
		tarEntry{name: "x-clone-abc123/big.txt", data: bytes.Repeat([]byte("mark-123 "), 20)},
	)
	var gotQuery, gotSort, gotPerPage string
	mux := http.NewServeMux()
	mux.HandleFunc("/search/repositories", func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query().Get("q")
		gotSort = r.URL.Query().Get("sort")
		gotPerPage = r.URL.Query().Get("per_page")
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		io.WriteString(w, `{"items":[{"full_name":"x/clone"}]}`)
	})
	mux.HandleFunc("/repos/x/clone/tarball", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/codeload/x-clone-abc123.tar.gz", http.StatusFound)
	})
	mux.HandleFunc("/codeload/x-clone-abc123.tar.gz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-gzip")
		w.Write(body)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	src := &GitHubRepos{
		BaseURL: srv.URL, Client: srv.Client(), Token: "test-token",
		Pace: time.Millisecond, MaxRepos: 10, MaxBytes: 25 << 20, MaxFile: 64,
	}
	hits, err := src.Search(context.Background(), store.App{Name: "Tradequote"}, []string{"mark-123"})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if gotQuery != "Tradequote in:name,description" || gotSort != "updated" || gotPerPage != "10" {
		t.Errorf("query = %q sort=%q per_page=%q", gotQuery, gotSort, gotPerPage)
	}
	if len(hits) != 1 {
		t.Fatalf("hits = %d, want 1: %+v", len(hits), hits)
	}
	h := hits[0]
	if h.Source != SourceGitHubRepos || h.Kind != KindCanary || h.Canary != "mark-123" {
		t.Errorf("hit = %+v", h)
	}
	if h.Repo != "x/clone" || h.Path != "src/copied.ts" {
		t.Errorf("repo/path = %q %q", h.Repo, h.Path)
	}
	if h.URL != "https://github.com/x/clone/blob/HEAD/src/copied.ts" {
		t.Errorf("url = %q", h.URL)
	}
	if !strings.Contains(h.Snippet, "mark-123") {
		t.Errorf("snippet = %q", h.Snippet)
	}
}

// TestGitHubReposScansForksAndHonoursIgnore: forks of a watched repo are
// candidates; the ignore list applies to both listings.
func TestGitHubReposScansForksAndHonoursIgnore(t *testing.T) {
	body := makeTarball(t,
		tarEntry{name: "forker-clone-abc/main.go", data: []byte("// mark-456 here\n")},
	)
	var forkPath string
	mux := http.NewServeMux()
	mux.HandleFunc("/search/repositories", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"items":[{"full_name":"Alejogalim/sentinel"}]}`)
	})
	mux.HandleFunc("/repos/base/app/forks", func(w http.ResponseWriter, r *http.Request) {
		forkPath = r.URL.Path
		if r.URL.Query().Get("per_page") != "10" {
			t.Errorf("forks per_page = %q", r.URL.Query().Get("per_page"))
		}
		io.WriteString(w, `[{"full_name":"forker/clone"},{"full_name":"Alejogalim/sentinel"}]`)
	})
	mux.HandleFunc("/repos/forker/clone/tarball", func(w http.ResponseWriter, r *http.Request) {
		w.Write(body)
	})
	mux.HandleFunc("/repos/Alejogalim/sentinel/tarball", func(w http.ResponseWriter, r *http.Request) {
		t.Error("ignored repo was downloaded")
		w.WriteHeader(http.StatusInternalServerError)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	src := &GitHubRepos{
		BaseURL: srv.URL, Client: srv.Client(), Token: "test-token",
		Ignore: []string{DefaultIgnoreRepos}, Watch: []string{"base/app"},
		Pace: time.Millisecond, MaxRepos: 10, MaxBytes: 25 << 20, MaxFile: 512 << 10,
	}
	hits, err := src.Search(context.Background(), store.App{Name: "Tradequote"}, []string{"mark-456"})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if forkPath != "/repos/base/app/forks" {
		t.Errorf("forks path = %q", forkPath)
	}
	if len(hits) != 1 || hits[0].Repo != "forker/clone" {
		t.Fatalf("hits = %+v", hits)
	}
}

// TestGitHubReposTruncatesAtCap: a tarball past the byte cap stops safely and
// reports the truncation instead of hanging or panicking.
func TestGitHubReposTruncatesAtCap(t *testing.T) {
	noise := make([]byte, 64<<10)
	rand.New(rand.NewSource(1)).Read(noise)
	body := makeTarball(t, tarEntry{name: "x-clone-abc/noise.bin", data: noise})

	mux := http.NewServeMux()
	mux.HandleFunc("/search/repositories", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"items":[{"full_name":"x/clone"}]}`)
	})
	mux.HandleFunc("/repos/x/clone/tarball", func(w http.ResponseWriter, r *http.Request) {
		w.Write(body)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	src := &GitHubRepos{
		BaseURL: srv.URL, Client: srv.Client(), Token: "test-token",
		Pace: time.Millisecond, MaxRepos: 10, MaxBytes: 1024, MaxFile: 64 << 10,
	}
	hits, err := src.Search(context.Background(), store.App{Name: "Tradequote"}, []string{"mark-789"})
	if err != nil {
		t.Fatalf("the cap must stop the scan quietly, got: %v", err)
	}
	if len(hits) != 0 {
		t.Errorf("hits = %+v, want none", hits)
	}
}

// TestGitHubReposWatchSetting: watchRepos is read from the environment and
// reaches the source's fork list.
func TestGitHubReposWatchSetting(t *testing.T) {
	t.Setenv("SENTINEL_NIGHTSCOPE_WATCH_REPOS", "base/app, other/fork")
	set := DefaultSettings()
	if got := JoinList(set.WatchRepos); got != "base/app,other/fork" {
		t.Fatalf("watchRepos = %q", got)
	}
	srcs := set.Sources(Credentials{})
	var found *GitHubRepos
	for _, s := range srcs {
		if g, ok := s.(*GitHubRepos); ok {
			found = g
		}
	}
	if found == nil {
		t.Fatalf("github-repos not in default sources: %+v", srcs)
	}
	if len(found.Watch) != 2 || found.Watch[0] != "base/app" {
		t.Errorf("watch = %v", found.Watch)
	}
}

// TestGitHubReposFallsBackToNameTerm: an app label with a qualifier still finds
// the repo its product name describes, because repository search ANDs terms.
func TestGitHubReposFallsBackToNameTerm(t *testing.T) {
	var queries []string
	mux := http.NewServeMux()
	mux.HandleFunc("/search/repositories", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		queries = append(queries, q)
		if q == "Tradequote source in:name,description" {
			io.WriteString(w, `{"items":[{"full_name":"unrelated/repo"}]}`)
			return
		}
		io.WriteString(w, `{"items":[{"full_name":"x/clone"}]}`)
	})
	empty := makeTarball(t)
	for _, repo := range []string{"unrelated/repo", "x/clone"} {
		mux.HandleFunc("/repos/"+repo+"/tarball", func(w http.ResponseWriter, r *http.Request) {
			w.Write(empty)
		})
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()

	src := &GitHubRepos{
		BaseURL: srv.URL, Client: srv.Client(), Token: "test-token",
		Pace: time.Millisecond, MaxRepos: 10, MaxBytes: 25 << 20, MaxFile: 512 << 10,
	}
	if _, err := src.Search(context.Background(), store.App{Name: "Tradequote source"}, []string{"mark-1"}); err != nil {
		t.Fatalf("Search: %v", err)
	}
	want := []string{"Tradequote source in:name,description", "Tradequote in:name,description"}
	if len(queries) != 2 || queries[0] != want[0] || queries[1] != want[1] {
		t.Fatalf("queries = %v, want %v", queries, want)
	}
}

// TestGitHubBadTokenStopsAfterOne: a 401 is not retried for every mark, and the
// sentence is one a person can act on.
func TestGitHubBadTokenStopsAfterOne(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	g := &GitHub{BaseURL: srv.URL, Client: srv.Client(), Token: "bad", Pace: time.Millisecond}
	_, err := g.Search(context.Background(), store.App{}, []string{"a", "b", "c"})
	if err == nil || !isAuthError(err) {
		t.Fatalf("err = %v, want an auth error", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
	if !strings.Contains(err.Error(), "add a new one") {
		t.Fatalf("err = %v, want actionable copy", err)
	}
}
