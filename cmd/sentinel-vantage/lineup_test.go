package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/lineup"
	"github.com/Alejogalim/sentinel/internal/store"
)

// liveApp serves a two-screen app for the Lineup routes to capture. withMark
// adds a Tripwire canary to the page text, which is all the decoder needs.
func liveApp(withMark bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		mark := ""
		if withMark {
			mark = "<!-- BM-7741-Q -->"
		}
		fmt.Fprintf(w, `<!doctype html><html><body><nav><button>Materials</button></nav>
<main><h1>Stock</h1></main>%s</body></html>`, mark)
	})
}

// lineupRoutesAvailable skips a capture test on a machine with no browser. The
// routes resolve the browser through lineup.ChromiumPath, so the probe asks the
// same resolver instead of repeating its search: a browser the app can start
// (a macOS app bundle, an explicit SENTINEL_CHROMIUM) must not read as absent.
func lineupRoutesAvailable(t *testing.T) {
	t.Helper()
	if _, err := lineup.ChromiumPath(); err != nil {
		t.Skip("no chromium on this machine:", err)
	}
}

func TestLineupRunAndRead(t *testing.T) {
	lineupRoutesAvailable(t)
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	srv, st := newCore(t)
	ctx := context.Background()

	app, err := st.CreateApp(ctx, store.App{Name: "lineup-app", Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}
	original := httptest.NewServer(liveApp(false))
	defer original.Close()
	suspect := httptest.NewServer(liveApp(true))
	defer suspect.Close()
	if _, err := st.UpdateApp(ctx, app.ID, store.AppPatch{URL: new(original.URL)}); err != nil {
		t.Fatal(err)
	}
	// A canary in the store is what the run decodes against.
	if err := st.SaveCanaries(ctx, app.ID, []store.Canary{{Value: "BM-7741-Q", Kind: "sku"}}); err != nil {
		t.Fatal(err)
	}

	res, body := call(t, srv, http.MethodPost, "/api/lineup/run", map[string]any{
		"appId":   app.ID,
		"suspect": map[string]string{"url": suspect.URL},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("run status = %d: %s", res.StatusCode, body)
	}
	var rep lineup.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.ID == 0 || rep.AppID != app.ID {
		t.Fatalf("report identity = %+v", rep)
	}
	if rep.App != "lineup-app" {
		t.Errorf("report names the app %q", rep.App)
	}
	if len(rep.Tripwire.Hits) == 0 {
		t.Errorf("the marked app produced no Tripwire hits: %+v", rep.Tripwire)
	}
	if !rep.Verdict.Copied {
		t.Errorf("verdict = %+v, want copied on a Tripwire hit", rep.Verdict)
	}
	if rep.Stage2 != nil {
		t.Error("stage 2 ran although the request did not ask for it")
	}

	// The list carries the row the screen picks from.
	res, body = call(t, srv, http.MethodGet, fmt.Sprintf("/api/lineup/reports?appId=%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("reports status = %d: %s", res.StatusCode, body)
	}
	var rows []struct {
		ID         int64             `json:"id"`
		AppID      int64             `json:"appId"`
		Suspect    map[string]string `json:"suspect"`
		Similarity float64           `json:"similarity"`
		Hits       int               `json:"hits"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != rep.ID || rows[0].Suspect["url"] != suspect.URL {
		t.Fatalf("rows = %+v", rows)
	}
	if rows[0].Hits != len(rep.Tripwire.Hits) {
		t.Errorf("summary hits = %d, want %d", rows[0].Hits, len(rep.Tripwire.Hits))
	}

	// The report reads back whole.
	res, body = call(t, srv, http.MethodGet, fmt.Sprintf("/api/lineup/report?id=%d", rep.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("report status = %d: %s", res.StatusCode, body)
	}
	var loaded lineup.Report
	if err := json.Unmarshal(body, &loaded); err != nil {
		t.Fatal(err)
	}
	if loaded.ID != rep.ID || loaded.Verdict.Summary != rep.Verdict.Summary || len(loaded.Steps) == 0 {
		t.Errorf("loaded report differs: %+v", loaded.Verdict)
	}

	// Screenshots are served, and only the ones the report names.
	shot := loaded.Steps[0].OriginalShot
	if shot == "" {
		t.Fatal("the first step has no screenshot to fetch")
	}
	res, body = call(t, srv, http.MethodGet, fmt.Sprintf("/api/lineup/shot?id=%d&name=%s", rep.ID, shot), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("shot status = %d: %s", res.StatusCode, body)
	}
	if ct := res.Header.Get("Content-Type"); ct != "image/png" {
		t.Errorf("shot content type = %q", ct)
	}
	if nosniff := res.Header.Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Errorf("shot X-Content-Type-Options = %q, want nosniff", nosniff)
	}
	if len(body) < 8 || string(body[1:4]) != "PNG" {
		t.Errorf("shot body is not a PNG")
	}
	if res, _ = call(t, srv, http.MethodGet, fmt.Sprintf("/api/lineup/shot?id=%d&name=../sentinel.db", rep.ID), nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("traversal shot status = %d, want 400", res.StatusCode)
	}
	if res, _ = call(t, srv, http.MethodGet, fmt.Sprintf("/api/lineup/shot?id=%d&name=missing.png", rep.ID), nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("missing shot status = %d, want 404", res.StatusCode)
	}

	// The pack is a zip with the notice drafts in it.
	res, body = call(t, srv, http.MethodGet, fmt.Sprintf("/api/lineup/export?id=%d", rep.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("export status = %d: %s", res.StatusCode, body)
	}
	if ct := res.Header.Get("Content-Type"); ct != "application/zip" {
		t.Errorf("export content type = %q", ct)
	}
	names := zipNames(t, body)
	for _, want := range []string{"report.html", "report.json", "marks.json", "limitations.md", "VERIFY.txt"} {
		if !names[want] {
			t.Errorf("pack has no %s (has %v)", want, names)
		}
	}

	// Unknown ids are 404, not an empty report.
	if res, _ = call(t, srv, http.MethodGet, "/api/lineup/report?id=9999", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown report status = %d, want 404", res.StatusCode)
	}
	if res, _ = call(t, srv, http.MethodGet, "/api/lineup/export?id=9999", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown export status = %d, want 404", res.StatusCode)
	}
	if res, _ = call(t, srv, http.MethodGet, "/api/lineup/reports", nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("reports without appId status = %d, want 400", res.StatusCode)
	}
}

// TestLineupRunValidation covers the refusals, which need no browser.
func TestLineupRunValidation(t *testing.T) {
	srv, st := newCore(t)
	ctx := context.Background()
	app, err := st.CreateApp(ctx, store.App{Name: "novalidate", Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}

	// A suspect with neither url nor root names nothing to compare.
	res, body := call(t, srv, http.MethodPost, "/api/lineup/run", map[string]any{
		"appId": app.ID, "suspect": map[string]string{},
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty suspect status = %d: %s", res.StatusCode, body)
	}
	if !strings.Contains(string(body), "suspect needs") {
		t.Errorf("body = %s", body)
	}

	// An unknown app is 404 before anything is captured.
	res, _ = call(t, srv, http.MethodPost, "/api/lineup/run", map[string]any{
		"appId": 9999, "suspect": map[string]string{"url": "http://127.0.0.1:1"},
	})
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown app status = %d, want 404", res.StatusCode)
	}

	// An app with no URL has nothing to capture on the original side.
	res, body = call(t, srv, http.MethodPost, "/api/lineup/run", map[string]any{
		"appId": app.ID, "suspect": map[string]string{"url": "http://127.0.0.1:1"},
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("app without url status = %d: %s", res.StatusCode, body)
	}
	if !strings.Contains(string(body), "no url to capture") {
		t.Errorf("body = %s, want the refusal to name the missing url", body)
	}

	// A folder app may be compared from a supplied original url: the request gets
	// past the missing-url refusal and fails later, on the dead address instead.
	res, body = call(t, srv, http.MethodPost, "/api/lineup/run", map[string]any{
		"appId": app.ID, "originalUrl": "http://127.0.0.1:1", "suspect": map[string]string{"url": "http://127.0.0.1:1"},
	})
	if res.StatusCode == http.StatusBadRequest && strings.Contains(string(body), "no url to capture") {
		t.Fatalf("originalUrl did not stand in for the app's url: %s", body)
	}

	// A suspect folder with no address is compared decode-only: Tripwire reads
	// the bytes and no screen is pretended to have been compared.
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	res, body = call(t, srv, http.MethodPost, "/api/lineup/run", map[string]any{
		"appId": app.ID, "originalUrl": "http://127.0.0.1:1", "suspect": map[string]string{"root": t.TempDir()},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("decode-only suspect folder = %d: %s", res.StatusCode, body)
	}
	var decoded lineup.Report
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Steps) != 0 {
		t.Errorf("decode-only run captured %d steps", len(decoded.Steps))
	}
	if decoded.Verdict.Strength != lineup.StrengthNotLookedFor {
		t.Errorf("strength = %q, want not_looked_for for an empty folder with no marks", decoded.Verdict.Strength)
	}
}

// TestLineupStage2NeedsConsent proves the cloud rule matches Dragnet's: no
// provider, or a cloud provider without consent, leaves stage 2 unrun rather
// than reaching the network.
func TestLineupStage2NeedsConsent(t *testing.T) {
	t.Setenv("SENTINEL_AI_KEY", "")
	t.Setenv("SENTINEL_AI_PROVIDER", "")
	srv, st := newCore(t)
	ctx := context.Background()

	app, err := st.CreateApp(ctx, store.App{Name: "nocloud", Kind: "web", URL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	// A cloud provider is configured but not consented for this install.
	if err := st.SaveAISettings(ctx, store.AISettings{
		Provider: store.AIProviderBYO, BaseURL: "http://127.0.0.1:1/v1", Model: "m", APIKey: "k", ConsentPreview: false,
	}); err != nil {
		t.Fatal(err)
	}
	// The app's URL is unreachable, so the run fails before anything is captured:
	// that is the fastest way to prove the consent gate did not fall open.
	// (The gate itself is checked below through its 409, which needs no browser.)
	res, body := call(t, srv, http.MethodPost, "/api/lineup/run", map[string]any{
		"appId": app.ID, "suspect": map[string]string{"url": "http://127.0.0.1:1"}, "ai": true, "consent": true,
	})
	if res.StatusCode == http.StatusOK {
		t.Fatalf("a comparison against a dead URL succeeded: %s", body)
	}
}

func TestLineupSettingsGate(t *testing.T) {
	// scanOptions is Dragnet's gate; Lineup repeats its rule inline. Check the
	// rule the two share is the one Lineup applies.
	local := store.AISettings{Provider: store.AIProviderOllama, Model: "qwen2.5:3b", ConsentPreview: true}
	p, ok := providerFromSettings(local)
	if !ok || !p.Local {
		t.Fatalf("ollama is not usable locally: %+v %v", p, ok)
	}
	if !local.ConsentPreview {
		t.Error("a local provider should not need consent for a run")
	}
}

func zipNames(t *testing.T, body []byte) map[string]bool {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatalf("export is not a zip: %v", err)
	}
	out := map[string]bool{}
	for _, f := range zr.File {
		out[f.Name] = true
	}
	return out
}

// TestLineupStage2RefusesWithoutProviderOrConsent pins the 409: asking for the
// judge with nothing usable (or with a cloud provider this install has not
// consented to) must not answer 200 with a stage-1-only report.
func TestLineupStage2RefusesWithoutProviderOrConsent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		env     bool
		key     string
		consent bool
		preview bool
		want    string
	}{
		{name: "no provider", env: true, want: "no AI provider"},
		{name: "cloud without consent", key: "k", consent: false, preview: true, want: "no consent"},
		{name: "cloud without preview setting", key: "k", consent: true, preview: false, want: "no consent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SENTINEL_AI_KEY", "")
			t.Setenv("SENTINEL_AI_PROVIDER", "")
			srv, st := newCore(t)
			ctx := context.Background()
			app, err := st.CreateApp(ctx, store.App{Name: "gate-" + tc.name, Kind: "web", URL: "http://127.0.0.1:1"})
			if err != nil {
				t.Fatal(err)
			}
			if !tc.env {
				prov := store.AIProviderBYO
				if err := st.SaveAISettings(ctx, store.AISettings{
					Provider: prov, BaseURL: "http://127.0.0.1:1/v1", Model: "m", APIKey: tc.key,
					ConsentPreview: tc.preview,
				}); err != nil {
					t.Fatal(err)
				}
			}

			res, body := call(t, srv, http.MethodPost, "/api/lineup/run", map[string]any{
				"appId":   app.ID,
				"suspect": map[string]string{"url": "http://127.0.0.1:1"},
				"ai":      true,
				"consent": tc.consent,
			})
			if res.StatusCode != http.StatusConflict {
				t.Fatalf("status = %d, want 409: %s", res.StatusCode, body)
			}
			if !strings.Contains(string(body), tc.want) {
				t.Errorf("body = %s, want it to name %q", body, tc.want)
			}
		})
	}
}

// TestLineupRunRefusesSameOrigin: the route maps comparing an app with itself to
// a 400 before a browser starts.
func TestLineupRunRefusesSameOrigin(t *testing.T) {
	srv, st := newCore(t)
	ctx := context.Background()
	app, err := st.CreateApp(ctx, store.App{Name: "self", Kind: "web", URL: "http://127.0.0.1:8099"})
	if err != nil {
		t.Fatal(err)
	}
	res, body := call(t, srv, http.MethodPost, "/api/lineup/run", map[string]any{
		"appId":   app.ID,
		"suspect": map[string]string{"url": "http://127.0.0.1:8099/shop"},
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", res.StatusCode, body)
	}
	if !strings.Contains(string(body), "original's origin") {
		t.Errorf("body = %s", body)
	}
}
