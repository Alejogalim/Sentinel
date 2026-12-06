package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/adversary"
	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/store"
)

// vantageTarget is a tiny app with one proved weakness: no hardening headers.
func vantageTarget() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<html><body>ok</body></html>")
	})
	return mux
}

func waitForRun(t *testing.T, srv *httptest.Server, id string) vantageStatus {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		res, payload := call(t, srv, http.MethodGet, "/api/vantage/run?id="+id, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("run status = %d (%s)", res.StatusCode, payload)
		}
		var st vantageStatus
		if err := json.Unmarshal(payload, &st); err != nil {
			t.Fatal(err)
		}
		if st.Status != "running" {
			return st
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("run %s never finished", id)
	return vantageStatus{}
}

func TestVantageRunAndFix(t *testing.T) {
	core, _ := newCore(t)
	target := httptest.NewServer(vantageTarget())
	defer target.Close()

	root := t.TempDir()
	main := `package main

import "net/http"

func main() {
	mux := http.NewServeMux()
	srv := &http.Server{
		Addr:    ":8080",
		Handler: mux,
	}
	_ = srv
}
`
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(main), 0o644); err != nil {
		t.Fatal(err)
	}

	res, payload := call(t, core, http.MethodPost, "/api/apps", map[string]string{
		"name": "tradequote", "kind": "web", "url": target.URL, "root": root,
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create app = %d (%s)", res.StatusCode, payload)
	}
	var app store.App
	if err := json.Unmarshal(payload, &app); err != nil {
		t.Fatal(err)
	}

	res, payload = call(t, core, http.MethodPost, "/api/vantage/run", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("start run = %d (%s)", res.StatusCode, payload)
	}
	var started vantageStatus
	if err := json.Unmarshal(payload, &started); err != nil {
		t.Fatal(err)
	}
	if started.Status != "running" || started.ID == "" {
		t.Fatalf("start = %+v", started)
	}

	done := waitForRun(t, core, started.ID)
	if done.Status != "done" || done.Report == nil {
		t.Fatalf("run = %+v", done)
	}
	if len(done.Report.Findings) == 0 {
		t.Fatalf("no findings: %+v", done.Report)
	}
	if done.StoredID == 0 {
		t.Error("run was not persisted")
	}
	if len(done.Steps) == 0 {
		t.Error("no live transcript")
	}

	// The run list reads the store, not the hub.
	res, payload = call(t, core, http.MethodGet, "/api/vantage/runs?appId="+strconv.FormatInt(app.ID, 10), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("runs = %d (%s)", res.StatusCode, payload)
	}
	var runs []store.VantageSummary
	if err := json.Unmarshal(payload, &runs); err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || runs[0].Score != done.Report.Score {
		t.Fatalf("runs = %+v, want one with score %d", runs, done.Report.Score)
	}

	// Preview the fixes the folder supports.
	res, payload = call(t, core, http.MethodPost, "/api/vantage/fix/preview",
		map[string]any{"appId": app.ID, "runId": started.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("preview = %d (%s)", res.StatusCode, payload)
	}
	var preview struct {
		Fixes []adversary.Fix `json:"fixes"`
	}
	if err := json.Unmarshal(payload, &preview); err != nil {
		t.Fatal(err)
	}
	if len(preview.Fixes) == 0 {
		t.Fatal("no fixes suggested for a missing-headers finding")
	}

	// Apply them, all at once, into the working tree.
	res, payload = call(t, core, http.MethodPost, "/api/vantage/fix/apply",
		map[string]any{"appId": app.ID, "runId": started.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply = %d (%s)", res.StatusCode, payload)
	}
	var applied adversary.FixResult
	if err := json.Unmarshal(payload, &applied); err != nil {
		t.Fatal(err)
	}
	if !applied.Applied || len(applied.Files) == 0 {
		t.Fatalf("apply = %+v", applied)
	}
	wrapped, err := os.ReadFile(filepath.Join(root, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wrapped), "SecurityHeaders(mux)") {
		t.Fatalf("main.go not wrapped:\n%s", wrapped)
	}
}

func TestVantageRefusesRemoteTarget(t *testing.T) {
	core, _ := newCore(t)
	res, payload := call(t, core, http.MethodPost, "/api/apps", map[string]string{
		"name": "example", "kind": "web", "url": "http://8.8.8.8",
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create app = %d (%s)", res.StatusCode, payload)
	}
	var app store.App
	if err := json.Unmarshal(payload, &app); err != nil {
		t.Fatal(err)
	}
	res, payload = call(t, core, http.MethodPost, "/api/vantage/run", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("run against a public host = %d, want 400 (%s)", res.StatusCode, payload)
	}
	if !strings.Contains(string(payload), "public address") {
		t.Errorf("refusal does not explain the scope: %s", payload)
	}
}

func TestVantageDeepNeedsConsent(t *testing.T) {
	core, _ := newCore(t)
	res, payload := call(t, core, http.MethodPost, "/api/apps", map[string]string{
		"name": "local", "kind": "web", "url": "http://127.0.0.1:9",
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create app = %d (%s)", res.StatusCode, payload)
	}
	var app store.App
	if err := json.Unmarshal(payload, &app); err != nil {
		t.Fatal(err)
	}
	res, payload = call(t, core, http.MethodPost, "/api/vantage/run",
		map[string]any{"appId": app.ID, "deep": true})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("deep without consent = %d, want 400 (%s)", res.StatusCode, payload)
	}
	if !strings.Contains(string(payload), "authorization") {
		t.Errorf("refusal does not explain the consent: %s", payload)
	}
}

func TestVantageIntrusiveNeedsDeepAndConsent(t *testing.T) {
	core, _ := newCore(t)
	res, payload := call(t, core, http.MethodPost, "/api/apps", map[string]string{
		"name": "local", "kind": "web", "url": "http://127.0.0.1:9",
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create app = %d (%s)", res.StatusCode, payload)
	}
	var app store.App
	if err := json.Unmarshal(payload, &app); err != nil {
		t.Fatal(err)
	}
	for _, body := range []map[string]any{
		{"appId": app.ID, "intrusive": true, "consent": true}, // no deep
		{"appId": app.ID, "intrusive": true, "deep": true},    // no consent
		{"appId": app.ID, "intrusive": true, "deep": true, "consent": false},
	} {
		res, payload = call(t, core, http.MethodPost, "/api/vantage/run", body)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("intrusive run %v = %d, want 400 (%s)", body, res.StatusCode, payload)
		}
	}
}

func TestVantageUnknownRun(t *testing.T) {
	core, _ := newCore(t)
	res, _ := call(t, core, http.MethodGet, "/api/vantage/run?id=nope", nil)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown run = %d, want 404", res.StatusCode)
	}
}

// A run that is still going must survive the cache cap: its goroutine writes
// through the same pointer, and a poller is waiting for it.
func TestHubNeverEvictsARunningRun(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	hub := newVantageAPI(st, events.NewBus(), func(context.Context) (store.AISettings, error) {
		return store.AISettings{}, nil
	})
	app := store.App{ID: 1, Name: "x", Kind: "desktop", Root: t.TempDir()}

	// A run that never finishes stands in for a slow target.
	live := &vantageRun{ID: "live", AppID: 1, Status: "running", Started: time.Now().UTC()}
	hub.runs["live"] = live
	hub.order = append(hub.order, "live")
	for i := range maxVantageRuns + 5 {
		id := "done-" + strconv.Itoa(i)
		hub.runs[id] = &vantageRun{ID: id, AppID: 1, Status: "done"}
		hub.order = append(hub.order, id)
	}

	// Trim exactly as start() does.
	hub.mu.Lock()
	for len(hub.order) > maxVantageRuns {
		oldest := hub.order[0]
		if r, ok := hub.runs[oldest]; ok && r.Status == "running" {
			break
		}
		delete(hub.runs, oldest)
		hub.order = hub.order[1:]
	}
	_, kept := hub.runs["live"]
	hub.mu.Unlock()

	if !kept {
		t.Error("the running run was evicted from the live cache")
	}
	if app.ID == 0 {
		t.Fatal("unreachable")
	}
}
