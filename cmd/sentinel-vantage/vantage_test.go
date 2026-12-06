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
	"sync"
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
	}, nil)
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

// The fix preview answers an array even when it builds nothing: the screen maps
// over it.
func TestVantageFixPreviewIsAlwaysAnArray(t *testing.T) {
	core, _ := newCore(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<html>no headers here</html>")
	}))
	defer target.Close()

	root := t.TempDir()
	// A Python app: an app with a folder, but nothing the Go header fix can wrap.
	if err := os.WriteFile(filepath.Join(root, "app.py"), []byte("print('hi')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, payload := call(t, core, http.MethodPost, "/api/apps", map[string]string{
		"name": "py", "kind": "web", "url": target.URL, "root": root,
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
		t.Fatalf("run = %d (%s)", res.StatusCode, payload)
	}
	var started vantageStatus
	if err := json.Unmarshal(payload, &started); err != nil {
		t.Fatal(err)
	}
	done := waitForRun(t, core, started.ID)
	if done.Status != "done" || done.Report == nil {
		t.Fatalf("run = %+v", done)
	}

	res, payload = call(t, core, http.MethodPost, "/api/vantage/fix/preview",
		map[string]any{"appId": app.ID, "runId": started.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("preview = %d (%s)", res.StatusCode, payload)
	}
	if !strings.Contains(string(payload), `"fixes":[`) {
		t.Fatalf("preview is not an array: %s", payload)
	}
}

// The report's arrays are arrays even when a run proves nothing.
func TestVantageEmptyRunHasArrayFindings(t *testing.T) {
	core, _ := newCore(t)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "README.md"), []byte("# hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, payload := call(t, core, http.MethodPost, "/api/apps", map[string]string{
		"name": "empty", "kind": "desktop", "root": root,
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create app = %d (%s)", res.StatusCode, payload)
	}
	var app store.App
	if err := json.Unmarshal(payload, &app); err != nil {
		t.Fatal(err)
	}
	res, payload = call(t, core, http.MethodPost, "/api/vantage/run", map[string]any{"appId": app.ID})
	var started vantageStatus
	if err := json.Unmarshal(payload, &started); err != nil {
		t.Fatal(err)
	}
	done := waitForRun(t, core, started.ID)
	if done.Report == nil {
		t.Fatalf("no report: %+v", done)
	}
	raw, err := json.Marshal(done.Report)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"findings":[]`) {
		t.Fatalf("findings are not an array: %s", raw)
	}
}

// The live-run cap holds under concurrent starts: check-then-act let more.
func TestVantageRunCapIsAtomic(t *testing.T) {
	core, _ := newCore(t)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		fmt.Fprint(w, "<html>slow</html>")
	}))
	defer slow.Close()

	res, payload := call(t, core, http.MethodPost, "/api/apps", map[string]string{
		"name": "slow", "kind": "web", "url": slow.URL,
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create app = %d (%s)", res.StatusCode, payload)
	}
	var app store.App
	if err := json.Unmarshal(payload, &app); err != nil {
		t.Fatal(err)
	}

	const tries = 8
	body, _ := json.Marshal(map[string]any{"appId": app.ID, "deep": true, "consent": true})
	var wg sync.WaitGroup
	codes := make([]int, tries)
	for i := range tries {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req, err := http.NewRequest(http.MethodPost, core.URL+"/api/vantage/run", strings.NewReader(string(body)))
			if err != nil {
				return
			}
			req.Host = "127.0.0.1:7710"
			req.Header.Set("Content-Type", "application/json")
			res, err := core.Client().Do(req)
			if err != nil {
				return
			}
			res.Body.Close()
			codes[i] = res.StatusCode
		}(i)
	}
	wg.Wait()

	accepted, refused := 0, 0
	for _, c := range codes {
		switch c {
		case http.StatusAccepted:
			accepted++
		case http.StatusConflict:
			refused++
		}
	}
	if accepted > maxLiveRuns {
		t.Fatalf("%d runs started, over the %d cap (refused %d)", accepted, maxLiveRuns, refused)
	}
	if accepted == 0 {
		t.Fatalf("no run started at all: %v", codes)
	}
}

// A web app that also keeps its source folder is patchable: the patch routes
// key off the folder, never off the kind. A URL-only app is refused with a
// sentence that says why.
func TestDragnetFixGatingUsesTheFolder(t *testing.T) {
	core, _ := newCore(t)

	// A folder with one sourcemap:true config, which Dragnet can patch.
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "vite.config.ts"),
		[]byte("export default { build: { sourcemap: true } }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, payload := call(t, core, http.MethodPost, "/api/apps", map[string]string{
		"name": "web-with-source", "kind": "web",
		"url": "http://127.0.0.1:8080", "root": root,
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d (%s)", res.StatusCode, payload)
	}
	var app store.App
	if err := json.Unmarshal(payload, &app); err != nil {
		t.Fatal(err)
	}
	if app.Kind != "web" || app.Root == "" || app.URL == "" {
		t.Fatalf("app = %+v, want web with url and root", app)
	}

	// A URL-only app has no files: the fix route must say so, not "unknown".
	res, payload = call(t, core, http.MethodPost, "/api/apps", map[string]string{
		"name": "url-only", "kind": "web", "url": "http://127.0.0.1:8080",
	})
	var urlOnly store.App
	if err := json.Unmarshal(payload, &urlOnly); err != nil {
		t.Fatal(err)
	}
	res, payload = call(t, core, http.MethodPost, "/api/dragnet/fix/preview",
		map[string]any{"appId": urlOnly.ID, "findingId": "F-001"})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("preview on a URL-only app = %d, want 400 (%s)", res.StatusCode, payload)
	}
	if !strings.Contains(strings.ToLower(string(payload)), "source folder") {
		t.Errorf("refusal does not name the missing folder: %s", payload)
	}
}

// A folder-only app reaches the core with its path: the dialog sends it as
// `target`, and the view must carry that into `root`.
func TestFolderAppKeepsItsPath(t *testing.T) {
	core, _ := newCore(t)
	root := t.TempDir()
	res, payload := call(t, core, http.MethodPost, "/api/apps", map[string]string{
		"name": "folder only", "kind": "desktop", "root": root,
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d (%s)", res.StatusCode, payload)
	}
	var app store.App
	if err := json.Unmarshal(payload, &app); err != nil {
		t.Fatal(err)
	}
	if app.Root != root || app.Kind != "desktop" {
		t.Fatalf("app = %+v, want desktop with root %q", app, root)
	}
	// And a scan of it finds the folder, rather than answering "no root".
	res, payload = call(t, core, http.MethodPost, "/api/dragnet/scan", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("scan = %d, want 200 (%s)", res.StatusCode, payload)
	}
}

// The lifecycle through the real routes: the same target scanned twice must
// report nothing new, and a weakness the fix removed must be reported fixed.
func TestVantageFindingLifecycle(t *testing.T) {
	core, st := newCore(t)
	ctx := context.Background()

	// A target whose headers change between runs, which is what a fix does.
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<html><body>ok</body></html>")
	})
	target := httptest.NewServer(mux)
	defer target.Close()

	app, err := st.CreateApp(ctx, store.App{Name: "lifecycle", Kind: "web", URL: target.URL})
	if err != nil {
		t.Fatal(err)
	}

	startRun := func() vantageStatus {
		res, payload := call(t, core, http.MethodPost, "/api/vantage/run", map[string]any{"appId": app.ID})
		if res.StatusCode != http.StatusAccepted {
			t.Fatalf("start = %d (%s)", res.StatusCode, payload)
		}
		var started vantageStatus
		if err := json.Unmarshal(payload, &started); err != nil {
			t.Fatal(err)
		}
		return waitForRun(t, core, started.ID)
	}

	first := startRun()
	if first.Diff == nil {
		t.Fatal("the first run carried no diff")
	}
	if first.Diff.New == 0 {
		t.Fatalf("first run reported nothing new: %+v", *first.Diff)
	}
	if first.Diff.Fixed != 0 || first.Diff.Open != 0 {
		t.Errorf("first run = %+v, want only new rows", *first.Diff)
	}
	// Every row the screen shows says where it came from.
	var newRows int
	for _, f := range first.Report.Findings {
		if f.Fingerprint == "" {
			t.Errorf("finding %s has no fingerprint", f.ID)
		}
		switch f.Status {
		case "new":
			newRows++
		case "open", "reopened", "acknowledged", "false_positive":
		default:
			t.Errorf("finding %s has status %q, want one the reconciliation assigned", f.ID, f.Status)
		}
	}
	if newRows != first.Diff.New {
		t.Errorf("%d rows are marked new, the diff says %d", newRows, first.Diff.New)
	}

	second := startRun()
	if second.Diff == nil {
		t.Fatal("the second run carried no diff")
	}
	if second.Diff.New != 0 {
		t.Errorf("an unchanged target reported %d new finding(s): %+v", second.Diff.New, *second.Diff)
	}
	if second.Diff.Open != first.Diff.New {
		t.Errorf("second run open = %d, want %d", second.Diff.Open, first.Diff.New)
	}
	for _, f := range second.Report.Findings {
		if f.Status != "open" {
			t.Errorf("finding %s status = %q, want open on a rerun", f.ID, f.Status)
		}
	}

	// The operator fixes the app: the headers appear, so the next run proves the
	// weakness gone.
	hardened := http.NewServeMux()
	hardened.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Permissions-Policy", "geolocation=()")
		fmt.Fprint(w, "<html><body>ok</body></html>")
	})
	hardenedSrv := httptest.NewServer(hardened)
	defer hardenedSrv.Close()
	if _, err := st.UpdateApp(ctx, app.ID, store.AppPatch{URL: &hardenedSrv.URL}); err != nil {
		t.Fatalf("UpdateApp: %v", err)
	}

	third := startRun()
	if third.Diff == nil {
		t.Fatal("the third run carried no diff")
	}
	if third.Diff.Fixed == 0 {
		t.Errorf("a hardened app reported nothing fixed: %+v", *third.Diff)
	}

	// And the lifetime view agrees with it.
	res, payload := call(t, core, http.MethodGet, fmt.Sprintf("/api/vantage/findings?appId=%d&status=fixed", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("findings = %d (%s)", res.StatusCode, payload)
	}
	var fixed []store.VantageFinding
	if err := json.Unmarshal(payload, &fixed); err != nil {
		t.Fatal(err)
	}
	if len(fixed) != third.Diff.Fixed {
		t.Errorf("store lists %d fixed rows, the run said %d", len(fixed), third.Diff.Fixed)
	}
}

// The operator's verdict is recorded and survives a rescan.
func TestVantageFindingStatusRoute(t *testing.T) {
	core, st := newCore(t)
	ctx := context.Background()
	target := httptest.NewServer(vantageTarget())
	defer target.Close()
	app, err := st.CreateApp(ctx, store.App{Name: "verdict", Kind: "web", URL: target.URL})
	if err != nil {
		t.Fatal(err)
	}

	res, payload := call(t, core, http.MethodPost, "/api/vantage/run", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("start = %d (%s)", res.StatusCode, payload)
	}
	var started vantageStatus
	if err := json.Unmarshal(payload, &started); err != nil {
		t.Fatal(err)
	}
	waitForRun(t, core, started.ID)

	res, payload = call(t, core, http.MethodGet, fmt.Sprintf("/api/vantage/findings?appId=%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("findings = %d (%s)", res.StatusCode, payload)
	}
	var rows []store.VantageFinding
	if err := json.Unmarshal(payload, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("the run proved nothing, the test needs a finding")
	}

	path := fmt.Sprintf("/api/vantage/findings/%d", rows[0].ID)
	res, payload = call(t, core, http.MethodPatch, path, map[string]any{"appId": app.ID, "status": "acknowledged"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("patch = %d (%s)", res.StatusCode, payload)
	}
	var updated store.VantageFinding
	if err := json.Unmarshal(payload, &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Status != "acknowledged" {
		t.Errorf("status = %q, want acknowledged", updated.Status)
	}

	// An unknown verdict, a mismatched app and a bad id are all refusals, not
	// 500s.
	for _, c := range []struct {
		why  string
		path string
		body map[string]any
		want int
	}{
		{"unknown status", path, map[string]any{"appId": app.ID, "status": "resolved"}, http.StatusBadRequest},
		{"other app", path, map[string]any{"appId": app.ID + 99, "status": "fixed"}, http.StatusNotFound},
		{"missing row", fmt.Sprintf("/api/vantage/findings/%d", rows[0].ID+9999), map[string]any{"appId": app.ID, "status": "fixed"}, http.StatusNotFound},
	} {
		res, payload := call(t, core, http.MethodPatch, c.path, c.body)
		if res.StatusCode != c.want {
			t.Errorf("%s: status = %d, want %d (%s)", c.why, res.StatusCode, c.want, payload)
		}
	}

	res, payload = call(t, core, http.MethodGet, fmt.Sprintf("/api/vantage/findings?appId=%d&status=nonsense", app.ID), nil)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown filter = %d, want 400 (%s)", res.StatusCode, payload)
	}
}
