package lineup

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
)

// appPage is the smallest app the flow knows how to walk: a nav with two
// buttons and a main area whose text changes with the tab. The clone variant
// keeps the shell and renames one label, which is what a copy usually does.
func appPage(materials, quotes string) string {
	return `<!doctype html><html><head><meta charset="utf-8"><title>App</title></head>
<body><nav><button>` + materials + `</button><button>` + quotes + `</button></nav>
<main><h1 id="title">Home</h1><table><tr><td>SKU AX-1111-A</td><td>brass strip</td></tr></table></main>
<script>
const title = document.getElementById('title');
for (const b of document.querySelectorAll('nav button')) {
  b.addEventListener('click', () => { title.textContent = b.textContent; });
}
</script></body></html>`
}

// requireChromium skips a capture test on a machine with no browser: the checks
// that do not need one still run everywhere.
func requireChromium(t *testing.T) string {
	t.Helper()
	p, err := chromiumPath("")
	if err != nil {
		t.Skip("no chromium on this machine:", err)
	}
	return p
}

// TestChromiumCandidatesCoverAppBundles pins the search list: on macOS the
// browsers live in /Applications, not on PATH, so a name-only probe finds
// nothing even though Chrome is installed.
func TestChromiumCandidatesCoverAppBundles(t *testing.T) {
	cands := chromiumCandidates()
	// The names on PATH come first, as they always have.
	if !slices.Contains(cands, "chromium") {
		t.Error("candidate list has no chromium on PATH")
	}
	for _, want := range []string{"/usr/bin/chromium", "/usr/bin/google-chrome", "/snap/bin/chromium"} {
		if !slices.Contains(cands, want) {
			t.Errorf("candidate list has no %s", want)
		}
	}
	if runtime.GOOS == "darwin" {
		for _, want := range []string{
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
		} {
			if !slices.Contains(cands, want) {
				t.Errorf("candidate list has no %s", want)
			}
		}
	}
}

// TestChromiumPathFindsAMacAppBundle: with no browser named on PATH, the
// app-bundle install is what a macOS capture must start. This is the case the
// name-only search got wrong.
func TestChromiumPathFindsAMacAppBundle(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS app bundles")
	}
	bundle := "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	if info, err := os.Stat(bundle); err != nil || info.IsDir() {
		t.Skip("Chrome is not installed at", bundle)
	}
	t.Setenv("SENTINEL_CHROMIUM", "")
	t.Setenv("PATH", t.TempDir())
	got, err := ChromiumPath()
	if err != nil {
		t.Fatalf("ChromiumPath: %v", err)
	}
	if got != bundle {
		t.Errorf("ChromiumPath() = %q, want the app bundle %q", got, bundle)
	}
}

// TestChromiumPathPrefersExplicitSetting: a hand-set browser wins over the
// discovered one, and the caller's override wins over the environment.
func TestChromiumPathPrefersExplicitSetting(t *testing.T) {
	writeExe := func(name string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}

	envBin := writeExe("env-chromium")
	t.Setenv("SENTINEL_CHROMIUM", envBin)
	got, err := ChromiumPath()
	if err != nil {
		t.Fatalf("ChromiumPath: %v", err)
	}
	if got != envBin {
		t.Errorf("ChromiumPath() = %q, want the SENTINEL_CHROMIUM value %q", got, envBin)
	}

	override := writeExe("override-chromium")
	got, err = chromiumPath(override)
	if err != nil {
		t.Fatalf("chromiumPath: %v", err)
	}
	if got != override {
		t.Errorf("chromiumPath(override) = %q, want the override %q", got, override)
	}
}

// TestResolveChromiumRejectsNonBrowsers: a directory, or a file that is not
// executable, must not be started as the browser just because it is named so.
func TestResolveChromiumRejectsNonBrowsers(t *testing.T) {
	dir := t.TempDir()
	if _, ok := resolveChromium(dir); ok {
		t.Errorf("resolveChromium(%q) accepted a directory", dir)
	}
	plain := filepath.Join(dir, "chrome")
	if err := os.WriteFile(plain, []byte("not a browser"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := resolveChromium(plain); ok {
		t.Errorf("resolveChromium(%q) accepted a non-executable file", plain)
	}
	exe := filepath.Join(dir, "run-chrome")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, ok := resolveChromium(exe); !ok || got != exe {
		t.Errorf("resolveChromium(%q) = %q, %v, want the executable", exe, got, ok)
	}
}

// TestCaptureFlowAndCompare is the real end-to-end check: two small apps, one
// flow derived from the original, screenshots and accessibility trees from both,
// and a report that says they look alike.
func TestCaptureFlowAndCompare(t *testing.T) {
	bin := requireChromium(t)
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())

	original := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, appPage("Materials", "Quotes"))
	}))
	defer original.Close()
	suspect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, appPage("Materials", "Quotes"))
	}))
	defer suspect.Close()

	flow, err := captureFlow(context.Background(), original.URL, bin)
	if err != nil {
		t.Fatalf("captureFlow: %v", err)
	}
	if len(flow) < 2 || flow[0].Name != "Home" {
		t.Fatalf("flow = %+v, want Home plus the nav items", flow)
	}
	if flow[1].Click != "Materials" {
		t.Errorf("first click step = %q, want the nav label Materials", flow[1].Click)
	}

	shots, err := runFlow(context.Background(), original.URL, flow, bin, nil)
	if err != nil {
		t.Fatalf("runFlow: %v", err)
	}
	if len(shots) != len(flow) {
		t.Fatalf("captured %d steps for a %d-step flow", len(shots), len(flow))
	}
	for i, s := range shots {
		if len(s.png) == 0 {
			t.Errorf("step %d (%s) has no screenshot", i, flow[i].Name)
		} else if d, err := pHashDistance(s.png, s.png); err != nil || d != 0 {
			t.Errorf("step %d screenshot does not hash to itself: %d %v", i, d, err)
		}
		if len(s.nodes) == 0 {
			t.Errorf("step %d (%s) captured no accessibility tree", i, flow[i].Name)
		}
	}
	if !strings.Contains(shots[0].text, "Home") {
		t.Errorf("home page text = %q", oneLine(shots[0].text, 80))
	}

	// The same app twice compares as the same app.
	same, err := runFlow(context.Background(), suspect.URL, flow, bin, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := a11yJaccard(nodesOf(shots), nodesOf(same)); got < 0.9 {
		t.Errorf("an app compared with itself scored %.2f", got)
	}
}

// TestRunStoresReportAndShots exercises Run end to end against two servers and a
// real store, with no AI.
func TestRunStoresReportAndShots(t *testing.T) {
	requireChromium(t)
	dataDir := t.TempDir()
	t.Setenv("SENTINEL_DATA_DIR", dataDir)

	st, err := store.Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	app, err := st.CreateApp(ctx, store.App{Name: "shop", Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}
	original := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/items" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"items":[{"sku":"BM-7741-Q-K3PZ7QXR"}]}`)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, appPage("Materials", "Quotes"))
	}))
	defer original.Close()
	suspect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, appPage("Catalogue", "Quotes")+" <!-- BM-7741-Q-K3PZ7QXR -->")
	}))
	defer suspect.Close()
	if _, err := st.UpdateApp(ctx, app.ID, store.AppPatch{URL: new(original.URL)}); err != nil {
		t.Fatal(err)
	}
	app, err = st.GetApp(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}

	rep, err := Run(ctx, Options{
		App:     app,
		Suspect: Suspect{URL: suspect.URL},
		Store:   st,
		Marks:   []Mark{{Value: "BM-7741-Q", Kind: "sku"}},
		Ledger:  TripwireFixture(t),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.ID == 0 {
		t.Fatal("report was stored with no id")
	}
	if len(rep.Steps) < 2 {
		t.Errorf("report has %d steps, want the home page plus nav steps", len(rep.Steps))
	}
	if len(rep.Tripwire.Hits) == 0 {
		t.Errorf("the marked page text produced no hit: %+v", rep.Tripwire)
	}
	if !rep.Verdict.Copied {
		t.Errorf("a Tripwire hit did not make the report copied: %+v", rep.Verdict)
	}
	if rep.Stage2 != nil {
		t.Error("stage 2 ran without a judge client")
	}

	// The stored body reads back the same report, with its id filled in.
	body, err := st.LoadLineupReport(ctx, rep.ID)
	if err != nil {
		t.Fatal(err)
	}
	var loaded Report
	if err := json.Unmarshal(body, &loaded); err != nil {
		t.Fatal(err)
	}
	loaded.ID = rep.ID
	if loaded.Verdict.Summary != rep.Verdict.Summary || len(loaded.Steps) != len(rep.Steps) {
		t.Errorf("stored report differs: %+v", loaded.Verdict)
	}

	// Screenshots are on disk, named the way the report says.
	dir := filepath.Join(dataDir, "lineup", fmt.Sprint(rep.ID))
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("no screenshot directory: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("the screenshot directory is empty")
	}
	for _, step := range rep.Steps {
		if step.OriginalShot == "" {
			t.Errorf("step %q has no original screenshot", step.Name)
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, step.OriginalShot)); err != nil {
			t.Errorf("step %q names %s, which is not on disk", step.Name, step.OriginalShot)
		}
	}

	// The list is what the screen picks from.
	rows, err := st.ListLineupReports(ctx, app.ID)
	if err != nil || len(rows) != 1 || rows[0].ID != rep.ID {
		t.Fatalf("list = %+v, err %v", rows, err)
	}
	if rows[0].Hits != len(rep.Tripwire.Hits) {
		t.Errorf("summary hits = %d, want %d", rows[0].Hits, len(rep.Tripwire.Hits))
	}

	// And the pack exports what was found.
	pack, err := EvidencePack(ctx, rep, st)
	if err != nil {
		t.Fatal(err)
	}
	html := string(unzipBody(t, pack, "report.html"))
	if !strings.Contains(html, "BM-7741-Q") {
		t.Error("the exported report does not show the mark")
	}
}

// TestFlowStaysOnItsOrigin is the containment check: a suspect page that pulls
// an image and follows a redirect to another origin gets neither through. The
// second server counts what reached it, so a request that slipped past Fetch
// interception fails the test rather than merely being logged.
func TestFlowStaysOnItsOrigin(t *testing.T) {
	bin := requireChromium(t)
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())

	var foreignHits atomic.Int64
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreignHits.Add(1)
		http.Redirect(w, r, "/landing", http.StatusFound)
	}))
	defer foreign.Close()

	original := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/redirect" {
			// A same-origin redirect to another origin: the hop must be failed
			// too, not just the first request.
			http.Redirect(w, r, foreign.URL+"/landing", http.StatusFound)
			return
		}
		fmt.Fprintf(w, `<!doctype html><html><body><nav><button>Materials</button></nav>
<main><h1>Home</h1>
<img src="%s/tracker.png" alt="remote">
<iframe src="%s/iframe"></iframe>
<script>fetch('/redirect').catch(() => {});</script>
</main></body></html>`, foreign.URL, foreign.URL)
	}))
	defer original.Close()

	shots, err := runFlow(context.Background(), original.URL, []FlowStep{{Name: "Home"}}, bin, nil)
	if err != nil {
		t.Fatalf("runFlow: %v", err)
	}
	if len(shots) != 1 || len(shots[0].png) == 0 {
		t.Fatalf("the page itself was not captured: %+v", shots)
	}
	// Let the page's own script settle; a leaked request would have arrived by now.
	time.Sleep(300 * time.Millisecond)
	if n := foreignHits.Load(); n != 0 {
		t.Errorf("%d request(s) reached another origin; the flow must stay on its own", n)
	}
}

// TestFlowDismissesDialogs: alert/confirm stops a page until it is answered,
// and a suspect can block the whole capture with one. The flow must dismiss it
// and still photograph the page.
func TestFlowDismissesDialogs(t *testing.T) {
	bin := requireChromium(t)
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><body><nav><button onclick="confirm('leave?')">Materials</button></nav>
<main><h1>Home</h1><script>alert('blocked'); window.addEventListener('beforeunload', (e) => { e.preventDefault(); e.returnValue = 'stay'; });</script></main></body></html>`)
	}))
	defer srv.Close()

	shots, err := runFlow(context.Background(), srv.URL, []FlowStep{{Name: "Home"}, {Name: "Materials", Click: "Materials"}}, bin, nil)
	if err != nil {
		t.Fatalf("runFlow: %v", err)
	}
	if len(shots) != 2 {
		t.Fatalf("captured %d steps, want 2", len(shots))
	}
	for i, s := range shots {
		if s.status != stepOK {
			t.Errorf("step %d status = %q (%s), want ok: a dialog must not stall the flow", i, s.status, s.err)
		}
		if len(s.png) == 0 {
			t.Errorf("step %d has no screenshot", i)
		}
	}
}

// TestStepStatusOfMissingControl pins the difference between the two failures:
// a control the copy does not have is a finding, a browser that failed is not.
func TestStepStatusOfMissingControl(t *testing.T) {
	if got := stepStatusOf(fmt.Errorf("%w: step %q", errNoControl, "Quotes")); got != stepMissingControl {
		t.Errorf("a missing control classified as %q", got)
	}
	if got := stepStatusOf(context.DeadlineExceeded); got != stepCaptureError {
		t.Errorf("a timeout classified as %q", got)
	}
}

// TestResponseCapsBoundTheFlow pins the two budgets: a step keeps at most
// maxResponsesPerStep bodies and the flow at most maxResponsesBytes in total, so
// a page that streams JSON cannot fill memory before the step timeout.
func TestResponseCapsBoundTheFlow(t *testing.T) {
	if maxResponsesPerStep <= 0 || maxResponsesBytes < maxBodyBytes {
		t.Fatalf("caps = %d bodies / %d bytes, want a step budget and at least one body", maxResponsesPerStep, maxResponsesBytes)
	}
	// The cap is smaller than the product maxResponsesPerStep * maxBodyBytes,
	// which is what makes the byte budget the binding one.
	if maxResponsesBytes >= maxResponsesPerStep*maxBodyBytes {
		t.Errorf("the byte budget %d never binds before %d bodies of %d bytes", maxResponsesBytes, maxResponsesPerStep, maxBodyBytes)
	}
}

// TestClickStepMissingControlIsAFinding: a suspect whose nav lacks the control
// the flow asks for is recorded as missing_control, not as a failed capture.
func TestClickStepMissingControlIsAFinding(t *testing.T) {
	bin := requireChromium(t)
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><body><nav><button>Settings</button></nav><main><h1>Home</h1></main></body></html>`)
	}))
	defer srv.Close()

	shots, err := runFlow(context.Background(), srv.URL, []FlowStep{{Name: "Home"}, {Name: "Materials", Click: "Materials"}}, bin, nil)
	if err != nil {
		t.Fatalf("runFlow: %v", err)
	}
	if len(shots) != 2 {
		t.Fatalf("captured %d steps, want 2", len(shots))
	}
	if shots[0].status != stepOK {
		t.Errorf("home status = %q, want ok", shots[0].status)
	}
	if shots[1].status != stepMissingControl {
		t.Errorf("missing nav item status = %q (%s), want %s", shots[1].status, shots[1].err, stepMissingControl)
	}
	if len(shots[1].png) != 0 {
		t.Error("a missing control still produced a screenshot of the previous step")
	}
}

// TestRunRefusesAnOriginalThatCapturedNothing: an original whose pages will not
// load after the flow was derived must be an error, not a report that says "no
// copying found".
func TestRunRefusesAnOriginalThatCapturedNothing(t *testing.T) {
	requireChromium(t)
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	st, err := store.Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var served atomic.Int64
	original := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The first request is the flow being derived; every capture after it is
		// cut off, so the flow exists but nothing on the original is captured.
		if served.Add(1) > 1 {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					conn.Close()
					return
				}
			}
			http.Error(w, "gone", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><body><nav><button>Materials</button></nav><main><h1>Home</h1></main></body></html>`)
	}))
	defer original.Close()

	suspect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><body><h1>Copy</h1></body></html>`)
	}))
	defer suspect.Close()

	app, err := st.CreateApp(context.Background(), store.App{Name: "dead", Kind: "web", URL: original.URL})
	if err != nil {
		t.Fatal(err)
	}
	_, err = Run(context.Background(), Options{
		App:     app,
		Suspect: Suspect{URL: suspect.URL},
		Store:   st,
	})
	if err == nil {
		t.Fatal("an original that captured nothing produced a report instead of an error")
	}
	if !strings.Contains(err.Error(), "no step could be captured") {
		t.Errorf("error = %v, want the missing captures named", err)
	}
	rows, lerr := st.ListLineupReports(context.Background(), app.ID)
	if lerr != nil {
		t.Fatal(lerr)
	}
	if len(rows) != 0 {
		t.Errorf("a failed run stored %d report(s)", len(rows))
	}
}
