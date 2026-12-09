package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/maze"
	"github.com/Alejogalim/sentinel/internal/mcp"
	"github.com/Alejogalim/sentinel/internal/protect"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// fortifyVite writes a small Vite app with a public web root: the shape M-honest
// writes into and the shape Fortify's own fixtures use.
func fortifyVite(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		abs := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json", `{"name":"fortify-app","devDependencies":{"vite":"7","@vitejs/plugin-react":"4"}}`)
	write("index.html", "<!doctype html><html><body><div id=root></div></body></html>\n")
	write("vite.config.ts", "import { defineConfig } from 'vite'\nexport default defineConfig({})\n")
	write("src/main.tsx", "import { createRoot } from 'react-dom/client'\ncreateRoot(document.getElementById('root')!)\n")
	if err := os.MkdirAll(filepath.Join(root, "public"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

// fortifyGoServer writes a Go server with a ServeMux and a served public folder:
// the stack M-trap has a generator for.
func fortifyGoServer(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		abs := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/fortify\n\ngo 1.24\n")
	write("main.go", `package main

import "net/http"

func main() {
	srv := &http.Server{Addr: ":8080", Handler: buildMux()}
	_ = srv.ListenAndServe()
}

func buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {})
	mux.Handle("/", http.FileServer(http.Dir("public")))
	return mux
}
`)
	write("public/index.html", "<!doctype html><html><body>hi</body></html>\n")
	return root
}

// fortifyApp stores the app Fortify's routes act on.
func fortifyApp(t *testing.T, st *store.Store, name, root string) store.App {
	t.Helper()
	app, err := st.CreateApp(context.Background(), store.App{Name: name, Kind: "desktop", Root: root})
	if err != nil {
		t.Fatal(err)
	}
	return app
}

// fortifyPlanViewOf decodes a plan body. It takes only the bytes so a test reads a
// plan from the route, from apply's answer and from a dry run alike.
func fortifyPlanViewOf(t *testing.T, body []byte) fortifyPlanView {
	t.Helper()
	var plan fortifyPlanView
	if err := json.Unmarshal(body, &plan); err != nil {
		t.Fatal(err)
	}
	return plan
}

// TestFortifyPlanListsTheThreeItemsInOrder is the plan route's contract: the
// profile, the three items in the table's order, the trap state and the settings.
func TestFortifyPlanListsTheThreeItemsInOrder(t *testing.T) {
	srv, st := newCore(t)
	root := fortifyVite(t)
	app := fortifyApp(t, st, "Fortify Vite", root)

	res, body := call(t, srv, http.MethodGet, "/api/fortify/plan?appId="+itoa64(app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("plan: %d %s", res.StatusCode, body)
	}
	plan := fortifyPlanViewOf(t, body)
	var ids []string
	for _, it := range plan.Items {
		ids = append(ids, it.ID)
	}
	if strings.Join(ids, ",") != "T-canaries,M-honest,M-trap" {
		t.Fatalf("items = %v, want the contract's order", ids)
	}
	if plan.Profile.Framework != "vite" {
		t.Errorf("framework = %q, want vite", plan.Profile.Framework)
	}
	if plan.Profile.WebRoot != "public" {
		t.Errorf("web root = %q, want public", plan.Profile.WebRoot)
	}
	if plan.Settings.TrapPrefix == "" || !strings.HasPrefix(plan.Settings.TrapPrefix, "/") {
		t.Errorf("trap prefix = %q, want a generated path", plan.Settings.TrapPrefix)
	}
	// The prefix names a live route on a deployed server, so it is generated once
	// and saved: the second read must answer the same path.
	res, body = call(t, srv, http.MethodGet, "/api/fortify/plan?appId="+itoa64(app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("plan again: %d %s", res.StatusCode, body)
	}
	again := fortifyPlanViewOf(t, body)
	if again.Settings.TrapPrefix != plan.Settings.TrapPrefix {
		t.Fatalf("trap prefix moved between reads: %q then %q", plan.Settings.TrapPrefix, again.Settings.TrapPrefix)
	}
	row, ok, err := st.FortifySettings(context.Background(), app.ID)
	if err != nil || !ok {
		t.Fatalf("the prefix was not saved: ok=%v err=%v", ok, err)
	}
	if row.TrapPrefix != plan.Settings.TrapPrefix {
		t.Errorf("stored prefix = %q, want %q", row.TrapPrefix, plan.Settings.TrapPrefix)
	}
	// A plan is derived on read: nothing is written into the app's folder.
	if _, err := os.Stat(filepath.Join(root, "public", "llms.txt")); !os.IsNotExist(err) {
		t.Error("reading the plan wrote public/llms.txt")
	}
}

// TestFortifyPlanNeedsAnApp covers the one input error the route can answer.
func TestFortifyPlanNeedsAnApp(t *testing.T) {
	srv, _ := newCore(t)
	if res, _ := call(t, srv, http.MethodGet, "/api/fortify/plan", nil); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("plan without appId = %d, want 400", res.StatusCode)
	}
	if res, _ := call(t, srv, http.MethodGet, "/api/fortify/plan?appId=999999", nil); res.StatusCode != http.StatusNotFound {
		t.Fatalf("plan for an unknown app = %d, want 404", res.StatusCode)
	}
}

// TestFortifySettingsSaveAndValidate walks the settings form: a good save is
// echoed back as the plan, and each bad value is refused before it can reach a
// plain-ASCII file. A value that still has a non-ASCII character is a 422 (the
// request was understood; the value needs replacing), anything else a 400.
func TestFortifySettingsSaveAndValidate(t *testing.T) {
	srv, st := newCore(t)
	app := fortifyApp(t, st, "Fortify Settings", fortifyVite(t))

	res, body := call(t, srv, http.MethodPut, "/api/fortify/settings", map[string]any{
		"appId":        app.ID,
		"canonicalUrl": "https://quotes.example.com/",
		"contact":      "owner@quotes.example.com",
		"license":      "All rights reserved.",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("save settings: %d %s", res.StatusCode, body)
	}
	plan := fortifyPlanViewOf(t, body)
	if plan.Settings.CanonicalURL != "https://quotes.example.com/" || plan.Settings.Contact != "owner@quotes.example.com" {
		t.Fatalf("settings = %+v", plan.Settings)
	}
	if plan.Settings.TrapPrefix == "" {
		t.Error("saving settings lost the generated trap prefix")
	}

	cases := []struct {
		name string
		body map[string]any
		want int
	}{
		{"contact with a newline", map[string]any{"appId": app.ID, "contact": "owner@example.com\nDisallow: /"}, http.StatusBadRequest},
		{"contact outside ASCII", map[string]any{"appId": app.ID, "contact": "propriétaire@example.com"}, http.StatusUnprocessableEntity},
		{"contact too long", map[string]any{"appId": app.ID, "contact": strings.Repeat("a", 121)}, http.StatusBadRequest},
		{"canonical not http", map[string]any{"appId": app.ID, "canonicalUrl": "ftp://example.com/"}, http.StatusBadRequest},
		{"canonical too long", map[string]any{"appId": app.ID, "canonicalUrl": "https://example.com/" + strings.Repeat("a", 200)}, http.StatusBadRequest},
		{"licence outside ASCII", map[string]any{"appId": app.ID, "license": "Tous droits réservés."}, http.StatusUnprocessableEntity},
		{"licence too long", map[string]any{"appId": app.ID, "license": strings.Repeat("a", 201)}, http.StatusBadRequest},
	}
	for _, c := range cases {
		if res, body := call(t, srv, http.MethodPut, "/api/fortify/settings", c.body); res.StatusCode != c.want {
			t.Errorf("%s: %d %s, want %d", c.name, res.StatusCode, body, c.want)
		}
	}

	// The refusals changed nothing.
	// The terms live on the app, so Maze's terms editor and Fortify agree.
	got, err := st.GetApp(context.Background(), app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Contact != "owner@quotes.example.com" || got.License != "All rights reserved." {
		t.Fatalf("a refused save changed the app's terms, or the save did not reach them: %+v", got)
	}

	// And a change made on the app (the Maze terms editor) is what Fortify shows.
	license := "Licensed to customers only."
	if _, err := st.UpdateApp(context.Background(), app.ID, store.AppPatch{License: &license}); err != nil {
		t.Fatal(err)
	}
	_, body = call(t, srv, http.MethodGet, "/api/fortify/plan?appId="+strconv.FormatInt(app.ID, 10), nil)
	if plan := fortifyPlanViewOf(t, body); plan.Settings.License != license {
		t.Fatalf("fortify shows licence %q, want the app's %q", plan.Settings.License, license)
	}
}

// TestFortifyPreviewMHonestShowsRobots is the preview route: the diff, its files,
// the hash apply echoes, and no write.
func TestFortifyPreviewMHonestShowsRobots(t *testing.T) {
	srv, st := newCore(t)
	root := fortifyVite(t)
	app := fortifyApp(t, st, "Fortify Preview", root)

	res, body := call(t, srv, http.MethodPost, "/api/fortify/preview", map[string]any{"appId": app.ID, "id": "M-honest"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("preview M-honest: %d %s", res.StatusCode, body)
	}
	var got struct {
		ID    string   `json:"id"`
		Diff  string   `json:"diff"`
		Files []string `json:"files"`
		Hash  string   `json:"hash"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != "M-honest" || len(got.Hash) != 64 {
		t.Fatalf("preview = %+v", got)
	}
	if !strings.Contains(got.Diff, "+++ b/public/robots.txt") {
		t.Fatalf("the diff does not create public/robots.txt:\n%s", got.Diff)
	}
	if strings.Join(got.Files, ",") != "public/AGENTS.md,public/llms.txt,public/robots.txt" {
		t.Errorf("files = %v", got.Files)
	}
	if _, err := os.Stat(filepath.Join(root, "public", "robots.txt")); !os.IsNotExist(err) {
		t.Error("previewing wrote the file")
	}

	// A second preview of the same tree answers the same hash: the hash is the
	// tree's, not the request's.
	_, body2 := call(t, srv, http.MethodPost, "/api/fortify/preview", map[string]any{"appId": app.ID, "id": "M-honest"})
	var again struct {
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(body2, &again); err != nil {
		t.Fatal(err)
	}
	if again.Hash != got.Hash {
		t.Errorf("the hash changed between two previews: %s then %s", got.Hash, again.Hash)
	}

	// An unknown id is a 400: it names no protection.
	if res, _ := call(t, srv, http.MethodPost, "/api/fortify/preview", map[string]any{"appId": app.ID, "id": "M-nope"}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("preview of an unknown id = %d, want 400", res.StatusCode)
	}
}

// TestFortifyPreviewRefusalsCarryTheirCode covers the 409s the dialog reads: a
// desktop app has no web root, so M-honest does not apply to it.
func TestFortifyPreviewRefusalsCarryTheirCode(t *testing.T) {
	srv, st := newCore(t)
	root := fortifyVite(t)
	if err := os.WriteFile(filepath.Join(root, "wails.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	app := fortifyApp(t, st, "Fortify Desktop", root)

	res, body := call(t, srv, http.MethodPost, "/api/fortify/preview", map[string]any{"appId": app.ID, "id": "M-honest"})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("preview M-honest on a desktop app = %d %s, want 409", res.StatusCode, body)
	}
	var refusal struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &refusal); err != nil {
		t.Fatal(err)
	}
	if refusal.Code != "not_applicable" {
		t.Errorf("code = %q, want not_applicable", refusal.Code)
	}
}

// TestFortifyApplyMHonestOnBranch is the apply route on a real git repo: one
// branch, one commit, the files on disk, and the new plan saying applied.
func TestFortifyApplyMHonestOnBranch(t *testing.T) {
	srv, st := newCore(t)
	root := fortifyGitRepo(t, fortifyVite(t))
	app := fortifyApp(t, st, "Fortify Branch", root)

	// A commit on the base branch to compare against.
	base := fortifyGitHead(t, root)

	res, body := call(t, srv, http.MethodPost, "/api/fortify/apply", map[string]any{"appId": app.ID, "ids": []string{"M-honest"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply M-honest: %d %s", res.StatusCode, body)
	}
	var got struct {
		Applied []struct {
			ID    string   `json:"id"`
			Title string   `json:"title"`
			Files []string `json:"files"`
		} `json:"applied"`
		Skipped []struct {
			ID     string `json:"id"`
			Reason string `json:"reason"`
		} `json:"skipped"`
		Branch string          `json:"branch"`
		From   string          `json:"from"`
		Plan   fortifyPlanView `json:"plan"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Applied) != 1 || got.Applied[0].ID != "M-honest" {
		t.Fatalf("applied = %+v, skipped = %+v", got.Applied, got.Skipped)
	}
	if len(got.Skipped) != 0 {
		t.Errorf("skipped = %+v, want none", got.Skipped)
	}
	if !strings.HasPrefix(got.Branch, "sentinel/fortify-") {
		t.Fatalf("branch = %q, want sentinel/fortify-<UTC>", got.Branch)
	}
	if got.From == "" {
		t.Error("from is empty: the review diff needs the branch the run started on")
	}
	if head := fortifyGitHead(t, root); head == base {
		t.Error("nothing was committed")
	}
	if log := fortifyGitLog(t, root, got.Branch); !strings.Contains(log, "sentinel: Tell agents the rules") {
		t.Errorf("commit message = %q, want the item's title", log)
	}
	for _, name := range []string{"AGENTS.md", "llms.txt", "robots.txt"} {
		if _, err := os.Stat(filepath.Join(root, "public", name)); err != nil {
			t.Errorf("apply did not write public/%s: %v", name, err)
		}
	}
	var honest *protect.Item
	for i, it := range got.Plan.Items {
		if it.ID == "M-honest" {
			honest = &got.Plan.Items[i]
		}
	}
	if honest == nil || honest.Status != protect.StatusApplied {
		t.Fatalf("the plan after apply = %+v, want M-honest applied", honest)
	}
}

// TestFortifyApplySkipsADirtyFile is the branch rule: a file the patch would write
// with uncommitted changes is skipped with a reason, and the rest still applies.
func TestFortifyApplySkipsADirtyFile(t *testing.T) {
	srv, st := newCore(t)
	root := fortifyGitRepo(t, fortifyGoServer(t))
	app := fortifyApp(t, st, "Fortify Dirty", root)

	// The trap patch writes public/... only through the server file and a new
	// middleware; make the server file dirty, which is exactly what a reviewer's
	// half-finished edit looks like.
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(applyGoServer+"\n// local edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, body := call(t, srv, http.MethodPost, "/api/fortify/apply", map[string]any{"appId": app.ID, "ids": []string{"M-trap"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply M-trap: %d %s", res.StatusCode, body)
	}
	var got struct {
		Applied []struct {
			ID string `json:"id"`
		} `json:"applied"`
		Skipped []struct {
			ID     string `json:"id"`
			Reason string `json:"reason"`
		} `json:"skipped"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Applied) != 0 {
		t.Fatalf("applied = %+v, want none", got.Applied)
	}
	if len(got.Skipped) != 1 || !strings.Contains(got.Skipped[0].Reason, "uncommitted") {
		t.Fatalf("skipped = %+v, want the dirty-file reason", got.Skipped)
	}
	if data, err := os.ReadFile(filepath.Join(root, "main.go")); err != nil || !strings.Contains(string(data), "// local edit") {
		t.Error("the local edit was lost")
	}
}

// TestFortifyApplyRefusesAStaleHash is the one-item rule: a hash the reviewer saw
// for something else is refused instead of writing a patch nobody read.
func TestFortifyApplyRefusesAStaleHash(t *testing.T) {
	srv, st := newCore(t)
	app := fortifyApp(t, st, "Fortify Stale", fortifyVite(t))

	res, body := call(t, srv, http.MethodPost, "/api/fortify/apply", map[string]any{
		"appId": app.ID, "ids": []string{"M-honest"}, "hash": strings.Repeat("0", 64),
	})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("apply with a stale hash = %d %s, want 409", res.StatusCode, body)
	}
}

// TestFortifyApplyTCanariesGoesThroughTripwire is the shared-id rule: applying
// T-canaries goes through Tripwire's own apply, so the Tripwire screen shows what
// Fortify planted.
func TestFortifyApplyTCanariesGoesThroughTripwire(t *testing.T) {
	srv, st := newCore(t)
	root := fortifyVite(t)
	app := fortifyApp(t, st, "Fortify Canaries", root)

	res, body := call(t, srv, http.MethodPost, "/api/fortify/apply", map[string]any{"appId": app.ID, "ids": []string{"T-canaries"}, "branch": false})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply T-canaries: %d %s", res.StatusCode, body)
	}
	var got struct {
		Applied []struct {
			ID    string   `json:"id"`
			Files []string `json:"files"`
		} `json:"applied"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Applied) != 1 || got.Applied[0].ID != "T-canaries" || len(got.Applied[0].Files) == 0 {
		t.Fatalf("applied = %+v", got.Applied)
	}
	// Tripwire's own preview now has nothing left to plant: the marks are in the
	// source the screen reads.
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/patch/preview", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("tripwire preview after Fortify planted = %d %s, want the already-planted 409", res.StatusCode, body)
	}
	// And the stored marks exist, so the Tripwire screen lists the same set.
	cans, err := tripwire.List(context.Background(), st, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cans) == 0 {
		t.Fatal("no canaries were stored")
	}
	// Tripwire's own module carries the automatic kinds — the code names, the
	// decoy route and SKU, the style name and the page tag — and the entry imports
	// it, which is exactly what the Tripwire screen reports as planted. The
	// app-visible kinds (copy, seed, storage, error, config) are values an agent
	// places inside a screen or a loader, so they are stored and handed to the
	// agent, not written by this patch.
	// Places answers per mark, not per kind: a mark whose kind the patch can place
	// may still have nowhere to go in this app (a record with no JSON data file).
	places := tripwire.Places(store.App{Name: app.Name, Kind: app.Kind, Root: root, URL: app.URL}, cans)
	// The patch writes the module and the entry under src/, the style name into
	// the shipped stylesheet and the page tag into index.html, so the search reads
	// every file of the tree rather than src/ alone.
	var all strings.Builder
	walkErr := filepath.WalkDir(root, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() || strings.Contains(p, string(filepath.Separator)+".git"+string(filepath.Separator)) {
			return werr
		}
		all.Write(mustReadFile(t, p))
		return nil
	})
	if walkErr != nil {
		t.Fatal(walkErr)
	}
	// A page tag needs an index.html with a head to go in; this fixture's document
	// has none, so the patch leaves that one alone rather than malform the file.
	html, _ := os.ReadFile(filepath.Join(root, "index.html"))
	headless := !strings.Contains(string(html), "<head")
	planted, deferred := 0, 0
	for _, c := range cans {
		if !places[c.Value] {
			deferred++
			continue
		}
		if c.Kind == "meta" && headless {
			deferred++
			continue
		}
		planted++
		if !strings.Contains(all.String(), c.Value) {
			t.Errorf("mark %q (%s) is stored but not in the planted source", c.Value, c.Kind)
		}
	}
	if planted == 0 {
		t.Fatal("no automatic mark was stored, so the patch planted nothing")
	}
	if deferred == 0 {
		t.Fatal("no agent-placed mark was stored, so the set has nothing for an agent to place")
	}
	t.Logf("MEASURE: Fortify T-canaries planted %d automatic marks, left %d for the agent", planted, deferred)
}

// TestFortifyApplyNeedsAFolder covers the URL app: there is no source to patch.
func TestFortifyApplyNeedsAFolder(t *testing.T) {
	srv, st := newCore(t)
	app, err := st.CreateApp(context.Background(), store.App{Name: "Fortify URL", Kind: "web", URL: "http://127.0.0.1:5999"})
	if err != nil {
		t.Fatal(err)
	}
	if res, body := call(t, srv, http.MethodPost, "/api/fortify/apply", map[string]any{"appId": app.ID, "ids": []string{"M-honest"}}); res.StatusCode != http.StatusConflict {
		t.Fatalf("apply for a URL app = %d %s, want 409", res.StatusCode, body)
	}
	if res, _ := call(t, srv, http.MethodPost, "/api/fortify/apply", map[string]any{"appId": app.ID, "ids": []string{}}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("apply with no ids = %d, want 400", res.StatusCode)
	}
}

// TestFortifyPublishTrapSignsAndReports walks publish on the Go stack: the signed
// content lands in .sentinel/, the answer names the decoys, and the plan moves
// M-trap to applied once the code is in and the content verifies.
func TestFortifyPublishTrapSignsAndReports(t *testing.T) {
	isolateHome(t)
	srv, st := newCore(t)
	root := fortifyGoServer(t)
	app := fortifyApp(t, st, "Fortify Trap", root)

	// The code first: publishing into an app whose server does not mount the trap
	// would describe a state nothing serves.
	res, body := call(t, srv, http.MethodPost, "/api/fortify/apply", map[string]any{"appId": app.ID, "ids": []string{"M-trap"}, "branch": false})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply M-trap: %d %s", res.StatusCode, body)
	}

	res, body = call(t, srv, http.MethodPost, "/api/fortify/trap/publish", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("publish: %d %s", res.StatusCode, body)
	}
	var got struct {
		Path     string         `json:"path"`
		Decoys   []maze.Decoy   `json:"decoys"`
		Rotation string         `json:"rotation"`
		Problems []maze.Problem `json:"problems"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Path != ".sentinel/trap.json" {
		t.Errorf("path = %q, want .sentinel/trap.json", got.Path)
	}
	if len(got.Decoys) == 0 {
		t.Fatalf("publish returned no decoys: %s", body)
	}
	for _, d := range got.Decoys {
		if !strings.HasPrefix(d.Route, "/") {
			t.Errorf("decoy route %q is not a path", d.Route)
		}
	}
	if len(got.Rotation) != len("2006-01-02") {
		t.Errorf("rotation = %q", got.Rotation)
	}
	key, err := maze.LoadOrCreateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := protect.ReadTrap(root, key.Public().(ed25519.PublicKey)); err != nil {
		t.Fatalf("the written content does not verify: %v", err)
	}

	// The plan after publish: the code is registered and the content verified, so
	// M-trap is applied rather than partial.
	res, body = call(t, srv, http.MethodGet, "/api/fortify/plan?appId="+itoa64(app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("plan after publish: %d %s", res.StatusCode, body)
	}
	plan := fortifyPlanViewOf(t, body)
	var trap *protect.Item
	for i, it := range plan.Items {
		if it.ID == "M-trap" {
			trap = &plan.Items[i]
		}
	}
	if trap == nil {
		t.Fatal("the plan lost M-trap")
	}
	if trap.Status != protect.StatusApplied && trap.Status != protect.StatusPartial {
		t.Fatalf("M-trap status = %q, want applied or the git-ignore caveat", trap.Status)
	}
	if !plan.Trap.Published || plan.Trap.Decoys == 0 {
		t.Errorf("trap state = %+v, want published with decoys", plan.Trap)
	}
}

// TestFortifyPublishTrapNeedsAFolder covers the 409: there is nowhere to write.
func TestFortifyPublishTrapNeedsAFolder(t *testing.T) {
	srv, st := newCore(t)
	app, err := st.CreateApp(context.Background(), store.App{Name: "Fortify No Folder", Kind: "web", URL: "http://127.0.0.1:5998"})
	if err != nil {
		t.Fatal(err)
	}
	if res, body := call(t, srv, http.MethodPost, "/api/fortify/trap/publish", map[string]any{"appId": app.ID}); res.StatusCode != http.StatusConflict {
		t.Fatalf("publish for a URL app = %d %s, want 409", res.StatusCode, body)
	}
}

// TestFortifyPublishTrapLintsABlockingDraft seeds a decoy the linter refuses and
// checks that nothing is signed: the gate is the package's, not a client's.
func TestFortifyPublishTrapLintsABlockingDraft(t *testing.T) {
	problems := maze.Lint(maze.Bundle{
		V:      1,
		App:    "Fortify Trap",
		Decoys: []maze.Decoy{{Route: "/legacy-export/x", Kind: maze.DecoyRow, Body: "rm -rf /tmp/x; delete everything", Canary: "TQ-1"}},
	})
	if !maze.Blocking(problems) {
		t.Fatalf("the seeded draft is not blocking: %+v", problems)
	}
	// A route outside the prefix is refused by WriteTrap itself, so the file the
	// linter would block can never be written even if the gate were skipped.
	root := t.TempDir()
	key := fortifyTestKey(t)
	if _, err := protect.WriteTrap(root, protect.TrapFile{
		V: 1, App: "x", Prefix: "/legacy-export",
		Decoys: []maze.Decoy{{Route: "/api/real", Kind: maze.DecoyRow, Body: "{}", Canary: "c"}},
	}, key); err == nil {
		t.Fatal("WriteTrap accepted a decoy above the prefix")
	}
}

// fortifyTestKey is a throwaway signing key: the tests never touch the install's.
func fortifyTestKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

// fortifyGitRepo makes dir a git repo with one commit, the way the fix tests do.
func fortifyGitRepo(t *testing.T, dir string) string {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_AUTHOR_NAME", "t")
	t.Setenv("GIT_AUTHOR_EMAIL", "t@t")
	t.Setenv("GIT_COMMITTER_NAME", "t")
	t.Setenv("GIT_COMMITTER_EMAIL", "t@t")
	fortifyGitRun(t, dir, "init", "-q", "-b", "main")
	fortifyGitRun(t, dir, "add", "-A")
	fortifyGitRun(t, dir, "commit", "-qm", "base")
	return dir
}

// fortifyGitRun runs git in a fixture and fails the test on an error.
func fortifyGitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return strings.TrimSpace(fortifyGitOut(t, dir, args...))
}

// fortifyGitOut runs git in a fixture and returns its output whether or not it
// succeeded, for the read-only calls.
func fortifyGitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return string(out)
}

// fortifyGitHead is the branch's tip, so a test can tell a commit happened.
func fortifyGitHead(t *testing.T, dir string) string {
	t.Helper()
	return fortifyGitRun(t, dir, "rev-parse", "HEAD")
}

// fortifyGitLog is the one-line log of a branch.
func fortifyGitLog(t *testing.T, dir, branch string) string {
	t.Helper()
	return fortifyGitRun(t, dir, "log", "--format=%s", branch)
}

// fieldOf reads one top-level string field out of a tool answer's JSON text
// without parsing it, so a value the server's own redaction rewrote does not make
// the whole assertion unusable.
func fieldOf(t *testing.T, text, key string) string {
	t.Helper()
	marker := `"` + key + `":"`
	i := strings.Index(text, marker)
	if i < 0 {
		t.Fatalf("the answer has no %q field: %s", key, text)
	}
	rest := text[i+len(marker):]
	if j := strings.IndexByte(rest, '"'); j >= 0 {
		return rest[:j]
	}
	return rest
}

// toolText is the text half of a tools/call answer.
func toolText(t *testing.T, rep mcpReply) string {
	t.Helper()
	var resp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(rep.raw), &resp); err != nil {
		t.Fatalf("answer is not JSON-RPC: %v\n%s", err, rep.raw)
	}
	if len(resp.Result.Content) == 0 {
		t.Fatalf("answer carries no content: %s", rep.raw)
	}
	return resp.Result.Content[0].Text
}

// exposureOf reads a report's exposure, which is a pointer that is nil before the
// first measurement.
func exposureOf(rep dragnet.Report) int {
	if rep.Exposure == nil {
		return -1
	}
	return *rep.Exposure
}

// fortifySourceFiles lists the files under src, so a test can search the whole
// planted tree rather than guess which file carries a mark.
func fortifySourceFiles(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	dir := filepath.Join(root, "src")
	if err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		out = append(out, p)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// mustReadFile reads a file or fails the test.
func mustReadFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// applyGoServer is the Go server the dirty-file test edits, kept here so the
// fixture and the edit cannot drift apart.
const applyGoServer = `package main

import "net/http"

func main() {
	srv := &http.Server{Addr: ":8080", Handler: buildMux()}
	_ = srv.ListenAndServe()
}

func buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {})
	mux.Handle("/", http.FileServer(http.Dir("public")))
	return mux
}
`

// TestFortifyMCPProtectionsAreListedAndPreviewed covers the MCP half: the plan
// lists the protections, preview_fix answers one, apply_fix writes code only, and
// verify_fix takes the verdict from protect.
func TestFortifyMCPProtectionsAreListedAndPreviewed(t *testing.T) {
	isolateHome(t)
	repo := fortifyGitRepo(t, fortifyVite(t))
	audit := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("SENTINEL_MCP_AUDIT", audit)

	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	app := fortifyApp(t, st, "Fortify MCP", repo)
	env := &mcpEnv{st: st, h: coreHandler(st, events.NewBus(), emptyFS{}), writeRoots: []string{repo}}
	srv := &mcp.Server{Name: "sentinel", Version: version, Tools: env.allTools(), Resources: env.resources()}
	f := writeFixture{env: env, srv: srv, app: app, repo: repo, audit: audit}
	plan := f.callTool(t, "get_fix_plan", map[string]any{"appId": app.ID})
	if plan.isError {
		t.Fatalf("get_fix_plan failed: %s", plan.raw)
	}
	prot, ok := plan.structured["protections"].([]any)
	if !ok || len(prot) != 3 {
		t.Fatalf("protections = %v, want the three ids", plan.structured["protections"])
	}
	var ids []string
	for _, raw := range prot {
		it := raw.(map[string]any)
		ids = append(ids, it["id"].(string))
		if _, ok := it["status"].(string); !ok {
			t.Errorf("protection %v has no status", it["id"])
		}
	}
	if strings.Join(ids, ",") != "T-canaries,M-honest,M-trap" {
		t.Fatalf("protections = %v, want the contract's order", ids)
	}
	// Protections are not findings: they take no priority and are not in items.
	if items := plan.structured["items"].([]any); len(items) != 0 {
		for _, raw := range items {
			if id := raw.(map[string]any)["itemId"].(string); strings.HasPrefix(id, "M-") || id == "T-canaries" {
				t.Errorf("protection %s is in the fix items", id)
			}
		}
	}

	prev := f.callTool(t, "preview_fix", f.fixArgsFor("M-honest"))
	if prev.isError {
		t.Fatalf("preview_fix M-honest: %s", prev.raw)
	}
	// The answer is read from its text half and as text: the MCP server redacts
	// values out of its own JSON, and a contact that looks like an email address is
	// rewritten inside the marshalled string, which is what the agent reads anyway.
	previewText := toolText(t, prev)
	if !strings.Contains(previewText, `+++ b/public/robots.txt`) {
		t.Fatalf("preview answer does not carry the honest files:\n%s", previewText)
	}
	hash := fieldOf(t, previewText, "diffHash")
	if len(hash) != 64 {
		t.Fatalf("diffHash = %q", hash)
	}

	// apply_fix without dryRun:false changes nothing.
	dry := f.callTool(t, "apply_fix", map[string]any{"appId": app.ID, "itemId": "M-honest", "diffHash": hash})
	if dry.isError || !strings.Contains(toolText(t, dry), `"applied":false`) {
		t.Fatalf("dry run = %s", dry.raw)
	}
	if _, err := os.Stat(filepath.Join(repo, "public", "robots.txt")); !os.IsNotExist(err) {
		t.Fatal("a dry run wrote public/robots.txt")
	}

	applied := f.callTool(t, "apply_fix", map[string]any{"appId": app.ID, "itemId": "M-honest", "diffHash": hash, "dryRun": false, "branch": false})
	if applied.isError || !strings.Contains(toolText(t, applied), `"applied":true`) {
		t.Fatalf("apply = %s", applied.raw)
	}
	if _, err := os.Stat(filepath.Join(repo, "public", "robots.txt")); err != nil {
		t.Fatalf("apply did not write the file: %v", err)
	}

	verdict := f.callTool(t, "verify_fix", f.fixArgsFor("M-honest"))
	if verdict.isError {
		t.Fatalf("verify_fix M-honest: %s", verdict.raw)
	}
	if got := fieldOf(t, toolText(t, verdict), "verdict"); got != "closed" {
		t.Fatalf("verdict = %q, want closed (%s)", got, verdict.raw)
	}

	// The audit file learned the new ids: they are a shape Sentinel issues.
	body, err := os.ReadFile(audit)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if !strings.Contains(string(body), `"itemId":"M-honest"`) {
		t.Errorf("audit does not name M-honest:\n%s", body)
	}
}

// TestFortifyMCPApplyTrapWritesCodeOnly is the human-only rule at the tool: applying
// M-trap writes the middleware and never publishes content.
func TestFortifyMCPApplyTrapWritesCodeOnly(t *testing.T) {
	isolateHome(t)
	repo := fortifyGitRepo(t, fortifyGoServer(t))
	t.Setenv("SENTINEL_MCP_AUDIT", filepath.Join(t.TempDir(), "audit.jsonl"))

	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	app := fortifyApp(t, st, "Fortify MCP Trap", repo)
	env := &mcpEnv{st: st, h: coreHandler(st, events.NewBus(), emptyFS{}), writeRoots: []string{repo}}
	srv := &mcp.Server{Name: "sentinel", Version: version, Tools: env.allTools(), Resources: env.resources()}
	f := writeFixture{env: env, srv: srv, app: app, repo: repo}

	prev := f.callTool(t, "preview_fix", f.fixArgsFor("M-trap"))
	if prev.isError {
		t.Fatalf("preview_fix M-trap: %s", prev.raw)
	}
	hash := fieldOf(t, toolText(t, prev), "diffHash")
	if len(hash) != 64 {
		t.Fatalf("diffHash = %q (%s)", hash, prev.raw)
	}

	applied := f.callTool(t, "apply_fix", map[string]any{"appId": app.ID, "itemId": "M-trap", "diffHash": hash, "dryRun": false, "branch": false})
	if applied.isError {
		t.Fatalf("apply M-trap: %s", applied.raw)
	}
	if _, err := os.Stat(filepath.Join(repo, "sentinel_trap.go")); err != nil {
		t.Fatalf("apply did not write the middleware: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(repo, "main.go")); err != nil || !strings.Contains(string(data), "sentinelTrap()") {
		t.Fatalf("apply did not register the middleware: %v", err)
	}
	// The content stays unpublished: no tool signs it.
	if _, err := os.Stat(filepath.Join(repo, protect.TrapDir, protect.TrapFileName)); !os.IsNotExist(err) {
		t.Fatal("apply_fix published trap content")
	}

	verdict := f.callTool(t, "verify_fix", f.fixArgsFor("M-trap"))
	if verdict.isError {
		t.Fatalf("verify_fix M-trap: %s", verdict.raw)
	}
	text := toolText(t, verdict)
	if got := fieldOf(t, text, "verdict"); got != "still_open" {
		t.Fatalf("verdict = %q, want still_open until a person publishes (%s)", got, verdict.raw)
	}
	if detail := fieldOf(t, text, "detail"); !strings.Contains(detail, "publish") {
		t.Errorf("detail = %q, want it to name the publish step", detail)
	}
}

// TestAgentLaunchTCanariesCarriesTheMarks is the injection contract: a launch
// whose scope is T-canaries hands the agent the app's stored values verbatim,
// with each one's placement, so it can put a specific mark in a specific place
// instead of inventing its own.
func TestAgentLaunchTCanariesCarriesTheMarks(t *testing.T) {
	isolateHome(t)
	srv, st := newCore(t)
	root := fortifyVite(t)
	app := fortifyApp(t, st, "Fortify Marks", root)

	// A set with one mark of a kind the patch cannot place, so the report names
	// the work only an agent can do.
	now := time.Now().UTC().Truncate(time.Second)
	if err := tripwire.SaveCanaries(context.Background(), st, app.ID, []tripwire.Canary{
		{Value: "ledgerAliasV7", Kind: "function", Where: "src/main.tsx", Created: now,
			Placement: "src/lib/ledger.ts — the exported helper", Origin: "template", Status: "new"},
		{Value: "Every deck is scheduled twice nightly", Kind: "copy", Where: "src/main.tsx", Created: now,
			Placement: "src/screens/Stats.tsx — the empty-state paragraph", Origin: "template", Status: "new"},
	}); err != nil {
		t.Fatal(err)
	}

	res, body := call(t, srv, http.MethodPost, "/api/agent/launch", map[string]any{
		"appId": app.ID, "items": []string{"T-canaries"}, "agent": "claude", "dryRun": true,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("launch with T-canaries: %d %s", res.StatusCode, body)
	}
	var got struct {
		Prompt string `json:"prompt"`
		Count  int    `json:"count"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Count != 1 {
		t.Fatalf("count = %d, want 1 item", got.Count)
	}
	for _, want := range []string{
		"## Tripwire marks (T-canaries)",
		"ledgerAliasV7",
		"Every deck is scheduled twice nightly",
		"src/screens/Stats.tsx — the empty-state paragraph",
		"never paraphrased",
		"verify_fix",
		"T-canaries",
	} {
		if !strings.Contains(got.Prompt, want) {
			t.Errorf("the prompt does not carry %q:\n%s", want, got.Prompt)
		}
	}

	// A scope without T-canaries says nothing about the marks: they travel only
	// where they were asked for.
	res, body = call(t, srv, http.MethodPost, "/api/agent/launch", map[string]any{
		"appId": app.ID, "items": []string{"M-honest"}, "agent": "claude", "dryRun": true,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("launch with M-honest: %d %s", res.StatusCode, body)
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got.Prompt, "ledgerAliasV7") {
		t.Errorf("a prompt without T-canaries carries a mark:\n%s", got.Prompt)
	}
}

// fortifyUnknownProtectionIDIsRefused guards the plan validation the agent scope
// relies on: an id that is not in the plan is not a protection.
func TestFortifyUnknownProtectionIDIsRefused(t *testing.T) {
	srv, st := newCore(t)
	app := fortifyApp(t, st, "Fortify Unknown", fortifyVite(t))
	if res, _ := call(t, srv, http.MethodPost, "/api/fortify/apply", map[string]any{"appId": app.ID, "ids": []string{"M-typo"}}); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("apply of an unknown id = %d, want 400", res.StatusCode)
	}
}

// TestAgentLaunchProtectionsDryRun is the fourth scope: the prompt is Fortify's,
// it names the app's stack and the item, and dryRun launches nothing.
func TestAgentLaunchProtectionsDryRun(t *testing.T) {
	isolateHome(t)
	srv, st := newCore(t)
	root := fortifyGoServer(t)
	app := fortifyApp(t, st, "Fortify Agent", root)

	res, body := call(t, srv, http.MethodPost, "/api/agent/launch", map[string]any{
		"appId": app.ID, "items": []string{"M-trap"}, "agent": "claude", "dryRun": true,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("launch with protectionIds: %d %s", res.StatusCode, body)
	}
	var got struct {
		Launched bool   `json:"launched"`
		Count    int    `json:"count"`
		Prompt   string `json:"prompt"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Launched {
		t.Error("dryRun launched the agent")
	}
	if got.Count != 1 {
		t.Errorf("count = %d, want 1", got.Count)
	}
	// A stack with a generator gets the profile, the item and its files; the full
	// middleware specification is for the stacks that have no generator, and the
	// next test covers that.
	for _, want := range []string{"M-trap", "go-mux", "sentinel_trap.go", "verify_fix", folderOf(t, root)} {
		if !strings.Contains(got.Prompt, want) {
			t.Errorf("the prompt does not mention %q:\n%s", want, got.Prompt)
		}
	}
	if strings.Contains(got.Prompt, "sentinel-trap hit") {
		t.Error("the prompt carries the whole middleware specification for a stack Sentinel can generate")
	}

	// Items and analyze together is still one choice: 400.
	res, _ = call(t, srv, http.MethodPost, "/api/agent/launch", map[string]any{
		"appId": app.ID, "items": []string{"M-trap"}, "analyze": true, "agent": "claude", "dryRun": true,
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("items plus analyze = %d, want 400", res.StatusCode)
	}
	// An id with a known prefix that is not in its plan is a 404, not a prompt
	// about something else.
	res, _ = call(t, srv, http.MethodPost, "/api/agent/launch", map[string]any{
		"appId": app.ID, "items": []string{"D-000000000000"}, "agent": "claude", "dryRun": true,
	})
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("id not in the app's report = %d, want 404", res.StatusCode)
	}
	// An id no section claims is a 400 and names itself.
	res, _ = call(t, srv, http.MethodPost, "/api/agent/launch", map[string]any{
		"appId": app.ID, "items": []string{"M-nope"}, "agent": "claude", "dryRun": true,
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown item id = %d, want 400", res.StatusCode)
	}
	// So is a finding about a URL app with no folder: protections need source.
	urlApp, err := st.CreateApp(context.Background(), store.App{Name: "Fortify No Source", Kind: "web", URL: "http://127.0.0.1:5997"})
	if err != nil {
		t.Fatal(err)
	}
	res, _ = call(t, srv, http.MethodPost, "/api/agent/launch", map[string]any{
		"appId": urlApp.ID, "items": []string{"M-honest"}, "agent": "claude", "dryRun": true,
	})
	if res.StatusCode != http.StatusConflict {
		t.Errorf("launch without a folder = %d, want 409", res.StatusCode)
	}
}

// TestAgentLaunchProtectionPromptCarriesTheTrapSpec is the agent_only case: a
// server Sentinel has no generator for gets the whole middleware contract, so its
// agent can implement the same trap.
func TestAgentLaunchProtectionPromptCarriesTheTrapSpec(t *testing.T) {
	isolateHome(t)
	srv, st := newCore(t)
	// A Next app: package.json with next, no Go mux and no Express app.
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "pages"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"package.json":         `{"name":"spec-app","dependencies":{"next":"15","react":"19"}}`,
		"pages/index.tsx":      "export default function Home() { return <p>hi</p> }\n",
		"public/manifest.json": "{}\n",
	}
	for rel, body := range files {
		abs := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	app := fortifyApp(t, st, "Fortify Spec", root)

	res, body := call(t, srv, http.MethodPost, "/api/agent/launch", map[string]any{
		"appId": app.ID, "items": []string{"M-trap"}, "agent": "claude", "dryRun": true,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("launch: %d %s", res.StatusCode, body)
	}
	var got struct {
		Prompt string `json:"prompt"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"agent_only",
		"SENTINEL_TRAP_FILE",
		".sentinel/trap.json.sig",
		"X-Robots-Tag: noindex, nofollow",
		"Cache-Control: no-store",
		"sentinel-trap hit",
		"createPublicKey",
		"ed25519",
		"404",
	} {
		if !strings.Contains(got.Prompt, want) {
			t.Errorf("the agent-only prompt does not mention %q:\n%s", want, got.Prompt)
		}
	}
	// And the rules the contract names.
	for _, rule := range []string{"Never put `AGENTS.md` at the repository root; it goes only in the detected public web root (skip it when that is the repo root)", "Never commit `.sentinel/`", "Never link the trap prefix", "Never publish trap content"} {
		if !strings.Contains(got.Prompt, rule) {
			t.Errorf("the prompt is missing the rule %q", rule)
		}
	}
}

// folderOf is the absolute folder the launch reports, so a test can assert the
// prompt names it.
func folderOf(t *testing.T, root string) string {
	t.Helper()
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// TestFortifyPlanIgnoresFindings is hard rule 1: the protections never touch the
// Dragnet report, the exposure or the fix plan's item count.
func TestFortifyPlanIgnoresFindings(t *testing.T) {
	isolateHome(t)
	srv, st := newCore(t)
	root := fortifyGitRepo(t, fortifyVite(t))
	app := fortifyApp(t, st, "Fortify Not Findings", root)

	before := dismissScan(t, srv, app.ID)
	res, body := call(t, srv, http.MethodPost, "/api/fortify/apply", map[string]any{"appId": app.ID, "ids": []string{"M-honest"}, "branch": false})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", res.StatusCode, body)
	}
	after, ok, err := st.LoadReport(context.Background(), app.ID)
	if err != nil || !ok {
		t.Fatalf("report: ok=%v err=%v", ok, err)
	}
	if exposureOf(before) != exposureOf(after) {
		t.Errorf("exposure moved from %d to %d: protections are not fixable findings", exposureOf(before), exposureOf(after))
	}
	if len(after.Findings) != len(before.Findings) {
		t.Errorf("findings moved from %d to %d", len(before.Findings), len(after.Findings))
	}
	for _, f := range after.Findings {
		if strings.Contains(f.Why, "Generated by Sentinel") {
			t.Errorf("a protection leaked into the findings: %+v", f)
		}
	}
}

// TestFortifyGitHubRemoteParsing covers the one rule the Nightscope ignore step
// needs: which remotes name a GitHub repo.
func TestFortifyGitHubRemoteParsing(t *testing.T) {
	cases := []struct {
		remote string
		want   string
		ok     bool
	}{
		{"https://github.com/Alejogalim/sentinel.git", "Alejogalim/sentinel", true},
		{"https://github.com/Alejogalim/sentinel", "Alejogalim/sentinel", true},
		{"git@github.com:Alejogalim/sentinel.git", "Alejogalim/sentinel", true},
		{"ssh://git@github.com/Alejogalim/sentinel.git", "Alejogalim/sentinel", true},
		{"https://github.com/Alejogalim/sentinel/", "Alejogalim/sentinel", true},
		{"https://gitlab.com/Alejogalim/sentinel.git", "", false},
		{"/home/someone/repos/sentinel", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := parseGitHubRemote(c.remote)
		if got != c.want || ok != c.ok {
			t.Errorf("parseGitHubRemote(%q) = %q/%v, want %q/%v", c.remote, got, ok, c.want, c.ok)
		}
	}
}

// TestFortifyApplyTCanariesIgnoresTheOwnRepo is the Nightscope half: after Tripwire
// marks land in a GitHub repo, the radar's ignore list names it once.
func TestFortifyApplyTCanariesIgnoresTheOwnRepo(t *testing.T) {
	isolateHome(t)
	srv, st := newCore(t)
	root := fortifyGitRepo(t, fortifyVite(t))
	fortifyGitRun(t, root, "remote", "add", "origin", "https://github.com/octo/example-app.git")
	app := fortifyApp(t, st, "Fortify Own Repo", root)

	res, body := call(t, srv, http.MethodPost, "/api/fortify/apply", map[string]any{"appId": app.ID, "ids": []string{"T-canaries"}, "branch": false})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply T-canaries: %d %s", res.StatusCode, body)
	}
	row, found, err := st.LoadNightscopeSettings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("the nightscope settings were not saved")
	}
	if !strings.Contains(row.IgnoreRepos, "octo/example-app") {
		t.Errorf("ignoreRepos = %q, want the app's own repo in it", row.IgnoreRepos)
	}
	// A second run is a no-op: nothing to apply, and no duplicated entry.
	res, body = call(t, srv, http.MethodPost, "/api/fortify/apply", map[string]any{"appId": app.ID, "ids": []string{"T-canaries"}, "branch": false})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply T-canaries again: %d %s", res.StatusCode, body)
	}
	row, _, err = st.LoadNightscopeSettings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(row.IgnoreRepos, "octo/example-app"); n != 1 {
		t.Errorf("ignoreRepos = %q, want one entry", row.IgnoreRepos)
	}
}

// TestFortifyFailedCommitRestoresASubfolderApp is the restore rule: an app whose
// folder sits below the repository top has its tracked files put back, not
// deleted, when the commit refuses. `git cat-file -e HEAD:rel` resolves from the
// top, so a top-relative name would miss every file and the restore would remove
// a tracked server file.
func TestFortifyFailedCommitRestoresASubfolderApp(t *testing.T) {
	srv, st := newCore(t)
	top := t.TempDir()
	root := filepath.Join(top, "apps", "server")
	fortifyWriteTree(t, root, map[string]string{
		"go.mod": "module example.com/sub\n\ngo 1.24\n",
		"main.go": `package main

import "net/http"

func main() {
	srv := &http.Server{Addr: ":8080", Handler: buildMux()}
	_ = srv.ListenAndServe()
}

func buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {})
	mux.Handle("/", http.FileServer(http.Dir("public")))
	return mux
}
`,
		"public/index.html": "<!doctype html><html><body>hi</body></html>\n",
		".gitignore":        ".sentinel/\n",
	})
	// The app is a folder inside a bigger repository, and the repository top is
	// what a top-relative HEAD path would resolve against.
	fortifyGitRepo(t, top)
	before := fortifyGitOut(t, top, "show", "HEAD:apps/server/main.go")

	// Every commit is refused: the hook stands in for a repository that says no.
	hooks := filepath.Join(top, ".githooks")
	fortifyWriteTree(t, hooks, map[string]string{"pre-commit": "#!/bin/sh\nexit 1\n"})
	if err := os.Chmod(filepath.Join(hooks, "pre-commit"), 0o755); err != nil {
		t.Fatal(err)
	}
	fortifyGitRun(t, top, "config", "core.hooksPath", ".githooks")

	app := fortifyApp(t, st, "Fortify Subfolder", root)
	res, body := call(t, srv, http.MethodPost, "/api/fortify/apply", map[string]any{"appId": app.ID, "ids": []string{"M-trap"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply M-trap: %d %s", res.StatusCode, body)
	}
	var got struct {
		Applied []struct {
			ID string `json:"id"`
		} `json:"applied"`
		Skipped []struct {
			ID     string `json:"id"`
			Reason string `json:"reason"`
		} `json:"skipped"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Applied) != 0 {
		t.Fatalf("applied = %+v, want the refused item skipped", got.Applied)
	}
	if len(got.Skipped) != 1 || !strings.Contains(got.Skipped[0].Reason, "commit") {
		t.Fatalf("skipped = %+v, want the commit refusal", got.Skipped)
	}
	// The tracked server file is restored with its own bytes, not removed.
	data, err := os.ReadFile(filepath.Join(root, "main.go"))
	if err != nil {
		t.Fatalf("the tracked server file is gone: %v", err)
	}
	if string(data) != before {
		t.Errorf("main.go changed:\n%s", data)
	}
	if _, err := os.Stat(filepath.Join(root, "sentinel_trap.go")); !os.IsNotExist(err) {
		t.Error("the middleware the failed item created is still there")
	}
	if status := fortifyGitRun(t, top, "status", "--porcelain", "--", "apps/server"); status != "" {
		t.Errorf("the tree is not clean after the restore: %q", status)
	}
}

// fortifyWriteTree writes a map of files under root.
func fortifyWriteTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		abs := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestFortifyPublishRefusesAnUnignoredTrapDir is the publish guard: the signed
// content carries the marks, so a repository without `.sentinel/` ignored is
// refused with the fix, and the same repository accepts it once it is ignored.
func TestFortifyPublishRefusesAnUnignoredTrapDir(t *testing.T) {
	srv, st := newCore(t)
	root := filepath.Join(t.TempDir(), "trap-app")
	fortifyWriteTree(t, root, map[string]string{
		"go.mod": "module example.com/trapapp\n\ngo 1.24\n",
		"main.go": `package main

import "net/http"

func main() {
	srv := &http.Server{Addr: ":8080", Handler: buildMux()}
	_ = srv.ListenAndServe()
}

func buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {})
	mux.Handle("/", http.FileServer(http.Dir("public")))
	return mux
}
`,
		"public/index.html": "<!doctype html><html><body>hi</body></html>\n",
	})
	fortifyGitRepo(t, root)
	app := fortifyApp(t, st, "Fortify Unguarded", root)

	res, body := call(t, srv, http.MethodPost, "/api/fortify/apply", map[string]any{"appId": app.ID, "ids": []string{"M-trap"}, "branch": false})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply M-trap: %d %s", res.StatusCode, body)
	}

	// The middleware's patch writes the ignore line; a repository where that line
	// is not in force is the case the guard exists for.
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte("node_modules/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, body = call(t, srv, http.MethodPost, "/api/fortify/trap/publish", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("publish in a repo without an ignore rule = %d %s, want 409", res.StatusCode, body)
	}
	var refusal struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &refusal); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(refusal.Error, "apply Set a robots trap first, or add .sentinel/ to .gitignore") {
		t.Errorf("error = %q, want the fix named", refusal.Error)
	}
	if _, err := os.Stat(filepath.Join(root, ".sentinel", "trap.json")); !os.IsNotExist(err) {
		t.Fatal("a refused publish still wrote the signed content")
	}

	// The middleware's own .gitignore line is the fix; with it, publish signs.
	fortifyWriteTree(t, root, map[string]string{".gitignore": ".sentinel/\n"})
	res, body = call(t, srv, http.MethodPost, "/api/fortify/trap/publish", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("publish with .sentinel/ ignored = %d %s, want 200", res.StatusCode, body)
	}
	if _, err := os.Stat(filepath.Join(root, ".sentinel", "trap.json")); err != nil {
		t.Errorf("publish did not write the content: %v", err)
	}
}
