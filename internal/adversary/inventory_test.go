package adversary

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeFile creates a file and its parent directories inside a temp root.
func writeFile(t *testing.T, root, rel, body string) {
	t.Helper()
	full := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// hasRoute reports whether the inventory holds a method+path pair.
func hasRoute(facts []routeFact, method, path string) bool {
	for _, f := range facts {
		if f.Method == method && f.Path == path {
			return true
		}
	}
	return false
}

func inventoryOf(t *testing.T, root string) []routeFact {
	t.Helper()
	s := newSim(Target{Kind: "folder", Root: root}, Options{})
	return s.routeInventory(context.Background())
}

func TestInventoryReadsGoRouters(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "main.go", `package main
func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/notes", listNotes)
	mux.HandleFunc("POST /api/notes", createNote)
	mux.HandleFunc("/health", health)
	r.Get("/users/{id}", getUser)
	r.Post("/users", createUser)
}
`)
	facts := inventoryOf(t, root)
	for _, want := range [][2]string{
		{"GET", "/api/notes"}, {"POST", "/api/notes"}, {"GET", "/health"},
		{"GET", "/users/{id}"}, {"POST", "/users"},
	} {
		if !hasRoute(facts, want[0], want[1]) {
			t.Errorf("missing %s %s; got %v", want[0], want[1], routePairs(facts))
		}
	}
}

func TestInventoryReadsExpress(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "server.js", `const app = express();
app.get('/api/notes', list);
app.post('/api/notes', requireAuth, create);
router.route('/users/:id').get(read).delete(remove);
`)
	facts := inventoryOf(t, root)
	for _, want := range [][2]string{
		{"GET", "/api/notes"}, {"POST", "/api/notes"},
		{"GET", "/users/:id"}, {"DELETE", "/users/:id"},
	} {
		if !hasRoute(facts, want[0], want[1]) {
			t.Errorf("missing %s %s; got %v", want[0], want[1], routePairs(facts))
		}
	}
	// The auth hint is read from the call, and it is a hint, not a verdict.
	for _, f := range facts {
		if f.Path == "/api/notes" && f.Method == "POST" && !f.AuthHint {
			t.Error("a route declared with requireAuth carries no auth hint")
		}
	}
}

func TestInventoryReadsFastAPI(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "app/api.py", `from fastapi import APIRouter
router = APIRouter()

@router.get("/notes")
async def list_notes():
    pass

@router.post("/notes", dependencies=[Depends(current_user)])
async def create_note():
    pass
`)
	facts := inventoryOf(t, root)
	if !hasRoute(facts, "GET", "/notes") {
		t.Errorf("missing GET /notes; got %v", routePairs(facts))
	}
	if !hasRoute(facts, "POST", "/notes") {
		t.Errorf("missing POST /notes; got %v", routePairs(facts))
	}
	for _, f := range facts {
		if f.Method == "POST" && !f.AuthHint {
			t.Error("a route declared with Depends carries no auth hint")
		}
	}
}

func TestInventoryReadsDjango(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "app/urls.py", `from django.urls import path
urlpatterns = [
    path("notes/", views.list_notes),
    path("notes/<int:pk>/", views.note_detail),
]
`)
	facts := inventoryOf(t, root)
	if !hasRoute(facts, "GET", "/notes/") {
		t.Errorf("missing /notes/; got %v", routePairs(facts))
	}
	if !hasRoute(facts, "GET", "/notes/<int:pk>/") {
		t.Errorf("missing /notes/<int:pk>/; got %v", routePairs(facts))
	}
}

func TestInventoryReadsRails(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "config/routes.rb", `Rails.application.routes.draw do
  get "/health", to: "health#show"
  post "/api/notes", to: "notes#create"
  delete "/api/notes/:id", to: "notes#destroy"
end
`)
	facts := inventoryOf(t, root)
	for _, want := range [][2]string{
		{"GET", "/health"}, {"POST", "/api/notes"}, {"DELETE", "/api/notes/:id"},
	} {
		if !hasRoute(facts, want[0], want[1]) {
			t.Errorf("missing %s %s; got %v", want[0], want[1], routePairs(facts))
		}
	}
}

func TestInventoryReadsNext(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "app/api/notes/route.ts", `export async function GET() {}
export async function POST() {}
`)
	facts := inventoryOf(t, root)
	if !hasRoute(facts, "GET", "/api/notes") {
		t.Errorf("missing GET /api/notes; got %v", routePairs(facts))
	}
	if !hasRoute(facts, "POST", "/api/notes") {
		t.Errorf("missing POST /api/notes; got %v", routePairs(facts))
	}
}

// Two declarations of the same route are one entry, and the different parameter
// syntaxes fold to one shape: otherwise a report lists /users/:id three times.
func TestInventoryDedupesByShape(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "a.go", `func f() { r.Get("/users/{id}", h) }`)
	writeFile(t, root, "b.js", `app.get('/users/:id', h);`)
	facts := inventoryOf(t, root)
	n := 0
	for _, f := range facts {
		if normalizeRoute(f.Path) == "/users/:x" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d entries for one route shape: %v", n, routePairs(facts))
	}
}

// A folder with no recognizable router is not an error: it is empty, and the run
// says so rather than inventing routes.
func TestInventoryEmptyFolder(t *testing.T) {
	root := t.TempDir()
	if facts := inventoryOf(t, root); len(facts) != 0 {
		t.Errorf("invented %v in an empty folder", routePairs(facts))
	}
}

// The summary names the frameworks, so a reader can tell what was read.
func TestInventorySummary(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "main.go", `func f() { mux.HandleFunc("GET /a", h) }`)
	writeFile(t, root, "s.js", `app.post('/b', h)`)
	facts := inventoryOf(t, root)
	summary := routeInventorySummary(facts)
	if !strings.Contains(summary, "go") || !strings.Contains(summary, "express") {
		t.Errorf("summary does not name the frameworks: %s", summary)
	}
	if !strings.Contains(inventoryAsJSON(facts), "/a") {
		t.Errorf("the JSON inventory does not carry the route: %s", inventoryAsJSON(facts))
	}
}

func routePairs(facts []routeFact) []string {
	out := make([]string, 0, len(facts))
	for _, f := range facts {
		out = append(out, f.Method+" "+f.Path)
	}
	return out
}

// A folder run carries its route inventory into the report, so the screen can
// show what the app serves even when no probe fired.
func TestInventoryReachesTheReport(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "main.go", `package main
func f() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/notes", h)
}
`)
	rep, err := Run(context.Background(), Target{Kind: "folder", Root: root}, Options{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.RouteCount != 1 {
		t.Errorf("RouteCount = %d, want 1 (%s)", rep.RouteCount, rep.Routes)
	}
	if !strings.Contains(rep.Routes, "/api/notes") {
		t.Errorf("the report's inventory does not carry the route: %s", rep.Routes)
	}
	declared := false
	for _, c := range rep.Coverage {
		if c.State == "declared" && strings.Contains(c.Detail, "/api/notes") {
			declared = true
		}
	}
	if !declared {
		t.Error("a declared route is not in the coverage ledger")
	}
}
