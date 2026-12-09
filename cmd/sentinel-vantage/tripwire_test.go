package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
	"github.com/Alejogalim/sentinel/internal/witness"
)

// tripwireAppFixture creates an app whose Root is a small copy of a demo app,
// so a patch route has real source to work on. The Go fixture is the smallest
// shape the patch recognizes: a mux, a return, and one handler.
func tripwireGoRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	main := `package main

import "net/http"

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/healthz", func(w http.ResponseWriter, r *http.Request) {})
	return mux
}
`
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(main), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestTripwireCanaryRoutes(t *testing.T) {
	srv, st := newCore(t)

	res, body := call(t, srv, http.MethodPost, "/api/apps", map[string]any{
		"name": "TwCanaries", "kind": "desktop", "root": tripwireGoRoot(t),
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create app: %d %s", res.StatusCode, body)
	}
	var app struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(body, &app); err != nil {
		t.Fatal(err)
	}

	// An app that never generated has an empty list, not an error.
	res, body = call(t, srv, http.MethodGet, "/api/tripwire/canaries?appId="+itoa(app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("list before generate: %d %s", res.StatusCode, body)
	}
	if got := strings.TrimSpace(string(body)); got != "[]" {
		t.Errorf("empty canary list is %q, want []", got)
	}

	// A plain generate invents a set and says how it was made.
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/generate", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("generate: %d %s", res.StatusCode, body)
	}
	firstSet := decodeGenerate(t, body)
	first := firstSet.Canaries
	if len(first) < tripwire.DefaultCount {
		t.Fatalf("generate returned %d canaries", len(first))
	}
	for _, c := range first {
		if c.Value == "" || c.Kind == "" || c.Where == "" || c.Created.IsZero() {
			t.Errorf("generated canary is incomplete: %+v", c)
		}
	}
	// No provider is configured in the test environment, so the set is the
	// template one and the answer says so rather than claiming a model wrote it.
	if firstSet.Origin != tripwire.OriginTemplate {
		t.Errorf("origin = %q, want template with no provider configured", firstSet.Origin)
	}

	_, body = call(t, srv, http.MethodPost, "/api/tripwire/generate", map[string]any{"appId": app.ID})
	secondSet := decodeGenerate(t, body)
	if secondSet.Canaries[0].Value != first[0].Value {
		t.Error("a plain generate replaced an existing set")
	}
	if secondSet.Origin != firstSet.Origin {
		t.Errorf("a repeat generate reported origin %q, want the stored %q", secondSet.Origin, firstSet.Origin)
	}

	// Generate is persisted: the listing route sees it.
	_, body = call(t, srv, http.MethodGet, "/api/tripwire/canaries?appId="+itoa(app.ID), nil)
	var listed []tripwire.Canary
	if err := json.Unmarshal(body, &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed) != len(first) || listed[0].Value != first[0].Value {
		t.Errorf("stored canaries %+v do not match the generated set", listed)
	}

	// Regenerate replaces them.
	_, body = call(t, srv, http.MethodPost, "/api/tripwire/generate", map[string]any{
		"appId": app.ID, "regenerate": true,
	})
	third := decodeGenerate(t, body).Canaries
	if third[0].Value == first[0].Value {
		t.Error("regenerate kept the old set")
	}
	active, err := st.ListCanaries(t.Context(), app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != len(third) {
		t.Errorf("store holds %d active canaries after regenerate, want %d", len(active), len(third))
	}
	// Regenerate retires the old marks instead of deleting them: a copy that
	// still carries one has to keep decoding.
	all, err := st.ListCanariesForDecode(t.Context(), app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2*len(third) {
		t.Errorf("decode list has %d canaries, want the retired set plus the active one", len(all))
	}
}

func TestTripwirePatchRoutes(t *testing.T) {
	srv, _ := newCore(t)
	root := tripwireGoRoot(t)

	res, body := call(t, srv, http.MethodPost, "/api/apps", map[string]any{
		"name": "TwPatch", "kind": "desktop", "root": root,
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create app: %d %s", res.StatusCode, body)
	}
	var app struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(body, &app); err != nil {
		t.Fatal(err)
	}

	res, body = call(t, srv, http.MethodPost, "/api/tripwire/patch/preview", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("preview: %d %s", res.StatusCode, body)
	}
	var patch struct {
		Diff  string   `json:"diff"`
		Files []string `json:"files"`
		Hash  string   `json:"hash"`
	}
	if err := json.Unmarshal(body, &patch); err != nil {
		t.Fatal(err)
	}
	if patch.Hash == "" {
		t.Fatal("preview carries no diff hash")
	}
	// The planted file is named after the app and an ordinary noun, never
	// "telemetry": a name that reads as instrumentation is what a cleanup pass
	// deletes. The test reads the name the preview used instead of hardcoding one.
	if len(patch.Files) != 2 {
		t.Fatalf("preview files: %v, want the module and the app's route table", patch.Files)
	}
	handler := patch.Files[0]
	if !strings.Contains(patch.Diff, "+++ b/"+handler) {
		t.Errorf("preview diff does not create the module %s:\n%s", handler, patch.Diff)
	}
	if strings.Contains(handler, "telemetry") || strings.Contains(handler, "test") {
		t.Errorf("the planted module is named %q, which reads as instrumentation", handler)
	}
	// Preview writes nothing: the reviewer has not pressed Apply.
	if _, err := os.Stat(filepath.Join(root, handler)); err == nil {
		t.Fatal("preview wrote the file")
	}

	// Apply writes only the diff the reviewer saw: a missing or wrong hash is a
	// 409 and writes nothing.
	for _, bad := range []map[string]any{
		{"appId": app.ID},
		{"appId": app.ID, "diffHash": "not-the-preview"},
	} {
		res, body = call(t, srv, http.MethodPost, "/api/tripwire/patch/apply", bad)
		if res.StatusCode != http.StatusConflict {
			t.Fatalf("apply with %v: %d %s, want 409", bad, res.StatusCode, body)
		}
	}

	res, body = call(t, srv, http.MethodPost, "/api/tripwire/patch/apply", map[string]any{
		"appId": app.ID, "diffHash": patch.Hash,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", res.StatusCode, body)
	}
	var applied struct {
		Applied bool   `json:"applied"`
		Path    string `json:"path"`
		Branch  string `json:"branch"`
	}
	if err := json.Unmarshal(body, &applied); err != nil {
		t.Fatal(err)
	}
	if !applied.Applied || applied.Path != handler {
		t.Errorf("apply answer: %+v, want the module %s", applied, handler)
	}
	if applied.Branch != "" {
		t.Errorf("a plain apply reported a branch: %q", applied.Branch)
	}
	if _, err := os.Stat(filepath.Join(root, handler)); err != nil {
		t.Errorf("apply did not write the handler: %v", err)
	}

	// A second apply is a 409: the marks are already planted.
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/patch/apply", map[string]any{
		"appId": app.ID, "diffHash": patch.Hash,
	})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("second apply: %d %s, want 409", res.StatusCode, body)
	}
	if !strings.Contains(string(body), "already planted") {
		t.Errorf("second apply body = %s, want the planted reason", body)
	}

	// A URL app has no source to patch: 409, not a server error.
	res, body = call(t, srv, http.MethodPost, "/api/apps", map[string]any{
		"name": "TwRemote", "kind": "web", "url": "http://localhost:8080",
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create url app: %d %s", res.StatusCode, body)
	}
	var remote struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(body, &remote); err != nil {
		t.Fatal(err)
	}
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/patch/preview", map[string]any{"appId": remote.ID})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("preview on a URL app: %d %s, want 409", res.StatusCode, body)
	}

	// An unknown app is a 404, not a 400: the id was well-formed.
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/patch/preview", map[string]any{"appId": 999})
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown app: %d %s, want 404", res.StatusCode, body)
	}
	if !strings.Contains(string(body), "app not found") {
		t.Errorf("unknown app body = %s, want an app-specific 404", body)
	}

	// A folder that changed after the preview rebuilds to a different diff;
	// applying the old hash must refuse rather than write the new one.
	staleRoot := tripwireGoRoot(t)
	res, body = call(t, srv, http.MethodPost, "/api/apps", map[string]any{
		"name": "TwStale", "kind": "desktop", "root": staleRoot,
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create stale app: %d %s", res.StatusCode, body)
	}
	var stale struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(body, &stale); err != nil {
		t.Fatal(err)
	}
	_, body = call(t, srv, http.MethodPost, "/api/tripwire/patch/preview", map[string]any{"appId": stale.ID})
	var stalePatch struct {
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(body, &stalePatch); err != nil {
		t.Fatal(err)
	}
	mainPath := filepath.Join(staleRoot, "main.go")
	src, err := os.ReadFile(mainPath)
	if err != nil {
		t.Fatal(err)
	}
	moved := strings.Replace(string(src), "\treturn mux",
		"\tmux.HandleFunc(\"/api/extra\", func(http.ResponseWriter, *http.Request) {})\n\treturn mux", 1)
	if moved == string(src) {
		t.Fatal("fixture has no return mux to move")
	}
	if err := os.WriteFile(mainPath, []byte(moved), 0o644); err != nil {
		t.Fatal(err)
	}
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/patch/apply", map[string]any{
		"appId": stale.ID, "diffHash": stalePatch.Hash,
	})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("apply after a file moved: %d %s, want 409", res.StatusCode, body)
	}
	if !strings.Contains(string(body), "changed since this preview") {
		t.Errorf("stale apply body = %s, want the stale reason", body)
	}
	if _, err := os.Stat(filepath.Join(staleRoot, "main.go")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"twstale_fields.go", "twstale_labels.go", "twstale_keys.go"} {
		if _, err := os.Stat(filepath.Join(staleRoot, name)); err == nil {
			t.Error("a stale apply wrote the handler")
		}
	}
}

func TestTripwireDecodeRoute(t *testing.T) {
	srv, _ := newCore(t)

	res, body := call(t, srv, http.MethodPost, "/api/apps", map[string]any{
		"name": "TwDecode", "kind": "web", "url": "http://localhost:8080",
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create app: %d %s", res.StatusCode, body)
	}
	var app struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(body, &app); err != nil {
		t.Fatal(err)
	}

	_, gen := call(t, srv, http.MethodPost, "/api/tripwire/generate", map[string]any{"appId": app.ID})
	cans := decodeGenerate(t, gen).Canaries

	// The decoder looks for this app's marks in whatever text the UI pastes.
	text := "const value = '" + cans[0].Value + "'\n"
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/decode", map[string]any{
		"appId": app.ID, "text": text,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("decode: %d %s", res.StatusCode, body)
	}
	var decoded tripwire.Decoded
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Hits) != 1 || decoded.Hits[0].Canary != cans[0].Value {
		t.Fatalf("decode hits: %+v", decoded.Hits)
	}
	if decoded.Hits[0].Where != "input" {
		t.Errorf("pasted hit points at %q", decoded.Hits[0].Where)
	}

	// Regenerate retires the old marks; decode still recognises a copy that
	// carries one, which is what keeps an earlier evidence bundle useful.
	oldValue := cans[0].Value
	_, gen = call(t, srv, http.MethodPost, "/api/tripwire/generate", map[string]any{
		"appId": app.ID, "regenerate": true,
	})
	fresh := decodeGenerate(t, gen).Canaries
	if fresh[0].Value == oldValue {
		t.Fatal("regenerate returned the old set")
	}
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/decode", map[string]any{
		"appId": app.ID, "text": "const old = '" + oldValue + "'\n",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("decode retired: %d %s", res.StatusCode, body)
	}
	var retired tripwire.Decoded
	if err := json.Unmarshal(body, &retired); err != nil {
		t.Fatal(err)
	}
	if len(retired.Hits) != 1 || retired.Hits[0].Canary != oldValue {
		t.Errorf("retired canary no longer decodes: %+v", retired.Hits)
	}

	// Clean text is an empty result, and the JSON shape is still the contract's.
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/decode", map[string]any{
		"appId": app.ID, "text": "nothing of ours here",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("clean decode: %d %s", res.StatusCode, body)
	}
	var clean map[string]json.RawMessage
	if err := json.Unmarshal(body, &clean); err != nil {
		t.Fatal(err)
	}
	if string(clean["hits"]) != "[]" || string(clean["sessions"]) != "[]" {
		t.Errorf("clean decode = %s, want empty arrays", body)
	}

	// No app named looks for every stored mark instead of failing.
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/decode", map[string]any{"text": text})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("decode without appId: %d %s", res.StatusCode, body)
	}
	var all tripwire.Decoded
	if err := json.Unmarshal(body, &all); err != nil {
		t.Fatal(err)
	}
	if len(all.Hits) != 1 {
		t.Errorf("decode without appId found %d hits", len(all.Hits))
	}

	// Empty text is the caller's mistake.
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/decode", map[string]any{"text": "   "})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("empty text: %d %s, want 400", res.StatusCode, body)
	}
}

// witnessSubject is the smallest subject witness.New accepts.
func witnessSubject(t *testing.T) witness.Subject {
	t.Helper()
	return witness.Subject{Kind: "folder", Name: "TwWitness"}
}

// timeNow keeps the clock out of the assertions above.
func timeNow() time.Time { return time.Now() }

func TestWitnessCarriesCanaries(t *testing.T) {
	srv, st := newCore(t)
	root := tripwireGoRoot(t)
	res, body := call(t, srv, http.MethodPost, "/api/apps", map[string]any{
		"name": "TwWitness", "kind": "desktop", "root": root,
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create app: %d %s", res.StatusCode, body)
	}
	var app struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(body, &app); err != nil {
		t.Fatal(err)
	}

	// Snapshotting an app that never generated canaries must create them, not
	// witness an empty list: this is the wiring takeWitness relies on.
	cans, err := tripwire.Ensure(t.Context(), st, store.App{ID: app.ID, Name: "TwWitness", Kind: "desktop", Root: root}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(cans) < tripwire.DefaultCount {
		t.Fatalf("Ensure produced %d canaries", len(cans))
	}
	vals := tripwire.Values(cans)
	if len(vals) != len(cans) || vals[0] == "" {
		t.Errorf("Values = %v", vals)
	}
	stored, err := st.ListCanaries(t.Context(), app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != len(vals) {
		t.Errorf("store holds %d active canaries, Ensure returned %d", len(stored), len(vals))
	}

	// A witness bundle built from those values names them, which is what makes
	// a copy searchable later.
	b, err := witness.New(witnessSubject(t), vals, timeNow())
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Canaries) != len(vals) {
		t.Errorf("bundle canaries = %v", b.Canaries)
	}
}

// itoa formats an app id for a query string.
func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// generateBody is the shape POST /api/tripwire/generate answers. The routes and
// the MCP tool both read this, so a test decodes the contract, not a guess.
type generateBody struct {
	Canaries []tripwire.Canary `json:"canaries"`
	Origin   string            `json:"origin"`
	// AICount is how many marks the model wrote, so a set it only topped up is
	// not reported as wholly AI-written. Total is the set size it came from.
	AICount int     `json:"aiCount"`
	Total   int     `json:"total"`
	AIError *string `json:"aiError"`
}

// decodeGenerate decodes a generate answer, failing the test on a shape that is
// not the contract's (the old bare array, an empty canaries list).
func decodeGenerate(t *testing.T, body []byte) generateBody {
	t.Helper()
	var got generateBody
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("generate answer is not {canaries, origin}: %v (%s)", err, body)
	}
	if len(got.Canaries) == 0 {
		t.Fatalf("generate answer carries no canaries: %s", body)
	}
	if got.Origin == "" {
		t.Fatalf("generate answer carries no origin: %s", body)
	}
	return got
}

// TestTripwireGenerateShapes covers what the screen reads back: a first generate
// makes a set, a plain repeat keeps it, an explicit ai:false forces templates,
// and a regenerate replaces it.
func TestTripwireGenerateShapes(t *testing.T) {
	srv, _ := newCore(t)
	res, body := call(t, srv, http.MethodPost, "/api/apps", map[string]any{
		"name": "TwShapes", "kind": "desktop", "root": tripwireGoRoot(t),
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create app: %d %s", res.StatusCode, body)
	}
	var app struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(body, &app); err != nil {
		t.Fatal(err)
	}

	res, body = call(t, srv, http.MethodPost, "/api/tripwire/generate", map[string]any{"appId": app.ID, "ai": false})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("generate ai:false: %d %s", res.StatusCode, body)
	}
	first := decodeGenerate(t, body)
	if first.Origin != tripwire.OriginTemplate {
		t.Errorf("origin = %q, want template", first.Origin)
	}
	if first.AIError != nil {
		t.Errorf("aiError = %q, want none: no model was asked for", *first.AIError)
	}
	if first.AICount != 0 || first.Total != len(first.Canaries) {
		t.Errorf("aiCount/total = %d/%d, want 0/%d from templates", first.AICount, first.Total, len(first.Canaries))
	}
	for _, c := range first.Canaries {
		if c.Origin != tripwire.OriginTemplate || c.Status != tripwire.StatusNew {
			t.Errorf("mark %q = origin %q status %q, want template/new", c.Value, c.Origin, c.Status)
		}
		if c.Placement == "" {
			t.Errorf("mark %q has no placement sentence", c.Value)
		}
	}

	// A plain call now has a set to keep; it lists it rather than replacing it.
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/generate", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("generate again: %d %s", res.StatusCode, body)
	}
	kept := decodeGenerate(t, body)
	if kept.Canaries[0].Value != first.Canaries[0].Value {
		t.Error("a plain generate replaced the set the app already had")
	}

	// Regenerate is a new set with the same shape.
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/generate", map[string]any{"appId": app.ID, "regenerate": true, "ai": false})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("regenerate: %d %s", res.StatusCode, body)
	}
	fresh := decodeGenerate(t, body)
	if fresh.Canaries[0].Value == first.Canaries[0].Value {
		t.Error("regenerate kept the old set")
	}

	// An unknown app is the 404 the screen distinguishes from a core without the route.
	res, _ = call(t, srv, http.MethodPost, "/api/tripwire/generate", map[string]any{"appId": 987654})
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("generate for an unknown app = %d, want 404", res.StatusCode)
	}
}

// TestTripwireCheckRoutePersistsStatuses is the check route's contract: it
// answers the CheckResult, and the per-mark statuses it found are stored so the
// Fortify plan reads them instead of building again.
func TestTripwireCheckRoutePersistsStatuses(t *testing.T) {
	srv, st := newCore(t)
	root := tripwireGoRoot(t)
	res, body := call(t, srv, http.MethodPost, "/api/apps", map[string]any{
		"name": "TwCheck", "kind": "desktop", "root": root,
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create app: %d %s", res.StatusCode, body)
	}
	var app struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(body, &app); err != nil {
		t.Fatal(err)
	}

	// A check before any marks exist answers honestly instead of inventing one.
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/check", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("check with no marks: %d %s", res.StatusCode, body)
	}
	empty := decodeCheck(t, body)
	if empty.Total != 0 || empty.Shipped != 0 || empty.Ran {
		t.Errorf("check with no marks = %+v, want nothing checked", empty)
	}

	// Generate, plant them, then check: the source search finds them, and the
	// statuses land in the store. No build is asked for, so it is source-only.
	call(t, srv, http.MethodPost, "/api/tripwire/generate", map[string]any{"appId": app.ID, "ai": false})
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/patch/preview", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("preview: %d %s", res.StatusCode, body)
	}
	var prev struct {
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(body, &prev); err != nil {
		t.Fatal(err)
	}
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/patch/apply", map[string]any{
		"appId": app.ID, "branch": false, "diffHash": prev.Hash,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", res.StatusCode, body)
	}

	res, body = call(t, srv, http.MethodPost, "/api/tripwire/check", map[string]any{"appId": app.ID, "build": false})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("check: %d %s", res.StatusCode, body)
	}
	got := decodeCheck(t, body)
	if got.Total == 0 || got.Total != len(got.Marks) {
		t.Fatalf("check = %+v, want one mark per stored value", got)
	}
	if got.Mode != "source" || got.Ran {
		t.Errorf("mode = %q ran = %v, want a source-only check", got.Mode, got.Ran)
	}
	if got.Reason == "" {
		t.Error("a check that did not build must say why")
	}
	// Only the marks this app has a place for are in the patched source by
	// design; the rest are the values an agent places, and the check reports them
	// honestly as missing. The Go fixture is a route table with no data file, so
	// its record marks are the agent's.
	checkApp := store.App{Name: "TwCheck", Kind: "desktop", Root: root}
	checkCans, err := tripwire.List(t.Context(), st, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	places := tripwire.Places(checkApp, checkCans)
	for _, m := range got.Marks {
		want := tripwire.StatusMissing
		if places[m.Value] {
			want = tripwire.StatusInSource
		}
		if m.Status != want {
			t.Errorf("mark %q (%s) = %q, want %q", m.Value, m.Kind, m.Status, want)
		}
	}
	if got.Shipped != 0 {
		t.Errorf("shipped = %d, want 0: nothing was built or fetched", got.Shipped)
	}

	// The statuses are stored, so the plan does not have to check again.
	cans, err := tripwire.List(t.Context(), st, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cans {
		want := tripwire.StatusMissing
		if places[c.Value] {
			want = tripwire.StatusInSource
		}
		if c.Status != want {
			t.Errorf("stored mark %q = status %q, want %q", c.Value, c.Status, want)
		}
		if c.Checked == nil {
			t.Errorf("stored mark %q has no check time", c.Value)
		}
	}

	// And the Fortify plan reads them: none shipped yet, so the item is missing
	// with a count that says so — never "protected".
	res, body = call(t, srv, http.MethodGet, "/api/fortify/plan?appId="+itoa(app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("fortify plan: %d %s", res.StatusCode, body)
	}
	var plan struct {
		Items []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
			Detail string `json:"detail"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &plan); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, it := range plan.Items {
		if it.ID != "T-canaries" {
			continue
		}
		found = true
		if it.Status != "missing" {
			t.Errorf("plan T-canaries = %q (%s), want missing: nothing has shipped yet", it.Status, it.Detail)
		}
		if !strings.Contains(it.Detail, "of") {
			t.Errorf("plan detail = %q, want a count of what is in the source", it.Detail)
		}
	}
	if !found {
		t.Fatal("the plan has no T-canaries item")
	}
}

// decodeCheck decodes a check answer, failing on anything but the contract's shape.
func decodeCheck(t *testing.T, body []byte) tripwire.CheckResult {
	t.Helper()
	var got tripwire.CheckResult
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("check answer is not a CheckResult: %v (%s)", err, body)
	}
	return got
}

// TestTripwireCLIWarnsOnUnreadableStore pins the CLI's warning: a decoder that
// silently ran with no canaries would report a clean "no hits" for a copy that
// carries this install's marks.
func TestTripwireCLIWarnsOnUnreadableStore(t *testing.T) {
	input := filepath.Join(t.TempDir(), "body.txt")
	if err := os.WriteFile(input, []byte("nothing of ours"), 0o644); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SENTINEL_DB", filepath.Join(blocker, "sentinel.db"))
	t.Setenv("PERIMETER_TRIPWIRE_LEDGER", filepath.Join(t.TempDir(), "ledger.jsonl"))

	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	code := runTripwireCLI([]string{"decode", input})
	w.Close()
	os.Stderr = old
	said, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("decode with an unreadable store = %d, want 0", code)
	}
	if !strings.Contains(string(said), "cannot read the canary store") {
		t.Errorf("stderr = %q, want a store warning", said)
	}
}

// TestTripwireGenerateConsentGate is the provider rule the Dragnet, Lineup and
// Carbon routes already follow: a cloud model is called only with this request's
// consent and the install's preview setting. A refusal is not a failed route — the
// caller still gets a usable template set and a sentence saying what to change.
func TestTripwireGenerateConsentGate(t *testing.T) {
	cases := []struct {
		name    string
		key     string
		consent bool
		preview bool
		ai      any // nil omits the field, so the default (true) applies
		want    string
	}{
		{name: "cloud without request consent", key: "k", consent: false, preview: true, want: "cloud AI needs consent"},
		{name: "cloud without the preview setting", key: "k", consent: true, preview: false, want: "cloud AI needs consent"},
		{name: "cloud with both", key: "k", consent: true, preview: true, want: ""},
		{name: "ai false never touches a provider", key: "k", consent: true, preview: true, ai: false, want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SENTINEL_AI_KEY", "")
			t.Setenv("SENTINEL_AI_PROVIDER", "")
			srv, st := newCore(t)
			ctx := context.Background()
			res, body := call(t, srv, http.MethodPost, "/api/apps", map[string]any{
				"name": "TwConsent", "kind": "desktop", "root": tripwireGoRoot(t),
			})
			if res.StatusCode != http.StatusCreated {
				t.Fatalf("create app: %d %s", res.StatusCode, body)
			}
			var app struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(body, &app); err != nil {
				t.Fatal(err)
			}
			// A BYO provider pointing at a closed port: reached only when the gate
			// lets it through, and its failure is what proves the call was attempted.
			if err := st.SaveAISettings(ctx, store.AISettings{
				Provider: store.AIProviderBYO, BaseURL: "http://127.0.0.1:1/v1", Model: "m", APIKey: tc.key,
				ConsentPreview: tc.preview,
			}); err != nil {
				t.Fatal(err)
			}
			req := map[string]any{"appId": app.ID, "consent": tc.consent}
			if tc.ai != nil {
				req["ai"] = tc.ai
			}
			res, body = call(t, srv, http.MethodPost, "/api/tripwire/generate", req)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("generate = %d %s, want 200: a refused cloud call is a template set, not an error", res.StatusCode, body)
			}
			got := decodeGenerate(t, body)
			if tc.want == "" {
				if got.Origin != tripwire.OriginTemplate {
					t.Errorf("origin = %q, want template: the provider is unreachable", got.Origin)
				}
				return
			}
			if got.AIError != nil && !strings.Contains(*got.AIError, tc.want) {
				t.Errorf("aiError = %q, want it to name %q", *got.AIError, tc.want)
			}
			if got.AIError == nil {
				t.Errorf("aiError = nil, want it to say %q", tc.want)
			}
			if got.Origin != tripwire.OriginTemplate {
				t.Errorf("origin = %q, want template after the refusal", got.Origin)
			}
			if got.AICount != 0 {
				t.Errorf("aiCount = %d, want 0 when the model did not run", got.AICount)
			}
		})
	}
}
