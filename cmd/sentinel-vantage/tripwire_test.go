package main

import (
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

	// A plain generate invents a set, and repeating it keeps that set.
	res, body = call(t, srv, http.MethodPost, "/api/tripwire/generate", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("generate: %d %s", res.StatusCode, body)
	}
	var first []tripwire.Canary
	if err := json.Unmarshal(body, &first); err != nil {
		t.Fatal(err)
	}
	if len(first) < tripwire.DefaultCount {
		t.Fatalf("generate returned %d canaries", len(first))
	}
	for _, c := range first {
		if c.Value == "" || c.Kind == "" || c.Where == "" || c.Created.IsZero() {
			t.Errorf("generated canary is incomplete: %+v", c)
		}
	}

	_, body = call(t, srv, http.MethodPost, "/api/tripwire/generate", map[string]any{"appId": app.ID})
	var second []tripwire.Canary
	if err := json.Unmarshal(body, &second); err != nil {
		t.Fatal(err)
	}
	if second[0].Value != first[0].Value {
		t.Error("a plain generate replaced an existing set")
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
	var third []tripwire.Canary
	if err := json.Unmarshal(body, &third); err != nil {
		t.Fatal(err)
	}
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
	if !strings.Contains(patch.Diff, "+++ b/twpatch_telemetry.go") {
		t.Errorf("preview diff does not create the decoy handler:\n%s", patch.Diff)
	}
	if len(patch.Files) != 2 || patch.Files[0] != "twpatch_telemetry.go" {
		t.Errorf("preview files: %v", patch.Files)
	}
	// Preview writes nothing: the reviewer has not pressed Apply.
	if _, err := os.Stat(filepath.Join(root, "twpatch_telemetry.go")); err == nil {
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
	if !applied.Applied || applied.Path != "twpatch_telemetry.go" {
		t.Errorf("apply answer: %+v", applied)
	}
	if applied.Branch != "" {
		t.Errorf("a plain apply reported a branch: %q", applied.Branch)
	}
	if _, err := os.Stat(filepath.Join(root, "twpatch_telemetry.go")); err != nil {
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
	if _, err := os.Stat(filepath.Join(staleRoot, "twpatch_telemetry.go")); err == nil {
		t.Error("a stale apply wrote the handler")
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
	var cans []tripwire.Canary
	if err := json.Unmarshal(gen, &cans); err != nil {
		t.Fatal(err)
	}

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
	var fresh []tripwire.Canary
	if err := json.Unmarshal(gen, &fresh); err != nil {
		t.Fatal(err)
	}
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
