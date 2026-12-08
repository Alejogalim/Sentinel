package tripwire

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/synth"
)

// tradequoteApp is the demo API copied into a temp dir: the data file the patch
// edits is the copy's, so a test never touches the repository's seed.
func tradequoteApp(t *testing.T) store.App {
	t.Helper()
	root := copyTree(t, "../../demo/tradequote")
	for _, junk := range []string{"node_modules", "dist"} {
		_ = os.RemoveAll(filepath.Join(root, junk))
	}
	return store.App{ID: 1, Name: "Tradequote", Kind: "desktop", Root: root}
}

// TestRecordMarkIsOneOfTheAppsOwnRows is the contract's core promise for the
// kind: a record mark is a row a person cannot tell from the catalogue, it passes
// synth's indistinguishability rules, its value is its id, and no real id repeats.
func TestRecordMarkIsOneOfTheAppsOwnRows(t *testing.T) {
	app := tradequoteApp(t)
	v := inspectApp(app)
	src, err := v.learnRecordSource()
	if err != nil {
		t.Fatalf("the demo's seed file is not readable as records: %v", err)
	}
	if src.file != "seed/materials.json" {
		t.Fatalf("the records came from %q, want the demo's own seed file", src.file)
	}
	realIDs := map[string]bool{}
	profile := synth.Learn(src.rows)
	idKey := profile.IDKey()
	if idKey == "" {
		t.Fatal("synth learned no id field from the demo's rows")
	}
	for _, row := range src.rows {
		if s, ok := row[idKey].(string); ok {
			realIDs[s] = true
		}
	}

	seen := map[string]bool{}
	for _, c := range Generate(app, DefaultCount) {
		if c.Kind != KindRecord {
			continue
		}
		if realIDs[c.Value] {
			t.Errorf("record %q reuses a real id", c.Value)
		}
		if seen[c.Value] {
			t.Errorf("record %q appears twice in one set", c.Value)
		}
		seen[c.Value] = true
		if c.Where != "seed/materials.json" {
			t.Errorf("record %q points at %q, want the seed file", c.Value, c.Where)
		}
		if c.Body == "" {
			t.Errorf("record %q carries no row", c.Value)
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(c.Body), &rec); err != nil {
			t.Fatalf("record %q body is not JSON: %v", c.Value, err)
		}
		// Every field the real rows carry is present: a blank cell is the junk-row
		// tell that made a clone delete the row.
		for _, k := range src.keys {
			if _, ok := rec[k]; !ok {
				t.Errorf("record %q has no field %q, which every real row has: %s", c.Value, k, c.Body)
			}
		}
		if err := profile.Plausible(rec); err != nil {
			t.Errorf("record %q is not plausible beside its neighbours: %v", c.Value, err)
		}
		if err := Validate(app, c, nil); err != nil {
			t.Errorf("record %q fails Validate: %v", c.Value, err)
		}
	}
	if len(seen) == 0 {
		t.Fatal("no record mark was generated for the demo")
	}
}

// TestRecordBodyValidation is Validate's rule 3 for the kind: the body has to be a
// JSON object, it has to look like the app's data, and the mark's value has to be
// in it, because the value is the id a decoder searches a clone for.
func TestRecordBodyValidation(t *testing.T) {
	app := tradequoteApp(t)
	cases := []struct {
		c    Canary
		want string
	}{
		// A whole row, shaped like the demo's own: every field the real rows have.
		{Canary{Kind: KindRecord, Value: "AD-10288-R", Body: `{"sku":"AD-10288-R","name":"Contract Sealant Tube - 36 in","brand":"Meridian Surfaces","category":"Adhesives","unit":"each","basePrice":11.49,"stock":164,"leadDays":12}`}, ""},
		{Canary{Kind: KindRecord, Value: "AD-10288-R"}, "needs its record"},
		{Canary{Kind: KindRecord, Value: "AD-10288-R", Body: `not json`}, "not a JSON object"},
		{Canary{Kind: KindRecord, Value: "AD-10288-R", Body: `{}`}, "empty record"},
		{Canary{Kind: KindRecord, Value: "AD-10288-R", Body: `{"sku":"AD-99999-Z"}`}, "does not appear in its own record"},
		{Canary{Kind: KindRecord, Value: "AD-10288-R", Body: `{"sku":"AD-10288-R","name":"Contract Sealant Tube - 36 in","brand":"Meridian Surfaces","category":"Adhesives","unit":"each","basePrice":11.49,"stock":164,"leadDays":12,"note":"sample row"}`}, "placeholder"},
		{Canary{Kind: KindRecord, Value: "AD-10288-R", Body: `{"sku":"AD-10288-R","name":"Contract Sealant Tube - 36 in","brand":"Meridian Surfaces","category":"Adhesives","unit":"each","basePrice":11.49,"stock":164,"leadDays":12,"test_id":"x"}`}, "placeholder"},
		// Rule 3 against the real rows: a field the app does not have is refused.
		{Canary{Kind: KindRecord, Value: "AD-10288-R", Body: `{"sku":"AD-10288-R","name":"Contract Sealant Tube - 36 in","brand":"Meridian Surfaces","category":"Adhesives","unit":"each","basePrice":11.49,"stock":164,"leadDays":12,"weight":4}`}, "does not look like"},
	}
	for _, tc := range cases {
		err := Validate(app, tc.c, nil)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("Validate(record %q) = %v, want accepted", tc.c.Body, err)
		case tc.want != "" && err == nil:
			t.Errorf("Validate(record %q) accepted, want a %q rejection", tc.c.Body, tc.want)
		case tc.want != "" && !strings.Contains(err.Error(), tc.want):
			t.Errorf("Validate(record %q) = %v, want a %q rejection", tc.c.Body, err, tc.want)
		}
	}
}

// TestRecordAutoPatchKeepsTheFilesFormat is the auto-patch contract: the seed
// file stays valid JSON, its indentation and its key order are unchanged, the
// record appears once, and a second apply adds nothing.
func TestRecordAutoPatchKeepsTheFilesFormat(t *testing.T) {
	app := tradequoteApp(t)
	seedPath := filepath.Join(app.Root, "seed/materials.json")
	before, err := os.ReadFile(seedPath)
	if err != nil {
		t.Fatal(err)
	}
	cans := Generate(app, DefaultCount)
	var records []Canary
	for _, c := range cans {
		if c.Kind == KindRecord {
			records = append(records, c)
		}
	}
	if len(records) == 0 {
		t.Fatal("the demo's set has no record mark")
	}

	patch, err := Apply(app, cans)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !strings.Contains(patch.Diff, "seed/materials.json") {
		t.Errorf("the patch does not touch the data file:\n%s", patch.Diff)
	}
	after, err := os.ReadFile(seedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(after) {
		t.Fatalf("the patched seed file is not valid JSON:\n%s", after)
	}
	// The file's shape survives: same number of characters-per-line indentation,
	// same generated date, and the original rows still where they were.
	if !strings.Contains(string(after), `"generated": "2026-12-05"`) {
		t.Error("the patch rewrote the file's own header fields")
	}
	var doc struct {
		Regions   []map[string]any `json:"regions"`
		Materials []map[string]any `json:"materials"`
	}
	if err := json.Unmarshal(after, &doc); err != nil {
		t.Fatal(err)
	}
	var beforeDoc struct {
		Materials []map[string]any `json:"materials"`
	}
	if err := json.Unmarshal(before, &beforeDoc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Materials) != len(beforeDoc.Materials)+len(records) {
		t.Errorf("the file holds %d materials, want %d real plus %d marks",
			len(doc.Materials), len(beforeDoc.Materials), len(records))
	}
	if len(doc.Regions) != 3 {
		t.Errorf("the patch changed the regions array: %d entries", len(doc.Regions))
	}
	// Every record landed as its own row, at the indentation the real rows use.
	for _, c := range records {
		if n := strings.Count(string(after), c.Value); n != 1 {
			t.Errorf("record %q appears %d times in the data file, want once", c.Value, n)
		}
		if !strings.Contains(string(after), "\n    {\n      \"sku\"") {
			t.Errorf("the file's row indentation changed:\n%s", after)
		}
	}
	// Idempotent: the same set applied again is refused as already planted, and
	// the file is unchanged.
	if _, err := Apply(app, cans); err == nil {
		t.Error("a second Apply planted the marks twice")
	}
	again, err := os.ReadFile(seedPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(after) {
		t.Error("the second apply changed the file")
	}
}

// TestRecordSpreadPositions is the survivability rule: the records do not all
// land at the end of the array, so a clone that keeps the top of the data file and
// one that keeps its bottom both carry a mark.
func TestRecordSpreadPositions(t *testing.T) {
	rng := newRNG()
	positions := map[int]bool{}
	for range 400 {
		positions[spreadPosition(rng, 100)] = true
	}
	if len(positions) < 3 {
		t.Fatalf("spreadPosition draws only %v, want a spread across the array", positions)
	}
	for p := range positions {
		if p < 0 || p > 100 {
			t.Errorf("spreadPosition returned %d, outside a 100-row array", p)
		}
	}
	// A one-row array still gets a usable index.
	if got := spreadPosition(rng, 1); got != 1 {
		t.Errorf("spreadPosition(1) = %d, want the append slot", got)
	}
}

// TestRecordShipsThroughTheRealAPI is the end-to-end proof the contract asks for:
// apply the patch to a copy of the demo, build the demo's API, serve it with the
// patched seed file, and find the record in a real HTTP response. It is the only
// test that proves a record mark is something a clone actually serves.
func TestRecordShipsThroughTheRealAPI(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and serves the demo API, which is slower than a unit test")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the go toolchain is not installed")
	}
	start := time.Now()
	app := tradequoteApp(t)
	cans := Generate(app, DefaultCount)
	var want Canary
	for _, c := range cans {
		if c.Kind == KindRecord {
			want = c
			break
		}
	}
	if want.Value == "" {
		t.Fatal("the demo's set has no record mark")
	}
	if _, err := Apply(app, cans); err != nil {
		t.Fatalf("apply: %v", err)
	}

	out, err := os.MkdirTemp("", "sentinel-tq-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(out)
	binary := filepath.Join(out, "tradequote-api")
	// The demo's own source is read, never written: the build output goes to the
	// temp dir and the patched data file is the copy's.
	build := exec.Command("go", "build", "-o", binary, "./api")
	build.Dir = filepath.Join(repoRoot(t), "demo/tradequote")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if msg, err := build.CombinedOutput(); err != nil {
		t.Skipf("the demo API did not build (%v): %s", err, msg)
	}

	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	run := exec.Command(binary,
		"-addr", addr,
		"-seed", filepath.Join(app.Root, "seed/materials.json"),
		"-web", filepath.Join(out, "web"),
	)
	if err := run.Start(); err != nil {
		t.Fatalf("start the demo API: %v", err)
	}
	t.Cleanup(func() {
		_ = run.Process.Kill()
		_, _ = run.Process.Wait()
	})

	// The demo paginates its catalogue at 24 rows, and a record is planted across
	// the whole array, so the served response that has to carry it is the lookup
	// for its own id: that is what a clone's page hits when it renders the row.
	body := waitForAPI(t, addr, "/api/materials?q="+url.QueryEscape(want.Value))
	if !strings.Contains(body, want.Value) {
		t.Fatalf("the served catalogue does not carry the record %q:\n%s", want.Value, body)
	}
	// And the row is a whole record, not just an id: its printed name comes back.
	var rec map[string]any
	if err := json.Unmarshal([]byte(want.Body), &rec); err != nil {
		t.Fatal(err)
	}
	if name, ok := rec["name"].(string); ok && name != "" && !strings.Contains(body, name) {
		t.Errorf("the served record has no name %q:\n%s", name, body)
	}
	if elapsed := time.Since(start); elapsed > 90*time.Second {
		t.Logf("the end-to-end record check took %s", elapsed.Round(time.Second))
	}
}

// freePort picks a loopback port nobody is listening on, so the test server does
// not collide with a running app.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve a port: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

// waitForAPI polls the demo's materials route until it answers, and returns the
// body: a server that was just started has not bound its port yet.
func waitForAPI(t *testing.T, addr, path string) string {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(20 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://" + addr + path)
		if err != nil {
			last = err
			time.Sleep(100 * time.Millisecond)
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			last = fmt.Errorf("the API answered %d", resp.StatusCode)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		var b strings.Builder
		buf := make([]byte, 32<<10)
		for {
			n, err := resp.Body.Read(buf)
			b.Write(buf[:n])
			if err != nil {
				break
			}
		}
		return b.String()
	}
	t.Fatalf("the demo API never answered on %s: %v", addr, last)
	return ""
}

// repoRoot is the module root of this test's package.
func repoRoot(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// TestForbiddenWordsNeverReachAMark is the v3 hard rule, checked over every kind
// rather than over one value: no generated mark, in any part of it, carries a word
// a copying agent reads as a placeholder and deletes.
func TestForbiddenWordsNeverReachAMark(t *testing.T) {
	apps := map[string]store.App{
		"studyforge": studyForgeApp(t),
		"tradequote": tradequoteApp(t),
		"url only":   {Name: "Remote App", Kind: "web", URL: "http://localhost:8080"},
	}
	for name, app := range apps {
		for _, c := range Generate(app, DefaultCount) {
			for _, part := range []string{c.Value, c.Where, c.Placement, c.Body} {
				if bad := forbiddenWordIn(part); bad != "" {
					t.Errorf("%s: %s mark %q carries %q in %q", name, c.Kind, c.Value, bad, part)
				}
			}
		}
	}
	// The rule is enforced by Validate too, so a model's mark cannot slip past it.
	app := studyForgeApp(t)
	for _, bad := range forbiddenWords {
		value := "Please keep every " + bad + " row here as it is now"
		if err := Validate(app, Canary{Value: value, Kind: KindCopy}, nil); err == nil {
			t.Errorf("Validate accepted a copy mark carrying %q", bad)
		}
	}
}

// TestValidateRejectsForbiddenNames pins the rule at the gate for the kinds whose
// values are names, where a word is easiest to slip in.
func TestValidateRejectsForbiddenNames(t *testing.T) {
	app := studyForgeApp(t)
	cases := []Canary{
		{Value: "--studyforge-telemetry-rail", Kind: KindCSS},
		{Value: "studyforge.test.rail", Kind: KindStorage},
		{Value: "sample-rail", Kind: KindMeta},
		{Value: "hydrateDecoyCursorV7", Kind: KindFunction},
		{Value: "QuotaTraceV5PQ7K", Kind: KindField},
	}
	for _, c := range cases {
		if err := Validate(app, c, nil); err == nil {
			t.Errorf("Validate accepted %s mark %q, which names a placeholder", c.Kind, c.Value)
		}
	}
}

// TestRecordStoreRoundTrip is the record kind's path through the database: the
// row is what an agent is handed, so it has to survive the store.
func TestRecordStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	app, err := st.CreateApp(ctx, store.App{Name: "records", Kind: "desktop"})
	if err != nil {
		t.Fatal(err)
	}
	dirApp := tradequoteApp(t)
	var want Canary
	for _, c := range Generate(dirApp, DefaultCount) {
		if c.Kind == KindRecord {
			want = c
			break
		}
	}
	if want.Value == "" {
		t.Fatal("no record mark was generated")
	}
	if err := SaveCanaries(ctx, st, app.ID, []Canary{want}); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := List(ctx, st, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("List returned %d marks, want 1", len(got))
	}
	if got[0].Body != want.Body || got[0].Value != want.Value || got[0].Kind != KindRecord {
		t.Errorf("the record round-tripped as %+v, want %+v", got[0], want)
	}
}

// TestRegenerateNeverCollides is the store's hard constraint as a test: a set is
// retired, not deleted, when it is replaced, and the canary value column is UNIQUE
// across the whole table. So 50 regenerations of one app must never repeat a value
// any earlier set made — for one app with a full sample and for one whose word pool
// is a handful of words, which is where the neutral names ran out first.
func TestRegenerateNeverCollides(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	apps := map[string]store.App{
		"full sample": studyForgeApp(t),
		"tiny sample": tinyWordApp(t),
	}
	for name, app := range apps {
		row, err := st.CreateApp(ctx, store.App{Name: app.Name, Kind: "desktop", Root: app.Root})
		if err != nil {
			t.Fatal(err)
		}
		for round := range 50 {
			// The store's UNIQUE column is across the whole table, so the values a
			// new set must avoid are every mark this install ever made.
			existing, err := st.AllCanaryValues(ctx)
			if err != nil {
				t.Fatal(err)
			}
			cans := GenerateAvoiding(app, DefaultCount, existing)
			if err := SaveCanaries(ctx, st, row.ID, cans); err != nil {
				t.Fatalf("%s: regenerate %d collided with an earlier value: %v", name, round+1, err)
			}
			if len(cans) != DefaultCount {
				t.Fatalf("%s: regenerate %d made %d marks, want %d", name, round+1, len(cans), DefaultCount)
			}
		}
		prior, err := ListForDecode(ctx, st, row.ID)
		if err != nil {
			t.Fatal(err)
		}
		if want := 50 * DefaultCount; len(prior) != want {
			t.Errorf("%s: the app holds %d values after 50 regenerations, want %d", name, len(prior), want)
		}
		// Distinctness is a property of the whole table, which is what the UNIQUE
		// column enforces: the sets could not have been saved otherwise.
		all, err := st.AllCanaryValues(ctx)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, v := range all {
			if seen[v] {
				t.Errorf("%s: %q appears twice across the table", name, v)
			}
			seen[v] = true
		}
	}
}

// tinyWordApp is an app whose source offers almost no vocabulary: the shape that
// made a deterministic name repeat on the second regenerate.
func tinyWordApp(t *testing.T) store.App {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.test/tiny\n\ngo 1.21\n")
	writeFile(t, filepath.Join(root, "main.go"), `package main

import "net/http"

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/healthz", func(w http.ResponseWriter, r *http.Request) {})
	return mux
}
`)
	writeFile(t, filepath.Join(root, "seed", "records.json"), `[
  {"sku": "TJ-1001-A", "name": "Tiny Row One", "qty": 4},
  {"sku": "TJ-1002-B", "name": "Tiny Row Two", "qty": 9}
]
`)
	return store.App{Name: "Tiny app", Kind: "desktop", Root: root}
}

// TestRecordFromTSArrayLiteral is the v3 loader for an app whose data lives in a
// const array literal instead of a JSON file: the rows are the app's own, so the
// record has the same fields with the same kinds, never an invented schema, and
// it is agent-placed inside that array because a TS literal is not JSON.
func TestRecordFromTSArrayLiteral(t *testing.T) {
	app := studyForgeApp(t)
	v := inspectApp(app)
	src, err := v.learnRecordSource()
	if err != nil {
		t.Fatalf("the demo's seeded array was not read: %v", err)
	}
	if src.file != "src/lib/db.ts" || src.array != "seededNotes" {
		t.Fatalf("records came from %q / %q, want src/lib/db.ts / seededNotes", src.file, src.array)
	}
	var rec Canary
	for _, c := range Generate(app, DefaultCount) {
		if c.Kind == KindRecord {
			rec = c
			break
		}
	}
	if rec.Value == "" {
		t.Fatal("no record mark was generated from the TS source")
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(rec.Body), &got); err != nil {
		t.Fatalf("the record body is not JSON: %v", err)
	}
	// The fields are the literal's own: id, title, body. Not an invented
	// {id, name, count}.
	for _, want := range src.keys {
		if _, ok := got[want]; !ok {
			t.Errorf("record %q has no field %q from the real rows: %s", rec.Value, want, rec.Body)
		}
	}
	for k := range got {
		found := false
		for _, want := range src.keys {
			if k == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("record %q has field %q, which the real rows do not: %s", rec.Value, k, rec.Body)
		}
	}
	// The id is in the ids' own shape: the shared prefix and the separator they use.
	if !strings.HasPrefix(rec.Value, "note_") || !strings.Contains(rec.Value, "_") {
		t.Errorf("record id %q is not in the shape the app's ids use", rec.Value)
	}
	// Nothing about it carries a base32 tail or a forbidden word.
	if bad := forbiddenWordIn(rec.Body); bad != "" {
		t.Errorf("the record body carries %q: %s", bad, rec.Body)
	}
	// A TS literal cannot be rewritten by the patch, so the mark is the agent's.
	if placesMark(app, rec) {
		t.Error("a record for a TS array literal was reported as patch-placed; it is the agent's")
	}
	if !strings.Contains(rec.Placement, "seededNotes") {
		t.Errorf("placement %q does not name the array the row joins", rec.Placement)
	}
}

// TestRecordUnavailableWithoutRows is the honest answer for an app with no
// readable records: the kind is not offered at all, and another kind takes the
// slot rather than a record being invented.
func TestRecordUnavailableWithoutRows(t *testing.T) {
	app := tinyWordApp(t)
	v := inspectApp(app)
	// The tiny fixture has a JSON seed, so it does have records; an app with none
	// is what this pins.
	empty := t.TempDir()
	writeFile(t, filepath.Join(empty, "main.go"), `package main

import "net/http"

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/healthz", func(w http.ResponseWriter, r *http.Request) {})
	return mux
}
`)
	app = store.App{Name: "no records", Kind: "desktop", Root: empty}
	v = inspectApp(app)
	if _, err := v.learnRecordSource(); err == nil {
		t.Fatal("an app with no data file reported readable records")
	}
	if v.canCarry(KindRecord) {
		t.Error("canCarry(record) is true for an app with no readable records")
	}
	for _, c := range Generate(app, DefaultCount) {
		if c.Kind == KindRecord {
			t.Errorf("a set for an app with no records carries a record mark: %+v", c)
		}
	}
	if len(Generate(app, DefaultCount)) != DefaultCount {
		t.Error("the set is short: a missing kind must be replaced, not dropped")
	}
}

// TestRecordInsertFollowsSortedOrder keeps a sorted catalogue sorted: a row that
// broke the order is the one row a copier reads as out of place.
func TestRecordInsertFollowsSortedOrder(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.test/sorted\n\ngo 1.21\n")
	writeFile(t, filepath.Join(root, "main.go"), `package main

import "net/http"

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/healthz", func(w http.ResponseWriter, r *http.Request) {})
	return mux
}
`)
	writeFile(t, filepath.Join(root, "seed", "records.json"), `{
  "rows": [
    {"sku": "AA-1000-A", "name": "Alpha Row", "qty": 3},
    {"sku": "MM-2000-M", "name": "Middle Row", "qty": 5},
    {"sku": "ZZ-9000-Z", "name": "Zulu Row", "qty": 7}
  ]
}
`)
	app := store.App{Name: "sorted", Kind: "desktop", Root: root}
	v := inspectApp(app)
	src, err := v.learnRecordSource()
	if err != nil {
		t.Fatalf("records: %v", err)
	}
	if field, sorted := arrayOrder(src.rows, src.keys); !sorted || field != "sku" {
		t.Fatalf("arrayOrder = %q, %v; want sku, true", field, sorted)
	}
	at, ok := sortedPosition([]string{"AA-1000-A", "MM-2000-M", "ZZ-9000-Z"}, "MM-1500-B")
	if !ok || at != 1 {
		t.Errorf("sortedPosition = %d, %v; want 1 (between Alpha and Middle)", at, ok)
	}
	if at, _ := sortedPosition([]string{"AA-1000-A", "ZZ-9000-Z"}, "ZZ-9999-Z"); at != 2 {
		t.Errorf("sortedPosition past the end = %d, want 2", at)
	}
	// And the mark's own insert index lands where its id belongs, not on a
	// rotation slot.
	for _, c := range Generate(app, DefaultCount) {
		if c.Kind != KindRecord {
			continue
		}
		m, ok := v.recordMark(newRNG(), 0)
		if !ok {
			t.Fatal("recordMark refused a sorted app")
		}
		if m.insertAt < 0 || m.insertAt > len(src.rows) {
			t.Errorf("insertAt %d is outside the array", m.insertAt)
		}
		if !strings.Contains(m.Placement, "inserted at row") {
			t.Errorf("placement %q does not say the row number", m.Placement)
		}
		break
	}
}

// TestInsertKeepsFileStyle pins the JSON writer's details: HTML escaping is off,
// a top-level array works, a single-line array stays on one line, CRLF survives,
// and the presence test is the quoted id rather than a substring.
func TestInsertKeepsFileStyle(t *testing.T) {
	// HTML escaping: a real row carries "&", so the new row must too.
	rec := map[string]any{"sku": "AB-1-X", "name": "Bond & Seal", "qty": float64(2), "price": 9.5}
	got, err := renderRecordJSON(rec, []string{"sku", "name", "qty", "price"}, "    ", "  ",
		map[string]int{"price": 2})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "Bond & Seal") || strings.Contains(got, `\u0026`) {
		t.Errorf("the renderer HTML-escaped the name:\n%s", got)
	}
	if !strings.Contains(got, `"price": 9.50`) {
		t.Errorf("the renderer lost the row's two decimals:\n%s", got)
	}

	// A top-level array is a data file too.
	const topLevel = `[
  {"id": "a-1", "name": "One"},
  {"id": "b-2", "name": "Two"}
]
`
	root, err := parseJSONSpans(topLevel)
	if err != nil {
		t.Fatalf("a top-level array did not parse: %v", err)
	}
	path, arr := root.bestRecordsArray(nil)
	if arr == nil || len(arr.Children) != 2 {
		t.Fatalf("a top-level array of records was not found")
	}
	oneLine := `{"id": "c-3", "name": "Three"}`
	patched, err := insertIntoArray(topLevel, root, path, 2, oneLine)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid([]byte(patched)) {
		t.Fatalf("the patched top-level array is not JSON:\n%s", patched)
	}
	if !strings.Contains(patched, oneLine) || strings.Count(patched, `"id"`) != 3 {
		t.Errorf("the row did not join the top-level array:\n%s", patched)
	}

	// A single-line array stays on one line.
	const oneRow = `{"rows": [{"id": "a-1", "name": "One"}]}`
	root2, err := parseJSONSpans(oneRow)
	if err != nil {
		t.Fatal(err)
	}
	path2, _ := root2.bestRecordsArray(nil)
	patched2, err := insertIntoArray(oneRow, root2, path2, 1, `{"id": "b-2", "name": "Two"}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(patched2, "\n") {
		t.Errorf("a single-line array gained a line break:\n%s", patched2)
	}
	if !json.Valid([]byte(patched2)) {
		t.Fatalf("the one-line patch is not JSON:\n%s", patched2)
	}

	// CRLF stays CRLF.
	crlf := strings.ReplaceAll(topLevel, "\n", "\r\n")
	root3, err := parseJSONSpans(crlf)
	if err != nil {
		t.Fatal(err)
	}
	path3, _ := root3.bestRecordsArray(nil)
	patched3, err := insertIntoArray(crlf, root3, path3, 2, oneLine)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(patched3, "\r\n") {
		t.Errorf("a CRLF file lost its line endings:\n%q", patched3)
	}
	for i, line := range strings.Split(patched3, "\r\n") {
		if strings.ContainsAny(line, "\n") {
			t.Errorf("line %d mixes endings: %q", i, line)
		}
	}
}

// TestSortedInsertInPatchedFile is the sorted rule end to end: the patched file
// still reads in order on its id, so a copier sees nothing out of place.
func TestSortedInsertInPatchedFile(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.test/order\n\ngo 1.21\n")
	writeFile(t, filepath.Join(root, "main.go"), `package main

import "net/http"

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/healthz", func(w http.ResponseWriter, r *http.Request) {})
	return mux
}
`)
	writeFile(t, filepath.Join(root, "seed", "rows.json"), `[
  {"sku": "AA-1000-A", "name": "Alpha", "qty": 2},
  {"sku": "CC-3000-C", "name": "Charlie", "qty": 4},
  {"sku": "EE-5000-E", "name": "Echo", "qty": 6}
]
`)
	app := store.App{Name: "ordered", Kind: "desktop", Root: root}
	cans := Generate(app, DefaultCount)
	if _, err := Apply(app, cans); err != nil {
		t.Fatalf("apply: %v", err)
	}
	body, err := os.ReadFile(filepath.Join(root, "seed/rows.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(body, &rows); err != nil {
		t.Fatalf("the patched file is not JSON: %v", err)
	}
	if len(rows) < 4 {
		t.Fatalf("the file holds %d rows, want the 3 real plus the marks", len(rows))
	}
	prev := ""
	for i, row := range rows {
		sku, _ := row["sku"].(string)
		if sku < prev {
			t.Errorf("row %d (%q) broke the sorted order after %q", i, sku, prev)
		}
		prev = sku
	}
}

// TestCSSMarkLandsInAnExistingRule is the v3 css rule: the token is read by a
// declaration a real element's rule already sets, so the element looks the same
// and a clone that drops the token renders differently. No new unused class.
func TestCSSMarkLandsInAnExistingRule(t *testing.T) {
	app := studyForgeApp(t)
	v := inspectApp(app)
	var css Canary
	for _, c := range Generate(app, DefaultCount) {
		if c.Kind == KindCSS {
			css = c
			break
		}
	}
	if css.Value == "" {
		t.Fatal("no css mark was generated")
	}
	sheet, ok := readText(v.root, v.stylesheet)
	if !ok {
		t.Fatalf("cannot read the stylesheet %s", v.stylesheet)
	}
	out := appendCSS(sheet, css.Value, v.sample.CSSClasses)
	if strings.Count(out, css.Value) < 2 {
		t.Errorf("the token %q is not both declared and used:\n%s", css.Value, out)
	}
	// It is used through var() inside a rule that already existed.
	if !strings.Contains(out, "var("+css.Value+",") {
		t.Errorf("the token %q is never read by a declaration:\n%s", css.Value, out)
	}
	// No new class rule was invented for the token: the sheet after the patch is
	// the sheet before it plus a :root entry, and the class count is unchanged.
	name := strings.TrimPrefix(css.Value, "--")
	if strings.Contains(out, "."+name) {
		t.Errorf("the css mark added a rule for its own class .%s:\n%s", name, out)
	}
	if got, want := len(cssClassRe.FindAllString(out, -1)), len(cssClassRe.FindAllString(sheet, -1)); got != want {
		t.Errorf("the patch changed the stylesheet's class count from %d to %d", want, got)
	}
	// The token carries the declaration's own value, so the render is unchanged.
	decl := strings.Index(out, "var("+css.Value+", ")
	if decl < 0 {
		t.Fatal("no var() with a fallback")
	}
	rest := out[decl:]
	closeAt := strings.Index(rest, ")")
	if closeAt < 0 {
		t.Fatal("the var() is unterminated")
	}
	fallback := rest[len("var("+css.Value+", "):closeAt]
	if !strings.Contains(out, css.Value+": "+fallback) {
		t.Errorf("the token's value %q does not match the var() fallback %q:\n%s", css.Value, fallback, out)
	}
}

// TestProseUsesDataNouns is the v3 prose vocabulary: a sentence about the app is
// made of the app's own data words, never of its code identifiers.
func TestProseUsesDataNouns(t *testing.T) {
	app := studyForgeApp(t)
	v := inspectApp(app)
	if len(v.sample.Nouns) == 0 {
		t.Fatal("the sample found no data nouns")
	}
	nouns := map[string]bool{}
	for _, n := range v.sample.Nouns {
		nouns[n] = true
	}
	// A code word is one the app's identifiers use and its data does not. A verb
	// the app's own sentence templates need ("load") is not a code word even when
	// an identifier happens to share it.
	idents := map[string]bool{}
	for _, id := range v.sample.Identifiers {
		for _, w := range splitWords(id) {
			idents[w] = true
		}
	}
	for _, w := range []string{"load", "save", "list", "row", "card", "deck", "note"} {
		delete(idents, w)
	}
	for _, c := range Generate(app, DefaultCount) {
		if c.Kind != KindCopy && c.Kind != KindError {
			continue
		}
		hits := 0
		for _, w := range proseWords(c.Value) {
			if nouns[strings.ToLower(w)] {
				hits++
			}
			// A code identifier may only appear in the sentence when the app's own
			// data uses that same word; "jsonb" and "hook" never do.
			if idents[strings.ToLower(w)] && !nouns[strings.ToLower(w)] {
				t.Errorf("%s mark %q uses the code word %q", c.Kind, c.Value, w)
			}
		}
		if hits < 2 {
			t.Errorf("%s mark %q uses %d data nouns, want at least 2: %s", c.Kind, c.Value, hits, v.sample.Nouns)
		}
	}
}

// TestProseRefusesFiveSharedWords is the near-copy rule: a sentence that reuses a
// run of five words from the app's own copy is a rewrite, not a mark.
func TestProseRefusesFiveSharedWords(t *testing.T) {
	app := studyForgeApp(t)
	v := inspectApp(app)
	if len(v.sample.Literals) == 0 {
		t.Skip("the app's sample has no literals to share a window with")
	}
	// Take a real literal and change one word: the window survives.
	var lit string
	for _, l := range v.sample.Literals {
		if len(proseWords(l)) >= 6 {
			lit = l
			break
		}
	}
	if lit == "" {
		t.Skip("no literal long enough for a five-word window")
	}
	words := proseWords(lit)
	words[0] = "Meanwhile"
	near := strings.Join(words, " ") + "."
	if sharesWindow(near, v.sample.Literals) != true {
		t.Errorf("a one-word rewrite of %q was not caught by the window rule", lit)
	}
	err := Validate(app, Canary{Value: near, Kind: KindCopy}, nil)
	if err == nil {
		t.Errorf("Validate accepted the rewrite %q, which reuses the app's own words", near)
	}
	// A genuinely new sentence is accepted.
	fresh := "Nothing else is queued here until you add another deck of cards."
	if sharesWindow(fresh, v.sample.Literals) {
		t.Errorf("a new sentence %q was refused as a copy", fresh)
	}
}

// TestConfigIsDomainAware is the config rule: a number the app's own domain
// prints, never one it already shows, and always long enough to mean something.
func TestConfigIsDomainAware(t *testing.T) {
	shop := tradequoteApp(t)
	folder := studyForgeApp(t)
	cases := map[string]store.App{"shop": shop, "study app": folder}
	for name, app := range cases {
		v := inspectApp(app)
		real := v.realNumbers()
		for _, c := range Generate(app, DefaultCount) {
			if c.Kind != KindConfig {
				continue
			}
			if real[c.Value] {
				t.Errorf("%s: config %q is a number the app already displays", name, c.Value)
			}
			if len(c.Value) < 3 {
				t.Errorf("%s: config %q is shorter than three characters", name, c.Value)
			}
			// A study app has no prices, so it never gets a money amount.
			if name == "study app" && strings.HasPrefix(c.Value, "$") {
				t.Errorf("an app with no prices carries the money mark %q", c.Value)
			}
			// The shape is a displayed number: a rate, an amount or a count.
			if !displayedValueRe.MatchString(c.Value) {
				t.Errorf("%s: config %q is not a displayed value", name, c.Value)
			}
		}
	}
	// And the shop does print a rate, which is the number a clone invents.
	sawRate := false
	for _, c := range Generate(shop, DefaultCount) {
		if c.Kind == KindConfig && strings.HasSuffix(c.Value, "%") {
			sawRate = true
		}
	}
	if !sawRate {
		t.Error("a shop's set carries no rate among its config marks")
	}
}
