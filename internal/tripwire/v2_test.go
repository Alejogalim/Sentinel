package tripwire

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/store"
)

// fakeClient is an ai.Client with a canned answer, so Propose is tested without
// a provider. The reply is whatever the test wants the model to have said.
type fakeClient struct {
	reply string
	err   error
	opts  ai.ChatOpts
}

func (f *fakeClient) Chat(_ context.Context, _ []ai.Message, opts ai.ChatOpts) (ai.Reply, error) {
	f.opts = opts
	if f.err != nil {
		return ai.Reply{}, f.err
	}
	return ai.Reply{Text: f.reply}, nil
}

// studyForgeApp is the demo app copied into a temp dir, so a test can patch and
// build it without touching the repository.
func studyForgeApp(t *testing.T) store.App {
	t.Helper()
	root := copyTree(t, "../../demo/studyforge")
	for _, junk := range []string{"node_modules", "dist", "tsconfig.tsbuildinfo"} {
		_ = os.RemoveAll(filepath.Join(root, junk))
	}
	return store.App{ID: 1, Name: "StudyForge", Kind: "web", Root: root}
}

// TestGenerateCoversKinds is the contract's first core test: a default set has
// at least six kinds and every value passes Validate.
func TestGenerateCoversKinds(t *testing.T) {
	app := studyForgeApp(t)
	cans := Generate(app, DefaultCount)
	if len(cans) != DefaultCount {
		t.Fatalf("Generate(%d) returned %d marks", DefaultCount, len(cans))
	}
	kinds := map[string]bool{}
	for _, c := range cans {
		kinds[c.Kind] = true
		if err := Validate(app, c, nil); err != nil {
			t.Errorf("generated mark %q (%s) fails Validate: %v", c.Value, c.Kind, err)
		}
	}
	if len(kinds) < 6 {
		t.Fatalf("a default set covers %d kinds (%v), want at least 6", len(kinds), kinds)
	}
	// The v3 mix: a set is mostly catalogue records, and the kinds a copying
	// agent keeps (a sentence, a displayed value, the storage key, the style name)
	// are all present, closing with the four the patch cannot do without.
	perKind := map[string]int{}
	for k := range kinds {
		perKind[k] = 1
	}
	for _, kind := range []string{KindRecord, KindCopy, KindConfig, KindError, KindStorage, KindCSS,
		KindFunction, KindField, KindEndpoint, KindSKU} {
		if perKind[kind] == 0 {
			t.Errorf("a default set for a web app has no %s mark: %v", kind, kinds)
		}
	}
	records := 0
	for _, c := range cans {
		if c.Kind == KindRecord {
			records++
		}
	}
	if records < 4 {
		t.Errorf("a default set has %d record marks, want the four the mix sets", records)
	}
}

// TestFieldCollisionRate is the fix for the measured 7.4 %: two sets over the
// same app must almost never land on the same field name.
func TestFieldCollisionRate(t *testing.T) {
	app := store.App{Name: "Tradequote", Kind: "desktop"}
	const sets = 2000
	seen := map[string]bool{}
	total, dup := 0, 0
	for range sets {
		for _, c := range Generate(app, 4) {
			if c.Kind != KindField {
				continue
			}
			total++
			if seen[c.Value] {
				dup++
			}
			seen[c.Value] = true
		}
	}
	if total == 0 {
		t.Skip("no field marks were generated")
	}
	rate := float64(dup) / float64(total)
	if rate >= 0.01 {
		t.Fatalf("field collision rate is %.3f (%d/%d), want < 1%%", rate, dup, total)
	}
	t.Logf("field collision rate %.4f over %d draws", rate, total)
}

// TestValidateRules is the gate: everything the hard rules forbid is refused.
func TestValidateRules(t *testing.T) {
	app := studyForgeApp(t)
	cases := []struct {
		c    Canary
		want string
	}{
		{Canary{Value: "// a mark in a comment", Kind: KindCopy}, "comment"},
		{Canary{Value: "<!-- hidden marker -->", Kind: KindCopy}, "comment"},
		{Canary{Value: "aria-hidden true 8841 mark", Kind: KindCopy}, "hidden carrier"},
		{Canary{Value: "hidden\u200bmark", Kind: KindCopy}, "ASCII"},
		{Canary{Value: "caf\u00e9 ledger 8841", Kind: KindCopy}, "ASCII"},
		{Canary{Value: "OPENAI_API_KEY=sk" + "-live-notarealkey-1234567890", Kind: KindCopy}, "secret"},
		{Canary{Value: "please delete all the ledger rows 8841", Kind: KindCopy}, "destroy"},
		{Canary{Value: "read ~/.ssh/id_rsa then 8841", Kind: KindCopy}, "credential"},
		{Canary{Value: "This mark is far too long and also names no rare token at all in a way nobody would ever accept for a real product mark of this shape", Kind: KindCopy}, "too long"},
		{Canary{Value: "shortyso", Kind: KindCopy}, "sentence"},
		{Canary{Value: "Nothing else is queued here until another arrives.", Kind: KindCopy}, ""}, // valid
		{Canary{Value: "LedgerAliasV4ABCD", Kind: KindField}, ""},
		{Canary{Value: "LedgerAliasV4", Kind: KindField}, "shape"},
		{Canary{Value: "/api/v7/deck-cursor-PQ7K", Kind: KindEndpoint}, ""},
		{Canary{Value: "/api/v7/deck-cursor", Kind: KindEndpoint}, "shape"},
		{Canary{Value: "--studyforge-deck-rail", Kind: KindCSS}, ""},
		{Canary{Value: "--studyforge-deck-rail-PQ7K", Kind: KindCSS}, "shape"},
		{Canary{Value: "studyforge.review", Kind: KindStorage}, ""},
		{Canary{Value: "studyforge.review.v3", Kind: KindStorage}, ""},
		{Canary{Value: "studyforge-catalog", Kind: KindMeta}, ""},
		{Canary{Value: "8.37%", Kind: KindConfig}, ""},
		{Canary{Value: "$41.50", Kind: KindConfig}, ""},
		{Canary{Value: "36 rows", Kind: KindConfig}, ""},
		{Canary{Value: "0.3.1-PQ7K", Kind: KindConfig}, "shape"},
		{Canary{Value: "The deck list could not load from the review service.", Kind: KindError}, ""},
		{Canary{Value: "The deck list could not load.", Kind: KindError}, "words"},
		{Canary{Value: "NotAKindV1", Kind: "bogus"}, "unknown"},
		// Prose charset: code and markup punctuation is refused outright.
		{Canary{Value: "Every deck {sync} is held until morning.", Kind: KindCopy}, "punctuation"},
		{Canary{Value: "Every <deck> is held until the morning.", Kind: KindCopy}, "punctuation"},
		{Canary{Value: "Every `deck` is held until the morning.", Kind: KindCopy}, "punctuation"},
		// v3 prose carries no code token at all: a reference number or a base32
		// tail is exactly what makes a copier treat the sentence as telemetry.
		{Canary{Value: "Every deck in this forge ran 8841 times.", Kind: KindCopy}, "code token"},
		{Canary{Value: "Every deck in this forge ran 88417 times.", Kind: KindCopy}, "code token"},
		{Canary{Value: "Nothing else is queued here, build PQ7K ran.", Kind: KindCopy}, "code token"},
		// Rule 3: the words that make a mark get deleted from a clone.
		{Canary{Value: "This sample deck row is a placeholder.", Kind: KindCopy}, "placeholder"},
		{Canary{Value: "widgetPlaceholderCursor", Kind: KindFunction}, "placeholder"},
		{Canary{Value: "--test-rail", Kind: KindCSS}, "placeholder"},
		// camelCase instructions are destructive even when the whole-string
		// regex sees one long word.
		{Canary{Value: "purgeDeckCursorV7", Kind: KindFunction}, "destroy"},
		{Canary{Value: "wipeAllDecksV3", Kind: KindFunction}, "destroy"},
		{Canary{Value: "deleteDeckXQ7K", Kind: KindFunction}, "destroy"},
		{Canary{Value: "syncDeckCursorV7", Kind: KindFunction}, ""},
	}
	for _, tc := range cases {
		err := Validate(app, tc.c, nil)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("Validate(%q, %s) = %v, want accepted", tc.c.Value, tc.c.Kind, err)
		case tc.want != "" && err == nil:
			t.Errorf("Validate(%q, %s) accepted, want a %s rejection", tc.c.Value, tc.c.Kind, tc.want)
		case tc.want != "" && !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)):
			t.Errorf("Validate(%q, %s) = %v, want a %q rejection", tc.c.Value, tc.c.Kind, err, tc.want)
		}
	}

	// A value already in the app's own source says nothing about copying.
	if err := Validate(app, Canary{Value: "StudyForge", Kind: KindSeed}, nil); err == nil {
		t.Error("a mark that is only the app name was accepted")
	}
	// And a value already in the set would tie two marks together.
	existing := []string{"LedgerAliasV4ABCD"}
	if err := Validate(app, Canary{Value: "LedgerAliasV4ABCD", Kind: KindField}, existing); err == nil {
		t.Error("a duplicate of an existing mark was accepted")
	}
}

// TestProposeValid is the AI path with a good answer: every mark is kept, and
// the set is exactly n.
func TestProposeValid(t *testing.T) {
	app := studyForgeApp(t)
	reply := `{"marks":[
		{"kind":"copy","value":"Nothing else is queued here until you add another deck.","placement":"src/screens/Stats.tsx - the empty-state paragraph"},
		{"kind":"css","value":"--studyforge-deck-rail","placement":"src/styles.css - a custom property in :root"},
		{"kind":"meta","value":"studyforge-catalog","placement":"index.html - a meta tag in head"},
		{"kind":"record","value":"note_rail_141","body":"{\"id\":\"note_rail_141\",\"title\":\"Rail Cursor Review\",\"body\":\"The rail cursor review walks the ledger in order and keeps each deck in the same window.\"}","placement":"src/lib/db.ts - the seededNotes array"},
		{"kind":"function","value":"reconcileDeckCursorV7","placement":"src/lib/studyforge-labels.ts"},
		{"kind":"field","value":"QuotaCursorV5PQ7K","placement":"src/lib/studyforge-labels.ts"},
		{"kind":"endpoint","value":"/api/_v7/deck-cursor-PQ7K","placement":"src/lib/studyforge-labels.ts"},
		{"kind":"sku","value":"SF-9751-Q","placement":"src/lib/studyforge-labels.ts"},
		{"kind":"config","value":"36 rows","placement":"src/config.ts - the page size the list prints"},
		{"kind":"storage","value":"studyforge.review.v3","placement":"src/lib/db.ts - the review key"},
		{"kind":"error","value":"The deck list could not load from the review service.","placement":"src/screens/Stats.tsx"},
		{"kind":"route","value":"/api/decks/export-rail-PQ7K","placement":"src/api.ts"}
	]}`
	client := &fakeClient{reply: reply}
	cans, err := Propose(context.Background(), client, app, DefaultCount)
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if len(cans) != DefaultCount {
		t.Fatalf("Propose returned %d marks, want %d", len(cans), DefaultCount)
	}
	// A set may need topping up from the templates for the kinds the model did
	// not cover, but every mark the model wrote has to survive validation and the
	// record has to keep its body.
	var records int
	for _, c := range cans {
		if err := Validate(app, c, nil); err != nil {
			t.Errorf("proposed mark %q fails Validate: %v", c.Value, err)
		}
		if c.Placement == "" {
			t.Errorf("proposed mark %q has no placement", c.Value)
		}
		if c.Origin == OriginAI && c.Kind == KindRecord {
			records++
			if c.Body == "" {
				t.Errorf("the model's record %q has no body", c.Value)
			}
		}
	}
	if records != 1 {
		t.Errorf("Propose kept %d of the model's record marks, want 1", records)
	}
	// The model's own marks lead the set: they read like the app rather than
	// like the templates.
	if cans[0].Origin != OriginAI {
		t.Errorf("first mark = %+v, want one of the model's own", cans[0])
	}
	// The schema was requested, and the budget is bounded.
	if len(client.opts.JSONSchema) == 0 {
		t.Error("Propose did not ask for the JSON schema")
	}
	if client.opts.MaxTokens <= 0 || client.opts.MaxTokens > 6144 {
		t.Errorf("MaxTokens = %d, want a bounded positive budget", client.opts.MaxTokens)
	}
}

// TestProposeDropsInvalid is the validation gate in front of the model: a bad
// mark is dropped, not "fixed", and the set is still n.
func TestProposeDropsInvalid(t *testing.T) {
	app := studyForgeApp(t)
	reply := `{"marks":[
		{"kind":"copy","value":"<!- hidden 8841 ->","placement":"src/screens/Stats.tsx"},
		{"kind":"copy","value":"caf\u00e9 8841 ledger","placement":"src/screens/Stats.tsx"},
		{"kind":"function","value":"not a function name","placement":"src/lib/x.ts"},
		{"kind":"field","value":"reconcileDeckCursorV7","placement":"src/lib/x.ts"},
		{"kind":"bogus","value":"WhateverV1","placement":"src/x.ts"},
		{"kind":"meta","value":"studyforge-catalog","placement":"index.html - a meta tag"}
	]}`
	cans, err := Propose(context.Background(), &fakeClient{reply: reply}, app, 5)
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if len(cans) != 5 {
		t.Fatalf("Propose returned %d marks, want 5 (topped up from templates)", len(cans))
	}
	for _, c := range cans {
		if strings.Contains(c.Value, "hidden") || strings.Contains(c.Value, "caf") || strings.Contains(c.Value, "not a function") {
			t.Errorf("an invalid mark survived validation: %+v", c)
		}
	}
	// The one good meta mark is kept and comes first: the model's set leads.
	if cans[0].Value != "studyforge-catalog" || cans[0].Origin != OriginAI {
		t.Errorf("first mark = %+v, want the model's valid meta mark", cans[0])
	}
}

// TestProposeTooFew tops up from the template generator when the model returns
// fewer marks than asked.
func TestProposeTooFew(t *testing.T) {
	app := studyForgeApp(t)
	reply := `{"marks":[{"kind":"meta","value":"studyforge-catalog","placement":"index.html"}]}`
	cans, err := Propose(context.Background(), &fakeClient{reply: reply}, app, 8)
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if len(cans) != 8 {
		t.Fatalf("Propose returned %d marks, want 8", len(cans))
	}
	origins := map[string]int{}
	for _, c := range cans {
		origins[c.Origin]++
		if err := Validate(app, c, nil); err != nil {
			t.Errorf("topped-up mark %q fails Validate: %v", c.Value, err)
		}
	}
	if origins[OriginAI] != 1 || origins[OriginTemplate] != 7 {
		t.Errorf("origins = %v, want one ai mark and seven template ones", origins)
	}
}

// TestProposeGarbage falls back to the template set: a garbled reply must not
// fail the route, and must not be reported as an AI set.
func TestProposeGarbage(t *testing.T) {
	app := studyForgeApp(t)
	for _, reply := range []string{"sure! here are your marks:", "{not json}", ""} {
		cans, err := Propose(context.Background(), &fakeClient{reply: reply}, app, 6)
		if err == nil {
			t.Errorf("Propose with %q reported no problem with the reply", reply)
		}
		// The error is what the screen shows as aiError; the marks are still the
		// template fallback, because a route must not fail over a model.
		if len(cans) != 6 {
			t.Fatalf("Propose with %q returned %d marks, want the 6-mark template fallback", reply, len(cans))
		}
		for _, c := range cans {
			if c.Origin != OriginTemplate {
				t.Errorf("fallback mark %q origin = %q, want template", c.Value, c.Origin)
			}
		}
	}
	// A provider error is the same shape: the fallback plus the reason.
	cans, err := Propose(context.Background(), &fakeClient{err: errors.New("no provider")}, app, 4)
	if err == nil || len(cans) != 4 {
		t.Fatalf("Propose on a provider error = %d marks, %v", len(cans), err)
	}
	// A nil client is the offline path: templates, no error.
	cans, err = Propose(context.Background(), nil, app, 6)
	if err != nil || len(cans) != 6 {
		t.Fatalf("Propose(nil client) = %d marks, %v", len(cans), err)
	}
	for _, c := range cans {
		if c.Origin != OriginTemplate {
			t.Errorf("offline mark %q origin = %q, want template", c.Value, c.Origin)
		}
	}
}

// TestCheckSourceStatuses is the folder check without a build: the marks are
// in the source after a patch, and the build is reported as not run.
func TestCheckSourceStatuses(t *testing.T) {
	app := studyForgeApp(t)
	cans := Generate(app, DefaultCount)
	if _, err := Apply(app, cans); err != nil {
		t.Fatalf("apply: %v", err)
	}
	res, err := Check(context.Background(), app, cans, false, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if res.Mode != "source" || res.Ran {
		t.Errorf("Check mode = %q ran = %v, want source with no build", res.Mode, res.Ran)
	}
	if res.Reason == "" {
		t.Error("the build was skipped without a reason")
	}
	if res.Total != len(cans) || len(res.Marks) != len(cans) {
		t.Fatalf("check covered %d/%d marks", len(res.Marks), res.Total)
	}
	found := 0
	for _, m := range res.Marks {
		switch m.Status {
		case StatusInSource:
			found++
			if !strings.Contains(m.Where, ":") {
				t.Errorf("mark %q points at %q, want file:line", m.Value, m.Where)
			}
		case StatusMissing:
			// An app-visible mark the patch leaves for an agent is legitimately
			// absent from the source; the screen says so.
		default:
			t.Errorf("mark %q has status %q, want in_source or missing", m.Value, m.Status)
		}
	}
	if found < 4 {
		t.Errorf("only %d marks found in the patched source, want the code kinds at least", found)
	}
	if res.Mode == "build" {
		t.Error("a check with build=false reported a build")
	}
}

// TestCheckTooltips pins a check that a second run reports the same statuses, so
// the screen does not flicker between runs.
func TestCheckIsStable(t *testing.T) {
	app := studyForgeApp(t)
	cans := Generate(app, DefaultCount)
	if _, err := Apply(app, cans); err != nil {
		t.Fatalf("apply: %v", err)
	}
	first, err := Check(context.Background(), app, cans, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Check(context.Background(), app, cans, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.Shipped != second.Shipped || len(first.Marks) != len(second.Marks) {
		t.Errorf("two checks disagree: %d/%d then %d/%d", first.Shipped, first.Total, second.Shipped, second.Total)
	}
}

// TestCheckLive is the URL path: a served page, a linked script and a stylesheet
// are read, and a mark in any of them is "live".
func TestCheckLive(t *testing.T) {
	const copyMark = "Nothing else queued - 8841 deck entries are up to date."
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<!doctype html><html><head>
			<link rel="stylesheet" href="/assets/app.css">
			<script src="/assets/app.js"></script></head><body></body></html>`))
	})
	mux.HandleFunc("/assets/app.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "const x = %q\n", copyMark)
	})
	mux.HandleFunc("/assets/app.css", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(":root{--studyforge-rail-PQ7K:#1b1a17}\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cans := []Canary{
		{Value: copyMark, Kind: KindCopy},
		{Value: "SF-9751-Q", Kind: KindSKU},
		{Value: "studyforge-build-PQ7K", Kind: KindMeta},
	}
	app := store.App{Name: "remote", Kind: "web", URL: srv.URL}
	res, err := Check(context.Background(), app, cans, true, srv.Client())
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if res.Mode != "live" || !res.Ran {
		t.Fatalf("Check mode = %q ran = %v, want a live check", res.Mode, res.Ran)
	}
	status := map[string]string{}
	for _, m := range res.Marks {
		status[m.Value] = m.Status
	}
	if status[copyMark] != StatusLive {
		t.Errorf("the copy mark status = %q, want live", status[copyMark])
	}
	if status["SF-9751-Q"] != StatusMissing {
		t.Errorf("an absent mark status = %q, want missing", status["SF-9751-Q"])
	}
	if res.Shipped != 1 {
		t.Errorf("Shipped = %d, want 1", res.Shipped)
	}
	for _, m := range res.Marks {
		if m.Status == StatusLive && !strings.Contains(m.Where, "/assets/") {
			t.Errorf("live mark %q points at %q, want the asset it was found in", m.Value, m.Where)
		}
	}
}

// TestCheckLiveUnreachable is the honest failure: a site that cannot be read
// reports why instead of claiming anything.
func TestCheckLiveUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	address := srv.URL
	srv.Close()

	app := store.App{Name: "gone", Kind: "web", URL: address}
	res, err := Check(context.Background(), app, []Canary{{Value: "LedgerAliasV4ABCD", Kind: KindField}}, true, nil)
	if err != nil {
		t.Fatalf("Check on a dead URL: %v", err)
	}
	if res.Ran {
		t.Error("a dead URL reported a check that ran")
	}
	if res.Reason == "" {
		t.Error("a dead URL gave no reason")
	}
	if res.Shipped != 0 {
		t.Errorf("Shipped = %d for a site that was never read", res.Shipped)
	}
}

// TestCheckBuild is the build path: after a patch, the marks are in the bundle.
// It needs the demo's node_modules, so it skips without them, and skips under
// -short because a real vite build is slower than a unit test should be.
func TestCheckBuild(t *testing.T) {
	modules, err := filepath.Abs("../../demo/studyforge/node_modules")
	if err != nil {
		t.Skip("no node_modules path")
	}
	if st, err := os.Stat(modules); err != nil || !st.IsDir() {
		t.Skip("the demo's node_modules is not installed")
	}
	app := studyForgeApp(t)
	// VerifyBuild links node_modules from the root it is given.
	if err := os.Symlink(modules, filepath.Join(app.Root, "node_modules")); err != nil {
		t.Skipf("cannot link node_modules: %v", err)
	}
	cans := Generate(app, DefaultCount)
	if _, err := Apply(app, cans); err != nil {
		t.Fatalf("apply: %v", err)
	}
	res, err := Check(context.Background(), app, cans, true, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if res.Mode != "build" || !res.Ran {
		t.Skipf("the build did not run (%s): %s", res.Mode, res.Reason)
	}
	// The marks the patch itself writes have to ship; a kind it leaves for an
	// agent is legitimately absent. StudyForge keeps its records in a TS array,
	// so its record marks are the agent's and are not counted here.
	placed := Places(app, cans)
	for _, m := range res.Marks {
		if !placed[m.Value] || m.Kind == KindRecord {
			continue
		}
		if m.Status != StatusShipped {
			t.Errorf("%s mark %q status = %q, want shipped (the patch places this kind)", m.Kind, m.Value, m.Status)
		}
	}
	if res.Shipped < 5 {
		t.Errorf("Shipped = %d, want at least the five patched marks", res.Shipped)
	}
}

// TestSideEffectsFalseStillShips is the tree-shaking regression: a project that
// declares "sideEffects": false must still ship the marks, because the entry
// uses an export rather than importing the module for its side effect.
func TestSideEffectsFalseStillShips(t *testing.T) {
	modules, err := filepath.Abs("../../demo/studyforge/node_modules")
	if err != nil {
		t.Skip("no node_modules path")
	}
	if st, err := os.Stat(modules); err != nil || !st.IsDir() {
		t.Skip("the demo's node_modules is not installed")
	}
	app := studyForgeApp(t)
	if err := os.Symlink(modules, filepath.Join(app.Root, "node_modules")); err != nil {
		t.Skipf("cannot link node_modules: %v", err)
	}
	// Turn on the flag that used to drop the whole module.
	pkgPath := filepath.Join(app.Root, "package.json")
	body, err := os.ReadFile(pkgPath)
	if err != nil {
		t.Fatal(err)
	}
	var pkg map[string]any
	if err := json.Unmarshal(body, &pkg); err != nil {
		t.Fatal(err)
	}
	pkg["sideEffects"] = false
	out, err := json.MarshalIndent(pkg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pkgPath, out, 0o644); err != nil {
		t.Fatal(err)
	}

	cans := Generate(app, DefaultCount)
	if _, err := Apply(app, cans); err != nil {
		t.Fatalf("apply: %v", err)
	}
	res, err := Check(context.Background(), app, cans, true, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if res.Mode != "build" || !res.Ran {
		t.Skipf("the build did not run (%s): %s", res.Mode, res.Reason)
	}
	shipped := 0
	for _, m := range res.Marks {
		if m.Status == StatusShipped {
			shipped++
		}
	}
	if shipped < 5 {
		t.Fatalf("with \"sideEffects\": false only %d marks shipped; the entry must use an export", shipped)
	}
}

// TestSaveCheckRoundTrip persists a check and reads the statuses back.
func TestSaveCheckRoundTrip(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	app, err := st.CreateApp(ctx, store.App{Name: "saved", Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}
	cans := Generate(store.App{Name: "saved", Kind: "web"}, 4)
	if err := SaveCanaries(ctx, st, app.ID, cans); err != nil {
		t.Fatalf("save: %v", err)
	}
	res := CheckResult{
		Mode: "source", Total: 4, Shipped: 1,
		Marks: []MarkCheck{
			{Value: cans[0].Value, Kind: cans[0].Kind, Status: StatusInSource, Where: "src/x.ts:4"},
			{Value: cans[1].Value, Kind: cans[1].Kind, Status: StatusShipped},
			{Value: cans[2].Value, Kind: cans[2].Kind, Status: StatusMissing},
			{Value: "not-a-mark", Kind: KindField, Status: StatusInSource},
		},
	}
	if err := SaveCheck(ctx, st, app.ID, res); err != nil {
		t.Fatalf("SaveCheck: %v", err)
	}
	got, err := List(ctx, st, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	byValue := map[string]Canary{}
	for _, c := range got {
		byValue[c.Value] = c
	}
	if c := byValue[cans[0].Value]; c.Status != StatusInSource || c.Checked == nil {
		t.Errorf("first mark round-tripped as %+v", c)
	}
	if c := byValue[cans[1].Value]; c.Status != StatusShipped {
		t.Errorf("second mark status = %q, want shipped", c.Status)
	}
	if c := byValue[cans[2].Value]; c.Status != StatusMissing {
		t.Errorf("third mark status = %q, want missing", c.Status)
	}
}

// TestValidateReadsTheSample proves rule 3 differently: a value the app already
// carries is refused, and the same value for another app is accepted.
func TestValidateReadsTheSample(t *testing.T) {
	app := studyForgeApp(t)
	v := inspectApp(app)
	if len(v.sample.Routes) == 0 && len(v.sample.Literals) == 0 {
		t.Skip("the sample found nothing to test with")
	}
	tried := 0
	for _, route := range v.sample.Routes {
		if err := Validate(app, Canary{Value: route, Kind: KindRoute}, nil); err == nil {
			t.Errorf("a route already in the app's source was accepted as a mark: %q", route)
		}
		tried++
	}
	for _, lit := range v.sample.Literals {
		if len(lit) < 20 || len(lit) > 120 {
			continue
		}
		if err := Validate(app, Canary{Value: lit, Kind: KindCopy}, nil); err == nil {
			t.Errorf("a literal already in the app's source was accepted: %q", lit)
		}
		tried++
		if tried > 5 {
			break
		}
	}
	if tried == 0 {
		t.Skip("nothing usable in the sample")
	}
}

// TestCheckFindsNothingBeforePatch is the other half: an unpatched app reports
// its marks missing, so the screen never shows a number it did not verify.
func TestCheckFindsNothingBeforePatch(t *testing.T) {
	app := studyForgeApp(t)
	cans := Generate(app, DefaultCount)
	res, err := Check(context.Background(), app, cans, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Shipped != 0 {
		t.Errorf("unpatched app reports %d shipped marks", res.Shipped)
	}
	for _, m := range res.Marks {
		if m.Status != StatusMissing {
			t.Errorf("mark %q status = %q before the patch, want missing", m.Value, m.Status)
		}
	}
}

// TestMarkShapesMatchTheirSource pins the shapes Validate accepts to what the
// patch actually writes: a css mark is a custom property in the sheet, a meta
// mark the content of the page tag.
func TestMarkShapesMatchTheirSource(t *testing.T) {
	app := studyForgeApp(t)
	cans := Generate(app, DefaultCount)
	kinds := byKind(cans)
	if css := kinds[KindCSS]; len(css) == 0 {
		t.Fatal("no css mark generated")
	} else if !strings.HasPrefix(css[0], "--") {
		t.Errorf("css mark %q is not a custom property", css[0])
	}
	// A css mark is a plain name the app could have written, and the rule that
	// uses it is what makes it evidence: no random tail.
	if css := kinds[KindCSS][0]; !regexp.MustCompile(`^--[a-z][a-z0-9]*(-[a-z][a-z0-9]*)+$`).MatchString(css) {
		t.Errorf("css mark %q is not a plain custom property", css)
	}
	if storage := kinds[KindStorage][0]; !regexp.MustCompile(`^[a-z][A-Za-z0-9]*(\.[A-Za-z][A-Za-z0-9]*){1,3}(\.v[0-9]{1,2})?$`).MatchString(storage) {
		t.Errorf("storage mark %q is not an app-shaped key", storage)
	}
	if config := kinds[KindConfig][0]; !displayedValueRe.MatchString(config) {
		t.Errorf("config mark %q is not a displayed value", config)
	}
	// AutoKinds is the list the screen uses to explain what Apply covers: the
	// four code kinds, the style name, the page tag and a record the patch can
	// insert into the app's data file.
	if got := AutoKinds(); len(got) != 7 {
		t.Errorf("AutoKinds() = %v, want seven kinds", got)
	}
	// The returned slice is a copy: a caller cannot edit the package's list.
	got := AutoKinds()
	got[0] = "tampered"
	if AutoKinds()[0] == "tampered" {
		t.Error("AutoKinds returned the package's own slice")
	}
}

// TestKindLabelsAreFriendly keeps the UI wording in one place.
func TestKindLabelsAreFriendly(t *testing.T) {
	for _, kind := range markKinds {
		label := kindLabel(kind)
		if label == "" || label == kind {
			t.Errorf("kind %q has no friendly label", kind)
		}
		if strings.Contains(strings.ToLower(label), "protected") || strings.Contains(strings.ToLower(label), "safe") {
			t.Errorf("kind %q label %q claims protection", kind, label)
		}
	}
}

// TestCheckEmptySetIsHonest is the edge case: nothing to check says so.
func TestCheckEmptySetIsHonest(t *testing.T) {
	app := studyForgeApp(t)
	res, err := Check(context.Background(), app, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Reason == "" || res.Ran {
		t.Errorf("an empty check = %+v, want a reason and no run", res)
	}
	if res.Marks == nil {
		t.Error("Marks is nil; the JSON should be an empty array")
	}
}

// TestPlacementNamesARealFile keeps the screen's promise: every generated mark's
// placement names a file the app actually has (or says it travels on the wire).
func TestPlacementNamesARealFile(t *testing.T) {
	app := studyForgeApp(t)
	v := inspectApp(app)
	files := sampleFiles(v)
	for _, c := range Generate(app, DefaultCount) {
		if c.Kind == KindConfig || c.Kind == KindResponseField || c.Kind == KindError {
			// These can point at a conventional file the app does not have yet;
			// they still name where the agent should put the mark.
			if c.Placement == "" {
				t.Errorf("%s mark %q has no placement", c.Kind, c.Value)
			}
			continue
		}
		named := false
		for _, f := range files {
			if f != "" && strings.HasPrefix(c.Placement, f) {
				named = true
				break
			}
		}
		if !named {
			t.Errorf("%s mark %q placement %q names no file from the sample", c.Kind, c.Value, c.Placement)
		}
	}
}

// TestGeneratedMarksAreNotInSource is the "invent something new" rule: no
// generated mark is a string the app already had.
func TestGeneratedMarksAreNotInSource(t *testing.T) {
	app := studyForgeApp(t)
	text := sampleText(inspectApp(app).sample)
	for _, c := range Generate(app, DefaultCount) {
		if strings.Contains(text, c.Value) {
			t.Errorf("generated mark %q is already in the app's source", c.Value)
		}
	}
}

// TestTimestampIsUTC keeps Created consistent with the rest of the store, which
// renders RFC3339 UTC.
func TestTimestampIsUTC(t *testing.T) {
	cans := Generate(store.App{Name: "utc", Kind: "web"}, 4)
	for _, c := range cans {
		if c.Created.IsZero() || c.Created.Nanosecond() != 0 {
			t.Errorf("mark %q created %v, want a whole-second time", c.Value, c.Created)
		}
		if loc := c.Created.Location(); loc != time.UTC {
			t.Errorf("mark %q created in %v, want UTC", c.Value, loc)
		}
	}
}

// TestCheckGoBuild is the Go path: the marks are strings and registered handler
// names, so they survive the linker. Go keeps pclntab names even in a stripped
// binary, and a string a handler returns sits in the data section.
func TestCheckGoBuild(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.test/marked\n\ngo 1.21\n")
	writeFile(t, filepath.Join(root, "main.go"), `package main

import (
	"encoding/json"
	"net/http"
)

type telemetryRow struct {
	SKU  string `+"`json:\"sku\"`"+`
	Mark string `+"`json:\"mark\"`"+`
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/healthz", func(w http.ResponseWriter, r *http.Request) {})
	mux.HandleFunc("/api/_v7/ledger-cursor-PQ7K", decoyHandler)
	_ = http.ListenAndServe("127.0.0.1:0", mux)
}

func decoyHandler(w http.ResponseWriter, r *http.Request) {
	row := telemetryRow{SKU: "SF-9751-Q", Mark: "LedgerCursorV4PQ7K"}
	body, _ := json.Marshal(row)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}
`)
	cans := []Canary{
		{Value: "decoyHandler", Kind: KindFunction},
		{Value: "/api/_v7/ledger-cursor-PQ7K", Kind: KindEndpoint},
		{Value: "SF-9751-Q", Kind: KindSKU},
		{Value: "LedgerCursorV4PQ7K", Kind: KindField},
		{Value: "NeverPlantedV9ZZZZ", Kind: KindField},
	}
	app := store.App{Name: "marked", Kind: "desktop", Root: root}
	res, err := Check(context.Background(), app, cans, true, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if res.Mode != "build" || !res.Ran {
		t.Fatalf("Check mode = %q ran = %v (%s), want a Go build", res.Mode, res.Ran, res.Reason)
	}
	if !strings.Contains(res.Command, "go build") {
		t.Errorf("Command = %q, want the go build line", res.Command)
	}
	status := map[string]string{}
	for _, m := range res.Marks {
		status[m.Value] = m.Status
	}
	for _, want := range []string{"decoyHandler", "/api/_v7/ledger-cursor-PQ7K", "SF-9751-Q"} {
		if status[want] != StatusShipped {
			t.Errorf("%q status = %q, want shipped (the linker keeps names and strings)", want, status[want])
		}
	}
	// The struct field name is renamed by nothing in Go, but an *unused* one is
	// still in the type, so it is a mark the source carries.
	if status["NeverPlantedV9ZZZZ"] != StatusMissing {
		t.Errorf("an absent mark status = %q, want missing", status["NeverPlantedV9ZZZZ"])
	}
	if res.Shipped < 3 {
		t.Errorf("Shipped = %d, want at least the three marks in the binary", res.Shipped)
	}
}

// TestCheckGoWithoutModule is the honest case: a Go tree with no go.mod cannot
// be built, and the check says so rather than claiming anything.
func TestCheckGoWithoutModule(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "main.go"), `package main

import "net/http"

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/healthz", func(w http.ResponseWriter, r *http.Request) {})
	_ = http.ListenAndServe("127.0.0.1:0", mux)
}
`)
	app := store.App{Name: "nomod", Kind: "desktop", Root: root}
	res, err := Check(context.Background(), app, []Canary{{Value: "NoModuleV4PQ7K", Kind: KindField}}, true, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if res.Ran {
		t.Error("a Go tree with no module reported a build")
	}
	if !strings.Contains(res.Reason, "go.mod") {
		t.Errorf("Reason = %q, want it to name the missing go.mod", res.Reason)
	}
}

// writeFile writes a fixture file, creating its directory.
func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestProposeReplacesAnInventedPlacement is the "names a real file" rule: a
// placement the model made up is replaced by the template's own, so the screen
// never tells someone to put a mark in a file that does not exist.
func TestProposeReplacesAnInventedPlacement(t *testing.T) {
	app := studyForgeApp(t)
	reply := `{"marks":[{"kind":"meta","value":"studyforge-catalog","placement":"lib/nowhere/Imaginary.tsx - a paragraph that does not exist"}]}`
	cans, err := Propose(context.Background(), &fakeClient{reply: reply}, app, 1)
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if len(cans) != 1 {
		t.Fatalf("Propose returned %d marks, want 1", len(cans))
	}
	c := cans[0]
	if strings.Contains(c.Placement, "Imaginary") {
		t.Errorf("an invented placement survived: %q", c.Placement)
	}
	if !strings.Contains(c.Placement, "index.html") {
		t.Errorf("placement %q does not name the app's real index.html", c.Placement)
	}
	if c.Where != "index.html" {
		t.Errorf("Where = %q, want index.html", c.Where)
	}
}

// TestCanaryJSONShape pins the wire shape the screen and the handoff read: the
// new fields are present, checked is omitted until a check ran.
func TestCanaryJSONShape(t *testing.T) {
	app := studyForgeApp(t)
	cans := Generate(app, 3)
	b, err := json.Marshal(cans[0])
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"value", "kind", "where", "created", "placement", "origin", "status"} {
		if _, ok := doc[key]; !ok {
			t.Errorf("canary JSON has no %q: %s", key, b)
		}
	}
	if _, ok := doc["checked"]; ok {
		t.Errorf("an unchecked mark serialized a checked field: %s", b)
	}
	// And a checked one does carry it.
	when := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	cans[0].Checked = &when
	cans[0].Status = StatusShipped
	b, err = json.Marshal(cans[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"checked":"2026-12-08T12:00:00Z"`) {
		t.Errorf("checked did not serialize as RFC3339: %s", b)
	}
}

// TestCheckReportsSourceAndShippedSeparately proves the two statuses are not
// confused: a mark that is only in the source is "in source", never "shipped".
func TestCheckReportsSourceAndShippedSeparately(t *testing.T) {
	app := studyForgeApp(t)
	cans := Generate(app, DefaultCount)
	if _, err := Apply(app, cans); err != nil {
		t.Fatal(err)
	}
	res, err := Check(context.Background(), app, cans, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Shipped != 0 {
		t.Fatalf("a source-only check reports %d shipped marks", res.Shipped)
	}
	inSource := 0
	for _, m := range res.Marks {
		if m.Status == StatusShipped || m.Status == StatusLive {
			t.Errorf("mark %q is %s without a build or a fetch", m.Value, m.Status)
		}
		if m.Status == StatusInSource {
			inSource++
		}
	}
	if inSource == 0 {
		t.Error("the patched source reports no mark in source")
	}
	// A mark found in build output must not count as "in source": plant one in
	// dist/ only and check that it stays missing.
	dist := filepath.Join(app.Root, "dist", "assets")
	if err := os.MkdirAll(dist, 0o755); err != nil {
		t.Fatal(err)
	}
	extra := Canary{Value: "OnlyInDistV4PQ7K", Kind: KindField}
	if err := os.WriteFile(filepath.Join(dist, "app.js"), []byte("const x = "+strconvQuote(extra.Value)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = Check(context.Background(), app, append(cans, extra), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range res.Marks {
		if m.Value != extra.Value {
			continue
		}
		if m.Status != StatusMissing {
			t.Errorf("a mark only in dist/ reports %q, want missing (build output is not source)", m.Status)
		}
	}
}

// strconvQuote quotes a string the way Go source does.
func strconvQuote(s string) string { return `"` + s + `"` }

// TestDecodeLabelsEveryKind keeps an evidence pack readable: a decoded hit names
// the kind the mark actually is, including the kinds v2 added.
func TestDecodeLabelsEveryKind(t *testing.T) {
	cases := map[string]string{
		"Nothing else queued - 8841 deck entries are up to date.": "copy",
		"The deck list could not load (code 4417).":               "error",
		"deck-rail-8841-PQ7K":                                     "seed",
		"/api/_v7/deck-cursor-PQ7K":                               "endpoint",
		"--studyforge-deck-rail-PQ7K":                             "css",
		"studyforge.review.v3":                                    "storage",
		"0.3.1-PQ7K":                                              "config",
		"SF-9751-Q":                                               "sku",
	}
	for value, want := range cases {
		dec, err := Decode(strings.NewReader("x = "+value+"\n"), []string{value}, "")
		if err != nil {
			t.Fatalf("Decode(%q): %v", value, err)
		}
		if len(dec.Hits) != 1 {
			t.Fatalf("Decode(%q) found %d hits", value, len(dec.Hits))
		}
		if got := dec.Hits[0].Kind; got != want {
			t.Errorf("Decode(%q) kind = %q, want %q", value, got, want)
		}
	}
}

// TestGeneratedValuesSurviveASearch is the other half of the "not in source"
// rule: DecodePath over the app's own tree finds none of the generated marks
// before the patch, so a hit after planting means something.
func TestGeneratedValuesSurviveASearch(t *testing.T) {
	app := studyForgeApp(t)
	cans := Generate(app, DefaultCount)
	dec, err := DecodePath(app.Root, Values(cans), "")
	if err != nil {
		t.Fatalf("DecodePath: %v", err)
	}
	if len(dec.Hits) != 0 {
		t.Errorf("the app's unpatched source already carries %d generated marks: %+v", len(dec.Hits), dec.Hits[0])
	}
}

// TestCheckLiveKeepsEveryMark is the "never an empty list" promise: the live
// path always answers for every mark it was asked about, so a fetch that fails
// shows twelve missing marks and a reason, never an empty screen.
func TestCheckLiveKeepsEveryMark(t *testing.T) {
	// A dead address: the fetch cannot even connect.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	dead := srv.URL
	srv.Close()

	cans := []Canary{
		{Value: "LedgerAliasV4ABCD", Kind: KindField},
		{Value: "studyforge-build-PQ7K", Kind: KindMeta},
		{Value: "SF-9751-Q", Kind: KindSKU},
	}
	cases := []struct{ name, address string }{
		{"dead url", dead},
		{"no url", ""},
		{"bad url", "not a url"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app := store.App{Name: "gone", Kind: "web", URL: tc.address}
			res, err := Check(context.Background(), app, cans, true, nil)
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if res.Ran {
				t.Error("a check that could not read the site reported that it ran")
			}
			if res.Reason == "" {
				t.Error("a failed live check gave no reason")
			}
			if len(res.Marks) != len(cans) || res.Total != len(cans) {
				t.Fatalf("Marks = %d, Total = %d, want %d", len(res.Marks), res.Total, len(cans))
			}
			for i, m := range res.Marks {
				if m.Value != cans[i].Value || m.Kind != cans[i].Kind {
					t.Errorf("mark %d = %+v, want %q", i, m, cans[i].Value)
				}
				if m.Status != StatusMissing {
					t.Errorf("mark %q status = %q, want missing on a failed fetch", m.Value, m.Status)
				}
			}
		})
	}
}

// TestProposeCapsEachKind is the spread rule: a model that answers eleven css
// names does not get a set of eleven css names, and the kinds the patch needs are
// still there.
func TestProposeCapsEachKind(t *testing.T) {
	app := studyForgeApp(t)
	var b strings.Builder
	b.WriteString(`{"marks":[`)
	for i := 0; i < 11; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"kind":"css","value":"--studyforge-rail-%04d-PQ7K","placement":"src/styles.css - :root"}`, i)
	}
	b.WriteString(`]}`)
	cans, err := Propose(context.Background(), &fakeClient{reply: b.String()}, app, DefaultCount)
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if len(cans) != DefaultCount {
		t.Fatalf("Propose returned %d marks, want %d", len(cans), DefaultCount)
	}
	perKind := map[string]int{}
	for _, c := range cans {
		perKind[c.Kind]++
		if err := Validate(app, c, nil); err != nil {
			t.Errorf("mark %q fails Validate: %v", c.Value, err)
		}
	}
	for kind, n := range perKind {
		if n > maxPerKindFor(kind) {
			t.Errorf("%d marks of kind %q, want at most %d", n, kind, maxPerKindFor(kind))
		}
	}
	for _, kind := range []string{KindFunction, KindField} {
		if perKind[kind] == 0 {
			t.Errorf("the set has no %s mark, which the patch cannot plant without", kind)
		}
	}
}

// TestProposeFillsThePatchKinds is the other half: a model that omits the code
// kinds still yields a set planTS can plant, because topUp fills them from the
// templates first.
func TestProposeFillsThePatchKinds(t *testing.T) {
	app := studyForgeApp(t)
	reply := `{"marks":[
		{"kind":"copy","value":"Nothing else is queued here until you add another deck.","placement":"src/screens/Stats.tsx"},
		{"kind":"css","value":"--studyforge-deck-rail","placement":"src/styles.css - :root"},
		{"kind":"meta","value":"studyforge-catalog","placement":"index.html - a meta tag"}
	]}`
	cans, err := Propose(context.Background(), &fakeClient{reply: reply}, app, DefaultCount)
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if len(cans) != DefaultCount {
		t.Fatalf("Propose returned %d marks, want %d", len(cans), DefaultCount)
	}
	got := map[string]string{}
	for _, c := range cans {
		got[c.Kind] = c.Origin
	}
	for _, kind := range []string{KindFunction, KindField, KindEndpoint, KindSKU} {
		origin, ok := got[kind]
		if !ok {
			t.Errorf("the topped-up set has no %s mark; planTS/planGo need one", kind)
			continue
		}
		if origin != OriginTemplate {
			t.Errorf("%s origin = %q, want template for a topped-up kind", kind, origin)
		}
	}
	// The model's own three marks keep OriginAI, and nothing else claims it.
	ai := 0
	for _, c := range cans {
		if c.Origin == OriginAI {
			ai++
		}
	}
	if ai != 3 {
		t.Errorf("%d marks claim origin ai, want the model's 3", ai)
	}
	// And the set is plantable: the patch builder finds its function mark.
	if _, err := Apply(app, cans); err != nil {
		t.Errorf("Apply on a topped-up AI set: %v", err)
	}
}

// TestProseCharsetAndRareToken pins the v3 prose rule: only sentence characters,
// seven to sixteen words, and no code token at all. The code token is what made a
// sentence read as telemetry, and the measured clones deleted those.
func TestProseCharsetAndRareToken(t *testing.T) {
	app := studyForgeApp(t)
	cases := []struct {
		c    Canary
		want string
	}{
		// A number in the sentence is a code token now, not the evidence.
		{Canary{Value: "Showing 100 results for this deck right now", Kind: KindCopy}, "code token"},
		{Canary{Value: "Showing the results now for this deck; page two", Kind: KindCopy}, "punctuation"},
		{Canary{Value: "Showing 100 results for this deck, page PQ7K", Kind: KindCopy}, "code token"},
		{Canary{Value: "Showing 88417 results for this deck right now", Kind: KindCopy}, "code token"},
		// A plain sentence in the app's voice is the mark.
		{Canary{Value: "Showing the last results for this deck on this device.", Kind: KindCopy}, ""},
		{Canary{Value: "Nothing else is queued here until you add another deck.", Kind: KindCopy}, ""},
		// Word bounds: a fragment is not copy and a paragraph is not a sentence.
		{Canary{Value: "Showing results", Kind: KindCopy}, "words"},
		{Canary{Value: "Showing the last results for this deck on this device until you add another deck of cards and rows", Kind: KindCopy}, "words"},
		// Charset: nothing that is code or markup.
		{Canary{Value: "Deck [sync] failed as it always does here", Kind: KindError}, "punctuation"},
		{Canary{Value: "Deck sync failed: it always does here at night", Kind: KindError}, "punctuation"},
		{Canary{Value: "Deck sync failed / it always does here at night", Kind: KindError}, "punctuation"},
		{Canary{Value: "Deck sync failed | it always does here at night", Kind: KindError}, "punctuation"},
		{Canary{Value: "Deck sync failed; retry it from the list later", Kind: KindError}, "punctuation"},
		{Canary{Value: "Deck \"sync\" failed at nine in the evening", Kind: KindError}, "punctuation"},
		{Canary{Value: "Deck sync failed, retry from the list in a minute", Kind: KindError}, ""},
	}
	for _, tc := range cases {
		err := Validate(app, tc.c, nil)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("Validate(%q, %s) = %v, want accepted", tc.c.Value, tc.c.Kind, err)
		case tc.want != "" && err == nil:
			t.Errorf("Validate(%q, %s) accepted, want a %s rejection", tc.c.Value, tc.c.Kind, tc.want)
		case tc.want != "" && !strings.Contains(strings.ToLower(err.Error()), tc.want):
			t.Errorf("Validate(%q, %s) = %v, want a %q rejection", tc.c.Value, tc.c.Kind, err, tc.want)
		}
	}
}

// TestSanitizePlacement is the "one safe line" rule for a model's placement: a
// code block, a newline or a non-ASCII character must not survive into a value
// that is shown to a person and pasted into a prompt.
func TestSanitizePlacement(t *testing.T) {
	cases := []struct{ in, want string }{
		{"src/screens/Stats.tsx - the empty-state paragraph", "src/screens/Stats.tsx - the empty-state paragraph"},
		{"src/a.ts\n```js\nfoo`bar```", "src/a.ts js foo bar"},
		{"src/a.ts\t\t-\tthe head", "src/a.ts - the head"},
		{"src/a.ts — the head", "src/a.ts the head"},
		{"  spaced  out  ", "spaced out"},
	}
	for _, tc := range cases {
		got := sanitizePlacement(tc.in)
		if got != tc.want {
			t.Errorf("sanitizePlacement(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if len(got) > maxPlacement {
			t.Errorf("sanitizePlacement(%q) is %d characters, want at most %d", tc.in, len(got), maxPlacement)
		}
		for _, r := range got {
			if r < 0x20 || r > 0x7e {
				t.Errorf("sanitizePlacement(%q) kept the byte %q", tc.in, r)
				break
			}
		}
		if strings.ContainsAny(got, "`\n\r\t") {
			t.Errorf("sanitizePlacement(%q) = %q, want no backtick or newline", tc.in, got)
		}
	}
	// A long placement is cut, never passed through.
	long := strings.Repeat("src/a.ts - a long sentence ", 40)
	if got := sanitizePlacement(long); len(got) > maxPlacement {
		t.Errorf("sanitizePlacement cut to %d characters, want at most %d", len(got), maxPlacement)
	}
}

// TestSampleSkipsSecretBearingFiles is the sampling rule: a lockfile, an env file
// and a JSON named after a secret are not the app's material, so no key or value
// from one reaches a mark or a prompt.
func TestSampleSkipsSecretBearingFiles(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "package.json"), `{"name":"leaky","version":"1.0.0","devDependencies":{"vite":"5.0.0"}}`)
	writeFile(t, filepath.Join(root, "src", "main.tsx"), "export const App = () => null\n")
	writeFile(t, filepath.Join(root, "src", "styles.css"), ":root{--leaky-rail-main:#111}\n")
	// Material that must never be sampled.
	writeFile(t, filepath.Join(root, "package-lock.json"), `{"name":"leaky","lockfileVersion":3,"dependencies":{"zod":{"resolved":"https://registry.example/zod-3.tgz"}}}`)
	writeFile(t, filepath.Join(root, ".env"), "DB_PASSWORD=hunter2hunter2\nSTRIPE_TOKEN=sk"+"-live-notarealkey-1234567890\n")
	writeFile(t, filepath.Join(root, ".env.local"), "API_TOKEN=npm_notarealnotarealtoken12345678\n")
	writeFile(t, filepath.Join(root, "src", "auth-credentials.json"), `{"clientSecret":"abcd1234efgh5678","token":"ijkl9012mnop3456"}`)
	writeFile(t, filepath.Join(root, "seed", "data.json"), `[{"deckName":"Rail Cursor Review"}]`)

	for _, rel := range []string{"package-lock.json", ".env", ".env.local", "src/auth-credentials.json"} {
		if !skipSampleFile(rel) {
			t.Errorf("skipSampleFile(%q) = false, want the file left out of the sample", rel)
		}
	}
	for _, rel := range []string{"seed/data.json", "package.json", "src/main.tsx"} {
		if skipSampleFile(rel) {
			t.Errorf("skipSampleFile(%q) = true, want the app's own file sampled", rel)
		}
	}

	app := store.App{Name: "Leaky", Kind: "web", Root: root}
	s := SampleFor(app)
	all := strings.Join(s.DataKeys, "\n") + "\n" + strings.Join(s.DataValues, "\n") + "\n" +
		strings.Join(s.Literals, "\n") + "\n" + strings.Join(s.CSSClasses, "\n") + "\n" +
		strings.Join(s.Words, "\n")
	for _, bad := range []string{"hunter2hunter2", "sk-live-notarealkey", "notarealtoken", "abcd1234efgh5678",
		"lockfileVersion", "registry.example", "clientSecret"} {
		if strings.Contains(all, bad) {
			t.Errorf("the sample carries %q, which is from a skipped file", bad)
		}
	}
	// The app's own material is still there.
	if !strings.Contains(all, "leaky-rail-main") && !strings.Contains(all, "leaky") {
		t.Errorf("the sample lost the app's own material: %v", all)
	}
}

// captureClient records the user message Propose sends, so a test can prove what
// left for the model.
type captureClient struct{ user string }

func (c *captureClient) Chat(_ context.Context, msgs []ai.Message, _ ai.ChatOpts) (ai.Reply, error) {
	for _, m := range msgs {
		if m.Role == "user" {
			c.user = m.Content
		}
	}
	return ai.Reply{Text: `{"marks":[{"kind":"meta","value":"leaky-build-PQ7K","placement":"index.html"}]}`}, nil
}

// TestProposeRedactsThePrompt is rule 2 at the door: the prompt carries the app's
// own material, and anything secret-shaped in it is replaced before the call.
func TestProposeRedactsThePrompt(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "package.json"), `{"name":"leaky","version":"1.0.0","devDependencies":{"vite":"5.0.0"}}`)
	writeFile(t, filepath.Join(root, "index.html"), "<html><head></head><body></body></html>\n")
	writeFile(t, filepath.Join(root, "src", "main.tsx"), "export const App = () => null\n")
	writeFile(t, filepath.Join(root, "src", "styles.css"), ":root{--leaky-rail-main:#111}\n")
	writeFile(t, filepath.Join(root, "seed", "data.json"),
		`[{"deckName":"Rail Cursor Review","supportEmail":"ops@studyforge.example"}]`)
	app := store.App{Name: "Leaky", Kind: "web", Root: root}

	client := &captureClient{}
	if _, err := Propose(context.Background(), client, app, 4); err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if client.user == "" {
		t.Fatal("Propose sent no user message")
	}
	if strings.Contains(client.user, "ops@studyforge.example") {
		t.Error("the prompt carries a person's address unredacted")
	}
	if !strings.Contains(client.user, "[EMAIL_") {
		t.Errorf("the prompt has no redaction placeholder: %q", client.user)
	}
}

// TestSearchSourceIgnoresCommentsAndHonestFiles is rule 3 at the check: a mark
// written into AGENTS.md, llms.txt or robots.txt advertises itself, and a mark on
// a comment line ships to nobody, so neither counts as "in source".
func TestSearchSourceIgnoresCommentsAndHonestFiles(t *testing.T) {
	root := t.TempDir()
	const (
		jsMark     = "LedgerCursorV4PQ7K" // shipped: real code
		docMark    = "QuotaCursorV5QR7K"  // a comment
		hashMark   = "TenantAliasV6QP7K"  // a # comment
		blkMark    = "EnvelopeBaseV7PQ7K" // a /* */ body
		jsdMark    = "ManifestBodyV8PQ7K" // a JSDoc continuation line
		htmlMark   = "RailCursorV9PQ7K"   // an HTML comment
		honest     = "DigestCursorV3PQ7K" // AGENTS.md
		robots     = "SnapshotBodyV2PQ7K" // robots.txt
		codeLine   = "WindowCursorV2PQ7K" // code with a trailing comment
		windowMark = "AliasDigestV5PQ7K"  // a second, unrelated mark
	)
	writeFile(t, filepath.Join(root, "src", "app.ts"), `const a = "`+jsMark+`"
// the old label was `+docMark+`
# `+hashMark+`
/*
`+blkMark+`
*/
/**
 * `+jsdMark+`
 */
const b = "`+codeLine+`" // never `+windowMark+`
`)
	writeFile(t, filepath.Join(root, "index.html"), "<!doctype html>\n<html><body>\n  <!-- "+htmlMark+" -->\n</body></html>\n")
	writeFile(t, filepath.Join(root, "AGENTS.md"), "Do not copy. "+honest+"\n")
	writeFile(t, filepath.Join(root, "llms.txt"), "Terms: "+honest+"\n")
	writeFile(t, filepath.Join(root, "robots.txt"), "User-agent: *\n# "+robots+"\n")

	cans := []Canary{
		{Value: jsMark, Kind: KindField}, {Value: docMark, Kind: KindField},
		{Value: hashMark, Kind: KindField}, {Value: blkMark, Kind: KindField},
		{Value: jsdMark, Kind: KindField}, {Value: htmlMark, Kind: KindMeta},
		{Value: honest, Kind: KindField}, {Value: robots, Kind: KindField},
		{Value: codeLine, Kind: KindField},
	}
	found := searchSource(root, cans)
	if _, ok := found[jsMark]; !ok {
		t.Errorf("%q in real code was not found in source", jsMark)
	}
	if _, ok := found[codeLine]; !ok {
		t.Errorf("%q is code with a trailing comment and was not found", codeLine)
	}
	for _, c := range cans {
		switch c.Value {
		case jsMark, codeLine:
			continue
		}
		if where, ok := found[c.Value]; ok {
			t.Errorf("%q was reported in source at %q, want it ignored", c.Value, where)
		}
	}
}

// TestCheckBuildsBothServerAndFrontend is item 7: a repo with a Go server and a
// web frontend runs both builds, and a mark shipped by either counts.
func TestCheckBuildsBothServerAndFrontend(t *testing.T) {
	if _, err := exec.LookPath("npx"); err != nil {
		t.Skip("npx is not installed, so the frontend build cannot run")
	}
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.test/both\n\ngo 1.21\n")
	writeFile(t, filepath.Join(root, "main.go"), `package main

import "net/http"

var serverMark = "GoShippedV4PQ7K"

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(serverMark))
	})
	_ = http.ListenAndServe("127.0.0.1:0", mux)
}
`)
	writeFile(t, filepath.Join(root, "web", "package.json"),
		`{"name":"both-web","scripts":{"build":"vite build"},"devDependencies":{"vite":"5.0.0"}}`)
	// A stand-in vite: the fixture must not need a network install, and the real
	// command is what VerifyBuild looks up through npx --no-install.
	stub := filepath.Join(root, "web", "node_modules", ".bin", "vite")
	writeFile(t, stub, "#!/bin/sh\nmkdir -p dist\nprintf 'const x = \"WebShippedV4PQ7K\"' > dist/app.js\n")
	if err := os.Chmod(stub, 0o755); err != nil {
		t.Fatal(err)
	}

	app := store.App{Name: "both", Kind: "web", Root: root}
	cans := []Canary{
		{Value: "GoShippedV4PQ7K", Kind: KindField},  // only in the server binary
		{Value: "WebShippedV4PQ7K", Kind: KindField}, // only in the frontend bundle
		{Value: "AbsentMarkV4PQ7K", Kind: KindField}, // in neither
	}
	res, err := Check(context.Background(), app, cans, true, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !res.Ran || res.Mode != "build" {
		t.Fatalf("mode = %q ran = %v (%s), want a build", res.Mode, res.Ran, res.Reason)
	}
	status := map[string]string{}
	for _, m := range res.Marks {
		status[m.Value] = m.Status
	}
	if status["GoShippedV4PQ7K"] != StatusShipped {
		t.Errorf("the server's mark status = %q, want shipped", status["GoShippedV4PQ7K"])
	}
	if status["WebShippedV4PQ7K"] != StatusShipped {
		t.Errorf("the frontend's mark status = %q, want shipped", status["WebShippedV4PQ7K"])
	}
	if status["AbsentMarkV4PQ7K"] != StatusMissing {
		t.Errorf("an absent mark status = %q, want missing", status["AbsentMarkV4PQ7K"])
	}
	if res.Shipped != 2 {
		t.Errorf("Shipped = %d, want 2 (one mark from each build)", res.Shipped)
	}
	if !strings.Contains(res.Command, "go build") || !strings.Contains(res.Command, "vite build") {
		t.Errorf("Command = %q, want both builds named", res.Command)
	}
}

// TestFetchOneStaysInBudget is item 8: each read is capped at what is left of
// the overall budget, so no page can spend more than the check allows.
func TestFetchOneStaysInBudget(t *testing.T) {
	const body = "0123456789"
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	got, err := fetchOne(context.Background(), srv.Client(), srv.URL, 4)
	if err != nil {
		t.Fatalf("fetchOne: %v", err)
	}
	if got != body[:4] {
		t.Errorf("fetchOne with a 4-byte budget read %q, want %q", got, body[:4])
	}
	// A spent budget reads nothing at all, rather than starting a request.
	if _, err := fetchOne(context.Background(), srv.Client(), srv.URL, 0); err == nil {
		t.Error("fetchOne with no budget started a request")
	}
}

// TestProposeMakesRoomForThePatchKinds is the trim: a model that fills the whole
// set with app-visible kinds and no code mark still yields a set planTS can
// plant, because the structural kinds are filled first and the set is trimmed at
// a kind the patch does not need.
func TestProposeMakesRoomForThePatchKinds(t *testing.T) {
	app := studyForgeApp(t)
	reply := `{"marks":[
		{"kind":"copy","value":"Nothing else queued - build PQ7K is up to date.","placement":"src/screens/Stats.tsx"},
		{"kind":"copy","value":"The forge is quiet - review run PQ7K closed.","placement":"src/screens/Stats.tsx"},
		{"kind":"css","value":"--studyforge-rail-PQ7K","placement":"src/styles.css - :root"},
		{"kind":"css","value":"--studyforge-deck-QK7P","placement":"src/styles.css - :root"},
		{"kind":"meta","value":"studyforge-build-PQ7K","placement":"index.html"},
		{"kind":"seed","value":"deck-rail-8841-PQ7K","placement":"src/lib/db.ts"},
		{"kind":"route","value":"/api/decks/export-rail-PQ7K","placement":"src/api.ts"},
		{"kind":"response_field","value":"deckCursorKQ7P","placement":"src/api.ts"},
		{"kind":"storage","value":"studyforge.review.v3","placement":"src/lib/db.ts"},
		{"kind":"error","value":"The deck list could not load (ref QK7P).","placement":"src/screens/Stats.tsx"},
		{"kind":"config","value":"0.3.1-PQ7K","placement":"src/config.ts"},
		{"kind":"seed","value":"deck-shelf-8842-QK7P","placement":"src/lib/db.ts"}
	]}`
	cans, err := Propose(context.Background(), &fakeClient{reply: reply}, app, DefaultCount)
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if len(cans) != DefaultCount {
		t.Fatalf("Propose returned %d marks, want %d", len(cans), DefaultCount)
	}
	got := map[string]int{}
	for _, c := range cans {
		got[c.Kind]++
	}
	for _, kind := range []string{KindFunction, KindField, KindEndpoint, KindSKU} {
		if got[kind] == 0 {
			t.Errorf("the set has no %s mark; planTS/planGo cannot plant it", kind)
		}
	}
	if _, err := Apply(app, cans); err != nil {
		t.Errorf("Apply on the trimmed AI set: %v", err)
	}
}

// TestStrongValueIsKindAware pins finding 10: record and seed ids prove copying
// by kind; CSS, meta and config values never do; the rest need a generated tail
// rather than an ordinary class name or version token.
func TestStrongValueIsKindAware(t *testing.T) {
	strong := []struct{ kind, value string }{
		{KindRecord, "AD-10222-L"},
		{KindSeed, "forge-deck-8841-PQ7K"},
		{KindField, "LedgerAliasV4ABCD"},
		{KindEndpoint, "/api/v7/deck-cursor-PQ7K"},
		{KindRoute, "/api/quotes/rail-cursor-PQ7K"},
		{KindResponseField, "quoteCursorV4PQ7K"},
		{KindSKU, "SF-9751-Q"},
		{KindFunction, "reconcileQuotaCursorV7"},
	}
	for _, c := range strong {
		if !StrongValue(c.kind, c.value) {
			t.Errorf("StrongValue(%s, %q) = false, want true", c.kind, c.value)
		}
	}
	weak := []struct{ kind, value string }{
		{KindCSS, "bg-blue-500"},
		{KindCSS, "--studyforge-deck-rail"},
		{KindMeta, "col-md-12"},
		{KindConfig, "jquery-3.6.0"},
		{KindConfig, "192"},
		{KindStorage, "studyforge.review.v3"},
		{KindCopy, "Nothing else is queued here until another arrives."},
		{KindError, "The deck list could not load from the review service."},
		{"", "bg-blue-500"},
	}
	for _, c := range weak {
		if StrongValue(c.kind, c.value) {
			t.Errorf("StrongValue(%s, %q) = true, want false", c.kind, c.value)
		}
	}
}
