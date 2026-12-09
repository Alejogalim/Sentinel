package carbon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/store"
)

// scanTestClient is a scripted ai.Client: each call returns the next turn, and
// it keeps the last user message of every call so a test can see exactly what
// would have left the machine.
type scanTestClient struct {
	turns []string
	err   error
	calls int
	seen  []string
}

func (c *scanTestClient) Chat(_ context.Context, msgs []ai.Message, _ ai.ChatOpts) (ai.Reply, error) {
	if c.err != nil {
		return ai.Reply{}, c.err
	}
	if len(msgs) > 0 {
		c.seen = append(c.seen, msgs[len(msgs)-1].Content)
	}
	c.calls++
	if c.calls > len(c.turns) {
		return ai.Reply{}, errors.New("fake client ran out of turns")
	}
	return ai.Reply{Text: c.turns[c.calls-1], Model: "fake-model"}, nil
}

const scanTestFixture = "testdata/scan/tradequote"

// scanTestItemJSON is one plan item in the model's wire shape.
func scanTestItemJSON(id, file string, line int, files string) string {
	return fmt.Sprintf(`{"id":%q,"why":"why for this app","steps":[],"files":%s,"evidence":[{"file":%q,"line":%d,"note":"evidence"}]}`,
		id, files, file, line)
}

// scanTestPlanJSON is a plan action with the given item objects.
func scanTestPlanJSON(items ...string) string {
	return `{"action":"plan","plan":{"summary":"model summary","items":[` + strings.Join(items, ",") + `]}}`
}

func TestScanAIReadsThenPlans(t *testing.T) {
	fake := &scanTestClient{turns: []string{
		`{"action":"list","path":"web/src/lib"}`,
		`{"action":"read","path":"web/src/lib/pricing.ts"}`,
		scanTestPlanJSON(
			scanTestItemJSON(TechServerLogic, "web/src/lib/pricing.ts", 1, `["web/src/lib/pricing.ts"]`),
			scanTestItemJSON("C-invented", "web/src/lib/pricing.ts", 1, `[]`),
			scanTestItemJSON(TechSourcemaps, "web/vite.config.ts", 9999, `[]`),
		),
	}}
	plan, err := Scan(context.Background(), store.App{ID: 7, Name: "tq", Kind: "web", Root: scanTestFixture}, fake, "fake-model", nil)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if plan.Origin != OriginAI {
		t.Fatalf("origin = %q, want ai", plan.Origin)
	}
	if plan.Model != "fake-model" {
		t.Errorf("model = %q, want the model that wrote the plan", plan.Model)
	}
	if len(plan.Items) != 1 {
		t.Fatalf("items = %d, want 1: the invented id and the out-of-range line must be dropped", len(plan.Items))
	}
	item := plan.Items[0]
	if item.ID != TechServerLogic {
		t.Errorf("item = %s, want C-server-logic", item.ID)
	}
	tech, _ := TechniqueByID(TechServerLogic)
	if item.Strength != tech.Strength || item.Risk != tech.Risk || item.Protects != tech.Protects || item.RiskNote != tech.RiskNote {
		t.Errorf("item did not take strength/risk/protects/riskNote from the catalog: %+v", item)
	}
	if item.Status != ItemPlanned {
		t.Errorf("status = %q, want planned", item.Status)
	}
	if len(item.Verify) == 0 {
		t.Error("item has no verification gates")
	}
	if len(item.Evidence) != 1 || item.Evidence[0].File != "web/src/lib/pricing.ts" {
		t.Errorf("evidence = %+v, want the cited pricing file", item.Evidence)
	}
	if !profileTestHas(plan.Read, "web/src/lib/pricing.ts") {
		t.Errorf("read = %v, want the file the model read", plan.Read)
	}
	if plan.SentBytes <= 0 || plan.SentBytes > scanMaxBudget {
		t.Errorf("sentBytes = %d, want (0,%d]", plan.SentBytes, scanMaxBudget)
	}
	if plan.Summary == "" {
		t.Error("plan has no summary")
	}
	if plan.Created.IsZero() {
		t.Error("plan has no created time")
	}
	if want, dirty := GitHead(scanTestFixture); want == "" {
		if plan.Commit != "" {
			t.Errorf("commit = %q, want empty for a folder that is not a git repo", plan.Commit)
		}
	} else if !dirty {
		if plan.Commit != want {
			t.Errorf("commit = %q, want the git HEAD %q", plan.Commit, want)
		}
	} else {
		// A dirty folder records a stash commit pinned under a ref, unless the
		// only changes are untracked (git has no tree entry for them), in which
		// case it records HEAD.
		if plan.Commit == "" {
			t.Error("scan recorded no baseline for a dirty git folder")
		}
		if _, err := exec.Command("git", "-C", scanTestFixture, "cat-file", "-e", plan.Commit+"^{commit}").CombinedOutput(); err != nil {
			t.Errorf("commit = %q, want a commit git can read: %v", plan.Commit, err)
		}
	}
	if fake.calls != 3 {
		t.Errorf("the model made %d calls, want list then read then plan", fake.calls)
	}
	if len(fake.seen) < 3 {
		t.Fatalf("the model saw %d messages, want the listing and the file too", len(fake.seen))
	}
	if !strings.Contains(fake.seen[1], "web/src/lib/pricing.ts") {
		t.Errorf("the model was not sent the listing it asked for: %q", fake.seen[1])
	}
	if !strings.Contains(fake.seen[2], "--- web/src/lib/pricing.ts") {
		t.Errorf("the model was not sent the file it asked for: %q", fake.seen[2])
	}
	var theater, sourcemapsRejected bool
	for _, r := range plan.Rejected {
		if r.ID == "minify-only" {
			theater = true
		}
		if r.ID == TechSourcemaps {
			sourcemapsRejected = true
		}
		if r.ID == TechServerLogic {
			t.Error("the chosen technique is also listed as rejected")
		}
	}
	if !theater {
		t.Error("rejected list has no theater entries")
	}
	if !sourcemapsRejected {
		t.Error("rejected list omits a stack-relevant catalog technique the plan did not choose")
	}
}

func TestScanValidationDropsInventedItems(t *testing.T) {
	p := Detect(scanTestFixture)
	jewels := FindCrownJewels(scanTestFixture, p)
	raw := &scanModelPlan{Items: []scanModelItem{
		{ID: "C-invented", Why: "x", Evidence: []scanModelEvidence{{File: "web/src/lib/pricing.ts", Line: 1}}},
		{ID: TechDotnetAOT, Why: "x", Evidence: []scanModelEvidence{{File: "web/src/lib/pricing.ts", Line: 1}}},
		{ID: TechSourcemaps, Why: "x", Evidence: []scanModelEvidence{{File: "web/vite.config.ts", Line: 9999}}},
		{ID: TechSecrets, Why: "x", Evidence: []scanModelEvidence{{File: "../outside.ts", Line: 1}}},
		{ID: TechJSStrings, Why: "keep this", Steps: []string{}, Files: []string{
			"../escape.ts", "/etc/passwd", "node_modules/react/index.js", "web/src/lib/pricing.ts",
		}, Evidence: []scanModelEvidence{{File: "web/package.json", Line: 1, Note: "build script"}}},
		{ID: TechJSStrings, Why: "duplicate", Evidence: []scanModelEvidence{{File: "web/package.json", Line: 1}}},
	}}
	items, drops := scanValidate(scanTestFixture, p, jewels, raw)
	if len(items) != 1 {
		t.Fatalf("items = %+v, want only the one item with real evidence", items)
	}
	if items[0].ID != TechJSStrings {
		t.Errorf("kept %s, want C-js-strings", items[0].ID)
	}
	if len(items[0].Files) != 1 || items[0].Files[0] != "web/src/lib/pricing.ts" {
		t.Errorf("files = %v, want only the root-relative app file", items[0].Files)
	}
	if items[0].Why != "keep this" {
		t.Errorf("why = %q, want the model's tailored sentence kept", items[0].Why)
	}
	if len(items[0].Steps) == 0 {
		t.Error("an item with no model steps must fall back to the catalog steps")
	}
	for _, want := range []string{"C-invented", TechDotnetAOT, "evidence"} {
		if !strings.Contains(drops, want) {
			t.Errorf("drop log %q does not explain %q", drops, want)
		}
	}
}

func TestScanValidationOrdersServerLogicFirst(t *testing.T) {
	p := Detect(scanTestFixture)
	jewels := FindCrownJewels(scanTestFixture, p)
	if !scanHasClientJewels(jewels) {
		t.Fatal("fixture has no client-side crown jewel, so the ordering rule cannot be tested")
	}
	raw := &scanModelPlan{Items: []scanModelItem{
		{ID: TechGoGarble, Why: "x", Evidence: []scanModelEvidence{{File: "go.mod", Line: 1}}},
		{ID: TechServerLogic, Why: "y", Evidence: []scanModelEvidence{{File: "web/src/lib/pricing.ts", Line: 1}}},
	}}
	items, _ := scanValidate(scanTestFixture, p, jewels, raw)
	if len(items) != 2 {
		t.Fatalf("items = %d, want 2", len(items))
	}
	if items[0].ID != TechServerLogic {
		t.Errorf("first item = %s, want C-server-logic first when client logic ships", items[0].ID)
	}
}

func TestScanResolveRejectsEscapes(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "app")
	scanTestWriteFile(t, root, "ok.txt", "inside")
	scanTestWriteFile(t, root, "sub/inner.txt", "inside too")
	scanTestWriteFile(t, root, "node_modules/pkg/index.js", "dependency")
	outside := filepath.Join(parent, "outside.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "ok.txt"), filepath.Join(root, "alias.txt")); err != nil {
		t.Fatal(err)
	}

	for _, rel := range []string{"", "../outside.txt", "../../etc/passwd", "/etc/passwd", "node_modules/pkg/index.js", "escape.txt", "sub/../../outside.txt"} {
		if _, _, err := scanResolvePath(root, rel); err == nil {
			t.Errorf("scanResolvePath(%q) allowed a path outside the app source", rel)
		}
	}
	for _, rel := range []string{"ok.txt", "sub/inner.txt", "alias.txt"} {
		if _, clean, err := scanResolveFile(root, rel); err != nil || clean != rel {
			t.Errorf("scanResolveFile(%q) = %q,%v; want the app file", rel, clean, err)
		}
	}
}

func TestScanReadRejectsEscape(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "app")
	scanTestWriteFile(t, root, "package.json", `{"name":"a","dependencies":{"vite":"^7"},"scripts":{"build":"vite build"}}`)
	if err := os.WriteFile(filepath.Join(parent, "outside.txt"), []byte("OUTSIDE-SECRET-VALUE"), 0o644); err != nil {
		t.Fatal(err)
	}
	fake := &scanTestClient{turns: []string{
		`{"action":"read","path":"../outside.txt"}`,
		scanTestPlanJSON(scanTestItemJSON(TechJSStrings, "package.json", 1, `[]`)),
	}}
	plan, err := Scan(context.Background(), store.App{ID: 1, Name: "a", Kind: "web", Root: root}, fake, "fake-model", nil)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(plan.Read) != 0 {
		t.Errorf("read = %v, want nothing: the path leaves the app folder", plan.Read)
	}
	if len(fake.seen) < 2 || !strings.Contains(fake.seen[1], "leaves the app folder") {
		t.Errorf("the model was not told the read was refused; last message = %q", fake.seen[len(fake.seen)-1])
	}
	for _, msg := range fake.seen {
		if strings.Contains(msg, "OUTSIDE-SECRET-VALUE") {
			t.Fatal("a file outside the app folder reached the model")
		}
	}
}

func TestScanBudgetCap(t *testing.T) {
	root := t.TempDir()
	scanTestWriteFile(t, root, "package.json", `{"name":"big","dependencies":{"vite":"^7"},"scripts":{"build":"vite build"}}`)
	scanTestWriteFile(t, root, "big.txt", strings.Repeat("big line of source\n", 4000))

	turns := make([]string, 0, scanMaxTurns)
	for range 9 {
		turns = append(turns, `{"action":"read","path":"big.txt"}`)
	}
	turns = append(turns, scanTestPlanJSON(scanTestItemJSON(TechJSStrings, "package.json", 1, `[]`)))
	fake := &scanTestClient{turns: turns}
	plan, err := Scan(context.Background(), store.App{ID: 1, Name: "big", Kind: "web", Root: root}, fake, "fake-model", nil)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if plan.SentBytes > scanMaxBudget {
		t.Errorf("sentBytes = %d, want at most %d", plan.SentBytes, scanMaxBudget)
	}
	if plan.SentBytes <= 0 {
		t.Error("sentBytes = 0 although files were read")
	}
	if fake.calls > scanMaxTurns {
		t.Errorf("the loop made %d calls, cap is %d", fake.calls, scanMaxTurns)
	}
	truncated := false
	for _, msg := range fake.seen {
		if strings.Contains(msg, "budget for this scan is spent") {
			truncated = true
		}
	}
	if !truncated {
		t.Error("the budget cap never told the model it was spent")
	}
	if len(plan.Read) != 1 || plan.Read[0] != "big.txt" {
		t.Errorf("read = %v, want big.txt once", plan.Read)
	}
	if plan.Origin != OriginAI {
		t.Errorf("origin = %q, want ai: a spent budget still finishes the plan", plan.Origin)
	}
}

func TestScanTemplateOnModelError(t *testing.T) {
	fake := &scanTestClient{err: errors.New("provider unreachable")}
	plan, err := Scan(context.Background(), store.App{ID: 3, Name: "tq", Kind: "web", Root: scanTestFixture}, fake, "fake-model", nil)
	if err != nil {
		t.Fatalf("Scan must not fail because of the model: %v", err)
	}
	if plan.Origin != OriginTemplate {
		t.Errorf("origin = %q, want template", plan.Origin)
	}
	if !strings.Contains(plan.AIError, "model call failed") {
		t.Errorf("aiError = %q, want the model failure named", plan.AIError)
	}
	if len(plan.Items) == 0 {
		t.Fatal("template plan has no items")
	}
	if plan.Items[0].ID != TechServerLogic {
		t.Errorf("first template item = %s, want C-server-logic for client-side pricing", plan.Items[0].ID)
	}
	tech, _ := TechniqueByID(TechServerLogic)
	if plan.Items[0].Strength != tech.Strength || plan.Items[0].RiskNote != tech.RiskNote {
		t.Error("template item did not take its catalog fields")
	}
	for _, it := range plan.Items {
		if len(it.Evidence) == 0 {
			t.Errorf("%s has no evidence", it.ID)
			continue
		}
		if _, _, err := scanResolveFile(scanTestFixture, it.Evidence[0].File); err != nil {
			t.Errorf("%s cites %s, which does not exist: %v", it.ID, it.Evidence[0].File, err)
		}
		if it.Status != ItemPlanned {
			t.Errorf("%s status = %q, want planned", it.ID, it.Status)
		}
	}
	for _, rel := range plan.Read {
		if _, _, err := scanResolveFile(scanTestFixture, rel); err != nil {
			t.Errorf("read lists %q, which is not an app file", rel)
		}
	}
}

func TestScanNilClientTemplate(t *testing.T) {
	plan, err := Scan(context.Background(), store.App{ID: 4, Name: "tq", Kind: "web", Root: scanTestFixture}, nil, "", nil)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if plan.Origin != OriginTemplate || plan.AIError == "" {
		t.Fatalf("origin/aiError = %q/%q, want template with a reason", plan.Origin, plan.AIError)
	}
	want := map[string]bool{TechServerLogic: false, TechSourcemaps: false, TechJSStrings: false}
	for _, it := range plan.Items {
		if _, ok := want[it.ID]; ok {
			want[it.ID] = true
		}
	}
	for id, found := range want {
		if !found {
			t.Errorf("template plan is missing %s", id)
		}
	}
	if strings.Count(plan.Summary, ".") < 2 {
		t.Errorf("summary = %q, want two plain sentences", plan.Summary)
	}
	if plan.Profile.Framework != "vite" {
		t.Errorf("profile framework = %q, want the detected vite", plan.Profile.Framework)
	}
	if len(plan.CrownJewels) == 0 {
		t.Error("template plan carries no crown jewels")
	}
}

func TestScanUnusableModelPlanFallsBack(t *testing.T) {
	bad := scanTestPlanJSON(scanTestItemJSON("C-made-up", "web/src/lib/pricing.ts", 1, `[]`))
	turns := make([]string, scanMaxTurns)
	for i := range turns {
		turns[i] = bad
	}
	plan, err := Scan(context.Background(), store.App{ID: 5, Name: "tq", Kind: "web", Root: scanTestFixture}, &scanTestClient{turns: turns}, "fake-model", nil)
	if err != nil {
		t.Fatalf("Scan must not fail when the model never plans: %v", err)
	}
	if plan.Origin != OriginTemplate {
		t.Errorf("origin = %q, want template", plan.Origin)
	}
	if !strings.Contains(plan.AIError, "usable plan") {
		t.Errorf("aiError = %q, want the loop failure explained", plan.AIError)
	}
	if len(plan.Items) == 0 {
		t.Error("template plan has no items")
	}
}

func TestScanRedactsBeforeSending(t *testing.T) {
	fake := &scanTestClient{turns: []string{
		`{"action":"read","path":"web/src/config.ts"}`,
		scanTestPlanJSON(scanTestItemJSON(TechJSStrings, "web/package.json", 1, `[]`)),
	}}
	if _, err := Scan(context.Background(), store.App{ID: 6, Name: "tq", Kind: "web", Root: scanTestFixture}, fake, "fake-model", nil); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	secret := "sk_live_4eC39HqLyjWDarjtT1zdp7dc"
	for i, msg := range fake.seen {
		if strings.Contains(msg, secret) {
			t.Fatalf("message %d sent the client API key to the model", i)
		}
		if i > 0 && strings.Contains(msg, "--- web/src/config.ts") && !strings.Contains(msg, "[API_KEY_") && !strings.Contains(msg, "[SECRET_") {
			t.Errorf("the config file was sent without a redaction placeholder: %q", msg)
		}
	}

	redacted := scanRedact("password: hunter2hunter2\n-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----")
	if strings.Contains(redacted, "hunter2") || strings.Contains(redacted, "abc") {
		t.Errorf("scanRedact left a secret in place: %q", redacted)
	}
	if !strings.Contains(redacted, "PRIVATE_KEY") {
		t.Errorf("scanRedact did not mark the private key: %q", redacted)
	}
}

func TestScanContextPackDescribesTheApp(t *testing.T) {
	p := Detect(scanTestFixture)
	pack, excerpted := scanContextPack(scanTestFixture, p, FindCrownJewels(scanTestFixture, p))
	if len(excerpted) == 0 {
		t.Fatal("context pack sent excerpts but recorded no file")
	}
	for _, want := range []string{"STACKS: go, web", "BUILD COMMANDS", "npm --prefix web run build", "FILE TREE", "CROWN-JEWEL", "web/src/lib/pricing.ts"} {
		if !strings.Contains(pack, want) {
			t.Errorf("context pack does not mention %q", want)
		}
	}
}

// scanTestWriteFile writes a fixture file, creating its folders.
func scanTestWriteFile(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir for %s: %v", rel, err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}
