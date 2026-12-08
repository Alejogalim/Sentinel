package dragnet

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const pricingRel = "src/lib/pricing.ts"

// followupFile and followupSpec read the two facts an agent needs from one
// followup line: the file to edit and the spec it imports.
func followupFile(line string) string { return strings.SplitN(line, ":", 2)[0] }

func followupSpec(t *testing.T, line string) string {
	t.Helper()
	i := strings.Index(line, "from '")
	if i < 0 {
		t.Fatalf("followup has no import: %q", line)
	}
	rest := line[i+len("from '"):]
	return rest[:strings.Index(rest, "'")]
}

// switchImports is the agent's half of the move: every value import named by a
// followup now reads the shim. Type-only lines are left alone.
func switchImports(t *testing.T, root string, followups []string) {
	t.Helper()
	for _, line := range followups {
		file := followupFile(line)
		spec := followupSpec(t, line)
		full := filepath.Join(root, filepath.FromSlash(file))
		body, err := os.ReadFile(full)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(body), "\n")
		for i, l := range lines {
			if strings.HasPrefix(strings.TrimSpace(l), "import type") {
				continue
			}
			lines[i] = strings.ReplaceAll(l, "'"+spec+"'", "'"+spec+".remote'")
		}
		if err := os.WriteFile(full, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func TestMoveLogicTradequotePricing(t *testing.T) {
	ctx := context.Background()
	root := copyDemoTree(t, filepath.Join("..", "..", "demo", "tradequote", "web"))

	ok, chain, err := Reachable(root, pricingRel)
	if err != nil || !ok {
		t.Fatalf("pricing.ts reachable = %v, %v; want true", ok, err)
	}
	t.Logf("chain before the move: %s", strings.Join(chain, " -> "))

	rep, err := ScanFolder(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	fixes, err := Suggest(root, rep)
	if err != nil {
		t.Fatal(err)
	}
	var fx Fix
	for _, f := range fixes {
		if f.Kind == KindMoveLogic && f.Path == pricingRel {
			fx = f
		}
	}
	if fx.Kind == "" {
		t.Fatalf("no move_to_server fix for %s among %d fixes", pricingRel, len(fixes))
	}
	if !containsLine(fx.Followups, "src/screens/NewQuote.tsx") {
		t.Fatalf("followups %q do not name NewQuote.tsx", fx.Followups)
	}
	if want := []string{"server/sentinel-logic-pricing.mjs", "src/lib/pricing.remote.ts"}; strings.Join(fx.Files, " ") != strings.Join(want, " ") {
		t.Fatalf("files = %v, want %v", fx.Files, want)
	}

	if err := Apply(root, fx); err != nil {
		t.Fatalf("apply: %v", err)
	}
	server := filepath.Join(root, "server", "sentinel-logic-pricing.mjs")
	shimPath := filepath.Join(root, "src", "lib", "pricing.remote.ts")
	serverBody, err := os.ReadFile(server)
	if err != nil {
		t.Fatal(err)
	}
	shimBody, err := os.ReadFile(shimPath)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"server": string(serverBody), "shim": string(shimBody)} {
		if !isASCII(body) {
			t.Fatalf("%s is not ASCII", name)
		}
	}
	srv := string(serverBody)
	for _, want := range []string{"127.0.0.1", "64 * 1024", "new Set(['computeTotals', 'priceLine', 'volumeDiscount'])", "import * as logic from '../src/lib/pricing.ts'"} {
		if !strings.Contains(srv, want) {
			t.Fatalf("server module lacks %q:\n%s", want, srv)
		}
	}
	if strings.Contains(srv, "'money'") || strings.Contains(srv, "'round2'") {
		t.Fatal("helpers must not be on the server allowlist")
	}
	if strings.Contains(srv, "eval(") {
		t.Fatal("generated server must never eval")
	}
	if out, err := exec.Command("node", "--check", server).CombinedOutput(); err != nil {
		t.Fatalf("node --check the generated server: %v\n%s", err, out)
	}
	base := startLogicServer(t, root)
	if code, body := post(t, base+"/api/logic/pricing/volumeDiscount", `{"args":[600]}`); code != 200 || body != `{"result":0.07}` {
		t.Fatalf("volumeDiscount(600) = %d %s, want 200 {\"result\":0.07}", code, body)
	}
	for _, c := range []struct {
		path, body string
		want       int
	}{
		{"/api/logic/pricing/notAnExport", `{"args":[]}`, 404},
		{"/api/logic/pricing/volumeDiscount", `{"args":"not a list"}`, 400},
		{"/api/logic/pricing/volumeDiscount", "{not json", 400},
		{"/api/logic/pricing/volumeDiscount", `{"args":[` + strings.Repeat("1,", 40<<10) + `1]}`, 413},
	} {
		if code, body := post(t, base+c.path, c.body); code != c.want {
			t.Fatalf("POST %s = %d %s, want %d", c.path, code, body, c.want)
		}
	}

	// Helpers are copied verbatim and stay synchronous; rules are async wrappers.
	shim := string(shimBody)
	for _, want := range []string{
		"export const money = (v: number) =>",
		"export function round2(v: number): number {",
		"// Copied by Sentinel: pure helpers with no business rules stay in the browser.",
		"export const computeTotals = (...args: unknown[]): Promise<any> => call('computeTotals', args)",
	} {
		if !strings.Contains(shim, want) {
			t.Fatalf("shim lacks %q:\n%s", want, shim)
		}
	}
	for _, helper := range []string{"money", "round2"} {
		if strings.Contains(shim, "call('"+helper+"'") {
			t.Fatalf("helper %s got a remote wrapper", helper)
		}
	}

	// Exact followups: NewQuote awaits the rules; the two screens that only use
	// money keep rendering synchronously.
	wantFollowups := map[string]bool{
		"src/screens/NewQuote.tsx:4 imports {computeTotals, money, priceLine} from '../lib/pricing' - import from '../lib/pricing.remote' and await computeTotals, priceLine": true,
		"src/screens/Materials.tsx:3 imports {money} from '../lib/pricing' - import from '../lib/pricing.remote' (helpers only, stays synchronous)":                           true,
		"src/screens/Quotes.tsx:4 imports {money} from '../lib/pricing' - import from '../lib/pricing.remote' (helpers only, stays synchronous)":                              true,
	}
	if len(fx.Followups) != len(wantFollowups) {
		t.Fatalf("followups = %q, want %d", fx.Followups, len(wantFollowups))
	}
	for _, line := range fx.Followups {
		if !wantFollowups[line] {
			t.Fatalf("unexpected followup %q", line)
		}
	}

	// The agent switches each call site; the shim must cover every name it uses.
	for _, line := range fx.Followups {
		i := strings.Index(line, "imports {")
		if i < 0 {
			continue
		}
		names := line[i+len("imports {") : strings.Index(line, "} from")]
		for _, n := range strings.Split(names, ",") {
			n = strings.TrimSpace(n)
			if !strings.Contains(shim, "export const "+n+" ") && !strings.Contains(shim, "export function "+n+"(") {
				t.Fatalf("followup names %q, which the shim does not export", n)
			}
		}
	}
	switchImports(t, root, fx.Followups)

	c, err := LogicShipped(root, pricingRel)
	if err != nil {
		t.Fatal(err)
	}
	if c.Reachable || !c.Closed || c.DistChecked {
		t.Fatalf("after the switch: %+v, want unreachable and closed (no dist yet)", c)
	}
	t.Logf("MEASURE: tradequote pricing move: %d followups, closed=%v", len(fx.Followups), c.Closed)

	// A built bundle that still holds the rates keeps the logic shipped.
	dist := filepath.Join(root, "dist", "assets")
	if err := os.MkdirAll(dist, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dist, "x.js"), []byte("var a=r*.07,b=r*.015;var c=r*.04;"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The dist folder beside index.html is where the bundle is checked.
	c, err = LogicShipped(root, pricingRel)
	if err != nil {
		t.Fatal(err)
	}
	if !c.DistChecked || c.InDist < 3 {
		t.Fatalf("dist check = %+v, want the three rates found in the bundle", c)
	}
	if c.Closed {
		t.Fatalf("a bundle still holding %d of %d constants must not be closed", c.InDist, c.Constants)
	}
}

// startLogicServer runs the generated server on a free loopback port and waits
// until it answers. The process is killed when the test ends.
func startLogicServer(t *testing.T, root string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	l.Close()

	cmd := exec.Command("node", filepath.Join("server", "sentinel-logic-pricing.mjs"))
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "SENTINEL_LOGIC_PORT="+port)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})

	base := "http://127.0.0.1:" + port
	deadline := time.Now().Add(15 * time.Second)
	for {
		resp, err := http.Post(base+"/api/logic/pricing/volumeDiscount", "application/json", strings.NewReader(`{"args":[1]}`))
		if err == nil {
			resp.Body.Close()
			return base
		}
		if time.Now().After(deadline) {
			t.Fatalf("logic server did not start: %v\n%s", err, stderr.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// post sends a JSON body and returns the status and the reply body.
func post(t *testing.T, url, body string) (int, string) {
	t.Helper()
	resp, err := http.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	out.ReadFrom(resp.Body)
	return resp.StatusCode, strings.TrimSpace(out.String())
}

func containsLine(lines []string, sub string) bool {
	for _, l := range lines {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

func TestMoveLogicRefusesWhatItCannotCarry(t *testing.T) {
	root := writeTree(t, map[string]string{
		"src/default.ts":              "export function f() { return 1 }\nexport default f\n",
		"src/class.ts":                "export class B {}\nexport function g() { return 1 }\n",
		"src/list.ts":                 "export { x } from './lib/x'\nexport function g() { return 1 }\n",
		"src/none.ts":                 "const x = 1\nexport const y = x\n",
		"src/m.ts":                    "export function h() { return 1 }\n",
		"server/sentinel-logic-m.mjs": "export const stale = true\n",
	})
	for _, rel := range []string{"src/default.ts", "src/class.ts", "src/list.ts", "src/none.ts", "src/m.ts"} {
		_, err := suggestMoveLogic(root, Finding{ID: "F-1", Location: Location{File: rel}})
		if !errors.Is(err, errNoFix) {
			t.Fatalf("%s: err = %v, want errNoFix", rel, err)
		}
	}
}

func TestMoveLogicNeverWritesAStaleServer(t *testing.T) {
	// A server file for this slug that is not ours is refused, and nothing is written.
	root := writeTree(t, map[string]string{
		"src/lib/quote.ts":                "export function q(n: number) { return n >= 5 ? 1 : 0 }\n",
		"server/sentinel-logic-quote.mjs": "// someone else's\n",
	})
	_, err := suggestMoveLogic(root, Finding{ID: "F-2", Location: Location{File: "src/lib/quote.ts"}})
	if !errors.Is(err, errNoFix) {
		t.Fatalf("err = %v, want errNoFix", err)
	}
	if _, err := os.Stat(filepath.Join(root, "src", "lib", "quote.remote.ts")); !os.IsNotExist(err) {
		t.Fatal("a refused move must not create the shim")
	}
}

// A helper stays in the browser only when its copy stands alone. One that uses
// an import, a top-level name the module keeps to itself, or a rule is a rule.
func TestMoveLogicSplitsRulesFromHelpers(t *testing.T) {
	text := `import type { Tier } from './tier'
const RATE = 0.5
export function gate(q: number): number { return q >= 10 ? 1 : 0 }
export function twice(q: number) { return gate(q) * 2 }
export function fmt(v: number) { return String(v) }
export function scaled(v: number) { return v * RATE }
export function tag(t: Tier) { return t.id }
export const label = (s: string) => s.trim()
`
	split := splitLogic(text, exportBlocks(text), ".ts")
	if got := strings.Join(split.rules, " "); got != "gate scaled tag twice" {
		t.Fatalf("rules = %q, want gate scaled tag twice", got)
	}
	var helpers []string
	for _, h := range split.helpers {
		helpers = append(helpers, h.name)
	}
	if got := strings.Join(helpers, " "); got != "fmt label" {
		t.Fatalf("helpers = %q, want fmt label", got)
	}
	if split.helpers[0].text != "export function fmt(v: number) { return String(v) }" {
		t.Fatalf("helper text = %q", split.helpers[0].text)
	}

	cases := []struct {
		ref  ImportRef
		want string
	}{
		{ImportRef{From: "m.ts", Line: 2, Spec: "./m", Names: "* as M"},
			"m.ts:2 imports {* as M} from './m' - import from './m.remote' and await gate, scaled, tag, twice"},
		{ImportRef{From: "m.ts", Line: 3, Spec: "./m", Names: "tag as tg, Tier"},
			"m.ts:3 imports {tag as tg, Tier} from './m' - import from './m.remote' and await tag"},
		{ImportRef{From: "m.ts", Line: 4, Spec: "./m", Names: "fmt, label"},
			"m.ts:4 imports {fmt, label} from './m' - import from './m.remote' (helpers only, stays synchronous)"},
	}
	for _, c := range cases {
		if got := followupLine(c.ref, split); got != c.want {
			t.Fatalf("followup = %q, want %q", got, c.want)
		}
	}
}

func TestLogicConstantsAndTokens(t *testing.T) {
	got := logicConstants("x = 500 + 0.07 * 100 + 1000 + 0.015 + 1234 + 0.5")
	if strings.Join(got, " ") != "0.015 0.07 1234 500" {
		t.Fatalf("constants = %v", got)
	}
	cases := []struct {
		text, tok string
		want      bool
	}{
		{"a=.07;", ".07", true},
		{"1.07", ".07", false},
		{"x500", "500", false},
		{"5000", "500", false},
		{"500;", "500", true},
		{"500.5", "500", false},
	}
	for _, c := range cases {
		if hasToken(c.text, c.tok) != c.want {
			t.Fatalf("hasToken(%q, %q) = %v, want %v", c.text, c.tok, !c.want, c.want)
		}
	}
}

// With no client entry the import graph was never checked, so reachability is
// not proven and the module is never closed.
func TestLogicShippedNeverClosedWithoutAClientEntry(t *testing.T) {
	root := writeTree(t, map[string]string{"src/lib/rules.ts": rulesModule})
	c, err := LogicShipped(root, "src/lib/rules.ts")
	if err != nil {
		t.Fatal(err)
	}
	if c.Entries != 0 || c.Reachable || c.Closed {
		t.Fatalf("no client entry: %+v, want Entries 0, not reachable, not closed", c)
	}
}

// An agent may delete the module after the move. A missing file is read as
// empty and cannot be reached, so the move still closes when an entry exists.
func TestLogicShippedDeletedModuleIsEmptyAndClosed(t *testing.T) {
	root := writeTree(t, map[string]string{
		"index.html":  `<script type="module" src="/src/main.ts"></script>`,
		"src/main.ts": "export const boot = () => 1\n",
	})
	c, err := LogicShipped(root, "src/lib/gone.ts")
	if err != nil {
		t.Fatalf("deleted module returned an error: %v", err)
	}
	if c.Entries != 1 || c.Reachable || c.Constants != 0 || !c.Closed {
		t.Fatalf("deleted module: %+v, want one entry, unreachable, 0 constants, closed", c)
	}
}

// StudyForge's db.ts is a localStorage layer with sample cards: it names the
// rule's words (ease, interval) beside decimals, but that is data. The logic
// finding sits on scheduler.ts, the module that computes, and no move_to_server
// fix is offered for db.ts.
func TestMoveLogicRefusesStudyForgeDB(t *testing.T) {
	ctx := context.Background()
	root := copyDemoTree(t, filepath.Join("..", "..", "demo", "studyforge"))
	rep, err := ScanFolder(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	fixes, err := Suggest(root, rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, fx := range fixes {
		if fx.Kind == KindMoveLogic && fx.Path == "src/lib/db.ts" {
			t.Fatalf("move_to_server offered for src/lib/db.ts: %+v", fx)
		}
	}

	atScheduler := false
	for _, f := range rep.Findings {
		if f.Category != CatLogic {
			continue
		}
		if f.Location.File == "src/lib/db.ts" {
			t.Errorf("the localStorage layer is reported as the logic: %+v", f)
		}
		if f.Location.File == "src/lib/scheduler.ts" {
			atScheduler = true
		}
	}
	if !atScheduler {
		t.Fatal("the logic finding is not on src/lib/scheduler.ts")
	}
}

// A module with a rule that also calls a browser global is refused, and the
// refusal names the global. The control is the same rule without the call.
func TestMoveLogicRefusesBrowserCallBesideARule(t *testing.T) {
	const rule = "export function gate(q: number) { return q >= 10 ? 0.1 : 0 }\n"
	f := Finding{ID: "F-3", Location: Location{File: "src/lib/quote.ts"}}

	root := writeTree(t, map[string]string{
		"src/lib/quote.ts": rule + "export function saved() { return localStorage.getItem('q') }\n",
	})
	_, err := suggestMoveLogic(root, f)
	if !errors.Is(err, errNoFix) || !strings.Contains(err.Error(), "uses browser-only APIs (localStorage)") {
		t.Fatalf("err = %v, want errNoFix naming localStorage", err)
	}

	control := writeTree(t, map[string]string{"src/lib/quote.ts": rule})
	if _, err := suggestMoveLogic(control, f); err != nil {
		t.Fatalf("control without the browser call: %v", err)
	}
}

// A browser name in a // comment is not a use. A // inside a string literal does
// not start a comment, so a browser name after it still counts.
func TestMoveLogicIgnoresBrowserNamesInComments(t *testing.T) {
	const text = "// localStorage is our DB; window.location and alert(x) are not used here\n" +
		"export function gate(q: number) { return q >= 10 ? 1 : 0 }\n"
	if got := browserOnlyAPIs(text); len(got) != 0 {
		t.Fatalf("comment-only uses = %v, want none", got)
	}
	root := writeTree(t, map[string]string{"src/lib/quote.ts": text})
	if _, err := suggestMoveLogic(root, Finding{ID: "F-4", Location: Location{File: "src/lib/quote.ts"}}); err != nil {
		t.Fatalf("a comment mentioning browser APIs refused the move: %v", err)
	}
}

func TestBrowserOnlyAPIs(t *testing.T) {
	cases := []struct {
		text string
		want string
	}{
		{"const u = 'http://localhost:5174/x'\nexport const k = 1", ""},
		{"const s = 'a//b'; localStorage.x", "localStorage"},
		{"localStorage.a(); localStorage.b()", "localStorage"},
		{"XMLHttpRequest; localStorage", "localStorage XMLHttpRequest"},
		{"this.location.href", ""},
		{"location.href", "location"},
		{"const x = 1\nlocation.reload()", "location"},
		{"window.open(u)", "window"},
		{"document.title = 'x'", "document"},
		{"navigator.userAgent", "navigator"},
		{"alert('hi')", "alert"},
		{"myalert(1); mylocalStorage", ""},
		{"indexedDB.open('db')", "indexedDB"},
		{"sessionStorage.clear()", "sessionStorage"},
	}
	for _, c := range cases {
		if got := strings.Join(browserOnlyAPIs(c.text), " "); got != c.want {
			t.Fatalf("browserOnlyAPIs(%q) = %q, want %q", c.text, got, c.want)
		}
	}
}
