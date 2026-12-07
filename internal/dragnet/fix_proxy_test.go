package dragnet

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// proxyFixture copies the three StudyForge files the proxy fix reads into a temp
// root, byte for byte. Nothing else is there: no .env.example, no server folder.
func proxyFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, rel := range []string{"package.json", "vite.config.ts", "src/config.ts"} {
		body, err := os.ReadFile(filepath.Join("..", "..", "demo", "studyforge", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read demo %s: %v", rel, err)
		}
		dst := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// proxyFixOf returns the one secret_proxy fix a scan of root is offered.
func proxyFixOf(t *testing.T, root string, rep Report) (Fix, Finding) {
	t.Helper()
	var (
		found []Fix
		owner Finding
	)
	for _, fx := range suggest(t, root, rep) {
		if fx.Kind == KindSecretProxy {
			found = append(found, fx)
			for _, f := range rep.Findings {
				if f.ID == fx.FindingID {
					owner = f
				}
			}
		}
	}
	if len(found) != 1 {
		t.Fatalf("secret_proxy fixes = %d, want exactly one", len(found))
	}
	return found[0], owner
}

func TestProxyFixStudyForgeMovesTheKeyServerSide(t *testing.T) {
	root := proxyFixture(t)
	rep := scan(t, root)
	fx, finding := proxyFixOf(t, root, rep)
	assertWellFormedDiff(t, fx)

	if fx.Path != "src/config.ts" {
		t.Errorf("fix points at %q, want src/config.ts", fx.Path)
	}
	if len(fx.Files) != 3 || !contains(fx.Files, "src/config.ts") ||
		!contains(fx.Files, "server/sentinel-proxy-openai.mjs") || !contains(fx.Files, ".env.example") {
		t.Errorf("files = %v, want config, proxy and .env.example", fx.Files)
	}

	res, err := SelfCheck(context.Background(), root, fx, finding)
	if err != nil {
		t.Fatalf("self-check: %v", err)
	}
	if !res.Closed {
		t.Errorf("self-check did not close the secret: %+v", res)
	}
	t.Logf("MEASURE: studyforge secret_proxy self-check closed=%v", res.Closed)

	if err := Apply(root, fx); err != nil {
		t.Fatalf("apply: %v", err)
	}
	cfg := readFile(t, filepath.Join(root, "src", "config.ts"))
	if strings.Contains(cfg, "sk-proj") {
		t.Errorf("the key is still in the config:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"/api/sentinel-proxy/openai/v1"`) {
		t.Errorf("base URL does not point at the proxy:\n%s", cfg)
	}
	if !strings.Contains(cfg, `""  // moved server-side by Sentinel: server/sentinel-proxy-openai.mjs reads OPENAI_API_KEY`) {
		t.Errorf("the key line does not say where the key went:\n%s", cfg)
	}
	if !strings.Contains(cfg, "export const OPENAI_API_KEY") {
		t.Errorf("the export disappeared, breaking its importers:\n%s", cfg)
	}

	proxy := readFile(t, filepath.Join(root, "server", "sentinel-proxy-openai.mjs"))
	if proxy != renderProxy(proxyProvider{name: "openai", upstream: "https://api.openai.com"}, "OPENAI_API_KEY") {
		t.Errorf("written proxy is not the template filled in")
	}
	if strings.Contains(proxy, "sk-proj") || strings.Contains(proxy, "console.") {
		t.Errorf("the proxy echoes the key or logs")
	}
	for i, r := range proxy {
		if r > 0x7f {
			t.Fatalf("proxy has non-ASCII rune %U at byte %d", r, i)
		}
	}

	example := readFile(t, filepath.Join(root, ".env.example"))
	if !strings.Contains(example, "OPENAI_API_KEY=\n") || strings.Contains(example, "sk-") {
		t.Errorf(".env.example = %q, want an empty OPENAI_API_KEY", example)
	}
	if _, err := os.Stat(filepath.Join(root, ".env")); !os.IsNotExist(err) {
		t.Errorf(".env was written (err=%v)", err)
	}
}

// The written proxy must parse. node --check is run for real; the test is skipped
// only when there is no node to run.
func TestProxyFixWrittenProxyPassesNodeCheck(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	root := proxyFixture(t)
	fx, _ := proxyFixOf(t, root, scan(t, root))
	if err := Apply(root, fx); err != nil {
		t.Fatalf("apply: %v", err)
	}
	out, err := exec.Command(node, "--check", filepath.Join(root, "server", "sentinel-proxy-openai.mjs")).CombinedOutput()
	if err != nil {
		t.Fatalf("node --check: %v\n%s", err, out)
	}
}

// A key in server code never reaches a browser, so it keeps the environment fix.
func TestProxyFixKeepsSecretEnvForServerCode(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "server", "keys.ts"),
		"export const OPENAI_API_KEY = \"sk-proj-Xa8Kd2Lm9Qp4Rt7Vw1Yz6Nb3\"\n"+
			"export const BASE = \"https://api.openai.com/v1\"\n")
	fixes := suggest(t, root, scan(t, root))
	if len(fixes) == 0 {
		t.Fatal("no fix for a key in server code")
	}
	if fx := fixOfKind(t, fixes, KindSecretEnv); fx.Path != "server/keys.ts" {
		t.Errorf("secret_env points at %q", fx.Path)
	}
	for _, fx := range fixes {
		if fx.Kind == KindSecretProxy {
			t.Errorf("a proxy was offered for server code: %+v", fx)
		}
	}
}

// Client code with no quoted upstream URL has nothing for the proxy to route, so
// the refusal falls back to secret_env.
func TestProxyFixFallsBackWithoutAQuotedUpstream(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "src", "key.ts"),
		"export const OPENAI_API_KEY = \"sk-proj-Xa8Kd2Lm9Qp4Rt7Vw1Yz6Nb3\"\n")
	fixes := suggest(t, root, scan(t, root))
	fx := fixOfKind(t, fixes, KindSecretEnv)
	if !strings.Contains(fx.Diff, "process.env.OPENAI_API_KEY") {
		t.Errorf("fallback does not read the environment:\n%s", fx.Diff)
	}
	for _, f := range fixes {
		if f.Kind == KindSecretProxy {
			t.Errorf("proxy offered without an upstream: %+v", f)
		}
	}
}

// An existing proxy file with other content is never overwritten, and the refusal
// leaves .env.example alone so the fallback still records the name.
func TestProxyFixRefusesAnExistingProxyAndFallsBack(t *testing.T) {
	root := proxyFixture(t)
	write(t, filepath.Join(root, "server", "sentinel-proxy-openai.mjs"), "// someone else's file\n")
	fixes := suggest(t, root, scan(t, root))
	for _, f := range fixes {
		if f.Kind == KindSecretProxy {
			t.Fatalf("proxy offered over an existing file: %+v", f)
		}
	}
	fx := fixOfKind(t, fixes, KindSecretEnv)
	if !strings.Contains(fx.Diff, "+OPENAI_API_KEY=\n") {
		t.Errorf("fallback did not record the variable in .env.example:\n%s", fx.Diff)
	}
	if err := Apply(root, fx); err != nil {
		t.Fatalf("apply fallback: %v", err)
	}
	if got := readFile(t, filepath.Join(root, "server", "sentinel-proxy-openai.mjs")); got != "// someone else's file\n" {
		t.Errorf("the existing proxy file was changed: %q", got)
	}
}

// Stripe keys go to the same proxy, with the variable they have always used.
func TestProxyFixStripeKey(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "src", "billing.ts"),
		"export const STRIPE_KEY = \"sk_live_abcdefghijklmnop1234\"\n"+
			"export const STRIPE_BASE = \"https://api.stripe.com/v1\"\n")
	fx, _ := proxyFixOf(t, root, scan(t, root))
	if err := Apply(root, fx); err != nil {
		t.Fatalf("apply: %v", err)
	}
	cfg := readFile(t, filepath.Join(root, "src", "billing.ts"))
	if !strings.Contains(cfg, `"/api/sentinel-proxy/stripe/v1"`) || strings.Contains(cfg, "sk_live_") {
		t.Errorf("stripe config after apply:\n%s", cfg)
	}
	if !strings.Contains(readFile(t, filepath.Join(root, "server", "sentinel-proxy-stripe.mjs")), "process.env.STRIPE_SECRET_KEY") {
		t.Errorf("stripe proxy does not read STRIPE_SECRET_KEY")
	}
}

// Go keeps its own rewrite: a Go file is never a proxy candidate.
func TestProxyFixGoFileKeepsSecretEnv(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "main.go"),
		"package main\n\nimport \"os\"\n\nvar apiKey = \"sk-proj-Xa8Kd2Lm9Qp4Rt7Vw1Yz6Nb3\"\n\nfunc main() { _ = os.Args }\n")
	fixes := suggest(t, root, scan(t, root))
	fx := fixOfKind(t, fixes, KindSecretEnv)
	if !strings.Contains(fx.Diff, `os.Getenv("API_KEY")`) {
		t.Errorf("go fix does not read the environment:\n%s", fx.Diff)
	}
}
