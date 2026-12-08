package dragnet

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The provider keys are built at runtime so no provider-shaped literal sits in source.
func testOpenAIKey() string { return "sk-" + "proj-" + strings.Repeat("Xa8", 8) }
func testStripeKey() string { return "sk_" + "live_" + strings.Repeat("ab", 10) }

// startProxy runs the written proxy under node on a free loopback port and waits
// until it accepts connections. The process is killed when the test ends.
func startProxy(t *testing.T, node, file string, env ...string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	_, port, _ := net.SplitHostPort(addr)
	cmd := exec.Command(node, file)
	cmd.Env = append(append(os.Environ(), env...), "SENTINEL_PROXY_PORT="+port)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	for range 100 {
		if conn, err := net.Dial("tcp", addr); err == nil {
			conn.Close()
			return "http://" + addr
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("proxy did not start listening")
	return ""
}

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
	prov, _ := proxyProviderFor(testOpenAIKey())
	if proxy != renderProxy(prov, "OPENAI_API_KEY") {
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
		"export const OPENAI_API_KEY = \""+testOpenAIKey()+"\"\n"+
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

// Client code with no quoted upstream URL has no proxy to route to, and the env
// rewrite is refused in client code too, so the key gets no automatic fix.
func TestClientKeyWithoutQuotedUpstreamGetsNoFix(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "src", "key.ts"),
		"export const OPENAI_API_KEY = \""+testOpenAIKey()+"\"\n")
	if fixes := suggest(t, root, scan(t, root)); len(fixes) != 0 {
		t.Errorf("client key got a fix: %+v", fixes)
	}
}

// An existing proxy file with other content is never overwritten, and a client
// key with one gets no automatic fix: the env rewrite is refused in client code.
func TestProxyFixRefusesAnExistingProxyWithoutAFix(t *testing.T) {
	root := proxyFixture(t)
	write(t, filepath.Join(root, "server", "sentinel-proxy-openai.mjs"), "// someone else's file\n")
	for _, f := range suggest(t, root, scan(t, root)) {
		if f.Kind == KindSecretProxy || f.Kind == KindSecretEnv {
			t.Fatalf("secret fix offered for client code: %+v", f)
		}
	}
}

// Stripe secret keys never go behind the proxy, and client code gets no env
// rewrite, so a Stripe key in client code has no automatic fix.
func TestStripeKeyInClientCodeGetsNoFix(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "src", "billing.ts"),
		"export const STRIPE_KEY = \""+testStripeKey()+"\"\n"+
			"export const STRIPE_BASE = \"https://api.stripe.com/v1\"\n")
	if fixes := suggest(t, root, scan(t, root)); len(fixes) != 0 {
		t.Errorf("stripe key in client code got a fix: %+v", fixes)
	}
}

// A client key that loses its fix says where the call has to move.
func TestClientKeyFindingNamesTheServerMove(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "src", "key.ts"),
		"export const OPENAI_API_KEY = \""+testOpenAIKey()+"\"\n")
	rep := scan(t, root)
	settleAutofix(root, rep.Findings)
	found := false
	for _, f := range rep.Findings {
		if f.Category != CatSecret {
			continue
		}
		found = true
		if f.Autofix || f.Fix != "Move this call to your server and read the key there." {
			t.Errorf("client secret: autofix %v, fix %q", f.Autofix, f.Fix)
		}
	}
	if !found {
		t.Fatal("no secret finding for the client key")
	}
}

// The written proxy refuses unlisted paths before it checks the token, and stops
// answering once one client exceeds SENTINEL_PROXY_RPM in a minute. No request
// reaches the upstream: every case is refused locally.
func TestProxyWrittenProxyRefusesUnlistedPathsAndLimits(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	root := proxyFixture(t)
	fx, _ := proxyFixOf(t, root, scan(t, root))
	if err := Apply(root, fx); err != nil {
		t.Fatalf("apply: %v", err)
	}
	base := startProxy(t, node, filepath.Join(root, "server", "sentinel-proxy-openai.mjs"),
		"OPENAI_API_KEY="+testOpenAIKey(), "SENTINEL_PROXY_TOKEN=tok", "SENTINEL_PROXY_RPM=3")
	const route = "/api/sentinel-proxy/openai"
	cases := []struct {
		path, token string
		want        int
	}{
		{"/v1/files", "", http.StatusNotFound},
		{"/v1/models", "", http.StatusUnauthorized},
		{"/v1/models", "wrong", http.StatusUnauthorized},
		{"/v1/models", "wrong", http.StatusUnauthorized},
		{"/v1/models", "wrong", http.StatusTooManyRequests},
	}
	for _, c := range cases {
		req, _ := http.NewRequest(http.MethodGet, base+route+c.path, nil)
		if c.token != "" {
			req.Header.Set("x-sentinel-token", c.token)
		}
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", c.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("GET %s (token %q) = %d, want %d", c.path, c.token, resp.StatusCode, c.want)
		}
	}
}

// Go keeps its own rewrite: a Go file is never a proxy candidate.
func TestProxyFixGoFileKeepsSecretEnv(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "main.go"),
		"package main\n\nimport \"os\"\n\nvar apiKey = \""+testOpenAIKey()+"\"\n\nfunc main() { _ = os.Args }\n")
	fixes := suggest(t, root, scan(t, root))
	fx := fixOfKind(t, fixes, KindSecretEnv)
	if !strings.Contains(fx.Diff, `os.Getenv("API_KEY")`) {
		t.Errorf("go fix does not read the environment:\n%s", fx.Diff)
	}
}
