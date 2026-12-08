package dragnet

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/ai"
)

// consentBody is two short lines with a key in a real provider shape, so a test
// can prove the preview is redacted and not merely non-empty.
const consentBody = `const OPENAI_KEY = "sk-proj-REALKEY1234567890abcdefXYZ"
export function boot() { return OPENAI_KEY.length }
`

// neverAI fails the test if anything reaches a provider. A consent-only pass has
// no client at all, and a cloud pass without consent must stop before the call,
// so this fake must never speak.
type neverAI struct{ t *testing.T }

func (n neverAI) Chat(context.Context, []ai.Message, ai.ChatOpts) (ai.Reply, error) {
	n.t.Errorf("model call reached: the preview must be collected without contacting a provider")
	return ai.Reply{}, nil
}

// orderAI records how many previews had been collected when the call happened.
type orderAI struct {
	collected *int
	calls     int
	before    int
}

func (o *orderAI) Chat(context.Context, []ai.Message, ai.ChatOpts) (ai.Reply, error) {
	o.calls++
	o.before = *o.collected
	return ai.Reply{Text: `{"findings":[]}`, Model: "order"}, nil
}

// The consent preview of a body is built from the same Prepare call triage would
// use, so a scan with no provider still reports exactly what a cloud call would
// carry: one Consent per body, redacted, and no findings.
func TestConsentCollectsWithoutAI(t *testing.T) {
	var got []Consent
	opts := Options{Collect: func(c Consent) { got = append(got, c) }}

	for i, body := range []string{consentBody, consentBody + "// second body\n"} {
		found, note, _ := triageText(context.Background(), opts, body, "http://app.test/assets/app.js", "", nil)
		if len(found) != 0 {
			t.Errorf("body %d: consent-only pass returned %d findings, want none", i, len(found))
		}
		if note != "" {
			t.Errorf("body %d: consent-only pass returned note %q, want none", i, note)
		}
	}

	if len(got) != 2 {
		t.Fatalf("collected %d consents, want one per prepared body (2)", len(got))
	}
	for _, c := range got {
		if len(c.Chunks) == 0 {
			t.Fatal("consent has no chunks: the preview would show nothing")
		}
		if c.Redactions == 0 {
			t.Error("no redactions recorded although the body carries a key")
		}
		for _, ch := range c.Chunks {
			if strings.Contains(ch.Text, "REALKEY") || strings.Contains(ch.Text, "sk-proj") {
				t.Errorf("preview chunk %d still carries the key: %q", ch.Index, ch.Text)
			}
		}
	}
}

// Nothing may reach a provider before its preview is on record: not on a
// consent-only pass, not on a cloud pass whose request lacked consent, and not
// on the first chunk of an approved call.
func TestConsentPrecedesModelCall(t *testing.T) {
	t.Run("consent-only never touches a provider", func(t *testing.T) {
		collected := 0
		opts := Options{
			// AI stays nil: the scan has no client to reach, whatever a caller
			// allows. Local and Consent are set so only AI can stop the call.
			Local:   true,
			Consent: true,
			Collect: func(Consent) { collected++ },
		}
		if _, note, _ := triageText(context.Background(), opts, consentBody, "http://app.test/app.js", "", nil); note != "" {
			t.Errorf("unexpected note %q", note)
		}
		if collected != 1 {
			t.Errorf("collected %d previews, want 1", collected)
		}
	})

	t.Run("cloud without consent stops before the call", func(t *testing.T) {
		collected := 0
		opts := Options{
			AI:      neverAI{t: t},
			Collect: func(Consent) { collected++ },
		}
		if _, note, _ := triageText(context.Background(), opts, consentBody, "http://app.test/app.js", "", nil); !strings.Contains(note, "consent") {
			t.Errorf("note %q does not explain the missing consent", note)
		}
		if collected != 1 {
			t.Errorf("collected %d previews, want the preview even when the call is refused", collected)
		}
	})

	t.Run("preview is collected before the model reads a chunk", func(t *testing.T) {
		collected := 0
		fake := &orderAI{collected: &collected}
		opts := Options{
			AI:      fake,
			Consent: true,
			Collect: func(Consent) { collected++ },
		}
		if _, note, _ := triageText(context.Background(), opts, consentBody, "http://app.test/app.js", "", nil); note == "" {
			t.Error("expected an AI triage note")
		}
		if fake.calls != 1 {
			t.Fatalf("model called %d times, want 1", fake.calls)
		}
		if fake.before != 1 {
			t.Errorf("model was called with %d previews collected, want 1", fake.before)
		}
	})
}

// The provider decision is one function so GET /api/ai/status and a scan cannot
// disagree; this table pins every branch it has.
func TestProviderFromEnv(t *testing.T) {
	cases := []struct {
		name       string
		env        map[string]string
		configured bool
		local      bool
		provider   string
		model      string // "" means "any non-empty default"
	}{
		{
			name:       "nothing set",
			configured: false,
			provider:   "Sentinel Cloud",
		},
		{
			name:       "cloud key set",
			env:        map[string]string{"SENTINEL_AI_KEY": "sk-test-0123456789abcdef"},
			configured: true,
			provider:   "Sentinel Cloud",
		},
		{
			name:       "ollama uses its default model",
			env:        map[string]string{"SENTINEL_AI_PROVIDER": "ollama"},
			configured: true,
			local:      true,
			provider:   "Ollama",
			model:      "qwen2.5:3b",
		},
		{
			name:       "ollama honours the chosen model",
			env:        map[string]string{"SENTINEL_AI_PROVIDER": "ollama", "SENTINEL_AI_MODEL": "llama3:8b"},
			configured: true,
			local:      true,
			provider:   "Ollama",
			model:      "llama3:8b",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Clear every variable the decision reads, so the developer's own
			// environment cannot change what this table asserts.
			for _, k := range []string{"SENTINEL_AI_PROVIDER", "SENTINEL_AI_KEY", "SENTINEL_AI_MODEL", "SENTINEL_AI_BASE_URL"} {
				t.Setenv(k, "")
			}
			for k, v := range tc.env {
				t.Setenv(k, v)
			}

			p := ProviderFromEnv()
			if got := Configured(p); got != tc.configured {
				t.Errorf("Configured = %v, want %v (%+v)", got, tc.configured, p)
			}
			if p.Local != tc.local {
				t.Errorf("Local = %v, want %v", p.Local, tc.local)
			}
			if p.Name != tc.provider {
				t.Errorf("provider = %q, want %q", p.Name, tc.provider)
			}
			if p.Model == "" {
				t.Error("model is empty: the status endpoint would show nothing")
			}
			if tc.model != "" && p.Model != tc.model {
				t.Errorf("model = %q, want %q", p.Model, tc.model)
			}
		})
	}
}

// A folder scan reaches its bodies through findings, not a page; the consent
// pass has to follow the same route so a desktop app gets a preview too.
func TestConsentCollectsFolderBodies(t *testing.T) {
	root := t.TempDir()
	body := "export const SYSTEM = \"You are StudyForge's tutor, patient and clear\"\n"
	if err := os.WriteFile(filepath.Join(root, "app.js"), []byte(body), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	var got []Consent
	opts := Options{Collect: func(c Consent) { got = append(got, c) }}
	rep, err := ScanFolderWith(context.Background(), root, opts)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(rep.Findings) == 0 {
		t.Fatal("fixture produced no findings: the consent pass would have nothing to preview")
	}
	if len(got) != 1 {
		t.Fatalf("collected %d consents for one triaged file, want 1", len(got))
	}
	if len(got[0].Chunks) == 0 {
		t.Fatal("folder consent has no chunks")
	}
}

// The demo's stylesheet is fetched but carries no /api/ route, so collecting CSS
// must leave its score and findings exactly as they were.
func TestScanStudyForgeCSSAddsNothing(t *testing.T) {
	reachable(t, "http://localhost:5174/")

	rep, err := ScanURL(context.Background(), "http://localhost:5174/")
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if rep.Files < 3 {
		t.Errorf("read %d files, want the page, its script and its stylesheet", rep.Files)
	}
	for _, f := range rep.Findings {
		if strings.HasSuffix(f.Location.URL, ".css") {
			t.Errorf("stylesheet produced a %s finding: %q", f.Category, f.Evidence)
		}
	}
	if got := byCategory(rep.Findings); got[CatEndpoints] != 0 {
		t.Errorf("stylesheet leaked an endpoint map: %v", got)
	}
	t.Logf("files=%d score=%d findings=%d", rep.Files, rep.Score, len(rep.Findings))
}

// A URL scan reads the page's stylesheets and one level of @import, because CSS
// maps routes (url(/api/…)) even though it holds no business logic. A class name
// that happens to read like a pricing engine, or a string that reads like a
// prompt, must not become a finding and inflate the score.
func TestScanURLCSSAssets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			io.WriteString(w, `<!doctype html><html><head>
<link rel="stylesheet" href="/app.css">
<link rel="stylesheet" href="https://cdn.example.com/reset.css">
</head></html>`)
		case "/app.css":
			io.WriteString(w, `@import "base.css";
.discount .tax { margin: 0 }
.help::after { content: "you are here at the desk" }
.orders { background: url(/api/orders) }
`)
		case "/base.css":
			io.WriteString(w, `.base { color: #111 }
`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rep, err := ScanURLWith(context.Background(), srv.URL+"/", Options{})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	var cssEndpoint *Finding
	for i := range rep.Findings {
		f := rep.Findings[i]
		if strings.HasSuffix(f.Location.URL, ".css") && f.Category != CatEndpoints {
			t.Errorf("stylesheet produced a %s finding: %q", f.Category, f.Evidence)
		}
		if f.Category == CatEndpoints {
			cssEndpoint = &rep.Findings[i]
		}
	}
	if cssEndpoint == nil {
		t.Fatalf("no endpoint map from the stylesheet; findings=%+v notes=%v", rep.Findings, rep.Notes)
	}
	if !strings.HasSuffix(cssEndpoint.Location.URL, "/app.css") {
		t.Errorf("endpoint finding is located at %q, want the stylesheet", cssEndpoint.Location.URL)
	}
	if cssEndpoint.Location.Line != 4 {
		t.Errorf("endpoint finding points at line %d, want the url() line (4)", cssEndpoint.Location.Line)
	}
	if !strings.Contains(cssEndpoint.Evidence, "/api/orders") {
		t.Errorf("endpoint evidence %q does not list the route", cssEndpoint.Evidence)
	}

	// Page + app.css + the @import it pulled in: the imported sheet is read, and
	// the third-party sheet is skipped rather than fetched.
	if rep.Files != 3 {
		t.Errorf("scanned %d files, want 3 (page, stylesheet, import)", rep.Files)
	}
	var skipped bool
	for _, n := range rep.Notes {
		if strings.Contains(n, "cdn.example.com") {
			skipped = true
		}
	}
	if !skipped {
		t.Errorf("notes do not report the skipped third-party host: %v", rep.Notes)
	}
}
