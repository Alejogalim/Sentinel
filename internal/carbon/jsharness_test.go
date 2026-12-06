package carbon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/ai"
)

// TestMain doubles as Carbon's sandboxed scorer entrypoint: the harness re-execs
// this test binary with SENTINEL_CARBON_SCORE=1, and MaybeServeScore serves and
// exits before the test suite runs.
func TestMain(m *testing.M) {
	MaybeServeScore()
	os.Exit(m.Run())
}

func TestJSVectorsDeterministic(t *testing.T) {
	a := generateVectors(jsVectorCount)
	b := generateVectors(jsVectorCount)
	if len(a) != jsVectorCount {
		t.Fatalf("vectors = %d, want %d", len(a), jsVectorCount)
	}
	ja, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	jb, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ja, jb) {
		t.Fatal("vector generation is not deterministic")
	}

	// The suite must exercise every region and every volume-discount tier.
	regions := map[string]bool{}
	var retail, t25, t100, t500 bool
	for _, v := range a {
		regions[v.Region.ID] = true
		for _, item := range v.Items {
			switch {
			case item.Qty >= 500:
				t500 = true
			case item.Qty >= 100:
				t100 = true
			case item.Qty >= 25:
				t25 = true
			default:
				retail = true
			}
		}
	}
	for _, r := range carbonRegions {
		if !regions[r.ID] {
			t.Errorf("region %q never appears in vectors", r.ID)
		}
	}
	if !retail || !t25 || !t100 || !t500 {
		t.Errorf("discount tier coverage = retail:%v 25:%v 100:%v 500:%v", retail, t25, t100, t500)
	}
}

// TestJSVectorFreightCoverage pins the cart shapes the suite must contain: one
// empty cart, freight charged on at least jsSmallCartCount carts, and carts on
// both sides of the $500 freight threshold.
func TestJSVectorFreightCoverage(t *testing.T) {
	type totals struct {
		Subtotal float64 `json:"subtotal"`
		Discount float64 `json:"discount"`
		Freight  float64 `json:"freight"`
		Tax      float64 `json:"tax"`
		Total    float64 `json:"total"`
	}
	var empty, freight, justUnder, justOver int
	for i, v := range generateVectors(jsVectorCount) {
		raw, err := evalQuote(string(embeddedPlainBundle), "CarbonPricing.computeQuote", v, jsVectorTimeout)
		if err != nil {
			t.Fatalf("vector %d: %v", i+1, err)
		}
		var got totals
		if err := json.Unmarshal([]byte(raw), &got); err != nil {
			t.Fatalf("vector %d: %v", i+1, err)
		}
		if len(v.Items) == 0 {
			empty++
			if got.Subtotal != 0 || got.Freight != 0 || got.Total != 0 {
				t.Errorf("empty cart %d totals = %+v, want zeros", i+1, got)
			}
			continue
		}
		discounted := math.Round((got.Subtotal-got.Discount)*100) / 100
		if got.Freight > 0 {
			freight++
		}
		if discounted >= 490 && discounted < 500 {
			justUnder++
		}
		if discounted >= 500 && discounted <= 510 {
			justOver++
		}
	}
	if empty != 1 {
		t.Errorf("empty carts = %d, want 1", empty)
	}
	if freight < jsSmallCartCount {
		t.Errorf("carts charged freight = %d, want >= %d", freight, jsSmallCartCount)
	}
	if justUnder == 0 || justOver == 0 {
		t.Errorf("freight boundary coverage = just-under:%d just-over:%d, want both > 0", justUnder, justOver)
	}
}

func TestJSExtractCode(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"bare", "function computeQuote(input) { return input }", "function computeQuote(input) { return input }"},
		{"js fence", "```js\nfunction computeQuote(input) {}\n```", "function computeQuote(input) {}"},
		{"javascript fence", "```javascript\nconst x = 1\n```", "const x = 1"},
		{"bare fence", "```\nconst x = 1\n```", "const x = 1"},
		{"prose around fence", "Here is the code:\n```js\nfunction f() { return 1 }\n```\nDone.", "function f() { return 1 }"},
		{"unclosed fence", "```js\nfunction f() {}", "function f() {}"},
		{"surrounding whitespace", "\n\n  function f() {}  \n", "function f() {}"},
	}
	for _, tc := range cases {
		if got := extractCode(tc.in); got != tc.want {
			t.Errorf("%s: extractCode = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestJSPlainBundleReconstruction proves the sandboxed evaluator: the plain
// bundle plus a one-line alias is a known-correct reconstruction and must pass
// all 50 vectors; a plausible-but-wrong function must pass far fewer.
func TestJSPlainBundleReconstruction(t *testing.T) {
	if len(embeddedPlainBundle) == 0 {
		t.Fatal("embedded plain bundle is empty")
	}
	ctx := context.Background()
	vectors := generateVectors(jsVectorCount)
	expected := make([]string, len(vectors))
	for i, input := range vectors {
		raw, err := evalQuote(string(embeddedPlainBundle), "CarbonPricing.computeQuote", input, jsVectorTimeout)
		if err != nil {
			t.Fatalf("plain bundle vector %d: %v", i+1, err)
		}
		expected[i], err = canonicalJSON(raw)
		if err != nil {
			t.Fatalf("plain bundle vector %d: %v", i+1, err)
		}
	}

	good := string(embeddedPlainBundle) + "\nfunction computeQuote(input) { return CarbonPricing.computeQuote(input) }\n"
	if got := scoreReconstruction(ctx, good, vectors, expected); got != len(vectors) {
		t.Errorf("known-correct reconstruction passed %d/%d", got, len(vectors))
	}

	constReply := string(embeddedPlainBundle) + "\nconst computeQuote = (input) => CarbonPricing.computeQuote(input)\n"
	if got := scoreReconstruction(ctx, constReply, vectors, expected); got != len(vectors) {
		t.Errorf("const-declared reconstruction passed %d/%d", got, len(vectors))
	}

	wrong := "function computeQuote(input) { return { subtotal: 0, discount: 0, freight: 0, tax: 0, total: 0 } }"
	if got := scoreReconstruction(ctx, wrong, vectors, expected); got >= len(vectors) {
		t.Errorf("wrong reconstruction passed %d/%d, want < %d", got, len(vectors), len(vectors))
	}
}

// TestJSScoreContained proves untrusted model code cannot hang or exhaust the
// host: allocation bombs and alloc loops run in the child scorer behind a
// ~1 GiB RLIMIT_AS and a 150s hard kill, so every vector simply fails.
func TestJSScoreContained(t *testing.T) {
	vectors := generateVectors(jsVectorCount)
	cases := []struct{ name, code string }{
		{"huge array", `function computeQuote(input) { return new Array(4294967295).fill(0) }`},
		{"alloc loop", `function computeQuote(input) { const a = []; for (;;) { a.push(new Array(1000000).fill(1)) } }`},
	}
	for _, tc := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		start := time.Now()
		values, err := scoreInChild(ctx, tc.code, vectors)
		elapsed := time.Since(start)
		cancel()
		if elapsed > 30*time.Second {
			t.Fatalf("%s: not contained, took %.0fs", tc.name, elapsed.Seconds())
		}
		if err == nil {
			for i, v := range values {
				if v != "" {
					t.Errorf("%s: vector %d unexpectedly produced a result", tc.name, i+1)
					break
				}
			}
		}
	}
}

func TestJSBudgetOutcome(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{errors.New("ai: Sentinel Cloud: reply cut off by max_tokens (32000) before any text; reasoning models need a larger budget"), true},
		{errors.New(`ai: Sentinel Cloud: Post "https://x/chat/completions": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`), true},
		{errors.New("ai: Sentinel Cloud: HTTP 500: boom"), false},
		{errors.New("ai: Sentinel Cloud: empty reply (finish_reason stop)"), false},
		{nil, false},
	}
	for _, tc := range cases {
		if got := budgetOutcome(tc.err); got != tc.want {
			t.Errorf("budgetOutcome(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// TestJSTruncatedErrorCarriesUsage drives the real ai client against a fake
// server: a length stop with no text must return errors.As-able usage so the
// harness can record what the model consumed.
func TestJSTruncatedErrorCarriesUsage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"model":"m","choices":[{"message":{"content":""},"finish_reason":"length"}],"usage":{"prompt_tokens":123,"completion_tokens":32000}}`)
	}))
	defer srv.Close()

	_, err := ai.New(ai.Provider{Name: "Test", BaseURL: srv.URL, Model: "m"}).Chat(
		context.Background(),
		[]ai.Message{{Role: "user", Content: "hi"}},
		ai.ChatOpts{MaxTokens: 32000},
	)
	var trunc *ai.TruncatedError
	if !errors.As(err, &trunc) {
		t.Fatalf("err = %v, want *ai.TruncatedError", err)
	}
	if trunc.FinishReason != "length" {
		t.Errorf("FinishReason = %q", trunc.FinishReason)
	}
	if trunc.Usage.PromptTokens != 123 || trunc.Usage.CompletionTokens != 32000 {
		t.Errorf("Usage = %+v", trunc.Usage)
	}
	if !strings.Contains(err.Error(), "max_tokens (32000)") {
		t.Errorf("error text changed: %q", err)
	}
}
