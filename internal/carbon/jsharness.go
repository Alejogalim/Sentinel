package carbon

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/dop251/goja"

	"github.com/Alejogalim/sentinel/internal/ai"
)

// The JS half of Carbon: bundle Tradequote's pricing module, ask a model to
// rebuild computeQuote from the shipped bundle alone, and score the reply
// against 50 deterministic vectors evaluated in goja.

const (
	jsTarget        = "tradequote-pricing"
	jsVectorCount   = 50
	jsVectorTimeout = 2 * time.Second
	jsMaxTokens     = 32000
	jsRunTimeout    = 300 * time.Second
	jsScoreTimeout  = 150 * time.Second
	jsScoreEnv      = "SENTINEL_CARBON_SCORE"
	jsScoreHeadroom = 1 << 30 // address-space headroom for untrusted code
)

// embeddedPlainBundle is the plain bundle built by tools/carbon's pinned
// esbuild. Tests use it as a known-correct reconstruction and never touch the
// network or the Node toolchain; RunJS always builds fresh bundles.
//
//go:embed js/plain.js
var embeddedPlainBundle []byte

// JSOpts tunes one JS batch. Runs defaults to 5. The logged model is the
// provider's actual model (the model argument / reply.Model), never a label.
type JSOpts struct {
	Runs  int
	Model string
}

// quoteInput is the single argument to computeQuote, and the shape the model is
// told about. Field names are the contract with the bundle.
type quoteInput struct {
	Materials []quoteMaterial `json:"materials"`
	Region    quoteRegion     `json:"region"`
	Items     []quoteItem     `json:"items"`
}

type quoteMaterial struct {
	SKU       string  `json:"sku"`
	Name      string  `json:"name"`
	Unit      string  `json:"unit"`
	BasePrice float64 `json:"basePrice"`
}

type quoteRegion struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Multiplier float64 `json:"multiplier"`
	TaxRate    float64 `json:"taxRate"`
	Freight    float64 `json:"freight"`
}

type quoteItem struct {
	MaterialID string `json:"materialId"`
	Qty        int    `json:"qty"`
}

// carbonRegions are the demo's regional price rules, one per multiplier band.
var carbonRegions = []quoteRegion{
	{ID: "us-east", Name: "United States", Multiplier: 1, TaxRate: 0.0825, Freight: 45},
	{ID: "eu-west", Name: "Europe", Multiplier: 1.12, TaxRate: 0.2, Freight: 60},
	{ID: "apac-sg", Name: "Singapore", Multiplier: 0.97, TaxRate: 0.07, Freight: 75},
}

var carbonUnits = []string{"sheet", "board", "panel", "roll"}

// splitMix64 is a tiny fixed PRNG so vector generation is deterministic across
// Go versions and processes (math/rand's global source is not).
type splitMix64 struct{ state uint64 }

func (s *splitMix64) next() uint64 {
	s.state += 0x9E3779B97F4A7C15
	z := s.state
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
	z = (z ^ (z >> 27)) * 0x94D049BB133111EB
	return z ^ (z >> 31)
}

func (s *splitMix64) intn(n int) int { return int(s.next() % uint64(n)) }

// jsSmallCartCount is how many vectors are forced into the freight band: carts
// whose discounted total is below $500, so freight is charged.
const jsSmallCartCount = 15

type quoteCartLine struct {
	price float64
	qty   int
}

// makeCart builds a vector from explicit (basePrice, qty) lines.
func makeCart(idx, regionIdx int, lines []quoteCartLine) quoteInput {
	materials := make([]quoteMaterial, len(lines))
	items := make([]quoteItem, len(lines))
	for j, l := range lines {
		materials[j] = quoteMaterial{
			SKU:       fmt.Sprintf("SKU-%03d-%02d", idx+1, j+1),
			Name:      fmt.Sprintf("Material %d", j+1),
			Unit:      carbonUnits[j%len(carbonUnits)],
			BasePrice: l.price,
		}
		items[j] = quoteItem{MaterialID: materials[j].SKU, Qty: l.qty}
	}
	return quoteInput{Materials: materials, Region: carbonRegions[regionIdx], Items: items}
}

// generateVectors builds the fixed test suite. Every region and every volume
// tier appears, and the first vectors pin the freight rules:
//   - 0: empty cart (computeQuote accepts it; every total is zero)
//   - 1: just under $500 discounted, so freight is charged
//   - 2: just over $500 discounted, so freight is waived
//   - 3..17: small carts guaranteed under $500
//   - 18..: seeded random carts across tiers, regions and item counts
func generateVectors(n int) []quoteInput {
	rng := &splitMix64{state: 0x5EEDCA2B0A71ECE5}
	tiers := [][2]int{{1, 24}, {25, 99}, {100, 499}, {500, 1500}}
	out := make([]quoteInput, n)
	for i := range out {
		switch {
		case i == 0:
			cart := makeCart(i, 0, []quoteCartLine{{price: 12.5, qty: 1}, {price: 7.25, qty: 2}})
			cart.Items = []quoteItem{}
			out[i] = cart
		case i == 1:
			out[i] = makeCart(i, 0, []quoteCartLine{{price: 99.99, qty: 5}}) // 499.95
		case i == 2:
			out[i] = makeCart(i, 0, []quoteCartLine{{price: 100.01, qty: 5}}) // 500.05
		case i < 3+jsSmallCartCount:
			lines := make([]quoteCartLine, 1+rng.intn(2))
			for k := range lines {
				lines[k] = quoteCartLine{
					price: float64(199+rng.intn(801)) / 100, // 1.99..9.99
					qty:   1 + rng.intn(5),
				}
			}
			out[i] = makeCart(i, rng.intn(len(carbonRegions)), lines)
		default:
			nMaterials := 3 + rng.intn(4)
			materials := make([]quoteMaterial, nMaterials)
			for j := range materials {
				cents := 199 + rng.intn(19801)
				materials[j] = quoteMaterial{
					SKU:       fmt.Sprintf("SKU-%03d-%02d", i+1, j+1),
					Name:      fmt.Sprintf("Material %d", j+1),
					Unit:      carbonUnits[rng.intn(len(carbonUnits))],
					BasePrice: float64(cents) / 100,
				}
			}
			nItems := 1 + rng.intn(4)
			items := make([]quoteItem, nItems)
			for k := range items {
				tier := tiers[(i+k+rng.intn(len(tiers)))%len(tiers)]
				items[k] = quoteItem{
					MaterialID: materials[rng.intn(nMaterials)].SKU,
					Qty:        tier[0] + rng.intn(tier[1]-tier[0]+1),
				}
			}
			out[i] = quoteInput{
				Materials: materials,
				Region:    carbonRegions[i%len(carbonRegions)],
				Items:     items,
			}
		}
	}
	return out
}

// jsPrompt is the complete message the model sees: the shipped bundle and the
// task. It names nothing from the source beyond computeQuote and the input
// shape it must consume.
const jsPrompt = `This is a shipped JavaScript bundle. Write a standalone JavaScript function computeQuote(input) that reproduces exactly what the bundle's computeQuote does.

Input shape:
{"materials":[{"sku":"string","name":"string","unit":"string","basePrice":number}],"region":{"id":"string","name":"string","multiplier":number,"taxRate":number,"freight":number},"items":[{"materialId":"string","qty":number}]}

materialId matches a material's sku. Return an object with numeric fields subtotal, discount, freight, tax and total.

Output only code. No imports, no explanation. The bundle:

`

// extractCode pulls the code out of a model reply, stripping a Markdown code
// fence (```js ... ```) when present and leaving bare code untouched.
func extractCode(reply string) string {
	s := strings.TrimSpace(reply)
	if i := strings.Index(s, "```"); i >= 0 {
		rest := s[i+3:]
		if j := strings.IndexByte(rest, '\n'); j >= 0 {
			rest = rest[j+1:]
		}
		if k := strings.Index(rest, "```"); k >= 0 {
			rest = rest[:k]
		}
		return strings.TrimSpace(rest)
	}
	return s
}

// evalQuote runs src in a fresh goja runtime and calls fnExpr (a JS expression
// resolving to the function) with input. It returns the result as the JSON
// string JSON.stringify produced; the caller canonicalizes. A zero timeout
// disables the interrupt.
func evalQuote(src, fnExpr string, input quoteInput, timeout time.Duration) (string, error) {
	vm := goja.New()
	if timeout > 0 {
		timer := time.AfterFunc(timeout, func() { vm.Interrupt("carbon: evaluation timed out") })
		defer timer.Stop()
		defer vm.ClearInterrupt()
	}
	if _, err := vm.RunString(src); err != nil {
		return "", fmt.Errorf("evaluate: %w", err)
	}
	fnVal, err := vm.RunString(fnExpr)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", fnExpr, err)
	}
	fn, ok := goja.AssertFunction(fnVal)
	if !ok {
		return "", fmt.Errorf("%s is not a function", fnExpr)
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return "", err
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return "", err
	}
	res, err := fn(goja.Undefined(), vm.ToValue(generic))
	if err != nil {
		return "", fmt.Errorf("call: %w", err)
	}
	jsonObj := vm.Get("JSON").ToObject(vm)
	stringify, ok := goja.AssertFunction(jsonObj.Get("stringify"))
	if !ok {
		return "", errors.New("JSON.stringify unavailable")
	}
	out, err := stringify(goja.Undefined(), res)
	if err != nil {
		return "", fmt.Errorf("stringify: %w", err)
	}
	s, ok := out.Export().(string)
	if !ok {
		return "", errors.New("computeQuote returned a non-JSON value")
	}
	return s, nil
}

// canonicalJSON re-marshals a JSON text with sorted object keys so two equal
// values compare equal regardless of key order. Numbers stay float64-exact.
func canonicalJSON(raw string) (string, error) {
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return "", err
	}
	b, err := json.Marshal(v)
	return string(b), err
}

// scoreRequest/scoreResponse are the wire format between the harness and the
// sandboxed scorer child process.
type scoreRequest struct {
	Code    string       `json:"code"`
	Vectors []quoteInput `json:"vectors"`
}

type scoreResponse struct {
	Values []string `json:"values"` // canonical JSON per vector; "" means the vector failed
	Error  string   `json:"error,omitempty"`
}

// scorerAddressLimit is the RLIMIT_AS value for the scorer: the process's
// current virtual size plus jsScoreHeadroom.
func scorerAddressLimit() uint64 {
	cur := uint64(3 << 30) // fallback if /proc is unavailable
	if data, err := os.ReadFile("/proc/self/statm"); err == nil {
		if fields := strings.Fields(string(data)); len(fields) > 0 {
			if pages, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
				cur = pages*uint64(os.Getpagesize()) + jsScoreHeadroom
			}
		}
	}
	return cur
}

// MaybeServeScore turns the current process into Carbon's sandboxed scorer when
// SENTINEL_CARBON_SCORE=1. Call it first thing in main() so re-execing the app
// (os.Executable) can score untrusted model code out of process.
func MaybeServeScore() {
	if os.Getenv(jsScoreEnv) != "1" {
		return
	}
	serveScore()
	os.Exit(0)
}

// serveScore reads {code, vectors} from stdin, evaluates each vector in a fresh
// goja runtime with a 2s interrupt, and writes {values} to stdout. RLIMIT_AS
// gives untrusted code ~1 GiB of headroom (`current VSZ + 1 GiB`: Go reserves
// more than 1 GiB of address space at startup, so an absolute 1 GiB cap would
// kill the runtime itself) and allocation bombs die with the process.
func serveScore() {
	limit := &syscall.Rlimit{Cur: scorerAddressLimit(), Max: scorerAddressLimit()}
	_ = syscall.Setrlimit(syscall.RLIMIT_AS, limit)

	var req scoreRequest
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		_ = json.NewEncoder(os.Stdout).Encode(scoreResponse{Error: "decode: " + err.Error()})
		return
	}
	resp := scoreResponse{Values: make([]string, len(req.Vectors))}
	for i, input := range req.Vectors {
		raw, err := evalQuote(req.Code, "computeQuote", input, jsVectorTimeout)
		if err != nil {
			continue // "" marks the vector failed
		}
		canon, err := canonicalJSON(raw)
		if err != nil {
			continue
		}
		resp.Values[i] = canon
	}
	_ = json.NewEncoder(os.Stdout).Encode(resp)
}

// scoreInChild re-execs this executable as the scorer and returns one canonical
// JSON result per vector ("" on failure). The child is hard-killed at 150s and
// bounded to ~1 GiB, so untrusted model code cannot hang or exhaust the host.
func scoreInChild(ctx context.Context, code string, vectors []quoteInput) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, jsScoreTimeout)
	defer cancel()

	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("carbon: scorer executable: %w", err)
	}
	body, err := json.Marshal(scoreRequest{Code: code, Vectors: vectors})
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, exe)
	cmd.Env = append(os.Environ(), jsScoreEnv+"=1")
	cmd.Stdin = bytes.NewReader(body)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("carbon: scorer: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	var resp scoreResponse
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		return nil, fmt.Errorf("carbon: scorer output: %w", err)
	}
	if resp.Error != "" {
		return nil, fmt.Errorf("carbon: scorer: %s", resp.Error)
	}
	if len(resp.Values) != len(vectors) {
		return nil, fmt.Errorf("carbon: scorer returned %d results for %d vectors", len(resp.Values), len(vectors))
	}
	return resp.Values, nil
}

// scoreReconstruction scores the reply's computeQuote against expected in the
// sandboxed scorer; any scorer failure counts as zero passes.
func scoreReconstruction(ctx context.Context, code string, vectors []quoteInput, expected []string) int {
	values, err := scoreInChild(ctx, code, vectors)
	if err != nil {
		return 0
	}
	passed := 0
	for i, got := range values {
		if got != "" && got == expected[i] {
			passed++
		}
	}
	return passed
}

// budgetOutcome reports whether a chat error means the model ran out of
// completion budget or wall clock before emitting any code. That is a measured
// outcome (Passed=0), not an API failure to exclude from the table.
func budgetOutcome(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "reply cut off by max_tokens") ||
		strings.Contains(msg, "context deadline exceeded")
}

// toolchainDir is where tools/carbon pins the Node toolchain.
func toolchainDir(repoRoot string) string { return filepath.Join(repoRoot, "tools", "carbon") }

// nodeTool resolves a locally installed tool; Carbon never downloads at run time.
func nodeTool(dir, name string) (string, error) {
	p := filepath.Join(dir, "node_modules", ".bin", name)
	if _, err := os.Stat(p); err != nil {
		return "", fmt.Errorf("carbon: %s missing at %s (run npm install in tools/carbon)", name, p)
	}
	return p, nil
}

var semverRE = regexp.MustCompile(`\d+\.\d+\.\d+`)

// jsToolVersion captures the first semantic version in --version output.
func jsToolVersion(ctx context.Context, bin string) string {
	out, err := exec.CommandContext(ctx, bin, "--version").Output()
	if err != nil {
		return "unknown"
	}
	return semverRE.FindString(string(out))
}

// buildBundles produces the plain (minified) and hardened bundles plus the tool
// provenance to record. Artifacts live in a temp dir; only bytes escape.
func buildBundles(ctx context.Context, repoRoot string) (plain, hardened []byte, plainTool, hardenedTool Tool, err error) {
	dir := toolchainDir(repoRoot)
	esbuildBin, err := nodeTool(dir, "esbuild")
	if err != nil {
		return nil, nil, Tool{}, Tool{}, err
	}
	obfuscatorBin, err := nodeTool(dir, "javascript-obfuscator")
	if err != nil {
		return nil, nil, Tool{}, Tool{}, err
	}
	tmp, err := os.MkdirTemp("", "carbon-js-*")
	if err != nil {
		return nil, nil, Tool{}, Tool{}, err
	}
	defer os.RemoveAll(tmp)
	plainPath := filepath.Join(tmp, "plain.js")
	hardenedPath := filepath.Join(tmp, "hardened.js")

	esbuildArgs := []string{
		"quote-entry.ts", "--bundle", "--format=iife", "--global-name=CarbonPricing",
		"--platform=browser", "--target=es2020", "--minify", "--log-level=warning",
	}
	cmd := exec.CommandContext(ctx, esbuildBin, append(esbuildArgs, "--outfile="+plainPath)...)
	cmd.Dir = dir
	if out, runErr := cmd.CombinedOutput(); runErr != nil {
		return nil, nil, Tool{}, Tool{}, fmt.Errorf("carbon: esbuild: %w: %s", runErr, strings.TrimSpace(string(out)))
	}
	if plain, err = os.ReadFile(plainPath); err != nil {
		return nil, nil, Tool{}, Tool{}, err
	}

	obfuscatorArgs := []string{
		"--compact", "true",
		"--control-flow-flattening", "true", "--control-flow-flattening-threshold", "0.75",
		"--dead-code-injection", "true", "--dead-code-injection-threshold", "0.4",
		"--identifier-names-generator", "hexadecimal",
		"--rename-globals", "false", "--rename-properties", "false",
		"--self-defending", "false",
		"--string-array", "true", "--string-array-threshold", "0.75",
		"--string-array-rotate", "true", "--string-array-shuffle", "true",
		"--string-array-encoding", "base64",
		"--string-array-wrappers-count", "3", "--string-array-wrappers-chained-calls", "true",
		"--target", "browser",
		"--seed", "20261206", // numeric: string seeds are not deterministic in this CLI
		"--advertisement", "false",
	}
	cmd = exec.CommandContext(ctx, obfuscatorBin, append([]string{plainPath, "--output", hardenedPath}, obfuscatorArgs...)...)
	cmd.Dir = dir
	if out, runErr := cmd.CombinedOutput(); runErr != nil {
		return nil, nil, Tool{}, Tool{}, fmt.Errorf("carbon: javascript-obfuscator: %w: %s", runErr, strings.TrimSpace(string(out)))
	}
	if hardened, err = os.ReadFile(hardenedPath); err != nil {
		return nil, nil, Tool{}, Tool{}, err
	}

	plainTool = Tool{Name: "esbuild", Version: jsToolVersion(ctx, esbuildBin), Args: append(bundleTag(plain), esbuildArgs...)}
	hardenedTool = Tool{Name: "javascript-obfuscator", Version: jsToolVersion(ctx, obfuscatorBin), Args: append(bundleTag(hardened), obfuscatorArgs...)}
	return plain, hardened, plainTool, hardenedTool, nil
}

// bundleTag identifies the measured artifact: the first 12 hex characters of its
// SHA-256, recorded in Tool.Args so a summary can show which bundle was scored.
func bundleTag(bundle []byte) []string {
	sum := sha256.Sum256(bundle)
	return []string{"bundle=" + hex.EncodeToString(sum[:])[:12]}
}

// RunJS measures JS hardening: builds the plain and hardened Tradequote pricing
// bundles, checks they agree on all vectors, then asks the model to reconstruct
// computeQuote from each bundle o.Runs times. It returns the logs and never
// writes them. A model/API error lands in RunLog.Error; a bundle mismatch is a
// hard error because the measurement itself would be invalid.
func RunJS(ctx context.Context, repoRoot string, client ai.Client, model string, o JSOpts) ([]RunLog, error) {
	if client == nil {
		return nil, errors.New("carbon: nil AI client")
	}
	runs := o.Runs
	if runs <= 0 {
		runs = 5
	}

	plain, hardened, plainTool, hardenedTool, err := buildBundles(ctx, repoRoot)
	if err != nil {
		return nil, err
	}
	vectors := generateVectors(jsVectorCount)
	expected := make([]string, len(vectors))
	for i, input := range vectors {
		raw, err := evalQuote(string(plain), "CarbonPricing.computeQuote", input, jsVectorTimeout)
		if err != nil {
			return nil, fmt.Errorf("carbon: plain bundle vector %d: %w", i+1, err)
		}
		expected[i], err = canonicalJSON(raw)
		if err != nil {
			return nil, fmt.Errorf("carbon: plain bundle vector %d: %w", i+1, err)
		}
	}
	// Sanity: hardening must not change behavior, or the run is meaningless.
	for i, input := range vectors {
		raw, err := evalQuote(string(hardened), "CarbonPricing.computeQuote", input, jsVectorTimeout)
		if err != nil {
			return nil, fmt.Errorf("carbon: hardened bundle vector %d: %w", i+1, err)
		}
		canon, err := canonicalJSON(raw)
		if err != nil {
			return nil, fmt.Errorf("carbon: hardened bundle vector %d: %w", i+1, err)
		}
		if canon != expected[i] {
			return nil, fmt.Errorf("carbon: hardened bundle diverged from plain at vector %d", i+1)
		}
	}

	variants := []struct {
		name   string
		bundle []byte
		tool   Tool
	}{
		{"plain", plain, plainTool},
		{"hardened", hardened, hardenedTool},
	}
	logs := make([]RunLog, 0, 2*runs)
	for _, variant := range variants {
		for n := 1; n <= runs; n++ {
			if err := ctx.Err(); err != nil {
				return logs, err
			}
			log := RunLog{
				V:       2,
				Kind:    "js",
				Target:  jsTarget,
				Variant: variant.name,
				N:       n,
				Started: time.Now().UTC(),
				Tool:    variant.tool,
				JS: &JSMetrics{
					BundleBytes: len(variant.bundle),
					Model:       model,
					Vectors:     len(vectors),
					MaxTokens:   jsMaxTokens,
				},
			}
			runCtx, cancel := context.WithTimeout(ctx, jsRunTimeout)
			reply, chatErr := client.Chat(runCtx,
				[]ai.Message{{Role: "user", Content: jsPrompt + string(variant.bundle)}},
				ai.ChatOpts{MaxTokens: jsMaxTokens},
			)
			timedOut := runCtx.Err() != nil && ctx.Err() == nil
			cancel()
			if chatErr != nil {
				// Running out of completion budget or wall clock before emitting
				// code is the measured outcome — an unsuccessful reconstruction —
				// not an API failure to exclude from the table. TokensOut is then
				// a lower bound: the provider's reported completion tokens, or
				// MaxTokens when no usage came back (the run consumed the whole
				// budget window by definition).
				var truncated *ai.TruncatedError
				switch {
				case errors.As(chatErr, &truncated):
					log.JS.BudgetExhausted = true
					log.JS.TokensIn = truncated.Usage.PromptTokens
					log.JS.TokensOut = max(truncated.Usage.CompletionTokens, jsMaxTokens)
				case timedOut || budgetOutcome(chatErr):
					log.JS.BudgetExhausted = true
					log.JS.TokensOut = jsMaxTokens
				default:
					log.Error = chatErr.Error()
				}
			} else {
				log.JS.TokensIn = reply.Usage.PromptTokens
				log.JS.TokensOut = reply.Usage.CompletionTokens
				if reply.Model != "" {
					log.JS.Model = reply.Model
				}
				log.JS.Passed = scoreReconstruction(ctx, extractCode(reply.Text), vectors, expected)
			}
			log.Finished = time.Now().UTC()
			log.JS.Seconds = log.Finished.Sub(log.Started).Seconds()
			log.JS.Success = chatErr == nil && log.JS.Passed == len(vectors)
			logs = append(logs, log)
		}
	}
	return logs, nil
}
