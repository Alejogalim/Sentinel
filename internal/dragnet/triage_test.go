package dragnet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/ai"
)

// triageAsset is a small shipped bundle with the four things the demo cares
// about: a key, a prompt, a scheduler and a pricing rule.
const triageAsset = `// app bootstrap
const OPENAI_KEY = "sk-proj-demo-fixture-not-a-real-key"
export const SYSTEM = "You are StudyForge's tutor, you speak like a patient teacher"
export function scheduleCard(card, grade) {
  const ease = card.ease * (grade === "easy" ? 1.3 : 1.0)
  return { interval: Math.round(card.interval * ease), ease }
}
export function priceOrder(order) {
  const discount = order.total > 500 ? 0.15 : 0
  const freight = order.region === "EU" ? 12 : 0
  return order.total * (1 - discount) + freight
}
`

// fakeAI records what triage tried to send. Tests assert on that record, so no
// test needs a network or a real provider.
type fakeAI struct {
	reply string
	err   error
	calls int
	msgs  []ai.Message
	opts  ai.ChatOpts
}

func (f *fakeAI) Chat(_ context.Context, msgs []ai.Message, opts ai.ChatOpts) (ai.Reply, error) {
	f.calls++
	f.msgs = msgs
	f.opts = opts
	if f.err != nil {
		return ai.Reply{}, f.err
	}
	return ai.Reply{Text: f.reply, Model: "fake"}, nil
}

// body is every prompt byte the fake was handed.
func (f *fakeAI) body() string {
	var b strings.Builder
	for _, m := range f.msgs {
		b.WriteString(m.Content)
		b.WriteString("\n")
	}
	return b.String()
}

type fakeHit struct {
	Category string `json:"category"`
	Severity string `json:"severity"`
	Line     int    `json:"line"`
	Evidence string `json:"evidence"`
	Why      string `json:"why"`
	Fix      string `json:"fix"`
}

func fakeTriageReply(hits ...fakeHit) string {
	b, err := json.Marshal(map[string]any{"findings": hits})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func mustPrepare(t *testing.T, req TriageRequest) (Consent, []Chunk) {
	t.Helper()
	con, chunks, err := Prepare(req)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if len(chunks) == 0 {
		t.Fatalf("Prepare returned no chunks for %d bytes", len(req.Text))
	}
	return con, chunks
}

// numberedLines builds text whose lines are long enough that maxBytes matters.
func numberedLines(n int) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "line %02d %s", i, strings.Repeat("x", 30))
		if i < n {
			b.WriteString("\n")
		}
	}
	return b.String()
}

func TestTriageChunksHonorLineBoundaries(t *testing.T) {
	cases := []struct {
		name     string
		lines    int
		maxBytes int
		bound    int
	}{
		{"small", 60, 120, 120},
		{"medium", 60, 200, 200},
		{"default", 160, 0, DefaultChunkBytes},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			text := numberedLines(tc.lines)
			chunks := Chunks(text, tc.maxBytes)
			if len(chunks) < 2 {
				t.Fatalf("expected several chunks, got %d", len(chunks))
			}
			var parts []string
			wantLine := 1
			for i, ch := range chunks {
				parts = append(parts, ch.Text)
				if ch.Index != i {
					t.Errorf("chunk %d has Index %d", i, ch.Index)
				}
				if ch.Line != wantLine {
					t.Errorf("chunk %d starts at line %d, want %d", i, ch.Line, wantLine)
				}
				if len(ch.Text) > tc.bound {
					t.Errorf("chunk %d is %d bytes, over the %d byte bound", i, len(ch.Text), tc.bound)
				}
				wantLine += strings.Count(ch.Text, "\n") + 1
			}
			// Joining the chunks must rebuild the input exactly: that is what
			// proves no line was cut and no byte was lost.
			if got := strings.Join(parts, "\n"); got != text {
				t.Fatalf("chunks do not rebuild the input:\n got %q\nwant %q", got, text)
			}
			if got := wantLine - 1; got != tc.lines {
				t.Errorf("chunks cover %d lines, want %d", got, tc.lines)
			}
		})
	}
}

// A minified bundle is one enormous line. It is split so the model can read it
// (the task's "split the bundle by function"), and every piece must keep the
// same source line number and reconstruct the original exactly.
func TestTriageChunksSplitOverlongLine(t *testing.T) {
	text := strings.Repeat("y", 500)
	chunks := Chunks(text, 100)
	if len(chunks) < 2 {
		t.Fatalf("got %d chunks, want the line split", len(chunks))
	}
	var joined strings.Builder
	for _, c := range chunks {
		if len(c.Text) > 100 {
			t.Errorf("chunk %d is %d bytes, over the %d limit", c.Index, len(c.Text), 100)
		}
		if c.Line != 1 {
			t.Errorf("chunk %d Line = %d, want 1: pieces come from one line", c.Index, c.Line)
		}
		joined.WriteString(c.Text)
	}
	if joined.String() != text {
		t.Errorf("pieces do not reconstruct the original line")
	}
}

// The split prefers statement boundaries, so a multi-function bundle is cut
// between functions rather than mid-expression where it can be avoided.
func TestTriageChunksPreferStatementBoundary(t *testing.T) {
	body := strings.Repeat("const a=1;", 20) // 200 bytes of statements
	chunks := Chunks(body, 60)
	if len(chunks) < 2 {
		t.Fatalf("got %d chunks, want a split", len(chunks))
	}
	for _, c := range chunks {
		if c.Text != "" && !strings.HasSuffix(c.Text, ";") {
			t.Errorf("chunk does not end on a statement boundary: %q", c.Text)
		}
	}
}

func TestTriagePrepareRedactsBeforePreview(t *testing.T) {
	req := TriageRequest{Text: triageAsset, URL: "http://localhost:5174/assets/app.js"}
	con, chunks := mustPrepare(t, req)

	if con.Local {
		t.Error("Consent.Local should be false for a cloud provider")
	}
	if con.Redactions == 0 {
		t.Error("no redactions counted")
	}
	if len(con.Chunks) != len(chunks) {
		t.Fatalf("%d previews for %d chunks", len(con.Chunks), len(chunks))
	}
	for i, ch := range chunks {
		if strings.Contains(ch.Text, "demo-fixture") || strings.Contains(ch.Text, "sk-proj") {
			t.Fatalf("chunk %d still holds the raw key: %q", i, ch.Text)
		}
		preview := con.Chunks[i]
		if preview.Text != ch.Text {
			t.Errorf("preview %d differs from the chunk it describes", i)
		}
		if preview.Index != ch.Index || preview.Line != ch.Line {
			t.Errorf("preview %d has index/line %d/%d, chunk has %d/%d",
				i, preview.Index, preview.Line, ch.Index, ch.Line)
		}
		if got, want := preview.EndLine-preview.Line+1, strings.Count(ch.Text, "\n")+1; got != want {
			t.Errorf("preview %d spans %d lines, chunk has %d", i, got, want)
		}
	}
	if !strings.Contains(strings.Join(chunkTexts(chunks), "\n"), "[API_KEY_1]") {
		t.Errorf("expected the key replaced by [API_KEY_1], got %q", strings.Join(chunkTexts(chunks), "\n"))
	}
	if con.Chunks[0].Line != 1 {
		t.Errorf("first preview starts at line %d, want 1", con.Chunks[0].Line)
	}
}

// A multi-line private key is the one redaction that can remove newlines. If it
// did, every line after it would shift and a real finding would point at the
// wrong place, so the block is replaced with a placeholder that keeps them.
func TestTriagePrepareKeepsPrivateKeyLineCount(t *testing.T) {
	const block = `-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ
C9z2vQvVd1k8Zx9Q2mQ7pJ0sV4sWc8pQ1Xy2Z3aB4cD5eF6gH
-----END PRIVATE KEY-----
`
	text := "before\n" + block + "MARKER\n"
	req := TriageRequest{Text: text, File: "demo/app.ts"}
	_, chunks := mustPrepare(t, req)
	joined := strings.Join(chunkTexts(chunks), "\n")

	if strings.Contains(joined, "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ") {
		t.Error("private key body survived redaction")
	}
	if !strings.Contains(joined, "[PRIVATE_KEY_1]") {
		t.Error("private key block was not replaced with a placeholder")
	}
	if got, want := strings.Count(joined, "\n"), strings.Count(text, "\n"); got != want {
		t.Fatalf("redaction changed the line count: got %d, want %d", got, want)
	}

	fake := &fakeAI{reply: fakeTriageReply(fakeHit{
		Category: "logic_in_client", Severity: "high", Line: 1, Evidence: "MARKER",
		Why: "why", Fix: "fix",
	})}
	got, err := Triage(context.Background(), fake, chunks, nil)
	if err != nil {
		t.Fatalf("Triage: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1", len(got))
	}
	if want := lineOf(text, "MARKER"); got[0].Location.Line != want {
		t.Errorf("line = %d, want %d", got[0].Location.Line, want)
	}
	if got[0].Location.File != "demo/app.ts" {
		t.Errorf("file = %q, want demo/app.ts", got[0].Location.File)
	}
}

func chunkTexts(chunks []Chunk) []string {
	out := make([]string, len(chunks))
	for i, ch := range chunks {
		out[i] = ch.Text
	}
	return out
}

// The security test: a raw key goes in, the fake client must never see it, and
// the prompt must carry exactly the previews the user was shown.
func TestTriageNeverSendsRawSecret(t *testing.T) {
	req := TriageRequest{Text: triageAsset, URL: "http://localhost:5174/assets/app.js"}
	con, chunks := mustPrepare(t, req)
	fake := &fakeAI{reply: `{"findings":[]}`}

	if _, err := Triage(context.Background(), fake, chunks, nil); err != nil {
		t.Fatalf("Triage: %v", err)
	}
	if fake.calls != 1 {
		t.Fatalf("model called %d times, want 1", fake.calls)
	}
	body := fake.body()
	for _, secret := range []string{"demo-fixture", "sk-proj"} {
		if strings.Contains(body, secret) {
			t.Fatalf("request body leaked %q:\n%s", secret, body)
		}
	}
	if !strings.Contains(body, "[API_KEY_1]") {
		t.Errorf("request body has no placeholder:\n%s", body)
	}
	for i, preview := range con.Chunks {
		if preview.Text != "" && !strings.Contains(body, preview.Text) {
			t.Errorf("preview %d is not what the model received", i)
		}
	}
	if strings.Contains(body, req.URL) {
		t.Error("request body carries the target URL; location should stay local")
	}
	if len(fake.opts.JSONSchema) == 0 {
		t.Error("no JSON schema on the call")
	}
	if !strings.Contains(string(fake.opts.JSONSchema), "logic_in_client") {
		t.Errorf("schema does not constrain categories: %s", fake.opts.JSONSchema)
	}
	if fake.opts.MaxTokens <= 0 {
		t.Errorf("MaxTokens = %d, want a positive budget", fake.opts.MaxTokens)
	}
}

// Triage is the only function that calls a client, so it re-redacts even when a
// caller hands it chunks that never went through Prepare.
func TestTriageRedactsHandBuiltChunks(t *testing.T) {
	fake := &fakeAI{reply: `{"findings":[]}`}
	if _, err := Triage(context.Background(), fake, Chunks(triageAsset, 0), nil); err != nil {
		t.Fatalf("Triage: %v", err)
	}
	body := fake.body()
	if strings.Contains(body, "REALKEY") {
		t.Fatalf("hand-built chunk leaked the key:\n%s", body)
	}
	if !strings.Contains(body, "[API_KEY_1]") {
		t.Errorf("hand-built chunk was not redacted:\n%s", body)
	}
}

func TestTriageDropsInventedEvidence(t *testing.T) {
	_, chunks := mustPrepare(t, TriageRequest{Text: triageAsset, URL: "http://localhost:5174/app.js"})
	fake := &fakeAI{reply: fakeTriageReply(fakeHit{
		Category: "logic_in_client",
		Severity: "critical",
		Line:     1,
		Evidence: "if (user.plan === 'free') return premiumFeature()",
		Why:      "the model made this up",
		Fix:      "nothing to fix",
	})}

	got, err := Triage(context.Background(), fake, chunks, nil)
	if err != nil {
		t.Fatalf("Triage: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("invented evidence produced findings: %+v", got)
	}
}

// A quote that exists but is attributed to the wrong chunk is still invention:
// the model named a place it did not read.
func TestTriageDropsEvidenceFromAnotherChunk(t *testing.T) {
	req := TriageRequest{Text: triageAsset, URL: "http://localhost:5174/app.js", MaxBytes: 200}
	_, chunks := mustPrepare(t, req)
	if len(chunks) < 3 {
		t.Fatalf("need several chunks, got %d", len(chunks))
	}
	const quote = "const discount = order.total > 500 ? 0.15 : 0"
	realLine := lineOf(triageAsset, quote)
	if chunks[0].Line+strings.Count(chunks[0].Text, "\n") >= realLine {
		t.Fatalf("quote is inside the first chunk; the test needs it later")
	}

	lying := &fakeAI{reply: fakeTriageReply(fakeHit{
		Category: "logic_in_client", Severity: "high", Line: 1, Evidence: quote,
		Why: "why", Fix: "fix",
	})}
	got, err := Triage(context.Background(), lying, chunks, nil)
	if err != nil {
		t.Fatalf("Triage: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("misattributed quote produced findings: %+v", got)
	}

	honest := &fakeAI{reply: fakeTriageReply(fakeHit{
		Category: "logic_in_client", Severity: "high", Line: realLine, Evidence: quote,
		Why: "why", Fix: "fix",
	})}
	got, err = Triage(context.Background(), honest, chunks, nil)
	if err != nil {
		t.Fatalf("Triage: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1: the same quote with the right chunk must survive", len(got))
	}
	if got[0].Location.Line != realLine {
		t.Errorf("line = %d, want %d", got[0].Location.Line, realLine)
	}
}

func TestTriageDropsRuleDuplicates(t *testing.T) {
	_, chunks := mustPrepare(t, TriageRequest{Text: triageAsset, URL: "http://localhost:5174/app.js"})
	known := []Finding{{
		Category: CatPrompt,
		Severity: High,
		Evidence: `You are StudyForge's tutor, you speak like a patient teacher`,
	}}
	// The model re-cases and re-spaces the sentence the rules already found, and
	// also reports a genuinely different prompt fragment.
	fake := &fakeAI{reply: fakeTriageReply(
		fakeHit{
			Category: "prompt_leak", Severity: "high", Line: 3,
			Evidence: "you are STUDYFORGE'S tutor,   you speak like a patient teacher",
			Why:      "duplicate", Fix: "duplicate",
		},
		fakeHit{
			Category: "prompt_leak", Severity: "high", Line: 3,
			Evidence: `export const SYSTEM = "You are StudyForge's tutor`,
			Why:      "new hit", Fix: "new fix",
		},
	)}

	got, err := Triage(context.Background(), fake, chunks, known)
	if err != nil {
		t.Fatalf("Triage: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1 (duplicate dropped, new hit kept): %+v", len(got), got)
	}
	if !strings.Contains(got[0].Evidence, "export const SYSTEM") {
		t.Errorf("kept the wrong finding: %+v", got[0])
	}
	if got[0].Why != "new hit" {
		t.Errorf("why = %q, want the model's prose", got[0].Why)
	}
}

func TestTriageConvertsVerifiedHits(t *testing.T) {
	req := TriageRequest{Text: triageAsset, URL: "http://localhost:5174/assets/app.js"}
	_, chunks := mustPrepare(t, req)

	logicLine := lineOf(triageAsset, "const discount = order.total > 500 ? 0.15 : 0")
	promptLine := lineOf(triageAsset, `export const SYSTEM = "You are StudyForge's tutor`)
	fake := &fakeAI{reply: fakeTriageReply(
		fakeHit{
			Category: "logic_in_client", Severity: "high", Line: 1, // wrong on purpose
			Evidence: "const discount = order.total > 500 ? 0.15 : 0",
			Why:      "Discounts in the bundle let anyone edit the price.",
			Fix:      "Quote prices on the server.",
		},
		fakeHit{
			Category: "prompt_leak", Severity: "critical", Line: 99, // no chunk claims this
			Evidence: `export const SYSTEM = "You are StudyForge's tutor`, Why: "", Fix: "",
		},
	)}

	got, err := Triage(context.Background(), fake, chunks, nil)
	if err != nil {
		t.Fatalf("Triage: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(got), got)
	}
	if got[0].Category != CatLogic || got[0].Severity != High {
		t.Errorf("first hit is %s/%s, want logic_in_client/high", got[0].Category, got[0].Severity)
	}
	if got[0].Location.Line != logicLine {
		t.Errorf("logic line = %d, want %d: the quote decides, not the model", got[0].Location.Line, logicLine)
	}
	if got[1].Category != CatPrompt || got[1].Severity != Critical {
		t.Errorf("second hit is %s/%s, want prompt_leak/critical", got[1].Category, got[1].Severity)
	}
	if got[1].Location.Line != promptLine {
		t.Errorf("prompt line = %d, want %d", got[1].Location.Line, promptLine)
	}
	for _, f := range got {
		if f.Location.URL != req.URL {
			t.Errorf("%s has url %q, want %q", f.Category, f.Location.URL, req.URL)
		}
		if f.Autofix {
			t.Errorf("%s is autofixable; triage never proposes a patch", f.Category)
		}
		if f.Why == "" || f.Fix == "" {
			t.Errorf("%s has empty why/fix: %+v", f.Category, f)
		}
		if strings.Contains(f.Evidence, "REALKEY") {
			t.Errorf("evidence leaked a secret: %q", f.Evidence)
		}
	}
	if got[0].Why != "Discounts in the bundle let anyone edit the price." {
		t.Errorf("why = %q, want the model's sentence", got[0].Why)
	}
	if want, _ := triageDefaults(CatPrompt); got[1].Why != want {
		t.Errorf("empty why not defaulted: %q", got[1].Why)
	}
}

// Categories the rules already own never come back as model findings, even when
// the quote is real.
func TestTriageDropsCategoriesRulesOwn(t *testing.T) {
	_, chunks := mustPrepare(t, TriageRequest{Text: triageAsset, URL: "http://localhost:5174/app.js"})
	fake := &fakeAI{reply: fakeTriageReply(fakeHit{
		Category: "secret", Severity: "critical", Line: 2,
		Evidence: "OPENAI_KEY", Why: "why", Fix: "fix",
	})}
	got, err := Triage(context.Background(), fake, chunks, nil)
	if err != nil {
		t.Fatalf("Triage: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("secret category accepted: %+v", got)
	}
}

func TestTriageReportsModelErrors(t *testing.T) {
	_, chunks := mustPrepare(t, TriageRequest{Text: triageAsset, URL: "http://localhost:5174/app.js"})

	failing := &fakeAI{err: errors.New("provider down")}
	if _, err := Triage(context.Background(), failing, chunks, nil); err == nil ||
		!strings.Contains(err.Error(), "triage: model call") {
		t.Fatalf("error = %v, want a wrapped model call error", err)
	}

	garbled := &fakeAI{reply: "sorry, I cannot do that"}
	if _, err := Triage(context.Background(), garbled, chunks, nil); err == nil ||
		!strings.Contains(err.Error(), "decode model reply") {
		t.Fatalf("error = %v, want a decode error", err)
	}

	if _, err := Triage(context.Background(), nil, chunks, nil); err == nil {
		t.Fatal("nil client should fail, not silently succeed")
	}
}

func TestTriagePrepareMarksLocalProviders(t *testing.T) {
	con, chunks := mustPrepare(t, TriageRequest{Text: triageAsset, Local: true})
	if !con.Local {
		t.Error("Consent.Local should follow the provider: nothing leaves the machine")
	}
	if len(con.Chunks) != len(chunks) {
		t.Errorf("%d previews for %d chunks; the previews stay available for the UI", len(con.Chunks), len(chunks))
	}
}

func TestTriagePrepareRejectsAmbiguousLocation(t *testing.T) {
	_, _, err := Prepare(TriageRequest{Text: "x", URL: "http://a/app.js", File: "app.js"})
	if err == nil {
		t.Fatal("URL and File together should be rejected")
	}
	con, chunks, err := Prepare(TriageRequest{Text: "", URL: "http://a/app.js"})
	if err != nil || len(chunks) != 0 || len(con.Chunks) != 0 {
		t.Fatalf("empty text: consent=%+v chunks=%d err=%v", con, len(chunks), err)
	}
}
