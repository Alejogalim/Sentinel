package dragnet

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/Alejogalim/sentinel/internal/ai"
)

// DefaultChunkBytes is the chunk size triage uses when the caller does not pick
// one: small enough that the model reads a function at a time (large windows
// make it invent findings), large enough that a scan is a handful of calls.
const DefaultChunkBytes = 3072

// triageMaxTokens grows with the number of chunks so a wide asset still gets a
// full answer, and stays bounded so one request cannot burn the demo budget.
func triageMaxTokens(chunks int) int {
	n := 1024 + 512*chunks
	if n > 8192 {
		return 8192
	}
	return n
}

// Chunk is one line-aligned slice of an asset. Text is what a cloud call may
// see, so Prepare always redacts it first. Line is the 1-based line the chunk
// starts at, which is what turns a model's quote back into a Location.
type Chunk struct {
	Index int    `json:"index"`
	Text  string `json:"text"`
	Line  int    `json:"line"`

	// Where the chunk came from, carried on the chunk so Triage can build a
	// Location without putting the URL or path in the prompt. Prepare fills it.
	url  string
	file string
}

// Chunks splits text into line-aligned chunks of at most maxBytes bytes. A line
// is never split, because half a quote is not evidence the model can copy; a
// single line longer than maxBytes (minified bundles) becomes a chunk of its
// own, which is the only way to keep that promise.
//
// Chunks are contiguous, so joining their texts with "\n" gives back the input
// and each chunk's Line follows from the lines before it.
func Chunks(text string, maxBytes int) []Chunk {
	if text == "" {
		return nil
	}
	if maxBytes <= 0 {
		maxBytes = DefaultChunkBytes
	}
	lines := strings.Split(text, "\n")
	var out []Chunk
	var cur []string
	size, start := 0, 1
	emit := func() {
		if len(cur) == 0 {
			return
		}
		out = append(out, Chunk{Index: len(out), Text: strings.Join(cur, "\n"), Line: start})
		cur, size = nil, 0
	}
	for i, line := range lines {
		lineLen := len(line) + 1 // the newline the join will put back
		// A minified bundle is one enormous line. Splitting it on statement
		// boundaries is the difference between triaging the bundle and skipping
		// it: the model gets readable units instead of 246 KB of noise.
		if lineLen > maxBytes {
			if len(cur) > 0 {
				emit()
			}
			for _, piece := range splitStatements(line, maxBytes) {
				out = append(out, Chunk{Index: len(out), Text: piece, Line: i + 1})
			}
			continue
		}
		if len(cur) > 0 && size+lineLen > maxBytes {
			emit()
		}
		if len(cur) == 0 {
			start = i + 1
		}
		cur = append(cur, line)
		size += lineLen
	}
	emit()
	return out
}

// ConsentChunk is one redacted chunk, exactly as it would be sent, shown to the
// user before they agree to a cloud call.
type ConsentChunk struct {
	Index   int    `json:"index"`
	Line    int    `json:"line"`    // 1-based first line in the source
	EndLine int    `json:"endLine"` // 1-based last line, inclusive
	Text    string `json:"text"`    // redacted preview: what leaves the machine
}

// Consent is what the UI displays before any chunk goes to a provider. Local
// carries provider.Local: with a local model nothing leaves the machine, so the
// screen can skip the preview instead of asking for consent that means nothing.
type Consent struct {
	Chunks     []ConsentChunk `json:"chunks"`
	Redactions int            `json:"redactions"`
	Local      bool           `json:"local"`
}

// TriageRequest is one asset or body to triage. URL and File are mutually
// exclusive and only decide how findings are located, never what is sent.
type TriageRequest struct {
	Text     string
	URL      string // URL scans
	File     string // folder scans
	MaxBytes int    // 0 uses DefaultChunkBytes
	Local    bool   // provider.Local: no cloud call, so no consent needed
}

// Prepare is the only way to get chunks for a model call. It redacts every
// chunk, returns the previews the user consents to, and hands back the exact
// redacted chunks Triage will send, so a preview can never describe one thing
// while the network receives another.
func Prepare(req TriageRequest) (Consent, []Chunk, error) {
	if req.URL != "" && req.File != "" {
		return Consent{}, nil, fmt.Errorf("triage: set URL or File, not both (%q, %q)", req.URL, req.File)
	}
	con := Consent{Local: req.Local}
	raw := Chunks(req.Text, req.MaxBytes)
	if len(raw) == 0 {
		return con, nil, nil
	}
	out := make([]Chunk, 0, len(raw))
	for _, ch := range raw {
		text, n := redactForModel(ch.Text)
		con.Redactions += n
		out = append(out, Chunk{Index: ch.Index, Text: text, Line: ch.Line, url: req.URL, file: req.File})
		con.Chunks = append(con.Chunks, ConsentChunk{
			Index:   ch.Index,
			Line:    ch.Line,
			EndLine: ch.Line + strings.Count(text, "\n"),
			Text:    text,
		})
	}
	return con, out, nil
}

// Triage asks the model for what the rules miss and keeps only hits it can
// verify. It is the single place a chunk reaches a client, and it re-runs the
// redaction itself: even a caller that skipped Prepare cannot send a secret,
// and the guarantee lives next to the call instead of in the caller's hands.
func Triage(ctx context.Context, c ai.Client, redacted []Chunk, known []Finding) ([]Finding, error) {
	if c == nil {
		return nil, fmt.Errorf("triage: nil ai client")
	}
	if len(redacted) == 0 {
		return nil, nil
	}
	safe := make([]Chunk, len(redacted))
	for i, ch := range redacted {
		text, _ := redactForModel(ch.Text)
		safe[i] = Chunk{Index: ch.Index, Text: text, Line: ch.Line, url: ch.url, file: ch.file}
	}

	reply, err := c.Chat(ctx, []ai.Message{
		{Role: "system", Content: triageSystem},
		{Role: "user", Content: triagePrompt(safe, known)},
	}, ai.ChatOpts{JSONSchema: json.RawMessage(triageSchema), MaxTokens: triageMaxTokens(len(safe))})
	if err != nil {
		return nil, fmt.Errorf("triage: model call: %w", err)
	}
	hits, err := parseTriageReply(reply.Text)
	if err != nil {
		return nil, fmt.Errorf("triage: %w", err)
	}
	return acceptHits(hits, safe, known), nil
}

// modelHit is the model's answer in the shape triageSchema promises. Line is a
// hint only: it decides which chunk the model claims, and the chunk's own text
// decides whether the hit survives.
type modelHit struct {
	Category string `json:"category"`
	Severity string `json:"severity"`
	Line     int    `json:"line"`
	Evidence string `json:"evidence"`
	Why      string `json:"why"`
	Fix      string `json:"fix"`
}

// acceptHits is the "invent nothing" gate. A hit stays only when its quote
// really appears in the chunk it claims, its category is one the rules do not
// cover, and the rules have not already reported the same quote.
func acceptHits(hits []modelHit, chunks []Chunk, known []Finding) []Finding {
	seen := map[string]bool{}
	for _, f := range known {
		if f.Evidence != "" {
			seen[evidenceKey(f.Category, f.Evidence)] = true
		}
	}
	var out []Finding
	for _, h := range hits {
		cat := Category(strings.TrimSpace(h.Category))
		if cat != CatLogic && cat != CatPrompt {
			continue // secrets, maps and debug output belong to the rules
		}
		ev := strings.TrimSpace(h.Evidence)
		if ev == "" {
			continue
		}
		key := evidenceKey(cat, ev)
		if seen[key] {
			continue
		}
		ch, line, ok := locateEvidence(chunks, h.Line, ev)
		if !ok {
			continue
		}
		seen[key] = true
		why, fix := strings.TrimSpace(h.Why), strings.TrimSpace(h.Fix)
		if why == "" || fix == "" {
			dwhy, dfix := triageDefaults(cat)
			if why == "" {
				why = dwhy
			}
			if fix == "" {
				fix = dfix
			}
		}
		out = append(out, Finding{
			Severity: parseSeverity(h.Severity),
			Category: cat,
			Location: Location{URL: ch.url, File: ch.file, Line: line},
			Evidence: redactEvidence(ev),
			Why:      why,
			Fix:      fix,
			Autofix:  false,
		})
	}
	return out
}

// locateEvidence finds the quote in the chunk the model points at and returns
// that chunk plus the absolute source line of the quote. A quote missing from
// the claimed chunk is treated as invented even if it appears elsewhere: the
// model naming the wrong place is exactly how a scan starts making things up.
//
// With no usable line the search covers every chunk, but the quote still has to
// be there verbatim.
func locateEvidence(chunks []Chunk, claim int, evidence string) (Chunk, int, bool) {
	if claim > 0 {
		for _, ch := range chunks {
			end := ch.Line + strings.Count(ch.Text, "\n")
			if claim < ch.Line || claim > end {
				continue
			}
			rel, ok := matchLine(ch.Text, evidence)
			if !ok {
				return Chunk{}, 0, false
			}
			return ch, ch.Line + rel - 1, true
		}
	}
	for _, ch := range chunks {
		if rel, ok := matchLine(ch.Text, evidence); ok {
			return ch, ch.Line + rel - 1, true
		}
	}
	return Chunk{}, 0, false
}

// matchLine returns the 1-based line inside text where evidence starts, folding
// case and whitespace so a model's retyped quote still matches. The line comes
// from the source text, not from the model: models routinely miscount lines.
func matchLine(text, evidence string) (int, bool) {
	folded, lines := foldText(text)
	needle, _ := foldText(evidence)
	if needle == "" {
		return 0, false
	}
	i := strings.Index(folded, needle)
	if i < 0 || i >= len(lines) {
		return 0, false
	}
	return lines[i], true
}

// foldText lower-cases s and collapses every whitespace run to one space, and
// returns the 1-based source line of every byte in the folded string. Folding
// and line tracking in one pass keeps quote matching and line mapping honest to
// the same text.
func foldText(s string) (string, []int) {
	var b strings.Builder
	lines := make([]int, 0, len(s))
	line := 1
	space := false
	for _, r := range s {
		if r == '\n' {
			line++
			space = b.Len() > 0
			continue
		}
		if unicode.IsSpace(r) {
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			lines = append(lines, line)
			space = false
		}
		start := b.Len()
		b.WriteRune(unicode.ToLower(r))
		for i := start; i < b.Len(); i++ {
			lines = append(lines, line)
		}
	}
	return b.String(), lines
}

// evidenceKey is how a hit is compared with the rules and with other hits: the
// category plus the first 60 characters of the folded quote, so a model that
// re-cases or re-wraps the same sentence does not double-count a finding.
func evidenceKey(c Category, evidence string) string {
	folded, _ := foldText(evidence)
	r := []rune(folded)
	if len(r) > 60 {
		r = r[:60]
	}
	return string(c) + "|" + string(r)
}

func parseSeverity(s string) Severity {
	switch Severity(strings.ToLower(strings.TrimSpace(s))) {
	case Critical:
		return Critical
	case High:
		return High
	case Low:
		return Low
	default:
		return Medium
	}
}

// triageDefaults keep a UI card readable when the model returns an empty why or
// fix despite the schema: the quote is the part we verify, the prose is not.
func triageDefaults(c Category) (why, fix string) {
	if c == CatPrompt {
		return "Your prompt ships with the app; anyone can reuse or jailbreak it.",
			"Assemble the prompt on the server and send only the user's text."
	}
	return "Business rules in the client let a copier lift or tamper with your product logic.",
		"Decide this on the server and have the client ask for the result."
}

func parseTriageReply(text string) ([]modelHit, error) {
	var out struct {
		Findings []modelHit `json:"findings"`
	}
	if err := json.Unmarshal([]byte(jsonObject(text)), &out); err != nil {
		return nil, fmt.Errorf("decode model reply: %w", err)
	}
	return out.Findings, nil
}

// jsonObject trims code fences or chatter some providers wrap around an answer
// despite the schema. Decoding still fails on anything that is not JSON.
func jsonObject(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "{"); i > 0 {
		s = s[i:]
	}
	if j := strings.LastIndex(s, "}"); j >= 0 && j+1 <= len(s) {
		s = s[:j+1]
	}
	return s
}

// privateKeyBlockRe mirrors the block ai.Redact collapses. Handling it here
// first, with a placeholder that keeps the block's newlines, stops a multi-line
// key from pulling every later line number up.
var privateKeyBlockRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)

// redactForModel scrubs one chunk and reports how many values it hid. The chunk
// always passes through ai.Redact; the private-key pre-pass only exists to keep
// line numbers stable.
func redactForModel(text string) (string, int) {
	n := 0
	text = privateKeyBlockRe.ReplaceAllStringFunc(text, func(m string) string {
		n++
		return "[PRIVATE_KEY_" + itoa(n) + "]" + strings.Repeat("\n", strings.Count(m, "\n"))
	})
	out, reds := ai.Redact(text)
	return out, n + len(reds)
}

// triagePrompt lays the redacted chunks out with their absolute line ranges and
// repeats what the rules already found, so the model spends its answer on the
// gaps instead of on secrets it cannot see anyway.
func triagePrompt(chunks []Chunk, known []Finding) string {
	var b strings.Builder
	b.WriteString("Source chunks follow. Each header gives the absolute line range the chunk covers; report line numbers in that same space.\n")
	for _, ch := range chunks {
		end := ch.Line + strings.Count(ch.Text, "\n")
		fmt.Fprintf(&b, "\n--- chunk %d: lines %d-%d ---\n", ch.Index, ch.Line, end)
		b.WriteString(ch.Text)
		b.WriteString("\n")
	}
	var knownLines []string
	for _, f := range known {
		if f.Evidence == "" || len(knownLines) >= 24 {
			continue
		}
		knownLines = append(knownLines, string(f.Category)+": "+f.Evidence)
	}
	if len(knownLines) > 0 {
		b.WriteString("\nThe rules already reported these. Do not report them again:\n")
		for _, l := range knownLines {
			b.WriteString("- " + l + "\n")
		}
	}
	return b.String()
}

// triageSystem states the boundary between rules and model plainly: the model
// only adds what the rules cannot see, and every hit must be a quote.
const triageSystem = `You are the AI triage step of Dragnet, an exposure scan of a web app's shipped client code. A rule engine already reports secrets, source maps, endpoint lists, debug statements and obvious copies of scheduling or pricing maths, so do not report those: repeating them adds noise and counts as invention.

Report only two things:

1. logic_in_client: business logic that belongs on a server. Decisions a copier gains from, or a user can tamper with: entitlement checks, credit or quota maths, discounts or taxes, ranking, hard limits, validation that gates money or access.
2. prompt_leak: instruction text written into the client in a form the rules miss, such as fragments concatenated at runtime, arrays of role and instruction pairs, or prompt templates stored in config.

For every hit, quote evidence: one continuous excerpt under 160 characters copied from the chunk. Spacing and case may differ, but the words must be present exactly. If you cannot copy it, do not report it. Use the absolute line numbers from the chunk headers and put the first line of the quote in line. Explain in one sentence what a copier gains, and give one concrete fix. Return an empty findings array when a chunk is clean. Never guess.`

// triageSchema is the strict response shape Triage opts into, so the answer is
// findings or nothing rather than prose the caller has to parse.
const triageSchema = `{"type":"object","properties":{"findings":{"type":"array","items":{"type":"object","properties":{"category":{"enum":["logic_in_client","prompt_leak"]},"severity":{"enum":["critical","high","medium","low"]},"line":{"type":"integer"},"evidence":{"type":"string"},"why":{"type":"string"},"fix":{"type":"string"}},"required":["category","severity","evidence","why","fix"],"additionalProperties":false}}},"required":["findings"],"additionalProperties":false}`

// splitStatements breaks one long line into byte-bounded pieces, preferring a
// boundary just after `;` or `}` so a function body is not cut mid-expression.
// The cut is a heuristic: the model only ever quotes text back, and quotes are
// validated against the chunk, so an awkward cut costs accuracy, not truth.
func splitStatements(line string, maxBytes int) []string {
	var out []string
	for len(line) > maxBytes {
		cut := -1
		for i := maxBytes - 1; i >= maxBytes/2 && i >= 0 && i < len(line); i-- {
			if line[i] == ';' || line[i] == '}' {
				cut = i + 1
				break
			}
		}
		if cut <= 0 {
			cut = maxBytes
		}
		out = append(out, line[:cut])
		line = line[cut:]
	}
	if line != "" {
		out = append(out, line)
	}
	return out
}
