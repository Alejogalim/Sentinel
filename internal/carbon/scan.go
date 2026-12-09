package carbon

// Scan: read the selected app, ask the model for a hardening plan drawn from
// the catalog, and validate that plan against the project before it is stored.
//
// The model runs as a bounded JSON loop because ai.Client has no tool calling:
// each turn it answers {action:"list"|"read"|"grep"|"plan"}. Sentinel executes
// the action read-only inside the app folder, redacts every byte before it goes
// to the provider, and sends back the redacted result. The loop is capped at 12
// turns, 200 KB of project content and 32 KB per file.
//
// Nothing the model says is trusted on its own: ids must exist in the catalog,
// an item's stack must match the profile, evidence must point at a real file and
// a line inside it, and strength/risk/protects always come from the catalog. A
// missing provider or any model failure falls back to the deterministic template
// plan, so Scan never fails because of the model.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/store"
)

// Loop bounds from the design: a small folder gets read well inside them, and a
// pathological request cannot turn a scan into a bill.
const (
	scanMaxTurns   = 12
	scanMaxBudget  = 200 << 10
	scanMaxFile    = 32 << 10
	scanMaxItems   = 6
	scanMaxGrepOut = 32 << 10
	scanMaxList    = 300

	// Token budgets for one model turn. Reasoning models spend the budget
	// before writing any answer, so 12000 is the floor for an action turn and
	// 24000 is the one retry a truncated turn gets.
	scanMaxTokens      = 12000
	scanMaxTokensRetry = 24000
)

// The one plain sentence a user reads when a scan falls back to the
// deterministic template, chosen by cause. The raw error goes to Plan.AIDetail.
const (
	scanErrorTruncated  = "The model ran out of room to answer, so this plan came from Sentinel's checklist."
	scanErrorTimeout    = "The model did not answer in time, so this plan came from Sentinel's checklist."
	scanErrorPlan       = "The model's plan could not be backed by your code, so this plan came from Sentinel's checklist."
	scanErrorNoProvider = "No AI model is set up, so this plan came from Sentinel's checklist."

	// ConsentRefusedReason is what the scan route stores when the configured
	// provider is cloud-hosted and the operator has not consented to it.
	ConsentRefusedReason = "Cloud AI needs your consent in Settings, so this plan came from Sentinel's checklist."
)

// scanRetryDelay is how long a transient provider failure waits before the one
// retry. It is a variable so a test can shrink it.
var scanRetryDelay = 2 * time.Second

// Scan reads the app's folder, writes the deterministic facts, and asks the
// model for a plan. A nil client or a failed call gives the template plan with
// AIError set. It only returns an error when the folder cannot be read.
func Scan(ctx context.Context, app store.App, client ai.Client, model string, progress Progress) (Plan, error) {
	root := strings.TrimSpace(app.Root)
	if root == "" {
		return Plan{}, fmt.Errorf("carbon: app %d has no folder to scan", app.ID)
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return Plan{}, fmt.Errorf("carbon: app folder %q: %w", root, err)
	}
	st, err := os.Stat(abs)
	if err != nil || !st.IsDir() {
		return Plan{}, fmt.Errorf("carbon: app folder %q cannot be read", root)
	}
	notify := scanProgress(progress)

	notify("detect", "Reading the app's stack and build commands")
	p := Detect(abs)
	if len(p.Stacks) > 0 {
		notify("detect", "Detected "+strings.Join(p.Stacks, ", "))
	}
	jewels := FindCrownJewels(abs, p)
	// Commit is what was scanned, not just HEAD: a dirty folder records a
	// baseline commit so Measure's ground truth is the content Scan read. A
	// folder that is not a git repo stays "" (the working tree is the baseline).
	commit, _, baseErr := BaselineRef(abs)
	if baseErr != nil {
		commit = ""
	}
	base := Plan{
		AppID:       app.ID,
		Commit:      commit,
		Profile:     p,
		CrownJewels: jewels,
		Items:       []Item{},
		Rejected:    []Rejected{},
		Read:        []string{},
		Created:     time.Now().UTC(),
	}
	if client == nil {
		return scanTemplate(ctx, abs, base, scanErrorNoProvider, ""), nil
	}
	base.Model = model

	s := &scanState{root: abs, profile: p, jewels: jewels, client: client, model: model, notify: notify}
	raw, loopErr := s.loop(ctx)
	if loopErr != nil {
		base.Read = s.read
		base.SentBytes = s.sent
		aiError, detail := scanAIFailure(loopErr)
		return scanTemplate(ctx, abs, base, aiError, detail), nil
	}
	items, dropLog := scanValidate(abs, p, jewels, raw)
	if len(items) == 0 {
		base.Read = s.read
		base.SentBytes = s.sent
		detail := "the model returned no plan item this app could back with evidence"
		if dropLog != "" {
			detail += ": " + dropLog
		}
		return scanTemplate(ctx, abs, base, scanErrorPlan, detail), nil
	}
	base.Items = items
	base.Rejected = scanRejected(p, items)
	base.Read = s.read
	base.SentBytes = s.sent
	base.Origin = OriginAI
	base.Summary = scanSummary(p, jewels, items)
	notify("plan", fmt.Sprintf("Plan written: %d change(s), %d rejected", len(items), len(base.Rejected)))
	return base, nil
}

// scanProgress makes a nil Progress callable.
func scanProgress(p Progress) Progress {
	if p != nil {
		return p
	}
	return func(string, string) {}
}

// scanCallError marks a failed model turn, so Scan can tell a provider problem
// from a model that ran out of turns without a usable plan.
type scanCallError struct{ err error }

func (e *scanCallError) Error() string { return "the model call failed: " + e.err.Error() }
func (e *scanCallError) Unwrap() error { return e.err }

// scanHTTP5xx recognizes a server-side provider failure in ai's HTTP error.
var scanHTTP5xx = regexp.MustCompile(`\bHTTP 5\d\d\b`)

// chat asks the model for one turn in the response shape it is allowed this
// turn. A truncated answer gets one retry with twice the budget, because a
// reasoning model can spend the whole budget before writing anything. A
// transient provider failure (timeout, 5xx, reset) gets one retry after a short
// pause. Anything else is returned for the template fallback, which turns it
// into one plain sentence plus the raw detail.
func (s *scanState) chat(ctx context.Context, schema string) (ai.Reply, error) {
	opts := ai.ChatOpts{JSONSchema: json.RawMessage(schema), MaxTokens: scanMaxTokens}
	reply, err := s.client.Chat(ctx, s.messages(), opts)
	if err == nil {
		return reply, nil
	}
	var truncated *ai.TruncatedError
	if errors.As(err, &truncated) {
		s.notify("read", "The model ran out of room; asking again with a larger budget")
		opts.MaxTokens = scanMaxTokensRetry
		reply, retryErr := s.client.Chat(ctx, s.messages(), opts)
		if retryErr == nil {
			return reply, nil
		}
		return ai.Reply{}, &scanCallError{err: retryErr}
	}
	if scanTransient(err) && ctx.Err() == nil {
		s.notify("read", "The model did not answer; retrying once")
		if waitErr := scanWait(ctx, scanRetryDelay); waitErr != nil {
			return ai.Reply{}, &scanCallError{err: err}
		}
		reply, retryErr := s.client.Chat(ctx, s.messages(), opts)
		if retryErr == nil {
			return reply, nil
		}
		return ai.Reply{}, &scanCallError{err: retryErr}
	}
	return ai.Reply{}, &scanCallError{err: err}
}

// scanTransient reports a provider failure worth one retry: a network timeout,
// a dropped connection or a 5xx. A cancellation is not transient.
func scanTransient(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return true
	}
	if scanHTTP5xx.MatchString(err.Error()) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, s := range []string{
		"timeout", "timed out", "deadline exceeded", "connection reset",
		"connection refused", "broken pipe", "unexpected eof", "connection closed",
		"temporarily unavailable", "service unavailable", "bad gateway", "gateway timeout",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// scanWait sleeps for d unless the scan is cancelled first.
func scanWait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// scanAIFailure turns the loop's error into the plain sentence a user reads and
// the raw cause a disclosure shows.
func scanAIFailure(err error) (string, string) {
	detail := scanDetail(err.Error())
	var truncated *ai.TruncatedError
	if errors.As(err, &truncated) {
		return scanErrorTruncated, detail
	}
	var call *scanCallError
	if errors.As(err, &call) {
		return scanErrorTimeout, detail
	}
	return scanErrorPlan, detail
}

// scanDetail keeps a raw technical cause readable: trimmed and bounded.
func scanDetail(s string) string {
	return scanCut(strings.TrimSpace(s), 1000)
}

// scanState is one scan's loop state: the conversation, the bytes it has spent
// and the files it has sent.
type scanState struct {
	root    string
	profile Profile
	jewels  []CrownJewel
	client  ai.Client
	model   string
	notify  Progress

	system string
	msgs   []ai.Message
	sent   int
	read   []string
	inRead map[string]bool
	turns  int
}

// scanModelPlan is the plan action's payload, in the schema the model is given.
type scanModelPlan struct {
	Summary string          `json:"summary"`
	Items   []scanModelItem `json:"items"`
}

// scanModelItem is one item the model proposes. Nothing here is trusted: the
// id is looked up, the evidence is checked, and strength/risk come from the
// catalog.
type scanModelItem struct {
	ID       string              `json:"id"`
	Why      string              `json:"why"`
	Steps    []string            `json:"steps"`
	Files    []string            `json:"files"`
	Evidence []scanModelEvidence `json:"evidence"`
}

// scanModelEvidence is a claimed file:line the plan cites.
type scanModelEvidence struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Note string `json:"note"`
}

// scanAction is one turn's answer.
type scanAction struct {
	Action  string         `json:"action"`
	Path    string         `json:"path"`
	Pattern string         `json:"pattern"`
	Plan    *scanModelPlan `json:"plan"`
}

// scanActionSchema is the strict response shape the loop opts into, so a turn
// is one JSON object and never prose that has to be parsed.
const scanActionSchema = `{"type":"object","properties":{
"action":{"enum":["list","read","grep","plan"]},
"path":{"type":"string"},
"pattern":{"type":"string"},
"thought":{"type":"string"},
"plan":{"type":"object","properties":{
  "summary":{"type":"string"},
  "items":{"type":"array","items":{"type":"object","properties":{
    "id":{"type":"string"},
    "why":{"type":"string"},
    "steps":{"type":"array","items":{"type":"string"}},
    "files":{"type":"array","items":{"type":"string"}},
    "evidence":{"type":"array","items":{"type":"object","properties":{
      "file":{"type":"string"},"line":{"type":"integer"},"note":{"type":"string"}},
      "required":["file","line","note"],"additionalProperties":false}}
  },"required":["id","why","steps","files","evidence"],"additionalProperties":false}}
},"required":["summary","items"],"additionalProperties":false}
},"required":["action","path","pattern","thought","plan"],"additionalProperties":false}`

// scanPlanOnlySchema is the response shape for the last two turns. The only
// action it allows is "plan", so a model that kept exploring can no longer do
// so: the provider's strict schema refuses anything else.
const scanPlanOnlySchema = `{"type":"object","properties":{
"action":{"enum":["plan"]},
"thought":{"type":"string"},
"plan":{"type":"object","properties":{
  "summary":{"type":"string"},
  "items":{"type":"array","items":{"type":"object","properties":{
    "id":{"type":"string"},
    "why":{"type":"string"},
    "steps":{"type":"array","items":{"type":"string"}},
    "files":{"type":"array","items":{"type":"string"}},
    "evidence":{"type":"array","items":{"type":"object","properties":{
      "file":{"type":"string"},"line":{"type":"integer"},"note":{"type":"string"}},
      "required":["file","line","note"],"additionalProperties":false}}
  },"required":["id","why","steps","files","evidence"],"additionalProperties":false}}
},"required":["summary","items"],"additionalProperties":false}
},"required":["action","thought","plan"],"additionalProperties":false}`

// scanSystemPrompt is the fixed half of the conversation. It names the catalog
// so the model can select and tailor entries but never invent one, and spells
// out the rules the validator enforces anyway.
var scanSystemPrompt = `You are Sentinel's Carbon planner. You read one app's source folder and propose a hardening plan drawn from a fixed catalog.

Answer with ONE JSON object per turn and nothing else:
{"action":"list","path":"dir"} to see a folder, {"action":"read","path":"file"} to read a file, {"action":"grep","pattern":"regex","path":"optional/file-or-dir"} to search, or {"action":"plan","plan":{"summary":"...","items":[...]}} when you have enough evidence.

Plan items: {"id":"<catalog id>","why":"one plain sentence for this app","steps":["concrete step"],"files":["root-relative paths the change touches"],"evidence":[{"file":"root-relative","line":1,"note":"what this line shows"}]}

Rules, all checked in code:
- Use only the catalog ids below. An unknown id is dropped.
- An item's stack must be in the app's stacks, or the item is dropped.
- Every item needs at least one evidence entry pointing at a real file and a line that exists. Nothing is accepted on the model's word.
- At most 6 items. Order them by protection per unit of breakage.
- When client-side crown-jewel logic exists, C-server-logic comes first.
- Paths are root-relative and stay inside the app folder. Nothing in node_modules, dist, build, .git or caches is source.
- Be honest: obfuscation buys time, it does not hide logic. Never claim secrecy. Never put selfDefending, debugProtection or renameGlobals in the safe JavaScript profile.

Catalog:
` + scanCatalogText()

// scanCatalogText renders the catalog for the prompt: id, title, stacks,
// strength, risk. Steps live in the catalog and the agent prompt, not here.
func scanCatalogText() string {
	var b strings.Builder
	for _, t := range catalog {
		fmt.Fprintf(&b, "- %s | %s | stacks: %s | strength: %s | risk: %s\n",
			t.ID, t.Title, strings.Join(t.Stacks, ","), t.Strength, t.Risk)
	}
	return b.String()
}

// loop runs the bounded conversation. It returns the model's plan or an error
// describing why the scan must use templates.
func (s *scanState) loop(ctx context.Context) (*scanModelPlan, error) {
	s.system = scanSystemPrompt
	s.inRead = map[string]bool{}

	pack, excerpted := scanContextPack(s.root, s.profile, s.jewels)
	for _, rel := range excerpted {
		s.noteRead(rel)
	}
	s.pushProject(pack)
	s.pushControl(fmt.Sprintf("Start now. Read what you need, then return your plan. You have at most %d turns.", scanMaxTurns))

	var lastProblems []string
	var best *scanModelPlan
	for s.turns < scanMaxTurns {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.turns++
		if s.turns == 1 {
			s.notify("read", "Asking the model what else to read")
		}
		// The last two turns accept nothing but a plan, so a model that kept
		// exploring is forced to answer with what it has.
		planOnly := s.turns > scanMaxTurns-2
		schema := scanActionSchema
		if planOnly {
			schema = scanPlanOnlySchema
		}
		reply, err := s.chat(ctx, schema)
		if err != nil {
			return nil, err
		}
		// The model must see its own answers. Without them the conversation is
		// a stream of tool output and it cannot tell what it already asked.
		s.msgs = append(s.msgs, ai.Message{Role: "assistant", Content: reply.Text})

		var act scanAction
		if err := json.Unmarshal([]byte(scanJSONObject(reply.Text)), &act); err != nil {
			s.pushControl("Your reply was not the JSON object the schema asks for. Answer with one action object." + scanPlanDemand(planOnly))
			continue
		}
		if planOnly && act.Action != "plan" {
			s.pushControl("That action is not accepted on this turn." + scanPlanDemand(true))
			continue
		}
		switch act.Action {
		case "list":
			s.pushProject(s.actionList(act.Path))
		case "read":
			s.pushProject(s.actionRead(act.Path))
		case "grep":
			s.pushProject(s.actionGrep(act.Pattern, act.Path))
		case "plan":
			if act.Plan == nil {
				s.pushControl("The plan action needs a plan object." + scanPlanDemand(planOnly))
				continue
			}
			items, problems := scanValidatePlan(s.root, s.profile, s.jewels, act.Plan)
			if len(items) == 0 {
				lastProblems = problems
				s.pushControl("That plan had no usable item: " + strings.Join(problems, "; ") +
					". Cite evidence that exists, or choose a technique whose stack this app has, then answer again." + scanPlanDemand(planOnly))
				continue
			}
			// A plan with at least one item the app can back is kept at once;
			// the remaining problems are not worth another exploration turn.
			// If a later change ever continues past a partial plan, this is the
			// one the loop returns when the turns run out.
			best = act.Plan
			s.notify("read", fmt.Sprintf("The model read %d file(s), %d KB sent", len(s.read), s.sent/1024))
			return best, nil
		default:
			s.pushControl("Unknown action. Use list, read, grep or plan." + scanPlanDemand(planOnly))
		}
	}
	if best != nil {
		return best, nil
	}
	if len(lastProblems) > 0 {
		return nil, fmt.Errorf("the model did not produce a usable plan in %d turns (%s)", scanMaxTurns, strings.Join(lastProblems, "; "))
	}
	return nil, fmt.Errorf("the model did not produce a plan in %d turns", scanMaxTurns)
}

// scanPlanDemand is the extra sentence a control reply carries on the last two
// turns, where the response schema no longer allows another exploration action.
func scanPlanDemand(planOnly bool) string {
	if planOnly {
		return " Only a plan is accepted now: no more reading or listing."
	}
	return ""
}

// messages is the system prompt plus the conversation so far.
func (s *scanState) messages() []ai.Message {
	out := make([]ai.Message, 0, len(s.msgs)+1)
	out = append(out, ai.Message{Role: "system", Content: s.system})
	out = append(out, s.msgs...)
	return out
}

// statusLine is the tail every message carries once the first turn is answered:
// which turn was just answered, how many are left, and how much of the content
// budget is spent. It is the last line of every tool result, so the model
// always knows its remaining room.
func (s *scanState) statusLine() string {
	if s.turns == 0 {
		return ""
	}
	left := scanMaxTurns - s.turns
	if left < 0 {
		left = 0
	}
	word := "turns"
	if left == 1 {
		word = "turn"
	}
	line := fmt.Sprintf("Turn %d of %d. %d %s left. %d KB of %d KB used.",
		s.turns, scanMaxTurns, left, word, s.sent>>10, scanMaxBudget>>10)
	if left <= 3 || scanMaxBudget-s.sent < 20<<10 {
		line += " Stop exploring: answer now with action plan."
	}
	return line
}

// appendUser adds one user message with the status line as its last line.
func (s *scanState) appendUser(content string) {
	if line := s.statusLine(); line != "" {
		content += "\n\n" + line
	}
	s.msgs = append(s.msgs, ai.Message{Role: "user", Content: content})
}

// pushProject sends project-derived content: it is redacted, counted against
// the 200 KB budget and trimmed when the budget is spent. A read that arrives
// after the budget is gone still gets an answer, so the model is told the wall
// exists instead of seeing silence.
func (s *scanState) pushProject(content string) {
	content = scanRedact(content)
	remaining := scanMaxBudget - s.sent
	if remaining <= 0 {
		s.pushControl(fmt.Sprintf("[no file content is sent: this scan has used all %d KB of its content budget]", scanMaxBudget>>10))
		return
	}
	if len(content) > remaining {
		note := "\n[budget for this scan is spent; no more file content will be sent]"
		keep := remaining - len(note)
		if keep < 0 {
			keep = 0
		}
		content = scanCut(content, keep) + note
	}
	s.sent += len(content)
	s.appendUser(content)
}

// pushControl adds a message that is not project content: status, nudges,
// schema and validation feedback. Control text is never trimmed or dropped by
// the 200 KB budget, so the model keeps being told what to do after the file
// budget is spent.
func (s *scanState) pushControl(content string) {
	s.appendUser(strings.TrimSpace(content))
}

// scanRedact scrubs one body before it leaves the machine. It goes through
// dragnet.Prepare, the same entry point Dragnet's triage uses, so the exact
// redaction that protects a Dragnet scan — private-key blocks first, then
// ai.Redact's secret and token rules — protects Carbon's reads. Joining the
// chunks back gives one redacted body with its line count preserved.
func scanRedact(body string) string {
	if body == "" {
		return ""
	}
	_, chunks, err := dragnet.Prepare(dragnet.TriageRequest{Text: body, MaxBytes: scanMaxFile})
	if err != nil || len(chunks) == 0 {
		out, _ := ai.Redact(body)
		return out
	}
	if len(chunks) == 1 {
		return chunks[0].Text
	}
	var b strings.Builder
	for i, ch := range chunks {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString(ch.Text)
	}
	return b.String()
}

// scanJSONObject trims fences or chatter some providers wrap around an answer.
func scanJSONObject(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "{"); i > 0 {
		s = s[i:]
	}
	if j := strings.LastIndex(s, "}"); j >= 0 && j+1 <= len(s) {
		s = s[:j+1]
	}
	return s
}

// actionList answers a folder listing: the files and folders directly under
// one path, never the whole tree, so a list action costs a few hundred bytes.
func (s *scanState) actionList(rel string) string {
	if strings.TrimSpace(rel) == "" || rel == "." {
		rel = "."
	}
	dir, clean, err := scanResolveDir(s.root, rel)
	if err != nil {
		return "error: " + err.Error()
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "error: " + err.Error()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s:\n", clean)
	count := 0
	for _, e := range entries {
		if e.IsDir() {
			if profileSkipDirs[e.Name()] {
				continue
			}
			fmt.Fprintf(&b, "%s/\n", path.Join(clean, e.Name()))
		} else if e.Type().IsRegular() {
			info, ierr := e.Info()
			if ierr != nil {
				continue
			}
			fmt.Fprintf(&b, "%s (%s)\n", path.Join(clean, e.Name()), scanSize(info.Size()))
		} else {
			continue
		}
		count++
		if count >= scanMaxList {
			b.WriteString("[more entries omitted]\n")
			break
		}
	}
	if count == 0 {
		b.WriteString("[empty]\n")
	}
	return b.String()
}

// scanSize renders a byte count for the tree listing.
func scanSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// actionRead sends one file's text, capped and redacted, and records it as read.
func (s *scanState) actionRead(rel string) string {
	abs, clean, err := scanResolveFile(s.root, rel)
	if err != nil {
		return "error: " + err.Error()
	}
	info, err := os.Stat(abs)
	if err != nil || !info.Mode().IsRegular() {
		return "error: " + rel + " is not a file"
	}
	s.noteRead(clean)
	body := scanReadBounded(abs, scanMaxFile)
	if body == nil {
		return "error: " + clean + " cannot be read"
	}
	if scanBinary(body) {
		return "error: " + clean + " is a binary file, not sent"
	}
	lines := strings.Count(string(body), "\n") + 1
	if info.Size() > scanMaxFile {
		return fmt.Sprintf("--- %s (first %d KB of %s, %d lines shown) ---\n%s",
			clean, scanMaxFile/1024, scanSize(info.Size()), lines, scanRedact(string(body)))
	}
	return fmt.Sprintf("--- %s (%d lines) ---\n%s", clean, lines, scanRedact(string(body)))
}

// noteRead records a file once, in the order the model read it.
func (s *scanState) noteRead(rel string) {
	if s.inRead[rel] {
		return
	}
	s.inRead[rel] = true
	s.read = append(s.read, rel)
	s.notify("read", "Reading "+rel)
}

// scanReadBounded reads at most n bytes.
func scanReadBounded(abs string, n int) []byte {
	f, err := os.Open(abs)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf := make([]byte, n)
	got, _ := f.Read(buf)
	return buf[:got]
}

// scanBinary reports a body that looks binary: a NUL in the first 512 bytes.
// Sending it would waste budget and tell the model nothing.
func scanBinary(body []byte) bool {
	if len(body) > 512 {
		body = body[:512]
	}
	for _, b := range body {
		if b == 0 {
			return true
		}
	}
	return false
}

// actionGrep searches the project's own source for a pattern and returns the
// matching lines, with paths and line numbers, redacted.
func (s *scanState) actionGrep(pattern, rel string) string {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return "error: grep needs a pattern"
	}
	if len(pattern) > 200 {
		return "error: pattern is too long; use a shorter one"
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return "error: pattern is not a valid regular expression: " + err.Error()
	}
	prefix := "."
	if strings.TrimSpace(rel) != "" {
		_, clean, rerr := scanResolvePath(s.root, rel)
		if rerr != nil {
			return "error: " + rerr.Error()
		}
		prefix = clean
	}
	var b strings.Builder
	matches := 0
	for _, file := range profileWalk(s.root) {
		if matches >= 80 || b.Len() >= scanMaxGrepOut {
			break
		}
		if file.size > 512<<10 || file.depth > 8 {
			continue
		}
		if prefix != "." && !scanPathUnder(file.rel, []string{prefix}) {
			continue
		}
		body := scanReadBounded(filepath.Join(s.root, filepath.FromSlash(file.rel)), 256<<10)
		if body == nil || scanBinary(body) {
			continue
		}
		for i, line := range strings.Split(string(body), "\n") {
			if !re.MatchString(line) {
				continue
			}
			if len(line) > 400 {
				line = scanCut(line, 400)
			}
			fmt.Fprintf(&b, "%s:%d: %s\n", file.rel, i+1, scanRedact(line))
			matches++
			if matches >= 80 || b.Len() >= scanMaxGrepOut {
				break
			}
		}
	}
	if matches == 0 {
		return "no matches for " + pattern
	}
	if b.Len() >= scanMaxGrepOut {
		b.WriteString("[truncated]\n")
	}
	return b.String()
}

// scanResolvePath turns a model-supplied path into a path inside the app:
// relative, cleaned, not in a skipped folder, and with symlinks resolved inside
// the root. It is the single gate every read and evidence check goes through.
func scanResolvePath(root, rel string) (string, string, error) {
	rel = strings.TrimSpace(rel)
	rel = strings.ReplaceAll(rel, `\`, "/")
	if rel == "" {
		return "", "", errors.New("no path given")
	}
	if strings.HasPrefix(rel, "/") || filepath.IsAbs(rel) {
		return "", "", fmt.Errorf("%q is an absolute path outside the app folder", rel)
	}
	clean := path.Clean(rel)
	if clean == "." {
		return root, ".", nil
	}
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", "", fmt.Errorf("%q leaves the app folder", rel)
	}
	for _, part := range strings.Split(clean, "/") {
		if profileSkipDirs[part] {
			return "", "", fmt.Errorf("%q is dependencies, build output or metadata, not app source", rel)
		}
	}
	abs := filepath.Join(root, filepath.FromSlash(clean))
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", "", fmt.Errorf("%q does not exist", rel)
	}
	rootResolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", "", fmt.Errorf("the app folder cannot be resolved: %w", err)
	}
	if !scanWithin(rootResolved, resolved) {
		return "", "", fmt.Errorf("%q resolves outside the app folder", rel)
	}
	return resolved, clean, nil
}

// scanResolveFile is scanResolvePath for a path that must be a regular file.
func scanResolveFile(root, rel string) (string, string, error) {
	abs, clean, err := scanResolvePath(root, rel)
	if err != nil {
		return "", "", err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", "", fmt.Errorf("%q does not exist", rel)
	}
	if !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("%q is not a file", rel)
	}
	return abs, clean, nil
}

// scanResolveDir is scanResolvePath for a path that must be a folder.
func scanResolveDir(root, rel string) (string, string, error) {
	abs, clean, err := scanResolvePath(root, rel)
	if err != nil {
		return "", "", err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", "", fmt.Errorf("%q does not exist", rel)
	}
	if !info.IsDir() {
		return "", "", fmt.Errorf("%q is not a folder", rel)
	}
	return abs, clean, nil
}

// scanWithin reports whether p is root or under it.
func scanWithin(root, p string) bool {
	if p == root {
		return true
	}
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// scanValidate is the wrapper Scan and the loop use: the same gate, with the
// first few dropped reasons joined into one sentence the model can act on.
func scanValidate(root string, p Profile, jewels []CrownJewel, raw *scanModelPlan) ([]Item, string) {
	items, problems := scanValidatePlan(root, p, jewels, raw)
	if len(problems) == 0 {
		return items, ""
	}
	return items, strings.Join(scanFirstStrings(problems, 3), "; ")
}

// scanValidatePlan is the "invent nothing" gate. It keeps the model's tailored
// words, drops unknown ids, stack mismatches and evidence that does not exist,
// overwrites strength/risk/protects from the catalog, caps the list at six and
// decides the order. It returns the items and one plain problem line per
// dropped thing, so a caller can show or send back exactly what was refused.
func scanValidatePlan(root string, p Profile, jewels []CrownJewel, raw *scanModelPlan) ([]Item, []string) {
	if raw == nil {
		return nil, []string{"the plan has no items"}
	}
	var out []Item
	var problems []string
	seen := map[string]bool{}
	for _, mi := range raw.Items {
		id := strings.TrimSpace(mi.ID)
		if id == "" {
			problems = append(problems, "item (no id): unknown technique id")
			continue
		}
		t, ok := TechniqueByID(id)
		if !ok {
			problems = append(problems, scanProblem(id, "unknown technique id"))
			continue
		}
		if seen[id] {
			continue
		}
		if !scanStackMatch(t.Stacks, p.Stacks) {
			problems = append(problems, scanProblem(id, "does not apply to this app's stack"))
			continue
		}
		if len(out) >= scanMaxItems {
			problems = append(problems, scanProblem(id, "is over the six-item cap"))
			continue
		}
		var ev []Evidence
		for _, e := range mi.Evidence {
			evd, reason := scanCheckEvidenceReason(root, e)
			if reason != "" {
				problems = append(problems, scanProblem(id, reason))
				continue
			}
			ev = append(ev, evd)
			if len(ev) >= 4 {
				break
			}
		}
		if len(ev) == 0 {
			if len(mi.Evidence) == 0 {
				problems = append(problems, scanProblem(id, "cites no evidence"))
			}
			continue
		}
		seen[id] = true
		item := Item{
			ID:       t.ID,
			Title:    t.Title,
			Why:      scanOneLine(mi.Why, 400),
			Protects: t.Protects,
			Strength: t.Strength,
			Risk:     t.Risk,
			RiskNote: t.RiskNote,
			Evidence: ev,
			Files:    scanSafeFiles(root, mi.Files),
			Steps:    scanCleanSteps(mi.Steps),
			Verify:   append([]string(nil), t.Verify...),
			Status:   ItemPlanned,
		}
		if item.Why == "" {
			item.Why = t.Why
		}
		if len(item.Steps) == 0 {
			item.Steps = append([]string(nil), t.Steps...)
		}
		if len(item.Files) == 0 {
			item.Files = scanEvidenceFiles(ev)
		}
		out = append(out, item)
	}
	if len(out) == 0 {
		if len(problems) == 0 {
			problems = []string{"the plan had no items"}
		}
		return nil, problems
	}
	// Server-side items come first when crown-jewel logic ships to the client:
	// nothing in-bundle protects as much as not shipping it.
	if scanHasClientJewels(jewels) {
		for i := 1; i < len(out); i++ {
			if out[i].ID != TechServerLogic {
				continue
			}
			item := out[i]
			copy(out[1:i+1], out[0:i])
			out[0] = item
			break
		}
	}
	return out, problems
}

// scanProblem is one plain line about a plan item that was dropped.
func scanProblem(id, reason string) string {
	return "item " + id + ": " + reason
}

// scanCheckEvidence validates one claimed file:line against the project.
func scanCheckEvidence(root string, e scanModelEvidence) (Evidence, bool) {
	ev, reason := scanCheckEvidenceReason(root, e)
	return ev, reason == ""
}

// scanCheckEvidenceReason is scanCheckEvidence with the reason the evidence was
// refused, so a rejected plan can say exactly what is wrong.
func scanCheckEvidenceReason(root string, e scanModelEvidence) (Evidence, string) {
	file := strings.TrimSpace(e.File)
	if file == "" {
		return Evidence{}, "cites no file"
	}
	abs, clean, err := scanResolveFile(root, file)
	if err != nil {
		return Evidence{}, err.Error()
	}
	line := e.Line
	if line < 0 {
		return Evidence{}, fmt.Sprintf("%s has a negative line", clean)
	}
	body := scanReadBounded(abs, 1<<20)
	lines := strings.Count(string(body), "\n") + 1
	if line > lines {
		return Evidence{}, fmt.Sprintf("%s:%d is past the end of the file (%d lines)", clean, line, lines)
	}
	if line == 0 {
		line = 1
	}
	note := scanOneLine(e.Note, 200)
	if note == "" {
		note = "cited by the scan"
	}
	return Evidence{File: clean, Line: line, Note: note}, ""
}

// scanSafeFiles keeps the model's file list inside the app and out of skipped
// folders. A file does not have to exist yet: a change may add one.
func scanSafeFiles(root string, files []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range files {
		f = strings.TrimSpace(strings.ReplaceAll(f, `\`, "/"))
		if f == "" || strings.HasPrefix(f, "/") || filepath.IsAbs(f) {
			continue
		}
		clean := path.Clean(f)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
			continue
		}
		skip := false
		for _, part := range strings.Split(clean, "/") {
			if profileSkipDirs[part] {
				skip = true
				break
			}
		}
		if skip || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
		if len(out) >= 8 {
			break
		}
	}
	return out
}

// scanCleanSteps trims the model's steps and drops empty lines.
func scanCleanSteps(steps []string) []string {
	var out []string
	for _, s := range steps {
		s = scanOneLine(s, 400)
		if s != "" {
			out = append(out, s)
		}
		if len(out) >= 8 {
			break
		}
	}
	return out
}

// scanEvidenceFiles is the fallback file list for an item that named none.
func scanEvidenceFiles(ev []Evidence) []string {
	var out []string
	seen := map[string]bool{}
	for _, e := range ev {
		if e.File != "" && !seen[e.File] {
			seen[e.File] = true
			out = append(out, e.File)
		}
	}
	return out
}

// scanStackMatch reports whether a technique applies to the app's stacks.
func scanStackMatch(tStacks, pStacks []string) bool {
	for _, t := range tStacks {
		for _, p := range pStacks {
			if t == p {
				return true
			}
		}
	}
	return false
}

// scanHasClientJewels reports whether crown-jewel logic ships to the client.
func scanHasClientJewels(jewels []CrownJewel) bool {
	for _, j := range jewels {
		if j.Client {
			return true
		}
	}
	return false
}

// scanOneLine trims whitespace, collapses newlines and caps the length. Plain
// UI copy is one line per field.
func scanOneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return ""
	}
	if utf8.RuneCountInString(s) > max {
		runes := []rune(s)
		s = string(runes[:max])
	}
	return s
}

// scanCut truncates a byte slice at a rune boundary.
func scanCut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	b := []byte(s[:n])
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}

// scanFirstStrings caps a list of explanations for a human-readable message.
func scanFirstStrings(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	out := append([]string(nil), in[:n]...)
	out = append(out, fmt.Sprintf("and %d more", len(in)-n))
	return out
}

// scanRejected is the "why not" list: catalog techniques that apply to this
// stack but are not in the plan, plus the theater the plan refuses.
func scanRejected(p Profile, items []Item) []Rejected {
	chosen := map[string]bool{}
	for _, it := range items {
		chosen[it.ID] = true
	}
	out := []Rejected{}
	for _, t := range catalog {
		if chosen[t.ID] || !scanStackMatch(t.Stacks, p.Stacks) {
			continue
		}
		reason := scanNotPicked[t.ID]
		if reason == "" {
			reason = "The plan carries six changes; this one is a later step."
		}
		out = append(out, Rejected{ID: t.ID, Title: t.Title, Reason: reason})
	}
	out = append(out, Theater()...)
	return out
}

// scanNotPicked explains, in one plain sentence, why a stack-relevant technique
// is not in this plan. Each one states what would make it apply, so the reason
// stays true even when the item was simply beyond the six-item cap.
var scanNotPicked = map[string]string{
	TechServerLogic:   "Most useful when crown-jewel logic still ships to the client; nothing found here ships it at the top of the plan.",
	TechSecrets:       "Applies when a secret-shaped value is found in code that ships; none was cited in this plan.",
	TechAPIAuthz:      "Follows an endpoint that moved logic; add it when that endpoint exists and needs a caller check.",
	TechAPIShape:      "Applies when an endpoint returns whole records; check this one after the moves, from the new API shape.",
	TechRateLimit:     "Applies to endpoints a copier would page through; size the limits from real traffic first.",
	TechSourcemaps:    "Applies when the production build publishes source maps; no build here was cited as publishing them.",
	TechJSStrings:     "Applies to a web bundle that still carries business logic after the moves.",
	TechJSIsolate:     "Reserved for one isolated sensitive module after the safe pass; it is slower and easier to break.",
	TechWASM:          "Needs the algorithm rewritten in Rust; only worth it while that algorithm still ships.",
	TechGoGarble:      "Applies to a Go binary; build hygiene for a stack this app does not build.",
	TechRustStrip:     "Applies to a Rust binary; build hygiene for a stack this app does not build.",
	TechTauriCore:     "Applies to a Tauri app whose frontend carries logic.",
	TechElectronFuses: "Applies to an Electron build; it stops tampering, not reading, so it ranks below logic moves.",
	TechDotnetAOT:     "Applies to a .NET app; trimming and AOT break reflection-heavy code, so it needs its own pass.",
	TechJVMR8:         "Applies to a JVM app; it mostly buys size, not secrecy.",
	TechFlutterObf:    "Applies to a Flutter app; it renames symbols only.",
	TechPyArmor:       "Applies to a Python distribution; BCC mode excludes async code and generators.",
}

// scanSummary writes two plain sentences a non-expert can read: what is
// exposed, and what to do first. It is computed from facts, never from model
// prose.
func scanSummary(p Profile, jewels []CrownJewel, items []Item) string {
	var client []string
	for _, j := range jewels {
		if j.Client {
			client = append(client, j.File)
		}
	}
	var first, second string
	switch {
	case len(client) > 0:
		more := ""
		if len(client) > 1 {
			more = fmt.Sprintf(" and %d other client-side file(s)", len(client)-1)
		}
		first = fmt.Sprintf("A copier can read the business logic that ships in %s%s.", client[0], more)
	case len(jewels) > 0:
		first = fmt.Sprintf("Your business logic runs on your server (%s), but a copier can still reach it through the API.", jewels[0].File)
	default:
		first = "This app ships little pricing, scoring or licensing logic to the client."
	}
	if len(items) > 0 {
		second = fmt.Sprintf("Start here: %s. %s", items[0].Title, items[0].Why)
	} else if len(p.Serve) == 0 && len(p.Build) == 0 {
		second = "No build command was found in its manifests, so measure only after adding one."
	} else {
		second = "No catalog change applies yet; rescan after the app grows client-side logic."
	}
	return first + " " + second
}

// --- the template plan -----------------------------------------------------

// scanTemplate is the deterministic plan: profile + crown jewels + leaks the
// rules can see in the source. It is what a scan writes when there is no
// provider or the model failed, and it never errors. aiError is one plain
// sentence a user reads; aiDetail is the raw cause shown only in a disclosure.
func scanTemplate(ctx context.Context, root string, base Plan, aiError, aiDetail string) Plan {
	plan := base
	plan.Origin = OriginTemplate
	plan.AIError = scanOneLine(aiError, 400)
	plan.AIDetail = scanDetail(aiDetail)
	if plan.Items == nil {
		plan.Items = []Item{}
	}
	if plan.Rejected == nil {
		plan.Rejected = []Rejected{}
	}
	if plan.Read == nil {
		plan.Read = []string{}
	}
	if plan.CrownJewels == nil {
		plan.CrownJewels = []CrownJewel{}
	}

	facts := profileGather(root)
	scopes := jewelScopes(root, base.Profile, facts.files)
	var items []Item
	add := func(id string, ev []Evidence, files []string, steps []string) {
		if len(items) >= scanMaxItems {
			return
		}
		t, ok := TechniqueByID(id)
		if !ok || len(ev) == 0 {
			return
		}
		if files == nil {
			files = scanEvidenceFiles(ev)
		}
		itemSteps := append([]string(nil), steps...)
		itemSteps = append(itemSteps, t.Steps...)
		items = append(items, Item{
			ID:       t.ID,
			Title:    t.Title,
			Why:      t.Why,
			Protects: t.Protects,
			Strength: t.Strength,
			Risk:     t.Risk,
			RiskNote: t.RiskNote,
			Evidence: ev,
			Files:    scanSafeFiles(root, files),
			Steps:    itemSteps,
			Verify:   append([]string(nil), t.Verify...),
			Status:   ItemPlanned,
		})
	}

	clientJewels := scanClientJewels(base.CrownJewels)
	hasWeb := scanHasStack(base.Profile, StackWeb) || scanHasStack(base.Profile, StackElectron) || scanHasStack(base.Profile, StackTauri)

	// 1. Logic that ships to the client is the first thing to move.
	if len(clientJewels) > 0 && hasWeb {
		ev := []Evidence{{
			File: clientJewels[0].File,
			Line: clientJewels[0].Line,
			Note: "client-side business logic cited on this line: " + scanOneLine(clientJewels[0].Why, 160),
		}}
		files := make([]string, 0, 4)
		for _, j := range clientJewels {
			if len(files) >= 4 {
				break
			}
			files = append(files, j.File)
		}
		add(TechServerLogic, ev, files, []string{
			fmt.Sprintf("Move %s (%s:%d) behind an endpoint or server action, keep the screen rendering the answer, and delete the client copy.",
				clientJewels[0].Name, clientJewels[0].File, clientJewels[0].Line),
		})
	}

	// 2. Secrets the rules can see in shipped code.
	if ev := scanTemplateSecrets(ctx, root, base.Profile, scopes); len(ev) > 0 {
		add(TechSecrets, ev, scanEvidenceFiles(ev), []string{
			"Rotate each value cited below at its provider after the code that used it stops shipping it.",
		})
	}

	// 3. Source maps the production build publishes.
	if file, line := scanTemplateSourcemap(root, facts); file != "" {
		add(TechSourcemaps, []Evidence{{
			File: file,
			Line: line,
			Note: "the production build publishes source maps here",
		}}, []string{file}, []string{
			fmt.Sprintf("Turn source maps off in %s (or upload them privately to your error tracker first).", file),
		})
	}

	// 4. Authz on the endpoint the moved logic needs. It is server-side, so it
	// ranks above the in-bundle transforms.
	if len(clientJewels) > 0 && scanHasServer(base.Profile) {
		if ev := scanTemplateServerEvidence(root, base.Profile, facts); len(ev) > 0 {
			add(TechAPIAuthz, ev, scanEvidenceFiles(ev), []string{
				"Require a session on the endpoint that replaces the moved logic, and check the record belongs to the caller.",
			})
		}
	}

	// 5. The app's own JS strings, after the logic move.
	if hasWeb && len(clientJewels) > 0 {
		if ev := scanTemplateBuildEvidence(root, facts); len(ev) > 0 {
			add(TechJSStrings, ev, scanEvidenceFiles(ev), []string{
				"Apply the safe profile to the app's own chunks only, never to vendor files.",
			})
		}
	}

	// 6. Cheap build hygiene for whatever stack ships a binary.
	for _, id := range []string{TechGoGarble, TechRustStrip, TechTauriCore, TechElectronFuses, TechDotnetAOT, TechJVMR8, TechFlutterObf, TechPyArmor} {
		t, ok := TechniqueByID(id)
		if !ok || !scanStackMatch(t.Stacks, base.Profile.Stacks) {
			continue
		}
		if ev := scanTemplateManifestEvidence(root, base.Profile, facts, id); len(ev) > 0 {
			add(id, ev, scanEvidenceFiles(ev), nil)
		}
		if len(items) >= scanMaxItems {
			break
		}
	}

	plan.Items = items
	plan.Rejected = scanRejected(base.Profile, items)
	plan.Summary = scanSummary(base.Profile, base.CrownJewels, items)
	return plan
}

// scanHasStack reports whether the profile has one stack.
func scanHasStack(p Profile, stack string) bool {
	for _, s := range p.Stacks {
		if s == stack {
			return true
		}
	}
	return false
}

// scanHasServer reports a backend the moved logic can call.
func scanHasServer(p Profile) bool {
	return scanHasStack(p, StackGo) || scanHasStack(p, StackNode) ||
		scanHasStack(p, StackRust) || scanHasStack(p, StackDotnet) ||
		scanHasStack(p, StackPython) || scanHasStack(p, StackJVM)
}

// scanClientJewels filters the client-side entries, preserving rank.
func scanClientJewels(jewels []CrownJewel) []CrownJewel {
	var out []CrownJewel
	for _, j := range jewels {
		if j.Client {
			out = append(out, j)
		}
	}
	return out
}

// scanTemplateSecrets asks Dragnet's rules what secret-shaped values sit in code
// that ships. Only client files count: a secret in the server's own .env is not
// a blueprint a copier downloads.
func scanTemplateSecrets(ctx context.Context, root string, p Profile, scopes jewelScopeSet) []Evidence {
	rep, err := dragnet.ScanFolder(ctx, root)
	if err != nil {
		return nil
	}
	var out []Evidence
	for _, f := range rep.Findings {
		if f.Category != dragnet.CatSecret || f.Location.File == "" {
			continue
		}
		if !scanPathUnder(f.Location.File, scopes.client) && !scanShipsAsBinary(p, f.Location.File) {
			continue
		}
		note := "a secret-shaped value ships in this file"
		if ev := scanOneLine(f.Evidence, 120); ev != "" {
			note = "secret-shaped value in shipped code: " + ev
		}
		line := f.Location.Line
		if line <= 0 {
			line = 1
		}
		out = append(out, Evidence{File: f.Location.File, Line: line, Note: note})
		if len(out) >= 3 {
			break
		}
	}
	return out
}

// scanShipsAsBinary reports a source file whose language is compiled into the
// app's shipped binary: a secret there is in the artifact a copier downloads,
// even though the file is server-side source.
func scanShipsAsBinary(p Profile, rel string) bool {
	ext := strings.ToLower(path.Ext(rel))
	switch {
	case ext == ".go" && scanHasStack(p, StackGo):
		return true
	case ext == ".rs" && (scanHasStack(p, StackRust) || scanHasStack(p, StackTauri)):
		return true
	case ext == ".cs" && scanHasStack(p, StackDotnet):
		return true
	case ext == ".dart" && scanHasStack(p, StackFlutter):
		return true
	}
	return false
}

// scanTemplateSourcemap finds a build config that turns source maps on. It
// reports the config file and the line, so the plan cites the setting itself.
func scanTemplateSourcemap(root string, facts profileFacts) (string, int) {
	names := map[string]bool{
		"vite.config.ts": true, "vite.config.js": true, "vite.config.mjs": true,
		"vite.config.mts": true, "next.config.js": true, "next.config.mjs": true,
		"next.config.ts": true, "webpack.config.js": true, "webpack.config.ts": true,
		"vue.config.js": true, "nuxt.config.ts": true, "angular.json": true,
	}
	for _, file := range facts.files {
		if !names[path.Base(file.rel)] || file.size > 256<<10 {
			continue
		}
		body := string(profileRead(root, file.rel))
		if body == "" {
			continue
		}
		for i, line := range strings.Split(body, "\n") {
			if scanSourcemapLine(strings.ToLower(line)) {
				return file.rel, i + 1
			}
		}
	}
	return "", 0
}

// scanSourcemapLine reports a line that enables source maps. It has to see the
// positive value: `sourcemap: false` is the fix, not the finding.
func scanSourcemapLine(lower string) bool {
	compact := strings.ReplaceAll(strings.ReplaceAll(lower, " ", ""), "\t", "")
	switch {
	case strings.Contains(compact, "sourcemap:true"),
		strings.Contains(compact, "sourcemap=true"),
		strings.Contains(compact, "sourcemaps:true"),
		strings.Contains(compact, "productionbrowsersourcemaps:true"),
		strings.Contains(compact, "generatesourcemap=true"):
		return true
	case strings.Contains(compact, "devtool:'source-map'"),
		strings.Contains(compact, "devtool:\"source-map\""),
		strings.Contains(compact, "devtool:'eval-source-map'"),
		strings.Contains(compact, "devtool:'inline-source-map'"):
		return true
	}
	return false
}

// scanTemplateBuildEvidence cites the build script that produces the app's JS.
func scanTemplateBuildEvidence(root string, facts profileFacts) []Evidence {
	for _, pkg := range facts.pkgs {
		if strings.TrimSpace(pkg.m.Scripts["build"]) == "" || !profileFrontendPkg(pkg.m) {
			continue
		}
		line := scanFindLine(root, pkg.rel, `"build"`)
		if line == 0 {
			line = 1
		}
		return []Evidence{{File: pkg.rel, Line: line, Note: "the bundler writes the app chunks this profile runs on"}}
	}
	return nil
}

// scanTemplateServerEvidence cites the server file that will host the moved
// logic, preferring a route registration line.
func scanTemplateServerEvidence(root string, p Profile, facts profileFacts) []Evidence {
	candidates := []string{p.ServerFile}
	for _, dir := range profileGoMains(facts) {
		for _, file := range facts.files {
			if file.ext != ".go" || file.depth > 4 || strings.HasSuffix(file.rel, "_test.go") {
				continue
			}
			if file.rel == dir || strings.HasPrefix(file.rel, dir+"/") {
				candidates = append(candidates, file.rel)
			}
		}
	}
	for _, rel := range candidates {
		if rel == "" {
			continue
		}
		abs, clean, err := scanResolveFile(root, rel)
		if err != nil {
			continue
		}
		body := string(scanReadBounded(abs, 1<<20))
		if body == "" {
			continue
		}
		for i, line := range strings.Split(body, "\n") {
			if scanRouteLine(line) {
				return []Evidence{{File: clean, Line: i + 1, Note: "an API route this app answers; the moved logic lands next to it"}}
			}
		}
		return []Evidence{{File: clean, Line: 1, Note: "the server that will answer the moved logic"}}
	}
	return nil
}

// scanRouteLine reports a line that registers an HTTP route.
func scanRouteLine(line string) bool {
	l := strings.ToLower(line)
	return strings.Contains(l, "handlefunc(") || strings.Contains(l, "handle(") ||
		strings.Contains(l, "app.get(") || strings.Contains(l, "app.post(") ||
		strings.Contains(l, "router.get(") || strings.Contains(l, "router.post(")
}

// scanTemplateManifestEvidence cites the manifest that makes one stack-specific
// technique apply: go.mod for garble, Cargo.toml for strip, and so on.
func scanTemplateManifestEvidence(root string, p Profile, facts profileFacts, id string) []Evidence {
	pick := func(rels []string, note string) []Evidence {
		for _, rel := range rels {
			if _, clean, err := scanResolveFile(root, rel); err == nil {
				return []Evidence{{File: clean, Line: 1, Note: note}}
			}
		}
		return nil
	}
	switch id {
	case TechGoGarble:
		return pick(facts.goMods, "the Go module this binary is built from")
	case TechRustStrip:
		return pick(facts.cargo, "the Rust build this release comes from")
	case TechTauriCore:
		return pick(facts.tauri, "the Tauri config whose frontend ships inside the binary")
	case TechElectronFuses:
		rels := append([]string(nil), facts.eb...)
		for _, pkg := range facts.pkgs {
			if pkg.m.has("electron") {
				rels = append(rels, pkg.rel)
			}
		}
		return pick(rels, "the Electron app that is packaged for release")
	case TechDotnetAOT:
		return pick(facts.csproj, "the .NET project published for release")
	case TechJVMR8:
		var rels []string
		for _, file := range facts.files {
			switch path.Base(file.rel) {
			case "build.gradle", "build.gradle.kts", "pom.xml":
				rels = append(rels, file.rel)
			}
		}
		return pick(rels, "the JVM build that produces the release artifact")
	case TechFlutterObf:
		return pick(facts.pubspec, "the Flutter manifest whose symbols ship")
	case TechPyArmor:
		return pick(facts.py, "the Python project that is distributed")
	}
	return nil
}

// scanFindLine returns the 1-based line of the first line matching re, or 0.
func scanFindLine(root, rel, re string) int {
	abs, _, err := scanResolveFile(root, rel)
	if err != nil {
		return 0
	}
	body := string(scanReadBounded(abs, 1<<20))
	if body == "" {
		return 0
	}
	r, err := regexp.Compile(re)
	if err != nil {
		return 0
	}
	for i, line := range strings.Split(body, "\n") {
		if r.MatchString(line) {
			return i + 1
		}
	}
	return 0
}

// --- the context pack ------------------------------------------------------

// scanContextPack is what the model sees before it asks for anything: the
// profile and the commands read from the manifests, the tree to depth 4, and the
// crown-jewel candidates with a short excerpt. It is redacted before sending and
// capped, so a huge repository cannot blow the budget in turn zero.
func scanContextPack(root string, p Profile, jewels []CrownJewel) (string, []string) {
	var b strings.Builder
	var excerpted []string
	b.WriteString("APP FOLDER: " + filepath.Base(root) + "\n")
	fmt.Fprintf(&b, "STACKS: %s\n", strings.Join(p.Stacks, ", "))
	fmt.Fprintf(&b, "LANGUAGES: %s\n", strings.Join(p.Languages, ", "))
	fmt.Fprintf(&b, "FRAMEWORK: %s | WEB ROOT: %s | SERVER: %s | DESKTOP: %s | DEPLOY: %s\n",
		scanDash(p.Framework), scanDash(p.WebRoot), scanDash(p.Server), scanDash(p.Desktop), scanDash(p.Deploy))

	b.WriteString("\nBUILD COMMANDS (from manifests):\n")
	if len(p.Build) == 0 {
		b.WriteString("- none found\n")
	}
	for _, c := range p.Build {
		fmt.Fprintf(&b, "- %s [dir %s, from %s]\n", c.Run, scanDash(c.Dir), c.Source)
	}
	b.WriteString("\nTEST COMMANDS (from manifests):\n")
	if len(p.Test) == 0 {
		b.WriteString("- none found\n")
	}
	for _, c := range p.Test {
		fmt.Fprintf(&b, "- %s [dir %s, from %s]\n", c.Run, scanDash(c.Dir), c.Source)
	}
	b.WriteString("\nSERVE (declared by the project):\n")
	if len(p.Serve) == 0 {
		b.WriteString("- none found\n")
	}
	for _, s := range p.Serve {
		fmt.Fprintf(&b, "- %s [dir %s, port %d, addrFlag %s, portFlag %s, portEnv %s, webDir %s]\n",
			s.Run, scanDash(s.Dir), s.Port, scanDash(s.AddrFlag), scanDash(s.PortFlag), scanDash(s.PortEnv), scanDash(s.WebDir))
	}

	facts := profileGather(root)
	if len(facts.pkgs) > 0 {
		b.WriteString("\nPACKAGE SCRIPTS:\n")
		for _, pkg := range facts.pkgs {
			var names []string
			for name := range pkg.m.Scripts {
				names = append(names, name)
			}
			sort.Strings(names)
			var parts []string
			for _, name := range names {
				parts = append(parts, name+"="+scanOneLine(pkg.m.Scripts[name], 120))
			}
			fmt.Fprintf(&b, "- %s: %s\n", pkg.rel, strings.Join(parts, ", "))
		}
	}
	if len(facts.make) > 0 {
		b.WriteString("\nMAKEFILE TARGETS:\n")
		for _, rel := range facts.make {
			targets := profileMakeTargets(profileRead(root, rel))
			var names []string
			for name := range targets {
				names = append(names, name)
			}
			sort.Strings(names)
			fmt.Fprintf(&b, "- %s: %s\n", rel, strings.Join(names, ", "))
		}
	}

	b.WriteString("\nFILE TREE (depth 4; dependencies, build output and VCS metadata omitted):\n")
	b.WriteString(scanTree(root, 500))

	if len(jewels) > 0 {
		b.WriteString("\nCROWN-JEWEL CANDIDATES (heuristics over the tree; Client=true means it ships):\n")
		excerpts := 0
		for _, j := range jewels {
			client := "server-side"
			if j.Client {
				client = "client-side"
			}
			fmt.Fprintf(&b, "- %s:%d %s (%s) — %s\n", j.File, j.Line, j.Name, client, j.Why)
			if excerpts >= 6 {
				continue
			}
			if ex := scanExcerpt(root, j.File, j.Line); ex != "" {
				fmt.Fprintf(&b, "  excerpt:\n%s\n", ex)
				excerpts++
				excerpted = append(excerpted, j.File)
			}
		}
	}
	return b.String(), excerpted
}

// scanDash renders an empty value as "(none)" so the prompt has no bare labels.
func scanDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(none)"
	}
	return s
}

// scanTree renders the project tree to a given depth and line cap.
func scanTree(root string, maxLines int) string {
	var b strings.Builder
	lines := 0
	files := profileWalk(root)
	for _, file := range files {
		if file.depth > 4 {
			continue
		}
		fmt.Fprintf(&b, "%s (%s)\n", file.rel, scanSize(file.size))
		lines++
		if lines >= maxLines {
			fmt.Fprintf(&b, "[%d more files omitted]\n", len(files)-lines)
			break
		}
	}
	if lines == 0 {
		b.WriteString("[no files]\n")
	}
	return b.String()
}

// scanExcerpt returns the lines around a crown-jewel hit: 8 before, 40 after,
// capped at 4 KB, with the line numbers the model must cite.
func scanExcerpt(root, rel string, line int) string {
	abs, clean, err := scanResolveFile(root, rel)
	if err != nil {
		return ""
	}
	body := string(scanReadBounded(abs, 1<<20))
	if body == "" {
		return ""
	}
	lines := strings.Split(body, "\n")
	if line < 1 || line > len(lines) {
		return ""
	}
	lo := line - 8
	if lo < 1 {
		lo = 1
	}
	hi := line + 40
	if hi > len(lines) {
		hi = len(lines)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "  %s lines %d-%d:\n", clean, lo, hi)
	for i := lo; i <= hi; i++ {
		fmt.Fprintf(&b, "  %6d | %s\n", i, scanCut(lines[i-1], 240))
	}
	if b.Len() > 4<<10 {
		return scanCut(b.String(), 4<<10)
	}
	return b.String()
}
