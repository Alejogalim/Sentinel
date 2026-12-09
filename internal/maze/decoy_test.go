package maze

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/ai"
)

// tradequoteRoutes mirrors the demo app: two API routes and one page route.
func tradequoteRoutes() []Route {
	return []Route{
		{Method: "GET", Path: "/api/materials", Kind: RouteAPI},
		{Method: "POST", Path: "/api/quotes", Kind: RouteAPI},
		{Method: "GET", Path: "/", Kind: RoutePage},
	}
}

// draftMarks are the caller-supplied canaries the template and draft tests use:
// a production draft never has decoys without them (see TestDraftWithoutCanariesHasNoDecoys).
var draftMarks = []string{"markAlphaV1", "SKU AB-1234-Q", "markGammaV3"}

func TestDraftFromTemplates(t *testing.T) {
	routes := tradequoteRoutes()
	b := DraftFromTemplates("Tradequote", routes, draftMarks)

	if b.V != 1 || b.App != "Tradequote" {
		t.Fatalf("bundle header = v%d app %q, want v1 Tradequote", b.V, b.App)
	}
	if len(b.Decoys) < 3 {
		t.Fatalf("got %d decoys, want at least 3", len(b.Decoys))
	}

	allowed := make([]string, 0, len(routes))
	for _, r := range routes {
		allowed = append(allowed, normalizeBase(r.Path))
	}
	for _, d := range b.Decoys {
		if d.Canary == "" {
			t.Errorf("decoy %s has no canary", d.Route)
		}
		if !strings.Contains(d.Body, d.Canary) {
			t.Errorf("decoy %s body does not carry its canary %q: %s", d.Route, d.Canary, d.Body)
		}
		if len(d.Body) >= maxDecoyBody {
			t.Errorf("decoy %s body is %d chars, want under %d", d.Route, len(d.Body), maxDecoyBody)
		}
		if !isASCII(d.Body) {
			t.Errorf("decoy %s body is not plain ASCII: %q", d.Route, d.Body)
		}
		if !isASCII(d.Route) {
			t.Errorf("decoy route is not ASCII: %q", d.Route)
		}
		if !withinAllowlist(d.Route, allowed) {
			t.Errorf("decoy route %s is not under a real route %v", d.Route, allowed)
		}
	}

	kinds := map[string]bool{}
	for _, d := range b.Decoys {
		kinds[d.Kind] = true
	}
	for _, want := range []string{DecoyEndpoint, DecoyPage, DecoyRow} {
		if !kinds[want] {
			t.Errorf("template draft has no %q decoy", want)
		}
	}
}

func TestDraftFromTemplatesUsesProvidedCanaries(t *testing.T) {
	marks := []string{"resolveTenantLedgerAliasV7", "SKU BM-7741-Q"}
	b := DraftFromTemplates("Tradequote", tradequoteRoutes(), marks)
	for i, d := range b.Decoys {
		if want := marks[i%len(marks)]; d.Canary != want {
			t.Errorf("decoy %d canary = %q, want %q", i, d.Canary, want)
		}
	}
}

// TestDraftFromTemplatesPassesLint is the integration guarantee the Approve screen
// relies on: the offline draft is not just plausible, it clears the policy gate.
func TestDraftFromTemplatesPassesLint(t *testing.T) {
	b := Build("Tradequote", tradequoteRoutes(),
		DraftFromTemplates("Tradequote", tradequoteRoutes(), draftMarks).Decoys,
		"All rights reserved.", time.Now())
	if problems := Lint(b); Blocking(problems) {
		t.Fatalf("template draft is blocked by the linter: %+v", problems)
	}
}

func TestDraftFromTemplatesNoRoutes(t *testing.T) {
	b := DraftFromTemplates("Empty", nil, draftMarks)
	if len(b.Decoys) != 3 {
		t.Fatalf("got %d decoys, want 3", len(b.Decoys))
	}
	for _, d := range b.Decoys {
		if !strings.HasPrefix(d.Route, "/") {
			t.Errorf("route %q is not absolute", d.Route)
		}
		if !strings.Contains(d.Body, d.Canary) {
			t.Errorf("route %s body lost its canary", d.Route)
		}
	}
}

func TestDraftPlaceholderCanaries(t *testing.T) {
	got := PlaceholderCanaries("Tradequote", 4)
	if len(got) != 4 {
		t.Fatalf("got %d canaries, want 4", len(got))
	}
	seen := map[string]bool{}
	for _, c := range got {
		if c == "" || !isASCII(c) {
			t.Errorf("canary %q is empty or not ASCII", c)
		}
		if seen[c] {
			t.Errorf("duplicate canary %q", c)
		}
		seen[c] = true
	}
	// Same app, same names: a retried draft must not churn the marks.
	again := PlaceholderCanaries("Tradequote", 4)
	for i := range got {
		if got[i] != again[i] {
			t.Errorf("canary %d changed between calls: %q vs %q", i, got[i], again[i])
		}
	}
	if PlaceholderCanaries("Tradequote", 0) != nil {
		t.Error("n=0 should return nil")
	}
}

// decoyTestClient records the request and returns a canned reply.
type decoyTestClient struct {
	reply   string
	err     error
	gotOpts ai.ChatOpts
	gotMsgs []ai.Message
}

func (c *decoyTestClient) Chat(_ context.Context, msgs []ai.Message, opts ai.ChatOpts) (ai.Reply, error) {
	c.gotMsgs = msgs
	c.gotOpts = opts
	if c.err != nil {
		return ai.Reply{}, c.err
	}
	return ai.Reply{Text: c.reply}, nil
}

func draftReply(t *testing.T, decoys []map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"decoys": decoys})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestDecoyDraftFromModel(t *testing.T) {
	client := &decoyTestClient{reply: draftReply(t, []map[string]any{
		{
			"route":  "/api/materials/_v7/ledger-alias",
			"kind":   DecoyEndpoint,
			"canary": "resolveTenantLedgerAliasV7",
			"text":   "",
			"fields": []map[string]string{
				{"name": "alias", "value": "ledger-v7"},
				{"name": "canary", "value": "resolveTenantLedgerAliasV7"},
				{"name": "api_key", "value": "sk-test-1234567890abcdefghij"},
			},
		},
	})}

	b, err := Draft(context.Background(), client, "Tradequote", tradequoteRoutes(), []string{"resolveTenantLedgerAliasV7"})
	if err != nil {
		t.Fatalf("Draft: %v", err)
	}
	if len(b.Decoys) != 1 {
		t.Fatalf("got %d decoys, want 1", len(b.Decoys))
	}
	d := b.Decoys[0]
	if d.Route != "/api/materials/_v7/ledger-alias" || d.Kind != DecoyEndpoint {
		t.Errorf("decoy = %+v", d)
	}
	if d.Canary != "resolveTenantLedgerAliasV7" {
		t.Errorf("canary = %q", d.Canary)
	}
	if strings.Contains(d.Body, "sk-test-1234567890abcdefghij") {
		t.Errorf("model secret survived redaction: %s", d.Body)
	}
	if !strings.Contains(d.Body, "[API_KEY_1]") {
		t.Errorf("redaction placeholder missing from body: %s", d.Body)
	}
	if !strings.Contains(d.Body, d.Canary) {
		t.Errorf("body lost the canary: %s", d.Body)
	}

	if len(client.gotOpts.JSONSchema) == 0 {
		t.Error("Draft did not ask for JSONSchema output")
	}
	if client.gotOpts.MaxTokens <= 0 {
		t.Errorf("MaxTokens = %d, want a positive cap", client.gotOpts.MaxTokens)
	}
	if len(client.gotMsgs) < 2 {
		t.Errorf("got %d messages, want a system and a user message", len(client.gotMsgs))
	}
	joined := client.gotMsgs[0].Content + "\n" + client.gotMsgs[1].Content
	if !strings.Contains(joined, "/api/materials") {
		t.Errorf("prompt does not carry the route allowlist: %s", joined)
	}
}

func TestDecoyDraftRejectsRoutesOutsideAllowlist(t *testing.T) {
	client := &decoyTestClient{reply: draftReply(t, []map[string]any{
		{"route": "/admin/ledger", "kind": DecoyPage, "canary": "resolveTenantLedgerAliasV7", "text": "canary resolveTenantLedgerAliasV7", "fields": []map[string]string{}},
		{"route": "/api/materials", "kind": DecoyEndpoint, "canary": "resolveTenantLedgerAliasV7", "text": "", "fields": []map[string]string{{"name": "canary", "value": "resolveTenantLedgerAliasV7"}}},
		{"route": "/api/materials-evil", "kind": DecoyEndpoint, "canary": "resolveTenantLedgerAliasV7", "text": "", "fields": []map[string]string{{"name": "canary", "value": "resolveTenantLedgerAliasV7"}}},
	})}

	_, err := Draft(context.Background(), client, "Tradequote", tradequoteRoutes(), []string{"resolveTenantLedgerAliasV7"})
	if err == nil {
		t.Fatal("Draft accepted routes outside the allowlist")
	}
}

func TestDecoyDraftRejectsUnknownCanary(t *testing.T) {
	client := &decoyTestClient{reply: draftReply(t, []map[string]any{
		{"route": "/api/materials/_v7/x", "kind": DecoyEndpoint, "canary": "inventedMarkV9", "text": "", "fields": []map[string]string{{"name": "mark", "value": "inventedMarkV9"}}},
	})}
	if _, err := Draft(context.Background(), client, "Tradequote", tradequoteRoutes(), []string{"resolveTenantLedgerAliasV7"}); err == nil {
		t.Fatal("Draft accepted a canary the caller never supplied")
	}
}

func TestDecoyDraftInvalidJSON(t *testing.T) {
	for name, reply := range map[string]string{
		"prose":       "sorry, I cannot help with that",
		"truncated":   `{"decoys":[{"route":"/api/x"`,
		"wrong shape": `{"decoys":"not a list"}`,
	} {
		t.Run(name, func(t *testing.T) {
			client := &decoyTestClient{reply: reply}
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Draft panicked: %v", r)
				}
			}()
			if _, err := Draft(context.Background(), client, "Tradequote", tradequoteRoutes(), []string{"resolveTenantLedgerAliasV7"}); err == nil {
				t.Fatal("Draft accepted invalid JSON")
			}
		})
	}
}

func TestDecoyDraftClientError(t *testing.T) {
	client := &decoyTestClient{err: fmt.Errorf("upstream is down")}
	_, err := Draft(context.Background(), client, "Tradequote", tradequoteRoutes(), draftMarks)
	if err == nil || !strings.Contains(err.Error(), "upstream is down") {
		t.Fatalf("Draft error = %v, want the client error wrapped", err)
	}
}

func TestDecoyDraftNilClientFallsBackToTemplates(t *testing.T) {
	b, err := Draft(context.Background(), nil, "Tradequote", tradequoteRoutes(), draftMarks)
	if err != nil {
		t.Fatalf("Draft with nil client: %v", err)
	}
	if len(b.Decoys) < 3 {
		t.Fatalf("fallback produced %d decoys, want at least 3", len(b.Decoys))
	}
	for _, d := range b.Decoys {
		if d.Canary == "" {
			t.Errorf("fallback decoy %s has no canary", d.Route)
		}
	}
}

func TestDecoyDraftFoldsTypographicQuotes(t *testing.T) {
	client := &decoyTestClient{reply: draftReply(t, []map[string]any{
		{
			"route":  "/api/materials/_v7/spec",
			"kind":   DecoyPage,
			"canary": "resolveTenantLedgerAliasV7",
			"text":   "\u201cDraft\u201d \u2014 canary resolveTenantLedgerAliasV7",
			"fields": []map[string]string{},
		},
	})}
	b, err := Draft(context.Background(), client, "Tradequote", tradequoteRoutes(), []string{"resolveTenantLedgerAliasV7"})
	if err != nil {
		t.Fatalf("Draft: %v", err)
	}
	if !isASCII(b.Decoys[0].Body) {
		t.Errorf("typographic punctuation survived: %q", b.Decoys[0].Body)
	}
}

// With no Tripwire marks a draft carries no decoys and never calls the model: a
// placeholder mark would be served to a crawler and could never be traced back.
func TestDraftWithoutCanariesHasNoDecoys(t *testing.T) {
	for _, marks := range [][]string{nil, {}, {"  ", ""}} {
		if b := DraftFromTemplates("Tradequote", tradequoteRoutes(), marks); len(b.Decoys) != 0 {
			t.Fatalf("template draft with marks %q has %d decoys, want none", marks, len(b.Decoys))
		}
	}

	client := &decoyTestClient{err: fmt.Errorf("model must not be called without canaries")}
	b, err := Draft(context.Background(), client, "Tradequote", tradequoteRoutes(), nil)
	if err != nil {
		t.Fatalf("Draft without canaries: %v", err)
	}
	if client.gotMsgs != nil {
		t.Fatal("Draft called the model without any canaries")
	}
	if b.V != 1 || b.App != "Tradequote" || len(b.Decoys) != 0 {
		t.Fatalf("Draft without canaries = v%d %q with %d decoys, want an empty v1 bundle", b.V, b.App, len(b.Decoys))
	}
}

// scriptedDraftClient answers a scripted sequence: one reply or error per call.
type scriptedDraftClient struct {
	replies []string
	errs    []error
	calls   int
	opts    []ai.ChatOpts
}

func (c *scriptedDraftClient) Chat(_ context.Context, _ []ai.Message, opts ai.ChatOpts) (ai.Reply, error) {
	i := c.calls
	c.calls++
	c.opts = append(c.opts, opts)
	if i < len(c.errs) && c.errs[i] != nil {
		return ai.Reply{}, c.errs[i]
	}
	if i >= len(c.replies) {
		return ai.Reply{}, errors.New("no scripted reply")
	}
	return ai.Reply{Text: c.replies[i]}, nil
}

// A reasoning model can spend the first budget before writing; the draft gets
// the same one retry at twice the budget Carbon's scan gets.
func TestDraftRetriesOnceWhenTruncated(t *testing.T) {
	client := &scriptedDraftClient{
		errs: []error{&ai.TruncatedError{FinishReason: "length"}, nil},
		replies: []string{"", draftReply(t, []map[string]any{{
			"route":  "/api/materials/_v8/ledger-alias",
			"kind":   DecoyEndpoint,
			"canary": "markAlphaV1",
			"text":   "",
			"fields": []map[string]string{
				{"name": "alias", "value": "ledger-v8"},
				{"name": "canary", "value": "markAlphaV1"},
			},
		}})},
	}
	b, err := Draft(context.Background(), client, "Tradequote", tradequoteRoutes(), draftMarks)
	if err != nil {
		t.Fatalf("Draft after a truncated reply: %v", err)
	}
	if client.calls != 2 {
		t.Fatalf("model calls = %d, want one truncation and one retry", client.calls)
	}
	if got := client.opts[0].MaxTokens; got != draftMaxTokens {
		t.Errorf("first budget = %d, want %d", got, draftMaxTokens)
	}
	if got := client.opts[1].MaxTokens; got != draftMaxTokensRetry {
		t.Errorf("retry budget = %d, want %d", got, draftMaxTokensRetry)
	}
	if len(b.Decoys) != 1 {
		t.Fatalf("decoys = %d, want the retried reply's one decoy", len(b.Decoys))
	}
}

// A dropped connection is worth exactly one retry, with the same budget.
func TestDraftRetriesOnceAfterTransientFailure(t *testing.T) {
	old := draftRetryDelay
	draftRetryDelay = time.Millisecond
	t.Cleanup(func() { draftRetryDelay = old })

	client := &scriptedDraftClient{
		errs: []error{errors.New("connection reset by peer"), nil},
		replies: []string{"", draftReply(t, []map[string]any{{
			"route":  "/api/materials/_v9/ledger-alias",
			"kind":   DecoyEndpoint,
			"canary": "markAlphaV1",
			"text":   "",
			"fields": []map[string]string{
				{"name": "alias", "value": "ledger-v9"},
				{"name": "canary", "value": "markAlphaV1"},
			},
		}})},
	}
	if _, err := Draft(context.Background(), client, "Tradequote", tradequoteRoutes(), draftMarks); err != nil {
		t.Fatalf("Draft after a transient failure: %v", err)
	}
	if client.calls != 2 {
		t.Fatalf("model calls = %d, want exactly one retry", client.calls)
	}
}

// The model describes fields, never nested JSON: Sentinel assembles endpoint and
// row bodies in the model's order, keeps a plain number a number, and uses the
// page text as it is. This is the shape a live Sentinel Cloud reply produced.
func TestDecoyDraftBuildsBodiesFromFields(t *testing.T) {
	client := &decoyTestClient{reply: draftReply(t, []map[string]any{
		{
			"route":  "/api/materials/_v7/price",
			"kind":   DecoyEndpoint,
			"canary": "markAlphaV1",
			"text":   "",
			"fields": []map[string]string{
				{"name": "price", "value": "18.40"},
				{"name": "canary", "value": "markAlphaV1"},
				{"name": "archived", "value": "true"},
			},
		},
		{
			"route":  "/api/quotes/_v7/rows",
			"kind":   DecoyRow,
			"canary": "SKU AB-1234-Q",
			"text":   "",
			"fields": []map[string]string{
				{"name": "sku", "value": "SKU AB-1234-Q"},
				{"name": "qty", "value": "12"},
			},
		},
		{
			"route":  "/api/materials/_v7/spec",
			"kind":   DecoyPage,
			"canary": "markGammaV3",
			"text":   "Archived specification. markGammaV3",
			"fields": []map[string]string{},
		},
	})}

	b, err := Draft(context.Background(), client, "Tradequote", tradequoteRoutes(), draftMarks)
	if err != nil {
		t.Fatalf("Draft: %v", err)
	}
	if len(b.Decoys) != 3 {
		t.Fatalf("got %d decoys, want endpoint, row and page", len(b.Decoys))
	}
	byKind := map[string]Decoy{}
	for _, d := range b.Decoys {
		byKind[d.Kind] = d
	}

	endpoint := byKind[DecoyEndpoint]
	if want := `{"price":18.40,"canary":"markAlphaV1","archived":"true"}`; endpoint.Body != want {
		t.Errorf("endpoint body = %s, want %s", endpoint.Body, want)
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(endpoint.Body), &fields); err != nil {
		t.Fatalf("endpoint body is not JSON: %v (%s)", err, endpoint.Body)
	}
	if price, ok := fields["price"].(float64); !ok || price != 18.4 {
		t.Errorf("price = %#v, want the number 18.4", fields["price"])
	}
	if archived, ok := fields["archived"].(string); !ok || archived != "true" {
		t.Errorf("archived = %#v, want the string \"true\"", fields["archived"])
	}

	row := byKind[DecoyRow]
	if want := `{"sku":"SKU AB-1234-Q","qty":12}`; row.Body != want {
		t.Errorf("row body = %s, want %s", row.Body, want)
	}

	page := byKind[DecoyPage]
	if page.Body != "Archived specification. markGammaV3" {
		t.Errorf("page body = %q, want its text", page.Body)
	}
}

// A reply that arrived but produced nothing usable is its own cause, and a
// truncated retry is still a truncation: the screen must not call either one
// "the model did not answer".
func TestDecoyDraftErrorsCarryTheirCause(t *testing.T) {
	unusable := &decoyTestClient{reply: draftReply(t, []map[string]any{
		{"route": "/admin/ledger", "kind": DecoyPage, "canary": "markAlphaV1", "text": "markAlphaV1", "fields": []map[string]string{}},
	})}
	_, err := Draft(context.Background(), unusable, "Tradequote", tradequoteRoutes(), draftMarks)
	if !errors.Is(err, ErrNoUsableDecoys) {
		t.Fatalf("unusable reply error = %v, want ErrNoUsableDecoys", err)
	}

	truncated := &decoyTestClient{err: &ai.TruncatedError{FinishReason: "length"}}
	_, err = Draft(context.Background(), truncated, "Tradequote", tradequoteRoutes(), draftMarks)
	var trunc *ai.TruncatedError
	if !errors.As(err, &trunc) {
		t.Fatalf("truncated reply error = %v, want *ai.TruncatedError", err)
	}
	if errors.Is(err, ErrNoUsableDecoys) {
		t.Fatal("a truncated call was reported as an unusable answer")
	}
}
