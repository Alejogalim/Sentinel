package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// session feeds lines to a server and returns every response line decoded.
func session(t *testing.T, s *Server, lines ...string) []map[string]any {
	t.Helper()
	in := strings.NewReader(strings.Join(lines, "\n") + "\n")
	var out bytes.Buffer
	if err := s.Serve(context.Background(), in, &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	var got []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("response is not JSON: %q: %v", l, err)
		}
		got = append(got, m)
	}
	return got
}

func newTestServer() *Server {
	return &Server{
		Name:         "test",
		Version:      "9.9.9",
		Instructions: "read only",
		Tools: []Tool{
			{
				Name:        "echo",
				Description: "returns its input",
				InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false}`),
				Call: func(_ context.Context, args json.RawMessage) (any, error) {
					var v map[string]any
					if err := json.Unmarshal(args, &v); err != nil {
						return nil, err
					}
					return v, nil
				},
			},
			{
				Name: "leaky",
				Call: func(context.Context, json.RawMessage) (any, error) {
					return map[string]string{"note": "key is sk-proj-Xa8Kd2Lm9Qp4Rt7Vw1Yz6Nb3 here"}, nil
				},
			},
			{
				Name: "missing",
				Call: func(context.Context, json.RawMessage) (any, error) {
					return nil, &ToolError{"not_found", "no app with id 7"}
				},
			},
			{
				Name: "boom",
				Call: func(context.Context, json.RawMessage) (any, error) {
					return nil, errors.New("disk on fire")
				},
			},
			{
				Name:  "writer",
				Write: true,
				Call: func(context.Context, json.RawMessage) (any, error) {
					return map[string]bool{"ok": true}, nil
				},
			},
		},
		Resources: []Resource{
			{
				URI: "sentinel://test", Name: "test", MimeType: "text/plain",
				Read: func(context.Context) (string, error) {
					return "token sk-proj-Xa8Kd2Lm9Qp4Rt7Vw1Yz6Nb3", nil
				},
			},
		},
	}
}

const initLine = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`

func TestMCPInitializeEchoesSupportedVersion(t *testing.T) {
	got := session(t, newTestServer(), initLine)
	if len(got) != 1 {
		t.Fatalf("got %d responses, want 1", len(got))
	}
	r := got[0]["result"].(map[string]any)
	if r["protocolVersion"] != "2025-03-26" {
		t.Errorf("protocolVersion = %v, want the client's 2025-03-26", r["protocolVersion"])
	}
	info := r["serverInfo"].(map[string]any)
	if info["name"] != "test" || info["version"] != "9.9.9" {
		t.Errorf("serverInfo = %v", info)
	}
	if r["instructions"] != "read only" {
		t.Errorf("instructions = %v", r["instructions"])
	}
	if got[0]["id"] != float64(1) {
		t.Errorf("id = %v, want 1 echoed", got[0]["id"])
	}
}

func TestMCPInitializeFallsBackForUnknownVersion(t *testing.T) {
	got := session(t, newTestServer(), `{"jsonrpc":"2.0","id":"abc","method":"initialize","params":{"protocolVersion":"1999-01-01"}}`)
	r := got[0]["result"].(map[string]any)
	if r["protocolVersion"] != "2025-06-18" {
		t.Errorf("protocolVersion = %v, want 2025-06-18", r["protocolVersion"])
	}
	if got[0]["id"] != "abc" {
		t.Errorf("string id not echoed exactly: %v", got[0]["id"])
	}
}

func TestMCPNotificationIsNeverAnswered(t *testing.T) {
	got := session(t, newTestServer(),
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"ping"}`,
	)
	if len(got) != 1 {
		t.Fatalf("got %d responses, want 1 (only the ping, which has an id)", len(got))
	}
	if got[0]["id"] != float64(5) {
		t.Errorf("reply id = %v, want 5", got[0]["id"])
	}
}

func TestMCPPing(t *testing.T) {
	got := session(t, newTestServer(), `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if _, ok := got[0]["result"].(map[string]any); !ok || got[0]["error"] != nil {
		t.Fatalf("ping = %v, want an empty result", got[0])
	}
}

func TestMCPToolsList(t *testing.T) {
	got := session(t, newTestServer(), `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	tools := got[0]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 5 {
		t.Fatalf("got %d tools, want 5", len(tools))
	}
	first := tools[0].(map[string]any)
	if first["name"] != "echo" || first["inputSchema"] == nil {
		t.Errorf("first tool = %v", first)
	}
	ann := first["annotations"].(map[string]any)
	if ann["readOnlyHint"] != true || ann["destructiveHint"] != false || ann["openWorldHint"] != false {
		t.Errorf("read-only tool annotations = %v", ann)
	}
	var writer map[string]any
	for _, x := range tools {
		if m := x.(map[string]any); m["name"] == "writer" {
			writer = m
		}
	}
	if writer["annotations"].(map[string]any)["readOnlyHint"] != false {
		t.Errorf("write tool must not be marked read-only: %v", writer)
	}
}

func TestMCPToolCallSuccess(t *testing.T) {
	got := session(t, newTestServer(),
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"hello":"world"}}}`)
	r := got[0]["result"].(map[string]any)
	if r["isError"] != false {
		t.Fatalf("isError = %v", r["isError"])
	}
	sc := r["structuredContent"].(map[string]any)
	if sc["hello"] != "world" {
		t.Errorf("structuredContent = %v", sc)
	}
	content := r["content"].([]any)[0].(map[string]any)
	if content["type"] != "text" || !strings.Contains(content["text"].(string), `"hello":"world"`) {
		t.Errorf("content = %v", content)
	}
}

func TestMCPToolCallWithoutArguments(t *testing.T) {
	got := session(t, newTestServer(), `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo"}}`)
	if got[0]["error"] != nil {
		t.Fatalf("no-argument call failed: %v", got[0]["error"])
	}
}

func TestMCPUnknownTool(t *testing.T) {
	got := session(t, newTestServer(), `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"nope"}}`)
	e := got[0]["error"].(map[string]any)
	if e["code"] != float64(-32602) {
		t.Errorf("code = %v, want -32602", e["code"])
	}
}

func TestMCPUnknownMethod(t *testing.T) {
	got := session(t, newTestServer(), `{"jsonrpc":"2.0","id":7,"method":"sampling/createMessage"}`)
	e := got[0]["error"].(map[string]any)
	if e["code"] != float64(-32601) {
		t.Errorf("code = %v, want -32601", e["code"])
	}
}

func TestMCPParseErrorHasNullID(t *testing.T) {
	got := session(t, newTestServer(), `{"jsonrpc":"2.0","id":`)
	if len(got) != 1 {
		t.Fatalf("got %d responses, want 1", len(got))
	}
	if got[0]["id"] != nil {
		t.Errorf("id = %v, want null", got[0]["id"])
	}
	if got[0]["error"].(map[string]any)["code"] != float64(-32700) {
		t.Errorf("error = %v, want -32700", got[0]["error"])
	}
}

func TestMCPToolErrorIsReportedAsResult(t *testing.T) {
	got := session(t, newTestServer(), `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"missing"}}`)
	r := got[0]["result"].(map[string]any)
	if r["isError"] != true {
		t.Fatalf("isError = %v, want true", r["isError"])
	}
	sc := r["structuredContent"].(map[string]any)
	if sc["error"] != "not_found" || sc["message"] != "no app with id 7" {
		t.Errorf("structuredContent = %v", sc)
	}
}

func TestMCPPlainErrorBecomesInternal(t *testing.T) {
	got := session(t, newTestServer(), `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"boom"}}`)
	r := got[0]["result"].(map[string]any)
	if r["isError"] != true || r["structuredContent"].(map[string]any)["error"] != "internal" {
		t.Errorf("result = %v, want isError with code internal", r)
	}
}

func TestMCPBudgetSpentAfterMaxCalls(t *testing.T) {
	s := newTestServer()
	s.MaxCalls = 2
	call := func(id int) string {
		return `{"jsonrpc":"2.0","id":` + string(rune('0'+id)) + `,"method":"tools/call","params":{"name":"echo","arguments":{}}}`
	}
	got := session(t, s, call(1), call(2), call(3))
	if got[0]["result"].(map[string]any)["isError"] != false || got[1]["result"].(map[string]any)["isError"] != false {
		t.Fatal("the first two calls should succeed")
	}
	r := got[2]["result"].(map[string]any)
	if r["isError"] != true || r["structuredContent"].(map[string]any)["error"] != "budget_spent" {
		t.Errorf("third call = %v, want budget_spent", r)
	}
}

func TestMCPWriteBudgetCountsOnlyRealWrites(t *testing.T) {
	s := newTestServer()
	s.MaxWrites = 1
	got := session(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"writer","arguments":{"dryRun":true}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"writer","arguments":{"dryRun":false}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"writer","arguments":{"dryRun":false}}}`,
	)
	if got[0]["result"].(map[string]any)["isError"] != false {
		t.Error("a dry run must not spend the write budget")
	}
	if got[1]["result"].(map[string]any)["isError"] != false {
		t.Error("the first real write should be within budget")
	}
	r := got[2]["result"].(map[string]any)
	if r["structuredContent"].(map[string]any)["error"] != "budget_spent" {
		t.Errorf("second real write = %v, want budget_spent", r)
	}
}

func TestMCPToolOutputIsRedacted(t *testing.T) {
	got := session(t, newTestServer(), `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"leaky"}}`)
	raw, _ := json.Marshal(got[0])
	if strings.Contains(string(raw), "Xa8Kd2Lm9Qp4Rt7Vw1Yz6Nb3") {
		t.Fatalf("raw key reached the client: %s", raw)
	}
	if !strings.Contains(string(raw), "[API_KEY_1]") {
		t.Errorf("expected a placeholder in %s", raw)
	}
}

func TestMCPResourcesListAndRead(t *testing.T) {
	got := session(t, newTestServer(),
		`{"jsonrpc":"2.0","id":11,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":12,"method":"resources/read","params":{"uri":"sentinel://test"}}`,
		`{"jsonrpc":"2.0","id":13,"method":"resources/read","params":{"uri":"sentinel://nothing"}}`,
	)
	list := got[0]["result"].(map[string]any)["resources"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["uri"] != "sentinel://test" {
		t.Errorf("resources/list = %v", list)
	}
	contents := got[1]["result"].(map[string]any)["contents"].([]any)[0].(map[string]any)
	if contents["text"] != "token [API_KEY_1]" {
		t.Errorf("resource text = %v, want it redacted", contents["text"])
	}
	if got[2]["error"].(map[string]any)["code"] != float64(-32602) {
		t.Errorf("unknown uri = %v, want -32602", got[2]["error"])
	}
}

func TestMCPBlankLinesAreSkipped(t *testing.T) {
	got := session(t, newTestServer(), "", "   ", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if len(got) != 1 {
		t.Fatalf("got %d responses, want 1", len(got))
	}
}

// A value holding an email in angle brackets (the honest files' contact line) is
// redacted and must still come back as structured JSON.
func TestToolResultRedactedEmailStaysJSON(t *testing.T) {
	s := &Server{}
	r := s.toolResult(map[string]string{"line": "Write to <owner" + "@example.com> first."}, nil)
	sc, ok := r["structuredContent"].(map[string]any)
	if !ok {
		t.Fatalf("structuredContent missing: %v", r["content"])
	}
	if line, _ := sc["line"].(string); strings.Contains(line, "@example.com") {
		t.Errorf("email not redacted: %q", line)
	}
}
