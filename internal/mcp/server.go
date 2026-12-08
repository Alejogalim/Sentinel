// Package mcp is a minimal Model Context Protocol server over stdio: JSON-RPC
// 2.0, one message per line. It knows nothing about Sentinel beyond the one
// redaction rule every output passes through, so the tools and resources are
// supplied by the caller.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/Alejogalim/sentinel/internal/ai"
)

// Tool is one callable operation. Write marks a tool that can change state;
// its calls with "dryRun": false are counted against MaxWrites.
type Tool struct {
	Name        string
	Description string
	InputSchema json.RawMessage
	Write       bool
	Call        func(ctx context.Context, args json.RawMessage) (any, error)
}

// Resource is one readable document, addressed by URI.
type Resource struct {
	URI      string
	Name     string
	MimeType string
	Read     func(ctx context.Context) (string, error)
}

// ToolError is a failure the caller can act on. Code is a short stable word
// ("not_found", "invalid_input"); Message is for people. It is reported as a
// tool result with isError:true, not as a protocol error.
type ToolError struct{ Code, Message string }

func (e *ToolError) Error() string { return e.Code + ": " + e.Message }

// Server is configured once and then Serve runs the session.
type Server struct {
	Name, Version, Instructions string
	Tools                       []Tool
	Resources                   []Resource
	MaxCalls, MaxWrites         int // 0 → 200 and 20

	mu     sync.Mutex // guards out
	calls  int
	writes int
}

const (
	defaultMaxCalls  = 200
	defaultMaxWrites = 20
	maxLine          = 4 << 20
	defaultProtocol  = "2025-06-18"
)

var supportedProtocols = map[string]bool{
	"2025-06-18": true,
	"2025-03-26": true,
	"2024-11-05": true,
}

// JSON-RPC 2.0 error codes.
const (
	codeParse          = -32700
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternal       = -32603
)

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// rpcFailure is an error that becomes a JSON-RPC error object.
type rpcFailure struct {
	code int
	msg  string
}

func (f *rpcFailure) Error() string { return f.msg }

// Serve reads requests from in and writes responses to out until in ends or
// ctx is cancelled. A clean end of input returns nil. Nothing but responses is
// written to out.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), maxLine)
	for sc.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		resp, reply := s.handle(ctx, line)
		if !reply {
			continue
		}
		if err := s.write(out, resp); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("mcp: read: %w", err)
	}
	return nil
}

// handle answers one line. reply is false for notifications, which are never
// answered, whatever their method.
func (s *Server) handle(ctx context.Context, line []byte) (response, bool) {
	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		return response{JSONRPC: "2.0", ID: json.RawMessage("null"),
			Error: &rpcError{Code: codeParse, Message: "parse error: " + err.Error()}}, true
	}
	if len(req.ID) == 0 {
		return response{}, false
	}
	result, err := s.dispatch(ctx, req)
	if err != nil {
		var f *rpcFailure
		if errors.As(err, &f) {
			return response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: f.code, Message: f.msg}}, true
		}
		return response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: codeInternal, Message: err.Error()}}, true
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: codeInternal, Message: err.Error()}}, true
	}
	return response{JSONRPC: "2.0", ID: req.ID, Result: raw}, true
}

func (s *Server) dispatch(ctx context.Context, req request) (any, error) {
	switch req.Method {
	case "initialize":
		return s.initialize(req.Params)
	case "ping":
		return struct{}{}, nil
	case "tools/list":
		return s.toolsList(), nil
	case "tools/call":
		return s.toolsCall(ctx, req.Params)
	case "resources/list":
		return s.resourcesList(), nil
	case "resources/read":
		return s.resourcesRead(ctx, req.Params)
	default:
		return nil, &rpcFailure{codeMethodNotFound, "method not found: " + req.Method}
	}
}

func (s *Server) initialize(params json.RawMessage) (any, error) {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if len(params) > 0 {
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &rpcFailure{codeInvalidParams, "initialize: " + err.Error()}
		}
	}
	version := defaultProtocol
	if supportedProtocols[p.ProtocolVersion] {
		version = p.ProtocolVersion
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities": map[string]any{
			"tools":     map[string]any{"listChanged": false},
			"resources": map[string]any{},
		},
		"serverInfo":   map[string]any{"name": s.Name, "version": s.Version},
		"instructions": s.Instructions,
	}, nil
}

func (s *Server) toolsList() any {
	tools := make([]map[string]any, 0, len(s.Tools))
	for _, t := range s.Tools {
		schema := t.InputSchema
		if len(schema) == 0 {
			schema = json.RawMessage(`{"type":"object","additionalProperties":false}`)
		}
		tools = append(tools, map[string]any{
			"name":        t.Name,
			"description": t.Description,
			"inputSchema": schema,
			"annotations": map[string]any{
				"readOnlyHint":    !t.Write,
				"destructiveHint": false,
				"openWorldHint":   false,
			},
		})
	}
	return map[string]any{"tools": tools}
}

func (s *Server) toolsCall(ctx context.Context, params json.RawMessage) (any, error) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, &rpcFailure{codeInvalidParams, "tools/call: " + err.Error()}
	}
	tool, ok := s.findTool(p.Name)
	if !ok {
		return nil, &rpcFailure{codeInvalidParams, "unknown tool: " + p.Name}
	}
	args := p.Arguments
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}

	maxCalls, maxWrites := s.MaxCalls, s.MaxWrites
	if maxCalls == 0 {
		maxCalls = defaultMaxCalls
	}
	if maxWrites == 0 {
		maxWrites = defaultMaxWrites
	}
	s.calls++
	if s.calls > maxCalls {
		return s.toolResult(nil, &ToolError{"budget_spent", "this session has used its tool call budget"}), nil
	}
	if tool.Write && isWrite(args) {
		s.writes++
		if s.writes > maxWrites {
			return s.toolResult(nil, &ToolError{"budget_spent", "this session has used its write budget"}), nil
		}
	}

	v, err := tool.Call(ctx, args)
	if err != nil {
		var te *ToolError
		if errors.As(err, &te) {
			return s.toolResult(nil, te), nil
		}
		return s.toolResult(nil, &ToolError{"internal", err.Error()}), nil
	}
	return s.toolResult(v, nil), nil
}

// toolResult renders a tool outcome in the MCP shape. The text is the JSON of
// the value (or of the error), passed through the redaction rule; the
// structured copy is that same text parsed back, and is left out when it does
// not parse or is not an object.
func (s *Server) toolResult(v any, te *ToolError) map[string]any {
	var payload any = v
	isErr := te != nil
	if isErr {
		payload = map[string]string{"error": te.Code, "message": te.Message}
	}
	// HTML escaping is off: a redaction that matched across a \u003c escape
	// (an email in <...>) would leave a lone backslash and break the JSON.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	raw := []byte(`{"error":"internal","message":"result is not JSON"}`)
	if err := enc.Encode(payload); err != nil {
		isErr = true
	} else {
		raw = bytes.TrimRight(buf.Bytes(), "\n")
	}
	text, _ := ai.Redact(string(raw))
	res := map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isErr,
	}
	var structured map[string]any
	if json.Unmarshal([]byte(text), &structured) == nil && structured != nil {
		res["structuredContent"] = structured
	}
	return res
}

func (s *Server) resourcesList() any {
	list := make([]map[string]any, 0, len(s.Resources))
	for _, r := range s.Resources {
		list = append(list, map[string]any{"uri": r.URI, "name": r.Name, "mimeType": r.MimeType})
	}
	return map[string]any{"resources": list}
}

func (s *Server) resourcesRead(ctx context.Context, params json.RawMessage) (any, error) {
	var p struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, &rpcFailure{codeInvalidParams, "resources/read: " + err.Error()}
	}
	for _, r := range s.Resources {
		if r.URI != p.URI {
			continue
		}
		text, err := r.Read(ctx)
		if err != nil {
			return nil, &rpcFailure{codeInternal, "resource " + p.URI + ": " + err.Error()}
		}
		text, _ = ai.Redact(text)
		return map[string]any{"contents": []map[string]any{{"uri": r.URI, "mimeType": r.MimeType, "text": text}}}, nil
	}
	return nil, &rpcFailure{codeInvalidParams, "unknown resource: " + p.URI}
}

func (s *Server) findTool(name string) (Tool, bool) {
	for _, t := range s.Tools {
		if t.Name == name {
			return t, true
		}
	}
	return Tool{}, false
}

// isWrite is true when the arguments ask for a real change: "dryRun": false.
func isWrite(args json.RawMessage) bool {
	var probe struct {
		DryRun *bool `json:"dryRun"`
	}
	return json.Unmarshal(args, &probe) == nil && probe.DryRun != nil && !*probe.DryRun
}

// write sends one response as one line. The mutex keeps two writers from
// interleaving a line, even though Serve answers requests in order today.
func (s *Server) write(out io.Writer, resp response) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = out.Write(b)
	return err
}
