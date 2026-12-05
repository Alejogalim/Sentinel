package ai

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestChatRequestAndReply(t *testing.T) {
	schema := json.RawMessage(`{"type":"object","properties":{"title":{"type":"string"}},"required":["title"]}`)

	var gotPath, gotAuth, gotCT string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotCT = r.Header.Get("Content-Type")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode request body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"model":"resp-model","choices":[{"message":{"role":"assistant","content":"hello there"}}],"usage":{"prompt_tokens":11,"completion_tokens":5}}`)
	}))
	defer srv.Close()

	png := append([]byte("\x89PNG\r\n\x1a\n"), []byte("fake-png-body")...)
	rep, err := New(Provider{Name: "Test", BaseURL: srv.URL + "/", Model: "test-model", APIKey: "test-key"}).Chat(
		context.Background(),
		[]Message{{Role: "system", Content: "sys"}, {Role: "user", Content: "describe"}},
		ChatOpts{JSONSchema: schema, Images: [][]byte{png}, MaxTokens: 128},
	)
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}

	if gotPath != "/chat/completions" {
		t.Errorf("path = %q, want /chat/completions", gotPath)
	}
	if gotAuth != "Bearer test-key" {
		t.Errorf("Authorization = %q", gotAuth)
	}
	if gotCT != "application/json" {
		t.Errorf("Content-Type = %q", gotCT)
	}
	if gotBody["model"] != "test-model" {
		t.Errorf("model = %v", gotBody["model"])
	}
	if mt, ok := gotBody["max_tokens"].(float64); !ok || mt != 128 {
		t.Errorf("max_tokens = %#v", gotBody["max_tokens"])
	}

	rf, ok := gotBody["response_format"].(map[string]any)
	if !ok || rf["type"] != "json_schema" {
		t.Fatalf("response_format = %#v", gotBody["response_format"])
	}
	js, ok := rf["json_schema"].(map[string]any)
	if !ok || js["name"] != "output" || js["strict"] != true {
		t.Fatalf("json_schema = %#v", rf["json_schema"])
	}
	gotSchema, err := json.Marshal(js["schema"])
	if err != nil {
		t.Fatalf("marshal schema: %v", err)
	}
	var have, want any
	if err := json.Unmarshal(gotSchema, &have); err != nil {
		t.Fatalf("unmarshal sent schema: %v", err)
	}
	if err := json.Unmarshal(schema, &want); err != nil {
		t.Fatalf("unmarshal want schema: %v", err)
	}
	if !reflect.DeepEqual(have, want) {
		t.Errorf("schema = %s, want %s", gotSchema, schema)
	}

	msgs, ok := gotBody["messages"].([]any)
	if !ok || len(msgs) != 2 {
		t.Fatalf("messages = %#v", gotBody["messages"])
	}
	first, _ := msgs[0].(map[string]any)
	if s, ok := first["content"].(string); !ok || s != "sys" {
		t.Errorf("first content = %#v", first["content"])
	}
	second, _ := msgs[1].(map[string]any)
	parts, ok := second["content"].([]any)
	if !ok || len(parts) != 2 {
		t.Fatalf("last user content = %#v", second["content"])
	}
	text, _ := parts[0].(map[string]any)
	if text["type"] != "text" || text["text"] != "describe" {
		t.Errorf("text part = %#v", parts[0])
	}
	img, _ := parts[1].(map[string]any)
	if img["type"] != "image_url" {
		t.Errorf("image part = %#v", parts[1])
	}
	iu, _ := img["image_url"].(map[string]any)
	url, _ := iu["url"].(string)
	if !strings.HasPrefix(url, "data:image/png;base64,") {
		t.Errorf("image url = %q", url)
	}

	if rep.Text != "hello there" {
		t.Errorf("Text = %q", rep.Text)
	}
	if rep.Model != "resp-model" {
		t.Errorf("Model = %q", rep.Model)
	}
	if rep.Usage.PromptTokens != 11 || rep.Usage.CompletionTokens != 5 {
		t.Errorf("Usage = %+v", rep.Usage)
	}
}

func TestChatHTTPError(t *testing.T) {
	const key = "sk-verysecretkey0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":{"message":"bad key"}}`)
	}))
	defer srv.Close()

	_, err := New(Provider{Name: "Test", BaseURL: srv.URL, Model: "m", APIKey: key}).Chat(
		context.Background(),
		[]Message{{Role: "user", Content: "hi"}},
		ChatOpts{},
	)
	if err == nil {
		t.Fatal("want error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "HTTP 401") {
		t.Errorf("error %q missing HTTP 401", msg)
	}
	if !strings.Contains(msg, "bad key") {
		t.Errorf("error %q missing provider message", msg)
	}
	if strings.Contains(msg, key) {
		t.Errorf("error leaks the API key: %q", msg)
	}
}

func TestChatImagesNeedUserMessage(t *testing.T) {
	_, err := New(Provider{Name: "Test", BaseURL: "http://127.0.0.1:1"}).Chat(
		context.Background(),
		[]Message{{Role: "system", Content: "sys"}},
		ChatOpts{Images: [][]byte{[]byte("\x89PNG\r\n\x1a\nrest")}},
	)
	if err == nil {
		t.Fatal("want error for images without a user message")
	}
}

func TestChatEmptyContentTruncated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"choices":[{"message":{"content":""},"finish_reason":"length"}]}`)
	}))
	defer srv.Close()

	_, err := New(Provider{Name: "Test", BaseURL: srv.URL, Model: "m"}).Chat(
		context.Background(),
		[]Message{{Role: "user", Content: "hi"}},
		ChatOpts{MaxTokens: 64},
	)
	if err == nil {
		t.Fatal("want error for empty content")
	}
	if msg := err.Error(); !strings.Contains(msg, "max_tokens (64)") {
		t.Errorf("error %q missing max_tokens (64)", msg)
	}
}

func TestChatEmptyContent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"choices":[{"message":{"content":""},"finish_reason":"stop"}]}`)
	}))
	defer srv.Close()

	_, err := New(Provider{Name: "Test", BaseURL: srv.URL, Model: "m"}).Chat(
		context.Background(),
		[]Message{{Role: "user", Content: "hi"}},
		ChatOpts{},
	)
	if err == nil {
		t.Fatal("want error for empty content")
	}
	if msg := err.Error(); !strings.Contains(msg, "empty reply (finish_reason stop)") {
		t.Errorf("error %q missing empty reply detail", msg)
	}
}

func TestChatLive(t *testing.T) {
	if os.Getenv("SENTINEL_AI_KEY") == "" {
		t.Skip("SENTINEL_AI_KEY not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rep, err := New(SentinelCloud()).Chat(ctx, []Message{{Role: "user", Content: "Reply with exactly: pong"}}, ChatOpts{MaxTokens: 512})
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if rep.Text == "" {
		t.Fatal("empty reply text")
	}
}
