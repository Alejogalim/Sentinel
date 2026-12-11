// Package ai is the shared LLM client: providers, chat calls, vision and secret redaction.
package ai

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Defaults for the Sentinel Cloud presets: OpenCode Go (OpenAI-compatible).
const (
	defaultBaseURL = "https://opencode.ai/inference/go/v1"
	defaultModel   = "deepseek-v4.1-flash"
)

// userAgent names Sentinel to the provider. OpenCode Go refuses traffic that
// identifies as a generic HTTP library.
const userAgent = "sentinel/1.0"

// Provider is one OpenAI-compatible endpoint (docs/archive/WORKFLOW.md contract — do not change fields).
type Provider struct {
	Name, BaseURL, Model, APIKey string
	Local                        bool
}

// Message is one chat message.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ChatOpts tunes one call. All fields optional.
type ChatOpts struct {
	JSONSchema json.RawMessage // if set: response_format {type:"json_schema", json_schema:{name:"output", strict:true, schema:<JSONSchema>}}
	Images     [][]byte        // attached to the LAST user message as image_url data URIs (mime via http.DetectContentType)
	MaxTokens  int             // 0 = omit
}

// Reply is the model's answer.
type Reply struct {
	Text  string
	Model string
	Usage Usage
}

// Usage is the token accounting reported by the provider.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
}

// TruncatedError reports a reply that stopped on max_tokens before emitting any
// text. It carries the provider's usage so callers can account for the budget
// the model consumed; use errors.As to retrieve it.
type TruncatedError struct {
	FinishReason string
	Usage        Usage
	provider     string
	maxTokens    int
}

func (e *TruncatedError) Error() string {
	return fmt.Sprintf("ai: %s: reply cut off by max_tokens (%d) before any text; reasoning models need a larger budget", e.provider, e.maxTokens)
}

// Client sends chat requests (docs/archive/WORKFLOW.md contract).
type Client interface {
	Chat(ctx context.Context, msgs []Message, opts ChatOpts) (Reply, error)
}

// httpClient is the single http.Client shared by every client (300s timeout).
var httpClient = &http.Client{Timeout: 300 * time.Second}

// client is the stdlib implementation of Client.
type client struct {
	p       Provider
	session string // stable for this client's conversation (x-opencode-session)
}

// New returns a Client for p. Uses one shared http.Client with a 300s timeout.
func New(p Provider) Client { return &client{p: p, session: newSession()} }

// newSession returns a random "sentinel-<hex>" id for one conversation.
func newSession() string {
	var b [12]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails on supported platforms
	return "sentinel-" + hex.EncodeToString(b[:])
}

// textPart is the text element of a multimodal content array.
type textPart struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// imagePart is the image element of a multimodal content array.
type imagePart struct {
	Type     string   `json:"type"`
	ImageURL imageURL `json:"image_url"`
}

// imageURL is the URL wrapper the image element carries.
type imageURL struct {
	URL string `json:"url"`
}

// wireMessage is a message as serialized on the wire; Content is a string or []any.
type wireMessage struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
}

// wireMessages converts msgs, attaching images to the last user message as data URIs.
func wireMessages(msgs []Message, images [][]byte) ([]wireMessage, error) {
	out := make([]wireMessage, len(msgs))
	last := -1
	if len(images) > 0 {
		for i := len(msgs) - 1; i >= 0; i-- {
			if msgs[i].Role == "user" {
				last = i
				break
			}
		}
		if last < 0 {
			return nil, fmt.Errorf("images require a user message")
		}
	}
	for i, m := range msgs {
		out[i] = wireMessage{Role: m.Role, Content: m.Content}
	}
	if last >= 0 {
		parts := make([]any, 0, 1+len(images))
		parts = append(parts, textPart{Type: "text", Text: msgs[last].Content})
		for _, img := range images {
			parts = append(parts, imagePart{
				Type:     "image_url",
				ImageURL: imageURL{URL: "data:" + http.DetectContentType(img) + ";base64," + base64.StdEncoding.EncodeToString(img)},
			})
		}
		out[last].Content = parts
	}
	return out, nil
}

// Chat POSTs one chat completion and returns the first choice.
func (c *client) Chat(ctx context.Context, msgs []Message, opts ChatOpts) (Reply, error) {
	wire, err := wireMessages(msgs, opts.Images)
	if err != nil {
		return Reply{}, fmt.Errorf("ai: %s: %w", c.p.Name, err)
	}
	body := map[string]any{"model": c.p.Model, "messages": wire}
	if opts.MaxTokens > 0 {
		body["max_tokens"] = opts.MaxTokens
	}
	if len(opts.JSONSchema) > 0 {
		body["response_format"] = map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   "output",
				"strict": true,
				"schema": opts.JSONSchema,
			},
		}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return Reply{}, fmt.Errorf("ai: %s: %w", c.p.Name, err)
	}
	url := strings.TrimRight(c.p.BaseURL, "/") + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return Reply{}, fmt.Errorf("ai: %s: %w", c.p.Name, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	// One session per client: OpenCode Go requires it to route the request and
	// reuse its prompt cache; other providers ignore the header.
	req.Header.Set("x-opencode-session", c.session)
	if c.p.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.p.APIKey)
	}
	res, err := httpClient.Do(req)
	if err != nil {
		return Reply{}, fmt.Errorf("ai: %s: %w", c.p.Name, err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return Reply{}, fmt.Errorf("ai: %s: %w", c.p.Name, err)
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return Reply{}, fmt.Errorf("ai: %s: HTTP %d: %s", c.p.Name, res.StatusCode, errDetail(data))
	}
	var out struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage Usage `json:"usage"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return Reply{}, fmt.Errorf("ai: %s: %w", c.p.Name, err)
	}
	if len(out.Choices) == 0 {
		return Reply{}, fmt.Errorf("ai: %s: empty choices", c.p.Name)
	}
	model := out.Model
	if model == "" {
		model = c.p.Model
	}
	choice := out.Choices[0]
	if choice.Message.Content == "" {
		if choice.FinishReason == "length" {
			return Reply{}, &TruncatedError{
				FinishReason: choice.FinishReason,
				Usage:        out.Usage,
				provider:     c.p.Name,
				maxTokens:    opts.MaxTokens,
			}
		}
		return Reply{}, fmt.Errorf("ai: %s: empty reply (finish_reason %s)", c.p.Name, choice.FinishReason)
	}
	return Reply{Text: choice.Message.Content, Model: model, Usage: out.Usage}, nil
}

// errDetail returns error.message from an OpenAI-style error body, else the first 200 bytes.
func errDetail(body []byte) string {
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error.Message != "" {
		return e.Error.Message
	}
	if len(body) > 200 {
		body = body[:200]
	}
	s := strings.TrimSpace(string(body))
	if s == "" {
		return "(empty body)"
	}
	return s
}

// SentinelCloud returns the hosted provider, configured from SENTINEL_AI_* env vars.
func SentinelCloud() Provider {
	base := os.Getenv("SENTINEL_AI_BASE_URL")
	if base == "" {
		base = defaultBaseURL
	}
	model := os.Getenv("SENTINEL_AI_MODEL")
	if model == "" {
		model = defaultModel
	}
	return Provider{Name: "Sentinel Cloud", BaseURL: base, Model: model, APIKey: os.Getenv("SENTINEL_AI_KEY")}
}

// SentinelCloudVision returns the hosted provider with the vision model.
func SentinelCloudVision() Provider {
	p := SentinelCloud()
	p.Name = "Sentinel Cloud Vision"
	if m := os.Getenv("SENTINEL_AI_VISION_MODEL"); m != "" {
		p.Model = m
	}
	return p
}

// Ollama returns a local Ollama provider for model.
func Ollama(model string) Provider {
	return Provider{Name: "Ollama", BaseURL: "http://localhost:11434/v1", Model: model, Local: true}
}

// BYO returns a bring-your-own OpenAI-compatible provider.
func BYO(baseURL, key, model string) Provider {
	return Provider{Name: "BYO", BaseURL: baseURL, Model: model, APIKey: key}
}
