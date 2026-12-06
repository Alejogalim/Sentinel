package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/store"
)

// clearAIEnv removes every variable the settings decision reads, so the
// developer's own key or Ollama cannot change what these tests assert.
func clearAIEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"SENTINEL_AI_PROVIDER", "SENTINEL_AI_KEY", "SENTINEL_AI_MODEL",
		"SENTINEL_AI_BASE_URL", "SENTINEL_AI_VISION_MODEL", "OLLAMA_URL",
	} {
		t.Setenv(k, "")
	}
}

// closedOllamaURL reserves an address nothing listens on and releases it, so a
// probe fails fast without talking to (or depending on) a real Ollama.
func closedOllamaURL(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return "http://" + addr
}

func decodeSettings(t *testing.T, body []byte) settingsResponse {
	t.Helper()
	var view settingsResponse
	if err := json.Unmarshal(body, &view); err != nil {
		t.Fatalf("decode settings %s: %v", body, err)
	}
	return view
}

// TestSettingsGetShape pins the wire contract and the promise that the key stays
// on this machine: whatever the store or the environment holds, the reply only
// ever carries hasKey.
func TestSettingsGetShape(t *testing.T) {
	clearAIEnv(t)
	t.Setenv("OLLAMA_URL", closedOllamaURL(t))
	base := startTestCore(t)

	code, body := doJSON(t, http.MethodGet, base+"/api/settings", "")
	if code != http.StatusOK {
		t.Fatalf("GET /api/settings = %d, want 200; body: %s", code, body)
	}

	// The shape itself: the UI types every one of these fields.
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	rawAI, ok := top["ai"]
	if !ok {
		t.Fatalf("body = %s, want an ai object", body)
	}
	var ai map[string]json.RawMessage
	if err := json.Unmarshal(rawAI, &ai); err != nil {
		t.Fatalf("decode ai %s: %v", rawAI, err)
	}
	for _, key := range []string{"provider", "baseURL", "model", "visionModel", "consentPreview", "hasKey"} {
		if _, ok := ai[key]; !ok {
			t.Errorf("ai object %s is missing %q", rawAI, key)
		}
	}
	if _, ok := top["ollama"]; !ok {
		t.Fatalf("body = %s, want an ollama object", body)
	}
	if !strings.Contains(string(body), `"models":[]`) {
		t.Errorf("body = %s, want models to be an empty array, never null", body)
	}

	// No row and no env: nothing is configured, and the reply says so instead of
	// inventing a provider. Consent preview defaults on, as the schema says.
	view := decodeSettings(t, body)
	if view.AI.Provider != "" {
		t.Errorf("provider = %q, want empty on a fresh install", view.AI.Provider)
	}
	if !view.AI.ConsentPreview {
		t.Error("consentPreview = false, want the schema default true")
	}
	if view.AI.HasKey {
		t.Error("hasKey = true, want false with nothing stored or set")
	}
	if view.Ollama.Detected {
		t.Error("ollama.detected = true, want false when the probe fails")
	}

	// Saving a key stores it and reports hasKey, but never the key.
	secret := "sk-settings-test-not-real-key"
	code, body = doJSON(t, http.MethodPut, base+"/api/settings",
		`{"ai":{"provider":"cloud","baseURL":"https://api.example.test/v1","apiKey":"`+secret+
			`","model":"deepseek/deepseek-v4.1-flash","visionModel":"vision","consentPreview":false}}`)
	if code != http.StatusOK {
		t.Fatalf("PUT /api/settings = %d, want 200; body: %s", code, body)
	}
	if strings.Contains(string(body), secret) {
		t.Fatalf("PUT reply contains the API key: %s", body)
	}
	saved := decodeSettings(t, body)
	if saved.AI.Provider != "cloud" || !saved.AI.HasKey {
		t.Errorf("saved = %+v, want a cloud provider with a key", saved.AI)
	}
	if saved.AI.ConsentPreview {
		t.Error("saved consentPreview = true, want the value that was sent")
	}
	if saved.AI.BaseURL != "https://api.example.test/v1" || saved.AI.Model != "deepseek/deepseek-v4.1-flash" {
		t.Errorf("saved = %+v, want the endpoint and model that were sent", saved.AI)
	}

	// A later GET reads the row back and still never carries the key.
	code, body = doJSON(t, http.MethodGet, base+"/api/settings", "")
	if code != http.StatusOK {
		t.Fatalf("GET after PUT = %d, want 200; body: %s", code, body)
	}
	if strings.Contains(string(body), secret) {
		t.Fatalf("GET reply contains the API key: %s", body)
	}
	if got := decodeSettings(t, body); got.AI.Provider != "cloud" || !got.AI.HasKey {
		t.Errorf("stored settings = %+v, want the saved cloud provider", got.AI)
	}
}

// TestSettingsEnvKeyIsNeverEchoed covers the other source of a key: with no row,
// the cloud defaults come from the environment, and the tax on showing the truth
// must not be showing the secret.
func TestSettingsEnvKeyIsNeverEchoed(t *testing.T) {
	clearAIEnv(t)
	secret := "sk-env-test-not-real-key"
	t.Setenv("SENTINEL_AI_KEY", secret)
	t.Setenv("OLLAMA_URL", closedOllamaURL(t))
	base := startTestCore(t)

	_, body := doJSON(t, http.MethodGet, base+"/api/settings", "")
	if strings.Contains(string(body), secret) {
		t.Fatalf("GET reply contains the environment API key: %s", body)
	}
	view := decodeSettings(t, body)
	if view.AI.Provider != store.AIProviderCloud {
		t.Errorf("provider = %q, want cloud when SENTINEL_AI_KEY is set", view.AI.Provider)
	}
	if !view.AI.HasKey {
		t.Error("hasKey = false, want true when the environment holds a key")
	}
	if view.AI.BaseURL == "" || view.AI.Model == "" {
		t.Errorf("defaults = %+v, want the endpoint and model a scan would use", view.AI)
	}
}

// TestSettingsPutValidation pins the four rules: a known provider, a key (stored
// or from the environment) for cloud, an endpoint and model for BYO, and nothing
// at all for a local model.
func TestSettingsPutValidation(t *testing.T) {
	cases := []struct {
		name   string
		body   string
		status int
	}{
		{"unknown provider", `{"ai":{"provider":"openai"}}`, http.StatusBadRequest},
		{"empty provider", `{"ai":{"provider":""}}`, http.StatusBadRequest},
		{"cloud without any key", `{"ai":{"provider":"cloud"}}`, http.StatusBadRequest},
		{"byo without baseURL", `{"ai":{"provider":"byo","model":"gpt-4o-mini"}}`, http.StatusBadRequest},
		{"byo without model", `{"ai":{"provider":"byo","baseURL":"https://api.example.test/v1"}}`, http.StatusBadRequest},
		{"byo complete", `{"ai":{"provider":"byo","baseURL":"https://api.example.test/v1","model":"gpt-4o-mini"}}`, http.StatusOK},
		{"ollama needs no key", `{"ai":{"provider":"ollama"}}`, http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearAIEnv(t)
			t.Setenv("OLLAMA_URL", closedOllamaURL(t))
			base := startTestCore(t)

			code, body := doJSON(t, http.MethodPut, base+"/api/settings", tc.body)
			if code != tc.status {
				t.Fatalf("PUT %s = %d, want %d; body: %s", tc.body, code, tc.status, body)
			}
			if tc.status == http.StatusBadRequest {
				var e map[string]string
				if err := json.Unmarshal(body, &e); err != nil || e["error"] == "" {
					t.Fatalf("error body = %s, want a sentence in \"error\"", body)
				}
				return
			}

			got := decodeSettings(t, body)
			if got.AI.Provider != "byo" && got.AI.Provider != "ollama" {
				t.Fatalf("provider = %q, want the provider that was sent", got.AI.Provider)
			}
			if got.AI.Provider == "ollama" && got.AI.HasKey {
				t.Error("hasKey = true for ollama, want false: a local model needs no key")
			}
		})
	}
}

// TestSettingsCloudKeyFromEnvAccepted is the "stored or env" half of the cloud
// rule: a fresh install with SENTINEL_AI_KEY can save cloud without pasting the
// key into a form that would then hand it straight back.
func TestSettingsCloudKeyFromEnvAccepted(t *testing.T) {
	clearAIEnv(t)
	t.Setenv("SENTINEL_AI_KEY", "sk-env-test-not-real-key")
	t.Setenv("OLLAMA_URL", closedOllamaURL(t))
	base := startTestCore(t)

	code, body := doJSON(t, http.MethodPut, base+"/api/settings", `{"ai":{"provider":"cloud","model":"m"}}`)
	if code != http.StatusOK {
		t.Fatalf("PUT cloud with an env key = %d, want 200; body: %s", code, body)
	}
	view := decodeSettings(t, body)
	if view.AI.Provider != store.AIProviderCloud || !view.AI.HasKey {
		t.Fatalf("saved = %+v, want a cloud provider with a key", view.AI)
	}
}

// TestResolveAISettingsPrecedence is the decision both a scan and the settings
// screen use: a stored row wins, and with no row the environment is exactly what
// the app did before settings existed.
func TestResolveAISettingsPrecedence(t *testing.T) {
	cases := []struct {
		name     string
		env      map[string]string
		stored   store.AISettings
		found    bool
		provider string
		model    string // "" means "must not be empty"
		hasModel bool
	}{
		{
			name:     "stored row wins over the environment",
			env:      map[string]string{"SENTINEL_AI_KEY": "sk-env", "SENTINEL_AI_PROVIDER": "ollama"},
			stored:   store.AISettings{Provider: store.AIProviderBYO, BaseURL: "https://api.example.test/v1", Model: "chosen"},
			found:    true,
			provider: store.AIProviderBYO,
			model:    "chosen",
		},
		{
			name:     "a stored ollama row keeps its default model",
			stored:   store.AISettings{Provider: store.AIProviderOllama},
			found:    true,
			provider: store.AIProviderOllama,
			model:    ollamaDefaultModel,
		},
		{
			name:     "no row, env key: cloud as before",
			env:      map[string]string{"SENTINEL_AI_KEY": "sk-env"},
			provider: store.AIProviderCloud,
			hasModel: true,
		},
		{
			name:     "no row, env ollama: local as before",
			env:      map[string]string{"SENTINEL_AI_PROVIDER": "ollama"},
			provider: store.AIProviderOllama,
			model:    ollamaDefaultModel,
		},
		{
			name:     "nothing configured is not an invented provider",
			provider: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearAIEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}

			got := resolveAISettings(tc.stored, tc.found)
			if got.Provider != tc.provider {
				t.Fatalf("provider = %q, want %q", got.Provider, tc.provider)
			}
			if tc.hasModel && got.Model == "" {
				t.Error("model is empty, want the client's default")
			}
			if tc.model != "" && got.Model != tc.model {
				t.Fatalf("model = %q, want %q", got.Model, tc.model)
			}
		})
	}
}

// TestProbeOllama covers both halves of the courtesy: a local server is reported
// with its models, and a missing one is "not detected" rather than an error.
func TestProbeOllama(t *testing.T) {
	t.Run("detected with models", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/tags" {
				t.Errorf("probe path = %q, want /api/tags", r.URL.Path)
			}
			_, _ = w.Write([]byte(`{"models":[{"name":"qwen2.5:3b"},{"name":"llama3:8b"}]}`))
		}))
		defer srv.Close()
		t.Setenv("OLLAMA_URL", srv.URL)

		got := probeOllama(context.Background())
		if !got.Detected {
			t.Fatal("detected = false, want true for a server serving tags")
		}
		if len(got.Models) != 2 || got.Models[0] != "qwen2.5:3b" || got.Models[1] != "llama3:8b" {
			t.Fatalf("models = %v, want the two names the server returned", got.Models)
		}
	})

	t.Run("closed port is not detected", func(t *testing.T) {
		t.Setenv("OLLAMA_URL", closedOllamaURL(t))

		got := probeOllama(context.Background())
		if got.Detected {
			t.Fatal("detected = true, want false when nothing answers")
		}
		if got.Models == nil {
			t.Fatal("models is nil, want an empty slice so the UI can map over it")
		}
		if len(got.Models) != 0 {
			t.Fatalf("models = %v, want none", got.Models)
		}
	})

	t.Run("non-JSON body is not detected", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("<html>not ollama</html>"))
		}))
		defer srv.Close()
		t.Setenv("OLLAMA_URL", srv.URL)

		if got := probeOllama(context.Background()); got.Detected {
			t.Fatalf("detected = true for a non-JSON body: %+v", got)
		}
	})
}

// TestScanOptionsHonoursSettings pins which settings reach a scan: the chosen
// provider, and consent_preview's power to withhold cloud consent (it may never
// add consent the request did not carry).
func TestScanOptionsHonoursSettings(t *testing.T) {
	cloud := store.AISettings{
		Provider: store.AIProviderCloud, BaseURL: "https://api.example.test/v1",
		Model: "m", APIKey: "sk-test", ConsentPreview: true,
	}

	opts := scanOptions(true, true, cloud)
	if opts.AI == nil {
		t.Fatal("AI client is nil, want the stored cloud provider")
	}
	if opts.Local || !opts.Consent {
		t.Fatalf("opts = %+v, want a non-local provider with consent", opts)
	}

	cloud.ConsentPreview = false
	if opts := scanOptions(true, true, cloud); opts.AI == nil || opts.Consent {
		t.Fatalf("opts = %+v, want consent withheld when consent_preview is off", opts)
	}

	ollama := store.AISettings{Provider: store.AIProviderOllama, Model: "qwen2.5:3b", ConsentPreview: false}
	if opts := scanOptions(true, false, ollama); opts.AI == nil || !opts.Local || !opts.Consent {
		t.Fatalf("opts = %+v, want a local provider that needs no consent", opts)
	}

	// Not asked for, or nothing configured: the scan stays rules-only.
	if opts := scanOptions(false, true, ollama); opts.AI != nil {
		t.Fatalf("opts = %+v, want no model when the request did not ask for one", opts)
	}
	if opts := scanOptions(true, true, store.AISettings{}); opts.AI != nil {
		t.Fatalf("opts = %+v, want no model with nothing configured", opts)
	}
}
