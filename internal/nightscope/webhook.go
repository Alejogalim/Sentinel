package nightscope

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
)

// webhookTimeout bounds one alert post. A webhook that does not answer in ten
// seconds is not going to, and the run should not wait on it.
const webhookTimeout = 10 * time.Second

// Webhook posts run summaries to a Discord or Slack incoming webhook. The
// payload shape is chosen from the URL's host, so one settings field works for
// both: Discord rejects a bare {text} body, Slack ignores {content}.
type Webhook struct {
	URL    string
	Client *http.Client
}

// NewWebhook builds a notifier for a URL. An empty URL is a notifier that
// refuses, which is how the core answers POST /api/nightscope/test-webhook
// with nothing configured.
func NewWebhook(raw string) *Webhook {
	return &Webhook{URL: strings.TrimSpace(raw), Client: &http.Client{Timeout: webhookTimeout}}
}

// Notify summarizes the run's new hits in one message.
func (w *Webhook) Notify(ctx context.Context, app store.App, hits []store.NightscopeHit) error {
	if w.URL == "" {
		return ErrNoWebhook
	}
	body, err := webhookBody(w.URL, app, hits)
	if err != nil {
		return err
	}
	return w.post(ctx, body)
}

// NotifyText posts one plain line. It is what the test button sends, so the
// operator proves delivery without inventing a fake hit.
func (w *Webhook) NotifyText(ctx context.Context, text string) error {
	if w.URL == "" {
		return ErrNoWebhook
	}
	body, err := webhookBodyFor(w.URL, text)
	if err != nil {
		return err
	}
	return w.post(ctx, body)
}

// post sends the payload, retrying once on 429 with the server's delay. No
// further loop: a webhook that keeps refusing is reported, not retried forever.
func (w *Webhook) post(ctx context.Context, payload []byte) error {
	err := w.postOnce(ctx, payload)
	var limited *rateLimitError
	if errors.As(err, &limited) {
		if limited.wait > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(limited.wait):
			}
		}
		return w.postOnce(ctx, payload)
	}
	return err
}

// rateLimitError carries the retry delay the endpoint asked for.
type rateLimitError struct{ wait time.Duration }

func (e *rateLimitError) Error() string { return "nightscope: webhook rate limited" }

func (w *Webhook) postOnce(ctx context.Context, payload []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(payload))
	if err != nil {
		// The request's own error quotes the URL, and the URL's path is the
		// credential. Report the reason, never the string it came from.
		return fmt.Errorf("nightscope: webhook request: %s", scrubURL(err, w.URL))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", UserAgent)
	res, err := w.Client.Do(req)
	if err != nil {
		return fmt.Errorf("nightscope: webhook unreachable: %s", scrubURL(err, w.URL))
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode >= 200 && res.StatusCode < 300:
		return nil
	case res.StatusCode == http.StatusTooManyRequests:
		return &rateLimitError{wait: retryAfter(res.Header)}
	default:
		return fmt.Errorf("nightscope: webhook: %s", res.Status)
	}
}

// scrubURL reduces a transport error to its inner reason with every occurrence
// of the webhook URL removed. *url.Error's message embeds the full URL, so it
// can never be formatted into an answer or a log.
func scrubURL(err error, secret string) string {
	var ue *url.Error
	inner := err
	if errors.As(err, &ue) {
		inner = ue.Err
	}
	msg := inner.Error()
	if secret != "" {
		msg = strings.ReplaceAll(msg, secret, "<webhook>")
	}
	// A URL can also be quoted in its escaped form.
	if u, perr := url.Parse(secret); perr == nil && u.Host != "" {
		msg = strings.ReplaceAll(msg, u.Host+u.Path, "<webhook>")
	}
	return oneLine(msg, 200)
}

// webhookBody builds the provider-specific payload for a run.
func webhookBody(endpoint string, app store.App, hits []store.NightscopeHit) ([]byte, error) {
	var lines []string
	const capLines = 10
	for i, h := range hits {
		if i >= capLines {
			lines = append(lines, fmt.Sprintf("…and %d more.", len(hits)-capLines))
			break
		}
		// A name to read, then the link once: a bare URL on both sides of the
		// line is noise in a chat window.
		what := oneLine(sanitize(firstOf(h.Title, h.Repo, h.Path, shortURL(h.URL))), 300)
		link := sanitize(oneLine(h.URL, 300))
		if h.Kind == KindCanary && h.Canary != "" {
			lines = append(lines, fmt.Sprintf("• **%s** carries canary `%s` — %s", what, oneLine(sanitize(h.Canary), 300), link))
		} else {
			lines = append(lines, fmt.Sprintf("• lookalike: **%s** — %s", what, link))
		}
	}
	summary := fmt.Sprintf("Nightscope: %d new hit(s) for %s", len(hits), oneLine(sanitize(app.Name), 120))
	text := summary + "\n" + strings.Join(lines, "\n")
	if isDiscord(endpoint) {
		// Discord: an embed keeps the links clickable and the title readable.
		// A copied repo can be named anything, including "everyone". No mention
		// ever resolves, so an alert cannot ping a channel.
		payload := map[string]any{
			"content":          summary,
			"allowed_mentions": map[string]any{"parse": []string{}},
			"embeds": []map[string]any{{
				"title":       oneLine("New hits for "+sanitize(app.Name), 240),
				"description": capRunes(strings.Join(lines, "\n"), discordEmbedLimit),
				"color":       0xf2c14e, // the app's gold
			}},
		}
		return json.Marshal(payload)
	}
	// Slack (and anything Slack-shaped) takes {text}. Slack's markup has no
	// mention syntax here, and its own link handling is why the URL stays.
	payload := map[string]any{"text": capRunes(text, slackTextLimit)}
	return json.Marshal(payload)
}

// webhookBodyFor is the one-line test payload in the provider's shape.
func webhookBodyFor(endpoint, text string) ([]byte, error) {
	if isDiscord(endpoint) {
		payload := map[string]any{
			"content":          oneLine(sanitize(text), 300),
			"allowed_mentions": map[string]any{"parse": []string{}},
			"embeds": []map[string]any{{
				"title":       "Nightscope test",
				"description": capRunes(sanitize(text), discordEmbedLimit),
				"color":       0xf2c14e,
			}},
		}
		return json.Marshal(payload)
	}
	return json.Marshal(map[string]any{"text": capRunes(sanitize(text), slackTextLimit)})
}

// Discord rejects an embed description over 4096 characters and Slack truncates
// a message over 40000; both caps are the providers', not ours.
const (
	discordEmbedLimit = 4000
	slackTextLimit    = 39000
)

// sanitize strips the characters that turn plain text into a mention or a
// formatting run on either provider: a repo named "everyone" or "here" must not
// ping a channel, and "|" is Slack table syntax.
func sanitize(s string) string {
	return strings.NewReplacer("@", "", "<", "", ">", "", "|", "").Replace(s)
}

// capRunes truncates to n runes on a boundary, so a multi-byte name cannot be
// cut into invalid UTF-8.
func capRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// firstOf is the first non-empty value, for the label of a hit.
func firstOf(xs ...string) string {
	for _, x := range xs {
		if v := strings.TrimSpace(x); v != "" {
			return v
		}
	}
	return ""
}

// shortURL is a link with its scheme and any leading "www." removed, for the
// label position where the full URL follows anyway.
func shortURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	return strings.TrimPrefix(u.Host+u.Path, "www.")
}

// isDiscord reports whether endpoint is a Discord webhook, by host. The path
// also says so, but the host is the part a caller cannot fake by accident.
func isDiscord(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "discord.com" || host == "ptb.discord.com" || host == "canary.discord.com" ||
		host == "discordapp.com" || strings.HasSuffix(host, ".discord.com")
}

// MaskWebhookURL is what the settings screen is shown instead of the secret:
// the host and a hint, never the path, because the path is the credential.
func MaskWebhookURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "configured"
	}
	return u.Host
}
