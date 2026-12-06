package nightscope

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
)

// minGHPace is GitHub code search's rate: ~10 requests a minute for an
// authenticated search. A little under that leaves room for its own clock.
const minGHPace = 6200 * time.Millisecond

// tokenFromEnv reads the first non-empty variable in names. The value is used
// once and never stored or logged.
func tokenFromEnv(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

// GitHub searches public code for the install's marks through the Code Search
// API. It needs a token: unauthenticated search is refused outright.
type GitHub struct {
	// BaseURL is the API root; tests replace it with a fake.
	BaseURL string
	Client  *http.Client
	// Token is the bearer token. It comes from the environment at build time.
	Token string
	// Ignore lists owner/name repos to skip. Our own repo must be in it: its
	// canaries are generated into SQLite, never committed, but a stale branch
	// or a fork is exactly what a radar should not alert on.
	Ignore []string
	// Pace is the minimum gap between search requests; zero uses minGHPace.
	Pace time.Duration

	mu   sync.Mutex
	last time.Time
}

// Ready reports the missing token, which is the one thing that stops a search.
func (g *GitHub) Ready() (bool, string) {
	if strings.TrimSpace(g.Token) == "" {
		return false, "set SENTINEL_GITHUB_TOKEN (or GITHUB_TOKEN) to search GitHub code"
	}
	return true, ""
}

// Name is the stored source name.
func (g *GitHub) Name() string { return SourceGitHub }

// NewGitHub builds the source from the environment.
func NewGitHub(ignore []string) *GitHub {
	return &GitHub{
		BaseURL: "https://api.github.com",
		Client:  &http.Client{Timeout: 20 * time.Second},
		Token:   tokenFromEnv("SENTINEL_GITHUB_TOKEN", "GITHUB_TOKEN"),
		Ignore:  ignore,
	}
}

// githubSearch is the part of a search answer the radar reads.
type githubSearch struct {
	Items []struct {
		Name       string `json:"name"`
		Path       string `json:"path"`
		HTMLURL    string `json:"html_url"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
		TextMatches []struct {
			Fragment string `json:"fragment"`
		} `json:"text_matches"`
	} `json:"items"`
}

// Search asks for each mark in turn, oldest-planted set included.
func (g *GitHub) Search(ctx context.Context, app store.App, canaries []string) ([]Hit, error) {
	if ok, reason := g.Ready(); !ok {
		return nil, errors.New(reason)
	}
	var hits []Hit
	var errs []error
	for _, canary := range canaries {
		if strings.TrimSpace(canary) == "" {
			continue
		}
		found, err := g.searchOne(ctx, canary)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", canary, err))
			// A refusal for one mark leaves the others worth asking about, but
			// a rate limit will refuse them too; stop rather than hammer.
			if isRateLimited(err) {
				break
			}
			continue
		}
		hits = append(hits, found...)
	}
	// errors.Join keeps the rate-limit sentinel reachable by errors.Is, so a
	// caller can still tell "stop asking" from "that mark was refused".
	if len(errs) > 0 && len(hits) == 0 {
		return nil, errors.Join(errs...)
	}
	return hits, nil
}

// errRateLimited marks the one error a caller should stop on.
var errRateLimited = errors.New("rate limited")

func isRateLimited(err error) bool { return errors.Is(err, errRateLimited) }

func (g *GitHub) searchOne(ctx context.Context, canary string) ([]Hit, error) {
	q := url.Values{}
	q.Set("q", `"`+canary+`"`)
	endpoint := strings.TrimRight(g.BaseURL, "/") + "/search/code?" + q.Encode()

	body, err := g.get(ctx, endpoint, true)
	if err != nil {
		return nil, err
	}
	var answer githubSearch
	if err := json.Unmarshal(body, &answer); err != nil {
		return nil, fmt.Errorf("github: decode search: %w", err)
	}

	ignore := make(map[string]bool, len(g.Ignore))
	for _, r := range g.Ignore {
		ignore[strings.ToLower(strings.TrimSpace(r))] = true
	}
	out := make([]Hit, 0, len(answer.Items))
	// A repo whose default branch moved (or a fork) answers with the same file
	// under a different commit: one row per (repo, path, canary), and the link
	// points at HEAD so it does not rot with the next commit.
	seen := make(map[string]bool, len(answer.Items))
	for _, item := range answer.Items {
		repo := item.Repository.FullName
		if ignore[strings.ToLower(repo)] || strings.TrimSpace(item.Path) == "" || repo == "" {
			continue
		}
		key := strings.ToLower(repo) + "\x00" + item.Path + "\x00" + canary
		if seen[key] {
			continue
		}
		seen[key] = true
		snippet := ""
		if len(item.TextMatches) > 0 {
			snippet = oneLine(item.TextMatches[0].Fragment, 240)
		}
		out = append(out, Hit{
			Source:  SourceGitHub,
			Kind:    KindCanary,
			Canary:  canary,
			URL:     "https://github.com/" + repo + "/blob/HEAD/" + item.Path,
			Title:   repo,
			Repo:    repo,
			Path:    item.Path,
			Snippet: snippet,
		})
	}
	return out, nil
}

// get performs one paced request and honours a rate limit exactly once: the
// API's own retry hint, then one retry. No loop past that.
func (g *GitHub) get(ctx context.Context, endpoint string, retry bool) ([]byte, error) {
	g.pace(ctx)
	body, wait, err := g.do(ctx, endpoint)
	if wait >= 0 {
		// A 403/429 with a documented reset is not a failure yet: wait what the
		// API asked for, then try once more. No further retry past that.
		if !retry {
			// Still refused after the retry: report it as the rate limit it is,
			// so the caller stops asking for further marks.
			return nil, fmt.Errorf("%w: %v", errRateLimited, err)
		}
		if wait > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
		}
		g.mu.Lock()
		g.last = time.Now()
		g.mu.Unlock()
		return g.get(ctx, endpoint, false)
	}
	return body, err
}

// do sends one request. wait >= 0 means the answer named a retry delay (a
// rate limit); err is then non-nil so the caller knows why it is retrying.
func (g *GitHub) do(ctx context.Context, endpoint string) (body []byte, wait time.Duration, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, -1, err
	}
	req.Header.Set("Accept", "application/vnd.github.text-match+json")
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Authorization", "Bearer "+g.Token)

	res, err := g.Client.Do(req)
	if err != nil {
		return nil, -1, fmt.Errorf("github: %w", err)
	}
	defer res.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, -1, fmt.Errorf("github: read answer: %w", err)
	}

	switch {
	case res.StatusCode == http.StatusOK:
		return payload, -1, nil
	case res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusTooManyRequests:
		return nil, retryAfter(res.Header), fmt.Errorf("github: search: %s: %s", res.Status, oneLine(string(payload), 200))
	case res.StatusCode == http.StatusUnprocessableEntity:
		return nil, -1, fmt.Errorf("github: search refused: %s", oneLine(string(payload), 200))
	default:
		return nil, -1, fmt.Errorf("github: search: %s", res.Status)
	}
}

// retryAfter reads the API's own retry hint: Retry-After seconds, or the
// X-RateLimit-Reset epoch that code search sends instead.
func retryAfter(h http.Header) time.Duration {
	if v := strings.TrimSpace(h.Get("Retry-After")); v != "" {
		if secs, err := time.ParseDuration(v + "s"); err == nil && secs > 0 {
			return secs
		}
	}
	if v := strings.TrimSpace(h.Get("X-RateLimit-Reset")); v != "" {
		var epoch int64
		if _, err := fmt.Sscan(v, &epoch); err == nil && epoch > 0 {
			if d := time.Until(time.Unix(epoch, 0)); d > 0 {
				return d
			}
			return 0
		}
	}
	// No hint: a short, fixed backoff rather than a busy retry.
	return 2 * time.Second
}

// pace waits until minGHPace has passed since the previous request.
func (g *GitHub) pace(ctx context.Context) {
	gap := g.Pace
	if gap <= 0 {
		gap = minGHPace
	}
	// Reserve the slot while holding the lock, then wait outside it: a second
	// caller queues behind this one instead of both firing at once.
	g.mu.Lock()
	wait := time.Until(g.last.Add(gap))
	if wait < 0 {
		wait = 0
	}
	g.last = time.Now().Add(wait)
	g.mu.Unlock()
	if wait == 0 {
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(wait):
	}
}

// ITunes looks for app-store listings that resemble the app. It is not a
// canary search: an app store cannot index source, so anything it finds is a
// lookalike, a name worth a second look rather than proof of copying.
type ITunes struct {
	BaseURL string
	Client  *http.Client
	// MinScore is the similarity below which a listing is not reported.
	MinScore float64
	// Own lists the app's own listings: track ids or exact seller names, so the
	// app is not reported as a lookalike of itself.
	Own []string
}

// Name is the stored source name.
func (s *ITunes) Name() string { return SourceITunes }

// NewITunes builds the source. own lists the app's own listings (track ids or
// seller names).
func NewITunes(own ...string) *ITunes {
	return &ITunes{
		BaseURL:  "https://itunes.apple.com",
		Client:   &http.Client{Timeout: 15 * time.Second},
		MinScore: 0.55,
		Own:      own,
	}
}

type itunesAnswer struct {
	Results []struct {
		TrackName  string `json:"trackName"`
		SellerName string `json:"sellerName"`
		SellerURL  string `json:"sellerUrl"`
		TrackView  string `json:"trackViewUrl"`
		BundleID   string `json:"bundleId"`
		TrackID    int64  `json:"trackId"`
		Genre      string `json:"primaryGenreName"`
	} `json:"results"`
}

// Search queries the store for the app's name and keeps the listings that look
// like the same product name.
func (s *ITunes) Search(ctx context.Context, app store.App, _ []string) ([]Hit, error) {
	q := url.Values{}
	q.Set("entity", "software")
	q.Set("limit", "25")
	q.Set("term", app.Name)
	endpoint := strings.TrimRight(s.BaseURL, "/") + "/search?" + q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	res, err := s.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("itunes: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("itunes: search: %s", res.Status)
	}
	var answer itunesAnswer
	if err := json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&answer); err != nil {
		return nil, fmt.Errorf("itunes: decode: %w", err)
	}

	min := s.MinScore
	if min <= 0 {
		min = 0.55
	}
	out := make([]Hit, 0, 4)
	for _, r := range answer.Results {
		if strings.TrimSpace(r.TrackView) == "" || strings.TrimSpace(r.TrackName) == "" {
			continue
		}
		// The listing's id, its track name and its seller are all things the
		// operator may name as their own.
		own := false
		for _, e := range s.Own {
			e = strings.TrimSpace(e)
			if e == "" {
				continue
			}
			if strings.EqualFold(e, strings.TrimSpace(r.TrackName)) ||
				strings.EqualFold(e, strings.TrimSpace(r.SellerName)) ||
				e == strconv.FormatInt(r.TrackID, 10) {
				own = true
				break
			}
		}
		if own {
			continue
		}
		score := Similarity(app.Name, r.TrackName)
		if score < min {
			continue
		}
		detail := strings.TrimSpace(strings.Join(nonEmpty(r.SellerName, r.Genre), " · "))
		out = append(out, Hit{
			Source:  SourceITunes,
			Kind:    KindLookalike,
			URL:     r.TrackView,
			Title:   r.TrackName,
			Repo:    r.SellerName,
			Path:    r.SellerURL,
			Snippet: detail,
			Score:   score,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out, nil
}

func nonEmpty(xs ...string) []string {
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if strings.TrimSpace(x) != "" {
			out = append(out, strings.TrimSpace(x))
		}
	}
	return out
}

// Web searches the wider web for the marks through Brave's search API, which
// has a free tier. No key means no web source, with the reason shown.
type Web struct {
	BaseURL string
	Client  *http.Client
	Key     string
	// Robots is consulted for any page the snippet is not enough for. The
	// radar reads snippets only, so nothing is fetched beyond the API.
}

// Name is the stored source name.
func (w *Web) Name() string { return SourceWeb }

// NewWeb builds the source from the environment.
func NewWeb() *Web {
	return &Web{
		BaseURL: "https://api.search.brave.com",
		Client:  &http.Client{Timeout: 15 * time.Second},
		Key:     tokenFromEnv("SENTINEL_BRAVE_KEY"),
	}
}

// Ready reports the missing key.
func (w *Web) Ready() (bool, string) {
	if strings.TrimSpace(w.Key) == "" {
		return false, "set SENTINEL_BRAVE_KEY (Brave Search API, free tier) to search the web"
	}
	return true, ""
}

type braveAnswer struct {
	Web struct {
		Results []struct {
			Title       string `json:"title"`
			URL         string `json:"url"`
			Description string `json:"description"`
		} `json:"results"`
	} `json:"web"`
}

// Search asks the web for each mark in quotes.
func (w *Web) Search(ctx context.Context, app store.App, canaries []string) ([]Hit, error) {
	if ok, reason := w.Ready(); !ok {
		return nil, errors.New(reason)
	}
	var hits []Hit
	for _, canary := range canaries {
		if strings.TrimSpace(canary) == "" {
			continue
		}
		q := url.Values{}
		q.Set("q", `"`+canary+`"`)
		q.Set("count", "20")
		endpoint := strings.TrimRight(w.BaseURL, "/") + "/res/v1/web/search?" + q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", UserAgent)
		req.Header.Set("X-Subscription-Token", w.Key)
		res, err := w.Client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("web: %w", err)
		}
		var answer braveAnswer
		decodeErr := json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&answer)
		res.Body.Close()
		if res.StatusCode == http.StatusTooManyRequests {
			return nil, fmt.Errorf("%w: web: search", errRateLimited)
		}
		if res.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("web: search: %s", res.Status)
		}
		if decodeErr != nil {
			return nil, fmt.Errorf("web: decode: %w", decodeErr)
		}
		for _, r := range answer.Web.Results {
			// A search engine matches loosely: a result that does not carry the
			// mark itself is not evidence, and storing it would invent hits.
			if !strings.Contains(r.Title, canary) && !strings.Contains(r.Description, canary) &&
				!strings.Contains(r.URL, canary) {
				continue
			}
			if strings.TrimSpace(r.URL) == "" {
				continue
			}
			hits = append(hits, Hit{
				Source:  SourceWeb,
				Kind:    KindCanary,
				Canary:  canary,
				URL:     r.URL,
				Title:   r.Title,
				Snippet: oneLine(r.Description, 240),
			})
		}
	}
	return hits, nil
}

// oneLine flattens text to one line of at most n runes.
func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > n {
		return strings.TrimSpace(string(r[:n])) + "…"
	}
	return s
}
