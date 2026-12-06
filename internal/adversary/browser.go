package adversary

// Browser discovery: the half of a modern app that an HTML crawl cannot see.
//
// A single-page app serves one page and builds every route in JavaScript. The
// crawl in recon.go reads the HTML it is handed, so on a real SPA it finds a
// shell and stops. An attacker does not: they load the page, let it run, and
// watch which endpoints the app calls — which is exactly the list of APIs the
// app trusts.
//
// The browser is optional by design. It is a dependency on a binary that may not
// be installed, it is slower than a crawl, and it can hang. So:
//
//   - it runs only when the caller asks for it (Options.Browser);
//   - it is bounded in time and in pages;
//   - anything it finds is merged into the endpoint map the other agents use,
//     so the checks that follow test the app's real API and not a guess;
//   - a failure (no browser, a page that never loads) is a note, never a failed
//     run: the HTML crawl already happened and the report is still true.

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

// browserTimeout bounds the whole discovery: starting the browser, loading the
// app, letting it settle, and closing again.
const browserTimeout = 25 * time.Second

// browserSettle is how long the page is left to run after load, which is what
// lets a framework issue its first API calls.
const browserSettle = 1200 * time.Millisecond

// browserMaxRequests caps the same-origin requests recorded from one page. A
// dashboard can fire a hundred; the first ones are the API surface that matters.
const browserMaxRequests = 40

// DiscoverInBrowser loads the target in a headless browser and returns the
// same-origin endpoints it actually called, plus any links the rendered page
// shows that the HTML did not.
//
// The list is returned rather than merged here, so a caller can assert on it and
// a run can decide what to do with a failure.
func DiscoverInBrowser(ctx context.Context, browserPath, target string) (endpoints []string, links []string, err error) {
	if strings.TrimSpace(target) == "" {
		return nil, nil, fmt.Errorf("browser discovery: no target")
	}
	u, err := url.Parse(target)
	if err != nil {
		return nil, nil, fmt.Errorf("browser discovery: %w", err)
	}
	origin := u.Scheme + "://" + u.Host

	ctx, cancel := context.WithTimeout(ctx, browserTimeout)
	defer cancel()

	opts := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	opts = append(opts,
		chromedp.ExecPath(browserPath),
		chromedp.Headless,
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("no-first-run", true),
		chromedp.WindowSize(1280, 900),
	)
	actx, cancelAlloc := chromedp.NewExecAllocator(ctx, opts...)
	defer cancelAlloc()
	tctx, cancelTab := chromedp.NewContext(actx)
	defer cancelTab()

	// Half the cap each, so one flooding page cannot hide the other kind.
	// One listener, installed through the protocol reader, so the app's first
	// API calls after navigation are recorded. This is the idiom lineup uses:
	// Listen registers on the reader, and the classic API needs network enabled
	// from inside the same action.
	var seen []string
	var seenMu sync.Mutex
	if err := chromedp.Do(tctx,
		chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
			if _, err := cdp.Call(ctx, t, network.Enable, network.EnableParams{}); err != nil {
				return err
			}
			return chromedp.Listen(ctx, func(ev any) {
				e, ok := ev.(*network.EventRequestWillBeSent)
				if !ok || e.Request == nil {
					return
				}
				seenMu.Lock()
				if len(seen) < browserMaxRequests {
					seen = append(seen, e.Request.URL)
				}
				seenMu.Unlock()
			})
		}),
	); err != nil {
		return nil, nil, fmt.Errorf("browser discovery: listen: %w", err)
	}

	// Navigate and settle with Do, then read the rendered links with Run: this
	// chromedp version types Run as a single action.
	if err := chromedp.Do(tctx,
		chromedp.Navigate(target),
		// A framework's first API calls land after load; this is the pause that
		// makes the discovery worth doing.
		chromedp.Sleep(browserSettle),
	); err != nil {
		return nil, nil, fmt.Errorf("browser discovery: %w", err)
	}
	renderedLinks, err := chromedp.Run(tctx, chromedp.Evaluate[[]string](
		`Array.from(document.querySelectorAll('a[href]')).map(a => a.getAttribute('href')).filter(Boolean)`))
	if err != nil {
		return nil, nil, fmt.Errorf("browser discovery: read links: %w", err)
	}

	// Only this origin: a page that loads a CDN is not telling us about the app's
	// own API, and following it would take the run somewhere else.
	want, _ := url.Parse(origin)
	seenMu.Lock()
	recorded := append([]string{}, seen...)
	seenMu.Unlock()

	api := make([]string, 0, len(recorded))
	dedupe := map[string]bool{}
	for _, raw := range recorded {
		cu, err := url.Parse(raw)
		if err != nil || !sameOriginURL(want, raw) {
			continue
		}
		// The documents the browser fetched are not a finding; the API calls are.
		if cu.Path == "/" || cu.Path == "" {
			continue
		}
		key := cu.Scheme + "://" + cu.Host + cu.EscapedPath()
		if dedupe[key] {
			continue
		}
		dedupe[key] = true
		api = append(api, key)
	}

	linksOut := make([]string, 0, len(renderedLinks))
	seenLink := map[string]bool{}
	for _, href := range renderedLinks {
		abs := resolveAgainst(origin, href)
		if abs == "" || seenLink[abs] {
			continue
		}
		seenLink[abs] = true
		linksOut = append(linksOut, abs)
	}
	return api, linksOut, nil
}

// resolveAgainst makes a href absolute against the origin. It is a small local
// helper so this file needs no reference to the simulator's URL plumbing.
func resolveAgainst(origin, href string) string {
	base, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(strings.TrimSpace(href))
	if err != nil || ref.String() == "" {
		return ""
	}
	abs := base.ResolveReference(ref)
	if abs.Scheme != "http" && abs.Scheme != "https" {
		return "" // mailto:, javascript:, tel:
	}
	if !sameOriginURL(base, abs.String()) {
		return ""
	}
	abs.Fragment = ""
	return abs.String()
}

// sameOriginURL reports whether two addresses share scheme and host. It is the
// guard that keeps the browser on the app under test; the package already has a
// sameOrigin for the intrusive checks, which answers a different question.
func sameOriginURL(want *url.URL, raw string) bool {
	if want == nil {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, want.Scheme) && strings.EqualFold(u.Host, want.Host)
}

// browser runs JavaScript discovery and feeds what it finds into the endpoint
// map, so the checks that follow test the app's real API rather than a guess.
//
// It is a stage like any other: a bounded operation with a transcript line and a
// note. Everything that can go wrong — no browser, a page that never loads — is
// said out loud and the run continues, because the HTML crawl already happened
// and its findings are still true.
func (s *sim) browser(ctx context.Context) {
	if s.base == nil {
		return
	}
	path := strings.TrimSpace(s.opts.BrowserPath)
	if path == "" {
		p, err := findBrowser()
		if err != nil {
			s.note("browser: skipped, " + err.Error())
			return
		}
		path = p
	}

	api, links, err := DiscoverInBrowser(ctx, path, s.target.URL)
	if err != nil {
		s.note("browser: discovery failed: " + err.Error())
		s.step("recon", "JavaScript discovery failed", err.Error(), 0)
		return
	}

	// Merged into the map the probe and deep stages read. Parameters are unknown
	// here: a browser request carries its query string, but which of its keys a
	// check may exercise is a decision the checks make.
	added := 0
	for _, e := range api {
		u, err := url.Parse(e)
		if err != nil {
			continue
		}
		key := u.Scheme + "://" + u.Host + u.EscapedPath()
		if s.endpoints[key] == nil {
			added++
		}
		params := make([]string, 0, 4)
		for k := range u.Query() {
			params = append(params, k)
		}
		s.endpoint(key, params)
	}
	// Rendered links are pages the crawl could not see; they join the same map,
	// so a parameter on one of them is exercised like any other endpoint.
	pages := 0
	for _, l := range links {
		u, err := url.Parse(l)
		if err != nil {
			continue
		}
		key := u.Scheme + "://" + u.Host + u.EscapedPath()
		if s.endpoints[key] != nil {
			continue
		}
		pages++
		params := make([]string, 0, 4)
		for k := range u.Query() {
			params = append(params, k)
		}
		s.endpoint(key, params)
	}

	s.step("recon", "Ran the app in a browser",
		fmt.Sprintf("%d request(s) observed in JavaScript, %d new endpoint(s); %d rendered link(s)",
			len(api), added, pages), 0)
	if added > 0 {
		s.note(fmt.Sprintf("browser: %d endpoint(s) only the running app revealed", added))
	}
}

// findBrowser resolves a browser the way lineup does, without importing it:
// lineup depends on the store, and the store depends on this package.
func findBrowser() (string, error) {
	if p := strings.TrimSpace(os.Getenv("SENTINEL_CHROMIUM")); p != "" {
		return p, nil
	}
	for _, cand := range []string{
		"chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	} {
		if p, err := exec.LookPath(cand); err == nil {
			return p, nil
		}
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, nil
		}
	}
	return "", fmt.Errorf("no chromium found (install it or set SENTINEL_CHROMIUM)")
}
