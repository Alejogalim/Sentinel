package lineup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/accessibility"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// Bounds that keep one capture from becoming an afternoon. The app being
// compared is small; a page that takes longer than this is not a page a person
// can compare either.
const (
	browserTimeout = 40 * time.Second // one whole flow, browser start included
	stepTimeout    = 12 * time.Second // one navigation + settle
	settleDelay    = 700 * time.Millisecond
	// maxNodes caps the accessibility tree a report carries. A clone that ships
	// a 30k-node page would otherwise put the whole thing in the model's prompt.
	maxNodes = 400
	// maxTextBytes caps page text per step.
	maxTextBytes = 24 << 10
	// maxBodyBytes caps one captured response body.
	maxBodyBytes = 1 << 20
	// maxResponsesPerStep caps the bodies one step keeps, and maxResponsesBytes
	// the whole flow's: a page that streams bodies forever must not fill memory
	// before the timeout.
	maxResponsesPerStep = 40
	maxResponsesBytes   = 8 << 20
	// maxPending caps the request ids one flow tracks. The ids are cheap, but a
	// page that fires thousands of requests must not grow the slice without end.
	maxPending = 400
	// clickSettle is how long a click step lets the app settle before capture.
	clickSettle = 600 * time.Millisecond
	// maxSteps caps the derived flow: a nav with 30 entries is a menu, not a
	// set of screens a person compares one by one.
	maxSteps = 8
)

// The three things that can happen to one side of one step. A missing control
// is a difference ("the copy has no such screen"); a capture error is a failure
// to look, and is what makes a verdict inconclusive instead of "not copied".
const (
	stepOK             = "ok"
	stepMissingControl = "missing_control"
	stepCaptureError   = "capture_error"
)

// errNoControl is the step failure that is not a browser failure: the flow
// asked to press something the page does not have.
var errNoControl = errors.New("lineup: the page has no control for this step")

// FlowStep is one thing the flow does: a nav item to click after loading the
// app's home page. Both apps are walked by the same rule, so a screen one of
// them lacks is itself a difference.
type FlowStep struct {
	Name  string `json:"name"`
	Click string `json:"click,omitempty"`
}

// stepShot is one side's capture of one step.
type stepShot struct {
	name       string
	nodes      []a11yNode
	text       string
	png        []byte
	at         string // RFC3339, when the suspect side was captured
	httpStatus int    // HTTP status of the step's document
	bodySHA    string
	// responses are the JSON/HTML bodies the tab received during this step.
	responses [][]byte
	// status is what happened: stepOK, stepMissingControl or stepCaptureError.
	// It is set by runFlow, so a capture that failed is never read as a screen
	// the other app does not have.
	status string
	// err says why a step failed, for the report's own record.
	err string
	// truncated records that a body or the page text hit a cap, so coverage
	// can say what was cut rather than silently present a short read.
	truncated bool
}

// a11yNode is one line of the accessibility tree as the report and the judge
// see it: role, accessible name, depth. Nothing else about the page travels.
type a11yNode struct {
	Role  string `json:"role"`
	Name  string `json:"name"`
	Depth int    `json:"depth"`
}

// ChromiumPath reports the browser a capture would start on this machine, or
// why there is none. Callers use it to tell "no browser installed" apart from a
// capture that ran and failed, without repeating the search themselves.
func ChromiumPath() (string, error) {
	return chromiumPath("")
}

// chromiumPath resolves the browser: the caller's override, then
// $SENTINEL_CHROMIUM, then the candidates chromiumCandidates lists.
//
// An explicit setting is trusted as given, so a path that only exists inside a
// wrapper's environment still works; the candidates are probed.
func chromiumPath(override string) (string, error) {
	if p := strings.TrimSpace(override); p != "" {
		return p, nil
	}
	if p := strings.TrimSpace(os.Getenv("SENTINEL_CHROMIUM")); p != "" {
		return p, nil
	}
	for _, cand := range chromiumCandidates() {
		if p, ok := resolveChromium(cand); ok {
			return p, nil
		}
	}
	return "", errors.New("lineup: no chromium found (install chromium or set SENTINEL_CHROMIUM)")
}

// chromiumCandidates is the ordered list a capture may start from: the names on
// PATH first, then the absolute installs a PATH lookup cannot see.
//
// macOS ships Chrome as an app bundle, so `google-chrome` is never a command
// there and the name-only search finds nothing; Linux packages usually do land
// on PATH, but a minimal image can still hold the binary outside it.
func chromiumCandidates() []string {
	return []string{
		"chromium",
		"chromium-browser",
		"google-chrome",
		"google-chrome-stable",
		"chrome",
		// macOS app bundles.
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
		// Linux absolute installs.
		"/usr/bin/chromium",
		"/usr/bin/google-chrome",
		"/snap/bin/chromium",
	}
}

// resolveChromium turns one candidate into a runnable path: a bare name is
// looked up on PATH, a path is used only when it is an executable file. A
// directory that happens to be named like a browser is not a browser.
func resolveChromium(cand string) (string, bool) {
	if strings.ContainsRune(cand, os.PathSeparator) {
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() || info.Mode().Perm()&0o111 == 0 {
			return "", false
		}
		return cand, true
	}
	p, err := exec.LookPath(cand)
	if err != nil {
		return "", false
	}
	return p, true
}

// sandboxOptions keeps Chrome's sandbox unless the machine cannot run it. The
// page being captured is hostile by assumption, so the sandbox is what stands
// between a renderer exploit and the user's account. As root, or inside a
// container, Chrome refuses to start with it and there is no unprivileged user
// for it to protect; those are the only cases this drops it.
func sandboxOptions() []chromedp.ExecAllocatorOption {
	if os.Geteuid() == 0 || inContainer() {
		return []chromedp.ExecAllocatorOption{chromedp.NoSandbox}
	}
	return nil
}

// inContainer reports whether this process runs inside a container, where
// Chrome's setuid/userns sandbox is usually unavailable.
func inContainer() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	if os.Getenv("container") != "" {
		return true
	}
	body, err := os.ReadFile("/proc/1/cgroup")
	if err != nil {
		return false
	}
	cg := string(body)
	return strings.Contains(cg, "docker") || strings.Contains(cg, "kubepods") ||
		strings.Contains(cg, "containerd") || strings.Contains(cg, "lxc")
}

// newTab opens one headless tab with its own allocator, so the whole browser is
// torn down when the flow ends. The context fails at construction if the browser
// cannot start, so there is nothing to return as an error.
func newTab(parent context.Context, path string) (context.Context, func()) {
	opts := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	opts = append(opts,
		chromedp.ExecPath(path),
		chromedp.Headless,
		chromedp.Flag("disable-gpu", true),
		chromedp.WindowSize(1280, 900),
	)
	opts = append(opts, sandboxOptions()...)
	actx, cancelAlloc := chromedp.NewExecAllocator(parent, opts...)
	tctx, cancelTab := chromedp.NewContext(actx)
	return tctx, func() { cancelTab(); cancelAlloc() }
}

// guardLog records the origins a flow was not allowed to reach. It is what
// coverage reports as "blocked", so a page that pulled data from somewhere
// else is visible rather than silently missing.
type guardLog struct {
	mu      sync.Mutex
	origins map[string]bool
}

// note records one refused URL's origin.
func (g *guardLog) note(raw string) {
	if g == nil {
		return
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return
	}
	origin := strings.ToLower(u.Scheme + "://" + u.Host)
	g.mu.Lock()
	if g.origins == nil {
		g.origins = map[string]bool{}
	}
	g.origins[origin] = true
	g.mu.Unlock()
}

// blocked returns the refused origins in sorted order.
func (g *guardLog) blocked() []string {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, 0, len(g.origins))
	for origin := range g.origins {
		out = append(out, origin)
	}
	sort.Strings(out)
	return out
}

// guardFlow confines the tab to one origin and keeps dialogs from stalling it:
// every request is checked against the flow's origin and failed when it reaches
// elsewhere, and any JavaScript dialog is dismissed. A suspect that frames the
// admin API at 127.0.0.1:7701 or redirects to a cloud metadata endpoint gets
// neither its bytes nor its screenshot into the report.
func guardFlow(tctx context.Context, origin string, log *guardLog) error {
	want, err := url.Parse(origin)
	if err != nil {
		return fmt.Errorf("lineup: guard %q: %w", origin, err)
	}
	if err := chromedp.Listen(tctx, func(ev any) {
		switch e := ev.(type) {
		case *fetch.EventRequestPaused:
			// The listener runs on the protocol reader, so the command is
			// answered off it; the browser waits for the answer either way.
			go answerRequest(tctx, want, e, log)
		case *page.EventJavascriptDialogOpening:
			go dismissDialog(tctx)
		}
	}); err != nil {
		return err
	}
	// Enabled after the listener is in place: a request is paused until it is
	// answered, so the first navigation depends on the listener already running.
	return chromedp.Do(tctx, chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		_, err := cdp.Call(ctx, t, fetch.Enable, fetch.EnableParams{})
		return err
	}))
}

// answerRequest continues a request that stays on the flow's origin and fails
// one that does not.
func answerRequest(ctx context.Context, want *url.URL, ev *fetch.EventRequestPaused, log *guardLog) {
	if ev.Request != nil && !sameOrigin(want, ev.Request.URL) {
		log.note(ev.Request.URL)
		_, _ = chromedp.Call(ctx, fetch.FailRequest, fetch.FailRequestParams{
			RequestID:   ev.RequestID,
			ErrorReason: network.ErrorReasonBlockedByClient,
		})
		return
	}
	_, _ = chromedp.Call(ctx, fetch.ContinueRequest, fetch.ContinueRequestParams{RequestID: ev.RequestID})
}

// dismissDialog closes an alert/confirm/prompt/beforeunload without letting the
// page act on it. Accepting a prompt or a beforeunload would let the page run
// code the flow did not ask for; a page that blocks on a dialog is captured
// with it dismissed.
func dismissDialog(ctx context.Context) {
	_ = chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		_, err := cdp.Call(ctx, t, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: false})
		return err
	}))
}

// sameOrigin compares a request URL with the flow's origin: scheme and host
// (which carries the port) must match, so a request to another port on the same
// machine is outside the flow too.
//
// data:, blob: and about: reach no network at all — they are inline images and
// in-memory documents the page already holds — so they are let through; failing
// them would break a page that draws its icons inline without containing anything.
func sameOrigin(want *url.URL, raw string) bool {
	got, err := url.Parse(raw)
	if err != nil {
		return false
	}
	switch strings.ToLower(got.Scheme) {
	case "data", "blob", "about":
		return true
	}
	return strings.EqualFold(got.Scheme, want.Scheme) && strings.EqualFold(got.Host, want.Host)
}

// navScript returns the top-navigation labels of the page: the first line of
// each interactive item inside <nav> (or <header> when the app has no nav).
// The name is what the click step looks for, so both sides are walked by the
// same rule.
const navScript = `(() => {
  const scope = document.querySelector('nav') || document.querySelector('header') || document.body;
  const items = [...scope.querySelectorAll('a, button, [role="tab"], [role="link"], [role="button"]')];
  const out = [];
  for (const el of items) {
    const label = (el.getAttribute('aria-label') || (el.innerText || '').trim().split('\n')[0] || '').trim();
    if (!label) continue;
    if (out.some((s) => s.toLowerCase() === label.toLowerCase())) continue;
    out.push(label);
    if (out.length >= 6) break;
  }
  return out;
})()`

// clickScript presses the control a step names, the way a person would: it finds
// the element by its accessible name (aria-label or first line of text) and
// dispatches the element's own click. It returns whether it found one, so a
// screen the app does not have is a missing capture rather than a silent no-op.
const clickScript = `(() => {
  const want = String(%s).trim().toLowerCase();
  const items = [...document.querySelectorAll('a, button, [role="tab"], [role="link"], [role="button"], [role="menuitem"]')];
  const name = (el) => ((el.getAttribute('aria-label') || '').trim().toLowerCase());
  const first = (el) => ((el.innerText || '').trim().split('\n')[0] || '').toLowerCase();
  const el = items.find((e) => name(e) === want || first(e) === want) ||
             items.find((e) => first(e).startsWith(want) || name(e).startsWith(want));
  if (!el) return false;
  el.scrollIntoView({block: 'center'});
  el.click();
  return true;
})()`

// captureFlow derives the flow from the original app: the home page, then one
// step per top-navigation item.
func captureFlow(ctx context.Context, appURL, chromium string) ([]FlowStep, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bin, err := chromiumPath(chromium)
	if err != nil {
		return nil, err
	}
	root, err := originOf(appURL)
	if err != nil {
		return nil, err
	}
	base, err := baseOf(appURL)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, browserTimeout)
	defer cancel()
	tctx, closeTab := newTab(ctx, bin)
	defer closeTab()
	if err := guardFlow(tctx, root, nil); err != nil {
		return nil, err
	}

	var labels []string
	if err := chromedp.Do(tctx,
		chromedp.Navigate(base+"/"),
		chromedp.Sleep(settleDelay),
		chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
			got, err := chromedp.Run(ctx, chromedp.Evaluate[[]string](navScript))
			if err != nil {
				return nil // a page with no scriptable nav is still a home-page flow
			}
			labels = got
			return nil
		}),
	); err != nil {
		return nil, err
	}

	flow := []FlowStep{{Name: "Home"}}
	for _, label := range labels {
		label = oneLine(label, 40)
		if label == "" || strings.EqualFold(label, "home") {
			continue
		}
		flow = append(flow, FlowStep{Name: label, Click: label})
		if len(flow) >= maxSteps {
			break
		}
	}
	return flow, nil
}

// runFlow walks steps on baseURL, capturing each step. The error is about the
// flow as a whole (no browser, no tab); a step that failed is recorded with its
// status, because one screen the app cannot show is a difference while a flow
// that captured nothing is a failure to look.
//
// docLog, when non-nil, collects the origins the guard refused; the report's
// coverage names them instead of pretending the page stood alone.
func runFlow(ctx context.Context, baseURL string, steps []FlowStep, chromium string, docLog *guardLog) ([]stepShot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bin, err := chromiumPath(chromium)
	if err != nil {
		return nil, err
	}
	root, err := originOf(baseURL)
	if err != nil {
		return nil, err
	}
	base, err := baseOf(baseURL)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, browserTimeout)
	defer cancel()
	tctx, closeTab := newTab(ctx, bin)
	defer closeTab()
	if err := guardFlow(tctx, root, docLog); err != nil {
		return nil, err
	}

	// One listener for the whole flow: chromedp calls it on the protocol reader,
	// so it only records events and the step fetches the bodies afterwards.
	// Document responses are kept even when their body is not decoded: the
	// status and the body hash are this step's provenance.
	type respEvent struct {
		id       network.RequestID
		status   int
		isDoc    bool
		captured bool
	}
	var mu sync.Mutex
	var events []respEvent
	if err := chromedp.Do(tctx,
		chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
			if _, err := cdp.Call(ctx, t, network.Enable, network.EnableParams{}); err != nil {
				return err
			}
			return chromedp.Listen(ctx, func(ev any) {
				rr, ok := ev.(*network.EventResponseReceived)
				if !ok || rr.Response == nil {
					return
				}
				isDoc := rr.Type == network.ResourceTypeDocument
				captured := capturedType(rr.Response.MimeType)
				if !isDoc && !captured {
					return
				}
				mu.Lock()
				if len(events) < maxPending {
					events = append(events, respEvent{id: rr.RequestID, status: int(rr.Response.Status), isDoc: isDoc, captured: captured})
				}
				mu.Unlock()
			})
		}),
	); err != nil {
		return nil, err
	}

	out := make([]stepShot, 0, len(steps))
	// The byte budget is for the whole flow, so a page that streams bodies on
	// every step is capped at 8 MiB in total rather than per step.
	budget := maxResponsesBytes
	for _, step := range steps {
		mu.Lock()
		from := len(events)
		mu.Unlock()

		shot, err := runStep(tctx, base, step)
		shot.name = step.Name
		if shot.at == "" {
			shot.at = time.Now().UTC().Format(time.RFC3339)
		}
		if err != nil {
			shot.status = stepStatusOf(err)
			shot.err = err.Error()
		}

		mu.Lock()
		ids := append([]respEvent(nil), events[from:]...)
		mu.Unlock()
		for _, ev := range ids {
			body, err := bodyOf(tctx, ev.id)
			if err != nil || len(body) == 0 {
				continue
			}
			if ev.isDoc && shot.httpStatus == 0 {
				shot.httpStatus = ev.status
				shot.bodySHA = sha256HexString(body)
			}
			if !ev.captured {
				continue
			}
			if len(shot.responses) >= maxResponsesPerStep || budget <= 0 {
				shot.truncated = true
				break
			}
			if len(body) > budget {
				body = body[:budget]
				shot.truncated = true
			}
			budget -= len(body)
			if len(body) == maxBodyBytes {
				shot.truncated = true
			}
			shot.responses = append(shot.responses, body)
		}
		if shot.status == "" {
			shot.status = stepOK
		}
		out = append(out, shot)
	}
	return out, nil
}

// sha256HexString hashes a captured body for the step's provenance.
func sha256HexString(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// stepStatusOf classifies a failed step: a control the flow asked for and the
// page did not have is missing_control, everything else is a capture error.
func stepStatusOf(err error) string {
	if errors.Is(err, errNoControl) {
		return stepMissingControl
	}
	return stepCaptureError
}

// bodyOf reads one response body. A body the browser no longer holds is simply
// not part of the evidence.
func bodyOf(ctx context.Context, id network.RequestID) ([]byte, error) {
	sctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	res, err := chromedp.Call(sctx, network.GetResponseBody, network.GetResponseBodyParams{RequestID: id})
	if err != nil {
		return nil, err
	}
	if len(res.Body) > maxBodyBytes {
		return res.Body[:maxBodyBytes], nil
	}
	return res.Body, nil
}

// capturedType reports whether a response's body is worth decoding: JSON and
// HTML are where a clone's data and markup end up. Images and scripts are not
// scanned for marks (a mark in a bundle is found by the folder walk instead).
func capturedType(mime string) bool {
	m := strings.ToLower(mime)
	return strings.Contains(m, "json") || strings.Contains(m, "html") ||
		strings.Contains(m, "text/plain") || strings.Contains(m, "xml")
}

// baseOf reduces an app URL to scheme://host plus its path with no trailing
// slash, which is where every step starts. A folder app served under /shop/ is
// compared at /shop/, and both sides are walked from the same starting point.
func baseOf(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("lineup: bad url %q", raw)
	}
	if _, err := originOf(raw); err != nil {
		return "", err
	}
	return u.Scheme + "://" + u.Host + strings.TrimRight(u.Path, "/"), nil
}

// runStep performs one step and captures it: navigate home, click the nav item
// if any, settle, then screenshot, accessibility tree, text and bodies.
func runStep(ctx context.Context, base string, step FlowStep) (stepShot, error) {
	sctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()

	if err := chromedp.Do(sctx, chromedp.Navigate(base+"/"), chromedp.Sleep(settleDelay)); err != nil {
		return stepShot{}, err
	}
	if step.Click != "" {
		quoted, err := json.Marshal(step.Click)
		if err != nil {
			return stepShot{}, err
		}
		found, err := chromedp.Run(sctx, chromedp.Evaluate[bool](fmt.Sprintf(clickScript, quoted)))
		if err != nil {
			return stepShot{}, err
		}
		// A missing control is a difference, not a browser failure: the caller
		// records the step as missing_control rather than as an error.
		if !found {
			return stepShot{}, fmt.Errorf("%w: step %q named %q", errNoControl, step.Name, step.Click)
		}
		if err := chromedp.Do(sctx, chromedp.Sleep(clickSettle)); err != nil {
			return stepShot{}, err
		}
	}

	var shot []byte
	if err := chromedp.Do(sctx, chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		res, err := cdp.Call(ctx, t, page.CaptureScreenshot, page.CaptureScreenshotParams{
			Format:      page.CaptureScreenshotFormatPng,
			FromSurface: new(true),
		})
		if err != nil {
			return err
		}
		shot = res.Data
		return nil
	})); err != nil {
		return stepShot{}, err
	}

	out := stepShot{png: shot}
	if err := chromedp.Do(sctx, chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		if _, err := cdp.Call(ctx, t, accessibility.Enable, cdp.Empty{}); err != nil {
			return nil
		}
		tree, err := cdp.Call(ctx, t, accessibility.GetFullAXTree, accessibility.GetFullAXTreeParams{})
		if err != nil {
			return nil // a page that exposes no tree is still captured by its pixels
		}
		out.nodes = flattenAX(tree.Nodes)
		return nil
	})); err != nil {
		return stepShot{}, err
	}

	var text string
	if err := chromedp.Do(sctx, chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		got, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.body ? document.body.innerText : ""`))
		if err != nil {
			return nil
		}
		text = got
		return nil
	})); err != nil {
		return stepShot{}, err
	}
	out.text = capText(text)
	out.at = time.Now().UTC().Format(time.RFC3339)
	if len(text) > maxTextBytes {
		out.truncated = true
	}
	return out, nil
}

// flattenAX turns the protocol's flat node list into role/name/depth lines in
// document order, skipping nodes that carry nothing comparable.
func flattenAX(tree []*accessibility.Node) []a11yNode {
	if len(tree) == 0 {
		return nil
	}
	children := map[accessibility.NodeID][]*accessibility.Node{}
	byID := map[accessibility.NodeID]*accessibility.Node{}
	var roots []*accessibility.Node
	for _, n := range tree {
		byID[n.NodeID] = n
	}
	for _, n := range tree {
		if n.ParentID == "" || byID[n.ParentID] == nil {
			roots = append(roots, n)
			continue
		}
		children[n.ParentID] = append(children[n.ParentID], n)
	}

	out := make([]a11yNode, 0, maxNodes)
	// walk carries depth as the number of ancestors that were themselves emitted.
	// Chrome wraps every <div> in ignored nodes, and counting those would report
	// a clone's markup style rather than its structure: two apps with the same
	// sidebar differ by two <div>s and would look unlike each other for it.
	var walk func(n *accessibility.Node, depth int)
	walk = func(n *accessibility.Node, depth int) {
		if len(out) >= maxNodes {
			return
		}
		childDepth := depth
		if !n.Ignored {
			role := roleName(n)
			name := oneLine(axString(n.Name), 120)
			// A generic container with no name is structure, not a feature: it
			// would add a line for every <div> and drown the tree the judge reads.
			if (role != "" && role != "generic" && role != "none") || name != "" {
				out = append(out, a11yNode{Role: role, Name: name, Depth: depth})
				childDepth = depth + 1
			}
		}
		for _, c := range children[n.NodeID] {
			walk(c, childDepth)
		}
	}
	for _, r := range roots {
		walk(r, 0)
	}
	return out
}

func roleName(n *accessibility.Node) string {
	if n.Role == nil {
		return ""
	}
	return axString(n.Role)
}

// axString reads an AXValue's string. The protocol sends the value as JSON, so
// it arrives quoted.
func axString(v *accessibility.Value) string {
	if v == nil || len(v.Value) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal([]byte(v.Value), &s); err == nil {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(string(v.Value))
}

// capText truncates page text at a rune boundary so a runaway DOM cannot make a
// report unreadable.
func capText(s string) string {
	if len(s) <= maxTextBytes {
		return s
	}
	r := []rune(s)
	keep := len(r) * maxTextBytes / len(s)
	if keep < 1 {
		keep = 1
	}
	return string(r[:keep])
}

// originOf reduces an app URL to scheme://host:port, so a step path always lands
// on the app and never follows an absolute link somewhere else. Only http and
// https are accepted: a file:// or ftp:// address is not an app to compare, and
// letting it through would point the flow at local files.
func originOf(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("lineup: bad url %q", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return "", fmt.Errorf("lineup: bad url %q: only http and https can be captured", raw)
	}
	return u.Scheme + "://" + u.Host, nil
}
