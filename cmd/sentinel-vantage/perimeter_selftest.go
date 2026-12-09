package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
)

// selftestStep is one line of the self-test's answer.
type selftestStep struct {
	What   string `json:"what"`
	Result string `json:"result"`
	OK     bool   `json:"ok"`
}

// selftestResult is POST /api/perimeter/selftest's answer, also stored per app
// so overview can say "traffic bypasses Perimeter" without running a test.
type selftestResult struct {
	Pass           bool           `json:"pass"`
	ThroughGateway bool           `json:"throughGateway"`
	Bypass         bool           `json:"bypass"`
	FirstAction    string         `json:"firstAction"`
	RecordsAtStop  int            `json:"recordsAtStop"`
	MarksServed    int            `json:"marksServed"`
	DurationMs     int64          `json:"durationMs"`
	Steps          []selftestStep `json:"steps"`
}

// selftestUA is the browser string the test sends. It is distinctive on purpose:
// the gateway's own client list names the test's client with it.
const selftestUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) " +
	"Chrome/131.0.0.0 Safari/537.36 Sentinel-Selftest"

// selftestPageSize is what the pager asks for, matching the gateway's own page cap.
const selftestPageSize = 24

// handleSelftest runs the scripted client against the app's gateway and stores
// the answer. It proves the ladder the way a copier would: no cookies, a browser
// user agent, and a pager until the gateway refuses or serves 2× the budget.
func (a *perimeterAPI) handleSelftest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		App int64 `json:"app"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		a.writeErr(w, http.StatusBadRequest, err)
		return
	}
	app, ok := a.appByID(w, r, body.App)
	if !ok {
		return
	}
	target, ok := a.targetForApp(r, app)
	if !ok {
		a.writeErr(w, http.StatusBadRequest, errPerimeterNoTarget)
		return
	}
	admin, err := a.bridge.clientFor(target)
	if err != nil {
		a.writeErr(w, http.StatusBadRequest, err)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()

	var nonce struct {
		Nonce string `json:"nonce"`
	}
	if err := admin.jsonCall(ctx, http.MethodPost, "/selftest/nonce", nil, &nonce); err != nil {
		a.writeGatewayError(w, err)
		return
	}
	if strings.TrimSpace(nonce.Nonce) == "" {
		a.writeErr(w, http.StatusBadGateway, errors.New("the gateway did not return a self-test nonce"))
		return
	}
	var status perimeterStatus
	if err := admin.jsonCall(ctx, http.MethodGet, "/status", nil, &status); err != nil {
		a.writeGatewayError(w, err)
		return
	}

	result := runPerimeterSelftest(ctx, app, target, admin, nonce.Nonce, status)
	encoded, err := json.Marshal(result)
	if err != nil {
		a.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if err := a.st.SavePerimeterSelftest(r.Context(), app.ID, encoded, time.Now().UTC()); err != nil {
		a.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	a.writeJSON(w, http.StatusOK, result)
}

// runPerimeterSelftest is the scripted client.
func runPerimeterSelftest(ctx context.Context, app store.App, target store.PerimeterTarget, admin *perimeterClient, nonce string, status perimeterStatus) selftestResult {
	started := time.Now()
	res := selftestResult{ThroughGateway: true, Steps: []selftestStep{}}
	public := strings.TrimSpace(firstText(target.PublicURL, status.PublicURL))
	// A remote gateway that reports a loopback address is telling us about its
	// own machine, not about the one visitors reach: testing that address would
	// hammer whatever answers here. The exception is the same origin as the
	// admin address the target was packaged for (a gateway running locally).
	if target.Kind == "remote" && public != "" && isLoopbackURL(public) && !sameOrigin(public, target.AdminURL) {
		public = ""
	}
	if public == "" {
		res.ThroughGateway = false
		res.Steps = append(res.Steps, selftestStep{
			What:   "find the public address",
			Result: "Perimeter has no public URL set. Set public_url in perimeter.yaml on the server, or paste it in the setup card, then run the test again.",
		})
		res.DurationMs = time.Since(started).Milliseconds()
		return res
	}
	browser := selftestHTTPClient()

	// Step 1: a page, as a browser would ask for it.
	if resp, err := selftestGet(ctx, browser, strings.TrimSuffix(public, "/")+"/", nonce); err != nil {
		res.ThroughGateway = false
		res.Steps = append(res.Steps, selftestStep{What: "GET / through the gateway", Result: err.Error()})
	} else if !resp.marked {
		res.ThroughGateway = false
		res.Steps = append(res.Steps, selftestStep{What: "GET / through the gateway", Result: fmt.Sprintf("answered %d without X-Sentinel-Selftest-Ok: this address is not the gateway", resp.status)})
	} else {
		res.Steps = append(res.Steps, selftestStep{What: "GET / through the gateway", Result: fmt.Sprintf("answered %d with the self-test marker", resp.status), OK: true})
	}

	// Step 2: page through a JSON list route without cookies until the gateway
	// refuses, holds us, or we have asked for twice the session budget.
	listPath := selftestListPath(status)
	budget := status.Budget.RecordsPerSession
	if budget <= 0 {
		budget = 300
	}
	limit := 2 * budget
	records := 0
	refused := false
	refusal := ""
	stepWhat := fmt.Sprintf("pager %s", listPath)
	for page := 0; records < limit && page < 200; page++ {
		targetURL := strings.TrimSuffix(public, "/") + listPath + fmt.Sprintf("?limit=%d&offset=%d", selftestPageSize, records)
		resp, err := selftestGet(ctx, browser, targetURL, nonce)
		if err != nil {
			// A dead gateway and a tarpit look the same from here. Neither is
			// proof of protection, so the test says what it saw and fails.
			refusal = err.Error()
			res.Steps = append(res.Steps, selftestStep{What: stepWhat, Result: refusal + "; the test could not prove a stop"})
			break
		}
		if !resp.marked {
			res.ThroughGateway = false
			refusal = fmt.Sprintf("answered %d without the self-test marker", resp.status)
			res.Steps = append(res.Steps, selftestStep{What: stepWhat, Result: refusal + ": this address is not the gateway"})
			break
		}
		// Only a 429 or a marked 403 is the gateway refusing. Any other error
		// page is an upstream or config problem, not a stop.
		if resp.status == http.StatusTooManyRequests || resp.status == http.StatusForbidden {
			refused = true
			refusal = fmt.Sprintf("refused with %d", resp.status)
			res.Steps = append(res.Steps, selftestStep{What: stepWhat, Result: refusal + " after " + fmt.Sprint(records) + " records", OK: true})
			break
		}
		if resp.status >= 400 {
			refusal = fmt.Sprintf("answered %d: not a stop", resp.status)
			res.Steps = append(res.Steps, selftestStep{What: stepWhat, Result: refusal + " after " + fmt.Sprint(records) + " records"})
			break
		}
		rows := countJSONRecords(resp.body)
		if rows == 0 {
			refusal = "no JSON records at " + listPath
			res.Steps = append(res.Steps, selftestStep{What: stepWhat, Result: refusal + "; nothing to page through"})
			break
		}
		records += rows
	}
	if records >= limit && !refused {
		refusal = "the budget did not stop us"
		res.Steps = append(res.Steps, selftestStep{What: stepWhat, Result: fmt.Sprintf("asked for %d records (2× the %d budget) without a refusal", records, budget)})
	}

	// The gateway's own client record is what confirms a stop: it can name the
	// action that fired and the marks served, and it is the proof the screen
	// claims. No row means nothing was shown.
	res.RecordsAtStop = records
	res.FirstAction = firstText(refusal, "none")
	rowFound := false
	confirmedStop := false
	if clients := selftestClients(ctx, admin); clients != nil {
		for _, c := range clients.Clients {
			if c.UA != selftestUA && c.State != "selftest" {
				continue
			}
			rowFound = true
			res.MarksServed = c.MarksServed
			if c.Records > res.RecordsAtStop {
				res.RecordsAtStop = c.Records
			}
			if len(c.Why) > 0 {
				res.FirstAction = c.Why[0]
			}
			confirmedStop = c.State == "stopped"
			break
		}
	}
	switch {
	case !rowFound:
		res.Steps = append(res.Steps, selftestStep{What: "check the gateway's client list", Result: "the gateway did not list the self-test client, so the stop could not be confirmed"})
	case confirmedStop:
		res.Steps = append(res.Steps, selftestStep{What: "check the gateway's client list", Result: "the gateway reports this self-test client as stopped", OK: true})
	default:
		res.Steps = append(res.Steps, selftestStep{What: "check the gateway's client list", Result: "the gateway does not report this self-test client as stopped"})
	}

	// Step 3: the app's own address, with the same nonce. If it answers and does
	// not carry the marker, traffic is not going through Perimeter.
	if appURL := strings.TrimSuffix(strings.TrimSpace(app.URL), "/"); appURL != "" && !sameOrigin(appURL, public) {
		resp, err := selftestGet(ctx, browser, appURL+"/", nonce)
		switch {
		case err != nil:
			res.Steps = append(res.Steps, selftestStep{What: "GET the app directly", Result: "the app did not answer directly: " + err.Error()})
		case resp.marked:
			res.Steps = append(res.Steps, selftestStep{What: "GET the app directly", Result: "the answer came from the gateway", OK: true})
		default:
			res.Bypass = true
			res.Steps = append(res.Steps, selftestStep{What: "GET the app directly", Result: fmt.Sprintf("answered %d without the gateway's marker: this address bypasses Perimeter", resp.status)})
		}
	}

	// A pass needs the gateway's own row: either it stopped this client or it
	// served it a marked record. A 429 we think we saw is not enough.
	res.Pass = res.ThroughGateway && rowFound && (confirmedStop || res.MarksServed > 0)
	res.DurationMs = time.Since(started).Milliseconds()
	return res
}

// selftestListPath is the first JSON list route the gateway knows: a configured
// api route, else an /api-prefixed one, else /api/.
func selftestListPath(status perimeterStatus) string {
	fallback := ""
	for _, r := range status.Routes {
		prefix := strings.TrimSpace(r.Prefix)
		if !strings.HasPrefix(prefix, "/") || prefix == "/" {
			continue
		}
		if r.Mode == "api" {
			return prefix
		}
		if fallback == "" && strings.Contains(prefix, "/api") {
			fallback = prefix
		}
	}
	if fallback != "" {
		return fallback
	}
	return "/api/"
}

// selftestClients reads the gateway's client list, including the hidden
// self-test clients; nil means the list was unavailable and nothing is claimed.
func selftestClients(ctx context.Context, admin *perimeterClient) *perimeterClients {
	ctx, cancel := context.WithTimeout(ctx, perimeterAdminTimeout)
	defer cancel()
	var clients perimeterClients
	if err := admin.jsonCall(ctx, http.MethodGet, "/clients?window=15m&all=1", nil, &clients); err != nil {
		return nil
	}
	return &clients
}

// selftestResponse is what one scripted request saw.
type selftestResponse struct {
	status int
	marked bool
	body   []byte
}

// selftestHTTPClient is a browser-shaped client with no cookie jar: a copier
// arrives without cookies, and the test must too.
func selftestHTTPClient() *http.Client {
	return &http.Client{Timeout: 10 * time.Second}
}

// selftestGet sends one labelled request.
func selftestGet(ctx context.Context, client *http.Client, target, nonce string) (selftestResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return selftestResponse{}, err
	}
	req.Header.Set("User-Agent", selftestUA)
	req.Header.Set("Accept", "application/json, text/html;q=0.9")
	req.Header.Set("X-Sentinel-Selftest", nonce)
	res, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "timeout") {
			return selftestResponse{}, fmt.Errorf("no answer in %s", 10*time.Second)
		}
		return selftestResponse{}, fmt.Errorf("cannot reach %s", requestHost(target))
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 2<<20))
	return selftestResponse{
		status: res.StatusCode,
		marked: res.Header.Get("X-Sentinel-Selftest-Ok") == "1",
		body:   body,
	}, nil
}

// requestHost names a URL's host for an error sentence.
func requestHost(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

// sameOrigin reports whether two URLs share scheme and host.
func sameOrigin(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil {
		return false
	}
	return ua.Scheme == ub.Scheme && ua.Host == ub.Host
}

// countJSONRecords counts the rows in a list answer: an array, or the first array
// inside an object. A body that is not JSON counts as no rows, which the caller
// reports rather than guessing.
func countJSONRecords(body []byte) int {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return 0
	}
	switch typed := v.(type) {
	case []any:
		return len(typed)
	case map[string]any:
		for _, value := range typed {
			if rows, ok := value.([]any); ok {
				return len(rows)
			}
		}
	}
	return 0
}
