package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/store"
)

// verifiableApp is a target whose hardening can be turned on between runs, which
// is what a fix looks like from outside.
type verifiableApp struct {
	hardened bool
	srv      *httptest.Server
}

func newVerifiableApp(t *testing.T) *verifiableApp {
	t.Helper()
	a := &verifiableApp{}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.hardened {
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
			w.Header().Set("Permissions-Policy", "geolocation=()")
		}
		w.Write([]byte("<html><body>ok</body></html>"))
	}))
	t.Cleanup(a.srv.Close)
	return a
}

// runOnce starts a run and waits for it, through the real routes.
func runOnce(t *testing.T, core *httptest.Server, appID int64) vantageStatus {
	t.Helper()
	res, payload := call(t, core, http.MethodPost, "/api/vantage/run", map[string]any{"appId": appID})
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("start = %d (%s)", res.StatusCode, payload)
	}
	var started vantageStatus
	if err := json.Unmarshal(payload, &started); err != nil {
		t.Fatal(err)
	}
	return waitForRun(t, core, started.ID)
}

func TestVerifyClosesWhatTheFixRemoved(t *testing.T) {
	core, st := newCore(t)
	ctx := context.Background()
	app, err := st.CreateApp(ctx, store.App{Name: "v", Kind: "web", URL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	target := newVerifiableApp(t)
	if _, err := st.UpdateApp(ctx, app.ID, store.AppPatch{URL: &target.srv.URL}); err != nil {
		t.Fatal(err)
	}

	first := runOnce(t, core, app.ID)
	if len(first.Report.Findings) == 0 {
		t.Fatal("the run proved nothing to verify")
	}

	// Before the fix: the verdict is still_open.
	var heads []string
	for _, f := range first.Report.Findings {
		heads = append(heads, f.Fingerprint)
	}
	res, payload := call(t, core, http.MethodPost, "/api/vantage/verify", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("verify = %d (%s)", res.StatusCode, payload)
	}
	var before verifyResult
	if err := json.Unmarshal(payload, &before); err != nil {
		t.Fatal(err)
	}
	if len(before.Verdicts) != len(heads) {
		t.Fatalf("verdicts = %d, want %d", len(before.Verdicts), len(heads))
	}
	for _, v := range before.Verdicts {
		if v.Verdict != verdictStillOpen {
			t.Errorf("%s = %q before the fix, want still_open", v.Title, v.Verdict)
		}
	}
	if !strings.Contains(before.Summary, "Nothing closed") {
		t.Errorf("summary = %q", before.Summary)
	}

	// Apply the fix and verify again: the header finding closes.
	target.hardened = true
	res, payload = call(t, core, http.MethodPost, "/api/vantage/verify", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("verify = %d (%s)", res.StatusCode, payload)
	}
	var after verifyResult
	if err := json.Unmarshal(payload, &after); err != nil {
		t.Fatal(err)
	}
	var closed, open int
	for _, v := range after.Verdicts {
		switch v.Verdict {
		case verdictClosed:
			closed++
		case verdictStillOpen:
			open++
		}
	}
	if closed == 0 {
		t.Fatalf("the fix closed nothing: %+v", after.Verdicts)
	}
	if !strings.Contains(after.Summary, "closed") {
		t.Errorf("summary = %q", after.Summary)
	}

	// And the verdict is on the row, so the screen can show it.
	res, payload = call(t, core, http.MethodGet, fmt.Sprintf("/api/vantage/findings?appId=%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("findings = %d", res.StatusCode)
	}
	var rows []store.VantageFinding
	if err := json.Unmarshal(payload, &rows); err != nil {
		t.Fatal(err)
	}
	withVerdict := 0
	for _, r := range rows {
		if r.Verdict == verdictClosed {
			withVerdict++
		}
	}
	if withVerdict == 0 {
		t.Errorf("no row carries a closed verdict: %+v", rows)
	}
}

func TestVerifyRefusals(t *testing.T) {
	core, st := newCore(t)
	ctx := context.Background()
	app, err := st.CreateApp(ctx, store.App{Name: "v", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}
	folderOnly, err := st.CreateApp(ctx, store.App{Name: "f", Kind: "desktop", Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}

	// Nothing open to verify.
	res, payload := call(t, core, http.MethodPost, "/api/vantage/verify", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusConflict {
		t.Errorf("verify with no findings = %d, want 409 (%s)", res.StatusCode, payload)
	}

	// A folder-only app has no live surface to re-test.
	res, payload = call(t, core, http.MethodPost, "/api/vantage/verify", map[string]any{"appId": folderOnly.ID})
	if res.StatusCode != http.StatusConflict {
		t.Errorf("verify on a folder app = %d, want 409 (%s)", res.StatusCode, payload)
	}

	// An unknown fingerprint is refused rather than answered "closed".
	res, payload = call(t, core, http.MethodPost, "/api/vantage/verify",
		map[string]any{"appId": app.ID, "fingerprints": []string{"nope"}})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("verify unknown fingerprint = %d, want 400 (%s)", res.StatusCode, payload)
	}

	// An unknown app is a 404.
	res, _ = call(t, core, http.MethodPost, "/api/vantage/verify", map[string]any{"appId": 999})
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("verify unknown app = %d, want 404", res.StatusCode)
	}
}

func TestVerifyModeFollowsTheDeepestFinding(t *testing.T) {
	if got := verifyMode(nil); got != 0 {
		t.Errorf("verifyMode(nil) = %d", got)
	}
	if got := verifyMode([]store.VantageFinding{{Depth: 0}, {Depth: 1}}); got != 1 {
		t.Errorf("verifyMode = %d, want 1", got)
	}
	if got := verifyMode([]store.VantageFinding{{Depth: 2}, {Depth: 1}}); got != 2 {
		t.Errorf("verifyMode = %d, want 2", got)
	}
}

func TestVerifySummary(t *testing.T) {
	for _, c := range []struct {
		total, closed int
		want          string
	}{
		{3, 0, "Nothing closed"},
		{3, 3, "Every fix holds"},
		{3, 2, "2 of 3 closed"},
	} {
		if got := verifySummary(c.total, c.closed); !strings.Contains(got, c.want) {
			t.Errorf("verifySummary(%d,%d) = %q, want it to contain %q", c.total, c.closed, got, c.want)
		}
	}
}
