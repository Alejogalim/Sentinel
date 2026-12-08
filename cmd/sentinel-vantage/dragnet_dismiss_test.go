package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/store"
)

const (
	dismissAWSKey = "AKIAQ3ZT7MVRWPLNXK4B"
	dismissSKKey  = "sk-proj-AbCdEf1234GhIjKl5678MnOp"
)

// dismissFolder writes a source tree with two secrets, so a scan has two findings
// and a dismissal of one leaves the other.
func dismissFolder(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "config.js"), []byte("export const aws = \""+dismissAWSKey+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "model.js"), []byte("export const key = \""+dismissSKKey+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func dismissApp(t *testing.T, st *store.Store, name, root string) store.App {
	t.Helper()
	app, err := st.CreateApp(context.Background(), store.App{Name: name, Kind: "desktop", Root: root})
	if err != nil {
		t.Fatal(err)
	}
	return app
}

func dismissScan(t *testing.T, srv *httptest.Server, appID int64) dragnet.Report {
	t.Helper()
	res, body := call(t, srv, http.MethodPost, "/api/dragnet/scan", map[string]any{"appId": appID, "ai": false, "consent": false})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("scan: %d %s", res.StatusCode, body)
	}
	var rep dragnet.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

// dismissFinding is the finding a scan reported at file, if it reported one.
func dismissFinding(rep dragnet.Report, file string) (dragnet.Finding, bool) {
	for _, f := range rep.Findings {
		if f.Location.File == file {
			return f, true
		}
	}
	return dragnet.Finding{}, false
}

// storedFingerprint is the fingerprint of finding id as the store holds it. Read
// it before the finding is dismissed: a dismissed finding leaves the stored
// report. A scan response does not carry the value atoms a secret's fingerprint
// hashes, so a finding taken from one would name a different leak.
func storedFingerprint(t *testing.T, st *store.Store, appID int64, id string) string {
	t.Helper()
	rep, ok, err := st.LoadReport(context.Background(), appID)
	if err != nil || !ok {
		t.Fatalf("load stored report: ok=%v err=%v", ok, err)
	}
	for _, f := range rep.Findings {
		if f.ID == id {
			return dragnet.Fingerprint(f)
		}
	}
	t.Fatalf("stored report has no finding %s", id)
	return ""
}

func dismissPost(t *testing.T, srv *httptest.Server, path string, body any) (int, []byte) {
	t.Helper()
	res, b := call(t, srv, http.MethodPost, path, body)
	return res.StatusCode, b
}

// TestDragnetDismissStaysGoneAcrossScans: a dismissed finding leaves the stored
// report and the score, stays out of later scans, and returns only when restored.
func TestDragnetDismissStaysGoneAcrossScans(t *testing.T) {
	srv, st := newCore(t)
	ctx := context.Background()
	app := dismissApp(t, st, "Horus", dismissFolder(t))

	rep := dismissScan(t, srv, app.ID)
	aws, ok := dismissFinding(rep, "src/config.js")
	if !ok {
		t.Fatalf("scan found no finding in src/config.js: %+v", rep.Findings)
	}
	sk, ok := dismissFinding(rep, "src/model.js")
	if !ok {
		t.Fatalf("scan found no finding in src/model.js: %+v", rep.Findings)
	}
	fp := storedFingerprint(t, st, app.ID, aws.ID)

	code, body := dismissPost(t, srv, "/api/dragnet/dismiss", map[string]any{
		"appId": app.ID, "findingId": aws.ID, "reason": "  fixture key  ",
	})
	if code != http.StatusOK {
		t.Fatalf("dismiss: %d %s", code, body)
	}
	var got struct {
		Fingerprint string `json:"fingerprint"`
		Score       int    `json:"score"`
		Dismissed   int    `json:"dismissed"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Fingerprint != fp || got.Dismissed != 1 {
		t.Fatalf("dismiss response = %+v, want fingerprint %s and dismissed 1", got, fp)
	}
	surviving := rep
	surviving.Findings = []dragnet.Finding{sk}
	if want := dragnet.Assess(surviving).Score; got.Score != want {
		t.Fatalf("score = %d, want %d (scored from the surviving finding)", got.Score, want)
	}

	stored, ok, err := st.LoadReport(ctx, app.ID)
	if err != nil || !ok {
		t.Fatalf("load stored report: ok=%v err=%v", ok, err)
	}
	if _, still := dismissFinding(stored, "src/config.js"); still {
		t.Fatal("the stored report still holds the dismissed finding")
	}
	if stored.Score != got.Score {
		t.Fatalf("stored score = %d, response score = %d", stored.Score, got.Score)
	}

	rescan := dismissScan(t, srv, app.ID)
	if _, back := dismissFinding(rescan, "src/config.js"); back {
		t.Fatal("a later scan brought the dismissed finding back")
	}
	if _, kept := dismissFinding(rescan, "src/model.js"); !kept {
		t.Fatal("a later scan dropped a finding that was not dismissed")
	}
	if rescan.Score != got.Score {
		t.Fatalf("rescan score = %d, want %d", rescan.Score, got.Score)
	}

	res, list := call(t, srv, http.MethodGet, dismissedListPath(app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("list dismissed: %d %s", res.StatusCode, list)
	}
	var dismissed []store.Dismissal
	if err := json.Unmarshal(list, &dismissed); err != nil {
		t.Fatal(err)
	}
	if len(dismissed) != 1 || dismissed[0].Fingerprint != fp || dismissed[0].File != "src/config.js" ||
		dismissed[0].Reason != "fixture key" || dismissed[0].Category != dragnet.CatSecret {
		t.Fatalf("dismissed list = %+v", dismissed)
	}

	code, body = dismissPost(t, srv, "/api/dragnet/restore", map[string]any{"appId": app.ID, "fingerprint": fp})
	if code != http.StatusOK || !strings.Contains(string(body), `"restored":true`) || !strings.Contains(string(body), `"dismissed":0`) {
		t.Fatalf("restore: %d %s", code, body)
	}
	if code, _ = dismissPost(t, srv, "/api/dragnet/restore", map[string]any{"appId": app.ID, "fingerprint": fp}); code != http.StatusNotFound {
		t.Fatalf("restore twice: status %d, want 404", code)
	}

	back := dismissScan(t, srv, app.ID)
	if _, ok := dismissFinding(back, "src/config.js"); !ok {
		t.Fatal("the restored finding did not come back on the next scan")
	}
}

func TestDragnetDismissErrors(t *testing.T) {
	srv, st := newCore(t)
	app := dismissApp(t, st, "Horus", dismissFolder(t))
	rep := dismissScan(t, srv, app.ID)
	aws, _ := dismissFinding(rep, "src/config.js")

	cases := []struct {
		name string
		path string
		body any
		want int
	}{
		{"unknown app", "/api/dragnet/dismiss", map[string]any{"appId": 9999, "findingId": aws.ID}, http.StatusNotFound},
		{"finding not in report", "/api/dragnet/dismiss", map[string]any{"appId": app.ID, "findingId": "F-999"}, http.StatusNotFound},
		{"body is not an object", "/api/dragnet/dismiss", "not an object", http.StatusBadRequest},
		{"reason over 300 characters", "/api/dragnet/dismiss", map[string]any{"appId": app.ID, "findingId": aws.ID, "reason": strings.Repeat("é", 301)}, http.StatusBadRequest},
		{"restore unknown app", "/api/dragnet/restore", map[string]any{"appId": 9999, "fingerprint": "000000000000"}, http.StatusNotFound},
		{"restore without dismissal", "/api/dragnet/restore", map[string]any{"appId": app.ID, "fingerprint": "000000000000"}, http.StatusNotFound},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, body := dismissPost(t, srv, c.path, c.body)
			if code != c.want {
				t.Fatalf("status %d, want %d: %s", code, c.want, body)
			}
		})
	}

	if res, body := call(t, srv, http.MethodGet, dismissedListPath(app.ID), nil); res.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "[]" {
		t.Fatalf("list with no dismissals = %d %s, want 200 []", res.StatusCode, body)
	}
	if res, _ := call(t, srv, http.MethodGet, "/api/dragnet/dismissed?appId=9999", nil); res.StatusCode != http.StatusNotFound {
		t.Fatalf("list for unknown app: status %d, want 404", res.StatusCode)
	}
	if res, _ := call(t, srv, http.MethodGet, "/api/dragnet/dismissed", nil); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("list without appId: status %d, want 400", res.StatusCode)
	}
}

// TestDragnetDismissIsPerApp: dismissing a finding in one app leaves the same
// finding in another app's scans.
func TestDragnetDismissIsPerApp(t *testing.T) {
	srv, st := newCore(t)
	root := dismissFolder(t)
	a := dismissApp(t, st, "a", root)
	b := dismissApp(t, st, "b", root)

	aws, _ := dismissFinding(dismissScan(t, srv, a.ID), "src/config.js")
	if code, body := dismissPost(t, srv, "/api/dragnet/dismiss", map[string]any{"appId": a.ID, "findingId": aws.ID}); code != http.StatusOK {
		t.Fatalf("dismiss on a: %d %s", code, body)
	}
	if _, ok := dismissFinding(dismissScan(t, srv, b.ID), "src/config.js"); !ok {
		t.Fatal("app b lost a finding that was dismissed only in app a")
	}
}

// TestDragnetDismissedItemVerifiesClosed: a dismissed D- item has left the stored
// report, but verify still knows it and reports it closed, not unknown.
func TestDragnetDismissedItemVerifiesClosed(t *testing.T) {
	srv, st := newCore(t)
	ctx := context.Background()
	app := dismissApp(t, st, "Horus", dismissFolder(t))
	aws, _ := dismissFinding(dismissScan(t, srv, app.ID), "src/config.js")
	fp := storedFingerprint(t, st, app.ID, aws.ID)
	if code, body := dismissPost(t, srv, "/api/dragnet/dismiss", map[string]any{"appId": app.ID, "findingId": aws.ID}); code != http.StatusOK {
		t.Fatalf("dismiss: %d %s", code, body)
	}

	env := &mcpEnv{st: st, h: coreHandler(st, events.NewBus(), emptyFS{})}
	verdict, _, err := env.verifyDragnet(ctx, app, "D-"+fp, false)
	if err != nil {
		t.Fatalf("verify dismissed item: %v", err)
	}
	if verdict != "closed_pending_rotation" {
		t.Fatalf("verdict = %q, want closed_pending_rotation (a fixed secret, no build asked, rotation not attested)", verdict)
	}
}

func dismissedListPath(appID int64) string {
	return "/api/dragnet/dismissed?appId=" + strconv.FormatInt(appID, 10)
}

// TestDragnetDismissSourceIsRecorded: a dismissal records who made it, the user
// unless the body says "agent", and a source outside those two is refused.
func TestDragnetDismissSourceIsRecorded(t *testing.T) {
	srv, st := newCore(t)
	app := dismissApp(t, st, "Horus", dismissFolder(t))
	rep := dismissScan(t, srv, app.ID)
	aws, _ := dismissFinding(rep, "src/config.js")
	sk, _ := dismissFinding(rep, "src/model.js")
	awsFP := storedFingerprint(t, st, app.ID, aws.ID)
	skFP := storedFingerprint(t, st, app.ID, sk.ID)

	if code, body := dismissPost(t, srv, "/api/dragnet/dismiss", map[string]any{"appId": app.ID, "findingId": aws.ID, "reason": "fixture, not shipped", "source": "agent"}); code != http.StatusOK {
		t.Fatalf("agent dismiss: %d %s", code, body)
	}
	if code, body := dismissPost(t, srv, "/api/dragnet/dismiss", map[string]any{"appId": app.ID, "findingId": sk.ID}); code != http.StatusOK {
		t.Fatalf("user dismiss: %d %s", code, body)
	}
	if code, _ := dismissPost(t, srv, "/api/dragnet/dismiss", map[string]any{"appId": app.ID, "findingId": sk.ID, "source": "robot"}); code != http.StatusBadRequest {
		t.Fatalf("unknown source: status %d, want 400", code)
	}

	res, body := call(t, srv, http.MethodGet, dismissedListPath(app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("list: %d %s", res.StatusCode, body)
	}
	var got []store.Dismissal
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	sources := map[string]string{}
	for _, d := range got {
		sources[d.Fingerprint] = d.Source
	}
	if sources[awsFP] != store.DismissedByAgent || sources[skFP] != store.DismissedByUser {
		t.Errorf("sources = %v; want agent for %s and user for %s", sources, awsFP, skFP)
	}
}
