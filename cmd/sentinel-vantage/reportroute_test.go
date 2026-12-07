package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/store"
)

// jsonUnmarshal and itoa64 keep this file's imports small.
func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }

func TestReportRouteDownloadsSelfContainedHTML(t *testing.T) {
	core, st := newCore(t)
	ctx := context.Background()
	target := httptest.NewServer(vantageTarget())
	defer target.Close()
	app, err := st.CreateApp(ctx, store.App{Name: "Trade quote", Kind: "web", URL: target.URL})
	if err != nil {
		t.Fatal(err)
	}

	res, payload := call(t, core, http.MethodPost, "/api/vantage/run", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("start = %d (%s)", res.StatusCode, payload)
	}
	var started vantageStatus
	if err := jsonUnmarshal(payload, &started); err != nil {
		t.Fatal(err)
	}
	waitForRun(t, core, started.ID)

	req, err := http.NewRequest(http.MethodGet, core.URL+"/api/vantage/report?appId="+itoa64(app.ID)+"&runId="+started.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "127.0.0.1:7710"
	res2, err := core.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Body.Close()
	if res2.StatusCode != http.StatusOK {
		t.Fatalf("report = %d", res2.StatusCode)
	}
	if ct := res2.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("content type = %q", ct)
	}
	disp := res2.Header.Get("Content-Disposition")
	if !strings.Contains(disp, "attachment") || !strings.Contains(disp, ".html") {
		t.Errorf("disposition = %q", disp)
	}
	var body strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := res2.Body.Read(buf)
		body.Write(buf[:n])
		if err != nil {
			break
		}
	}
	page := body.String()
	if !strings.Contains(page, "Trade quote") {
		t.Error("the report does not name the app")
	}
	if strings.Contains(page, "<script") {
		t.Error("the report carries a script")
	}
}

func TestReportRouteRefusals(t *testing.T) {
	core, st := newCore(t)
	ctx := context.Background()
	app, err := st.CreateApp(ctx, store.App{Name: "a", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := st.CreateApp(ctx, store.App{Name: "b", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}

	if res, _ := call(t, core, http.MethodGet, "/api/vantage/report", nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("no appId = %d, want 400", res.StatusCode)
	}
	if res, _ := call(t, core, http.MethodGet, "/api/vantage/report?appId=999", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown app = %d, want 404", res.StatusCode)
	}
	if res, _ := call(t, core, http.MethodGet, "/api/vantage/report?appId="+itoa64(app.ID)+"&runId=nope", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown run = %d, want 404", res.StatusCode)
	}
	_ = other
}
