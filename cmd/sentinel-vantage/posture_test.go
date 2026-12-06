package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Alejogalim/sentinel/internal/posture"
	"github.com/Alejogalim/sentinel/internal/store"
)

func TestPostureRoutes(t *testing.T) {
	core, st := newCore(t)
	ctx := context.Background()
	app, err := st.CreateApp(ctx, store.App{Name: "pos", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}

	// Nothing measured yet: the routes answer, and say so.
	res, payload := call(t, core, http.MethodGet, fmt.Sprintf("/api/posture/%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("posture = %d (%s)", res.StatusCode, payload)
	}
	var snap posture.Snapshot
	if err := json.Unmarshal(payload, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Exposure != nil {
		t.Errorf("exposure = %v with nothing measured", *snap.Exposure)
	}
	if snap.Pressure == "" {
		t.Error("no pressure line")
	}

	// The list route covers every app.
	res, payload = call(t, core, http.MethodGet, "/api/posture", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("posture list = %d (%s)", res.StatusCode, payload)
	}
	var list []posture.Snapshot
	if err := json.Unmarshal(payload, &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].AppID != app.ID {
		t.Errorf("list = %+v", list)
	}

	// The timeline route answers, empty or not.
	res, payload = call(t, core, http.MethodGet, fmt.Sprintf("/api/posture/%d/timeline", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("timeline = %d (%s)", res.StatusCode, payload)
	}
	var entries []posture.TimelineEntry
	if err := json.Unmarshal(payload, &entries); err != nil {
		t.Fatal(err)
	}

	// An unknown app is a 404 on every posture route.
	for _, path := range []string{"/api/posture/999", "/api/posture/999/timeline"} {
		res, _ := call(t, core, http.MethodGet, path, nil)
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", path, res.StatusCode)
		}
	}
}

// A run makes the posture measurable, and the number is the run's own score.
func TestPostureFollowsARun(t *testing.T) {
	core, st := newCore(t)
	ctx := context.Background()
	app, err := st.CreateApp(ctx, store.App{Name: "pos", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(vantageTarget())
	defer target.Close()
	url := target.URL
	if _, err := st.UpdateApp(ctx, app.ID, store.AppPatch{URL: &url}); err != nil {
		t.Fatal(err)
	}

	start := runOnce(t, core, app.ID)
	_ = start

	res, payload := call(t, core, http.MethodGet, fmt.Sprintf("/api/posture/%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("posture = %d", res.StatusCode)
	}
	var snap posture.Snapshot
	if err := json.Unmarshal(payload, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Exposure == nil {
		t.Fatal("a run did not make the posture measurable")
	}
	if snap.Inputs.Attack == nil {
		t.Fatal("the attack input is missing")
	}
	if *snap.Exposure != snap.Inputs.Attack.Score {
		t.Errorf("exposure = %d, run score = %d: they must agree", *snap.Exposure, snap.Inputs.Attack.Score)
	}

	res, payload = call(t, core, http.MethodGet, fmt.Sprintf("/api/posture/%d/timeline", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("timeline = %d", res.StatusCode)
	}
	var entries []posture.TimelineEntry
	if err := json.Unmarshal(payload, &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 || entries[0].Kind != "attack" {
		t.Errorf("timeline = %+v, want the attack first", entries)
	}
}
