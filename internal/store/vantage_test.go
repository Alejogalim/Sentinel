package store

import (
	"context"
	"errors"
	"testing"
)

func TestVantageRunsRoundTrip(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	app, err := st.CreateApp(ctx, App{Name: "tradequote", Kind: "web", URL: "http://127.0.0.1:8080"})
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"target":"http://127.0.0.1:8080","findings":[{"id":"V-001"}]}`)
	id, err := st.SaveVantageRun(ctx, VantageRecord{
		AppID: app.ID, Target: "http://127.0.0.1:8080", Kind: "url",
		Score: 82, Findings: 1, Body: body,
	})
	if err != nil {
		t.Fatalf("SaveVantageRun: %v", err)
	}

	list, err := st.ListVantageRuns(ctx, app.ID, 0)
	if err != nil {
		t.Fatalf("ListVantageRuns: %v", err)
	}
	if len(list) != 1 || list[0].ID != id || list[0].Score != 82 || list[0].Findings != 1 {
		t.Fatalf("list = %+v, want one row id %d score 82 findings 1", list, id)
	}

	rec, err := st.LoadVantageRun(ctx, id)
	if err != nil {
		t.Fatalf("LoadVantageRun: %v", err)
	}
	if string(rec.Body) != string(body) {
		t.Errorf("body = %s, want %s", rec.Body, body)
	}

	// Deleting the app cascades to its runs: a removed target leaves no history.
	if err := st.DeleteApp(ctx, app.ID); err != nil {
		t.Fatalf("DeleteApp: %v", err)
	}
	if _, err := st.LoadVantageRun(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("LoadVantageRun after delete = %v, want ErrNotFound", err)
	}
}

func TestSaveVantageRunNeedsApp(t *testing.T) {
	st := newTestStore(t)
	if _, err := st.SaveVantageRun(context.Background(), VantageRecord{Body: []byte("{}")}); err == nil {
		t.Fatal("SaveVantageRun without an app = nil error, want invalid")
	}
}
