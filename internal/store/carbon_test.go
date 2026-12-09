package store

import (
	"context"
	"errors"
	"testing"
)

// TestCarbonPlanRoundTrip covers the plan: absent until Scan writes one, then
// returned verbatim, then replaced by the next scan.
func TestCarbonPlanRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	app, err := s.CreateApp(ctx, App{Name: "carbon-plan", Kind: "web", Root: "/tmp/plan"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	if _, ok, err := s.CarbonPlan(ctx, app.ID); err != nil || ok {
		t.Fatalf("empty CarbonPlan: ok=%v err=%v, want false/nil", ok, err)
	}

	first := []byte(`{"appId":1,"summary":"first"}`)
	if err := s.SaveCarbonPlan(ctx, app.ID, first); err != nil {
		t.Fatalf("SaveCarbonPlan: %v", err)
	}
	got, ok, err := s.CarbonPlan(ctx, app.ID)
	if err != nil || !ok {
		t.Fatalf("CarbonPlan after save: ok=%v err=%v", ok, err)
	}
	if string(got) != string(first) {
		t.Fatalf("CarbonPlan = %s, want %s", got, first)
	}

	second := []byte(`{"appId":1,"summary":"second"}`)
	if err := s.SaveCarbonPlan(ctx, app.ID, second); err != nil {
		t.Fatalf("SaveCarbonPlan second: %v", err)
	}
	got, ok, err = s.CarbonPlan(ctx, app.ID)
	if err != nil || !ok {
		t.Fatalf("CarbonPlan second: ok=%v err=%v", ok, err)
	}
	if string(got) != string(second) {
		t.Fatalf("CarbonPlan after second save = %s, want %s", got, second)
	}
}

// TestCarbonMeasurementsOldestFirst is the history contract: every measurement
// appends, reads back oldest first, and a limit takes the oldest, never the
// newest, because a before/after pair is read from the start.
func TestCarbonMeasurementsOldestFirst(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	app, err := s.CreateApp(ctx, App{Name: "carbon-measure", Kind: "web", Root: "/tmp/measure"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	rows, err := s.CarbonMeasurements(ctx, app.ID, 0)
	if err != nil {
		t.Fatalf("CarbonMeasurements empty: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("CarbonMeasurements before saves = %d rows, want 0", len(rows))
	}

	for i, commit := range []string{"aaa", "bbb", ""} {
		body := []byte(`{"exposure":` + string(rune('0'+i)) + `}`)
		if _, err := s.SaveCarbonMeasurement(ctx, app.ID, commit, body); err != nil {
			t.Fatalf("SaveCarbonMeasurement %d: %v", i, err)
		}
	}

	rows, err = s.CarbonMeasurements(ctx, app.ID, 0)
	if err != nil {
		t.Fatalf("CarbonMeasurements: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("CarbonMeasurements = %d rows, want 3", len(rows))
	}
	wantCommits := []string{"aaa", "bbb", ""}
	for i, want := range wantCommits {
		if rows[i].Commit != want {
			t.Fatalf("row %d commit = %q, want %q", i, rows[i].Commit, want)
		}
		if rows[i].ID == 0 || rows[i].Created.IsZero() {
			t.Fatalf("row %d has no id or created: %+v", i, rows[i])
		}
		if rows[i].AppID != app.ID {
			t.Fatalf("row %d app = %d, want %d", i, rows[i].AppID, app.ID)
		}
	}
	if string(rows[2].Body) != `{"exposure":2}` {
		t.Fatalf("row 2 body = %s", rows[2].Body)
	}

	limited, err := s.CarbonMeasurements(ctx, app.ID, 2)
	if err != nil {
		t.Fatalf("CarbonMeasurements limited: %v", err)
	}
	if len(limited) != 2 || limited[0].Commit != "aaa" || limited[1].Commit != "bbb" {
		t.Fatalf("limited = %+v, want the two oldest", limited)
	}
}

// TestCarbonVerificationLatest is the verification contract: SaveCarbonVerification
// appends, CarbonVerification answers with the newest, and no run is not an error.
func TestCarbonVerificationLatest(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	app, err := s.CreateApp(ctx, App{Name: "carbon-verify", Kind: "desktop", Root: "/tmp/verify"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	if _, ok, err := s.CarbonVerification(ctx, app.ID); err != nil || ok {
		t.Fatalf("empty CarbonVerification: ok=%v err=%v, want false/nil", ok, err)
	}
	if _, err := s.SaveCarbonVerification(ctx, app.ID, []byte(`{"ok":false}`)); err != nil {
		t.Fatalf("SaveCarbonVerification: %v", err)
	}
	if _, err := s.SaveCarbonVerification(ctx, app.ID, []byte(`{"ok":true}`)); err != nil {
		t.Fatalf("SaveCarbonVerification second: %v", err)
	}
	got, ok, err := s.CarbonVerification(ctx, app.ID)
	if err != nil || !ok {
		t.Fatalf("CarbonVerification: ok=%v err=%v", ok, err)
	}
	if string(got) != `{"ok":true}` {
		t.Fatalf("CarbonVerification = %s, want the latest body", got)
	}
}

// TestCarbonRowsCascadeDelete proves deleting an app takes its plan,
// measurements and verifications with it: those rows mean nothing without it.
func TestCarbonRowsCascadeDelete(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	app, err := s.CreateApp(ctx, App{Name: "carbon-cascade", Kind: "web", Root: "/tmp/cascade"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	other, err := s.CreateApp(ctx, App{Name: "carbon-other", Kind: "web", Root: "/tmp/other"})
	if err != nil {
		t.Fatalf("CreateApp other: %v", err)
	}

	if err := s.SaveCarbonPlan(ctx, app.ID, []byte(`{"summary":"x"}`)); err != nil {
		t.Fatalf("SaveCarbonPlan: %v", err)
	}
	if _, err := s.SaveCarbonMeasurement(ctx, app.ID, "abc", []byte(`{"exposure":40}`)); err != nil {
		t.Fatalf("SaveCarbonMeasurement: %v", err)
	}
	if _, err := s.SaveCarbonVerification(ctx, app.ID, []byte(`{"ok":true}`)); err != nil {
		t.Fatalf("SaveCarbonVerification: %v", err)
	}
	if err := s.SaveCarbonPlan(ctx, other.ID, []byte(`{"summary":"keep"}`)); err != nil {
		t.Fatalf("SaveCarbonPlan other: %v", err)
	}

	if err := s.DeleteApp(ctx, app.ID); err != nil {
		t.Fatalf("DeleteApp: %v", err)
	}

	if _, ok, err := s.CarbonPlan(ctx, app.ID); err != nil || ok {
		t.Fatalf("CarbonPlan after delete: ok=%v err=%v, want false/nil", ok, err)
	}
	rows, err := s.CarbonMeasurements(ctx, app.ID, 0)
	if err != nil {
		t.Fatalf("CarbonMeasurements after delete: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("CarbonMeasurements after delete = %d rows, want 0", len(rows))
	}
	if _, ok, err := s.CarbonVerification(ctx, app.ID); err != nil || ok {
		t.Fatalf("CarbonVerification after delete: ok=%v err=%v, want false/nil", ok, err)
	}
	if _, ok, err := s.CarbonPlan(ctx, other.ID); err != nil || !ok {
		t.Fatalf("other app plan after delete: ok=%v err=%v, want true/nil", ok, err)
	}
}

// TestCarbonValidation pins the requests the schema rejects: no app, no body.
// The app must exist, because the foreign key is what keeps rows honest.
func TestCarbonValidation(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	app, err := s.CreateApp(ctx, App{Name: "carbon-invalid", Kind: "web", Root: "/tmp/invalid"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	if err := s.SaveCarbonPlan(ctx, 0, []byte(`{}`)); err == nil {
		t.Fatal("SaveCarbonPlan with no app returned nil")
	} else {
		var invalid InvalidError
		if !errors.As(err, &invalid) {
			t.Fatalf("SaveCarbonPlan with no app = %T %v, want InvalidError", err, err)
		}
	}
	if err := s.SaveCarbonPlan(ctx, app.ID, nil); err == nil {
		t.Fatal("SaveCarbonPlan with no body returned nil")
	}
	if _, err := s.SaveCarbonMeasurement(ctx, app.ID, "", nil); err == nil {
		t.Fatal("SaveCarbonMeasurement with no body returned nil")
	}
	if _, err := s.SaveCarbonVerification(ctx, 0, []byte(`{}`)); err == nil {
		t.Fatal("SaveCarbonVerification with no app returned nil")
	}
	if _, err := s.SaveCarbonMeasurement(ctx, 9999, "", []byte(`{}`)); err == nil {
		t.Fatal("SaveCarbonMeasurement for a missing app returned nil; foreign key not enforced")
	}
}
