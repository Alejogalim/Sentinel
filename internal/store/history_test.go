package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

var historyT0 = time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)

// historyReport is a scan at at whose findings have the given severities.
func historyReport(at time.Time, sev ...dragnet.Severity) dragnet.Report {
	rep := dragnet.Report{Target: "tradequote", Kind: "folder", ScannedAt: at}
	for i, s := range sev {
		rep.Findings = append(rep.Findings, dragnet.Finding{
			ID: fmt.Sprintf("F-%d", i), Severity: s, Category: dragnet.CatLogic,
			Location: dragnet.Location{File: "src/lib/pricing.ts", Line: i + 1},
		})
	}
	return rep
}

func TestScanHistoryAppendsOnePointPerReportOldestFirst(t *testing.T) {
	s := newTestStore(t)
	app := dismissApp(t, s, "tradequote")
	ctx := context.Background()

	first := historyReport(historyT0, dragnet.Critical, dragnet.High)
	second := historyReport(historyT0.Add(time.Hour), dragnet.Low)
	if err := s.SaveReport(ctx, app.ID, first); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveReport(ctx, app.ID, second); err != nil {
		t.Fatal(err)
	}

	got, err := s.ListScans(ctx, app.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("points = %d, want 2", len(got))
	}
	if !got[0].ScannedAt.Equal(historyT0) || !got[1].ScannedAt.Equal(historyT0.Add(time.Hour)) {
		t.Fatalf("times = %v, %v; want oldest first", got[0].ScannedAt, got[1].ScannedAt)
	}
	want := scanPointOf(first)
	if got[0].Score != want.Score || got[0].Findings != 2 || got[0].Critical != 1 || got[0].High != 1 ||
		!equalIntPtr(got[0].Exposure, want.Exposure) || got[0].Model != want.Model || !got[0].ScannedAt.Equal(historyT0) {
		t.Fatalf("first point = %+v, want %+v", got[0], want)
	}
	if got[1].Score != scanPointOf(second).Score || got[1].Low != 1 || got[1].Findings != 1 {
		t.Fatalf("second point = %+v", got[1])
	}
}

// A verify rescan right after a scan stores the same numbers a moment later; that
// is one scan on the trend, not two.
func TestScanHistoryCollapsesRepeatWithinWindow(t *testing.T) {
	s := newTestStore(t)
	app := dismissApp(t, s, "tradequote")
	ctx := context.Background()

	if err := s.SaveReport(ctx, app.ID, historyReport(historyT0, dragnet.High)); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveReport(ctx, app.ID, historyReport(historyT0.Add(time.Second), dragnet.High)); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListScans(ctx, app.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[0].ScannedAt.Equal(historyT0) {
		t.Fatalf("points = %+v, want the original single point", got)
	}
}

// The same numbers a while later are a new scan: the trend shows that the app
// was scanned again and found the same things.
func TestScanHistoryKeepsRepeatAfterWindow(t *testing.T) {
	s := newTestStore(t)
	app := dismissApp(t, s, "tradequote")
	ctx := context.Background()

	if err := s.SaveReport(ctx, app.ID, historyReport(historyT0, dragnet.High)); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveReport(ctx, app.ID, historyReport(historyT0.Add(time.Minute), dragnet.High)); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListScans(ctx, app.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("points = %d, want 2", len(got))
	}
}

// The trend keeps the newest 200 points per app, and a read asks for at most 200.
func TestScanHistoryCapsAt200AndClampsLimit(t *testing.T) {
	s := newTestStore(t)
	app := dismissApp(t, s, "tradequote")
	ctx := context.Background()

	// Alternating one finding and none keeps every consecutive scan distinct.
	const saves = 205
	for i := range saves {
		var sev []dragnet.Severity
		if i%2 == 0 {
			sev = []dragnet.Severity{dragnet.Medium}
		}
		if err := s.SaveReport(ctx, app.ID, historyReport(historyT0.Add(time.Duration(i)*time.Minute), sev...)); err != nil {
			t.Fatal(err)
		}
	}

	all, err := s.ListScans(ctx, app.ID, 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 200 {
		t.Fatalf("points = %d, want 200", len(all))
	}
	if want := historyT0.Add(5 * time.Minute); !all[0].ScannedAt.Equal(want) {
		t.Fatalf("oldest kept = %v, want %v", all[0].ScannedAt, want)
	}
	if want := historyT0.Add((saves - 1) * time.Minute); !all[199].ScannedAt.Equal(want) {
		t.Fatalf("newest kept = %v, want %v", all[199].ScannedAt, want)
	}

	def, err := s.ListScans(ctx, app.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(def) != 30 || !def[29].ScannedAt.Equal(all[199].ScannedAt) {
		t.Fatalf("default read = %d points ending %v, want the newest 30", len(def), def[len(def)-1].ScannedAt)
	}
}

func TestScanHistoryEmptyIsNotNil(t *testing.T) {
	s := newTestStore(t)
	app := dismissApp(t, s, "tradequote")
	got, err := s.ListScans(context.Background(), app.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || len(got) != 0 {
		t.Fatalf("points = %#v, want an empty non-nil slice", got)
	}
}

func TestScanHistoryGoesWithTheApp(t *testing.T) {
	s := newTestStore(t)
	app := dismissApp(t, s, "tradequote")
	ctx := context.Background()
	if err := s.SaveReport(ctx, app.ID, historyReport(historyT0, dragnet.High)); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteApp(ctx, app.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM dragnet_scans`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("history rows after the app is deleted = %d, want 0", n)
	}
}
