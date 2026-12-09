package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/lineup"
	"github.com/Alejogalim/sentinel/internal/mcp"
	"github.com/Alejogalim/sentinel/internal/store"
)

// lineupTestApp is one app with a source folder and a dead address, the shape
// most case tests need.
func lineupTestApp(t *testing.T, st *store.Store, name string) store.App {
	t.Helper()
	app, err := st.CreateApp(context.Background(), store.App{Name: name, Kind: "web", URL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	return app
}

// TestLineupCaseCreateAndDedup: the same suspect pressed twice is one case.
func TestLineupCaseCreateAndDedup(t *testing.T) {
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	srv, st := newCore(t)
	app := lineupTestApp(t, st, "case-app")

	res, body := call(t, srv, http.MethodPost, "/api/lineup/cases", map[string]any{
		"appId": app.ID, "suspect": map[string]string{"url": "https://copy.example.com"},
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d: %s", res.StatusCode, body)
	}
	var created lineupCaseRow
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == 0 || created.Status != lineupStatusOpen || created.Source != lineupSourceManual {
		t.Fatalf("created case = %+v", created)
	}
	if created.Suspect.URL != "https://copy.example.com" {
		t.Errorf("suspect url = %q", created.Suspect.URL)
	}
	if created.Title == "" {
		t.Error("the case has no title")
	}

	res, body = call(t, srv, http.MethodPost, "/api/lineup/cases", map[string]any{
		"appId": app.ID, "suspect": map[string]string{"url": "https://copy.example.com"},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("dedup status = %d: %s", res.StatusCode, body)
	}
	var again lineupCaseRow
	if err := json.Unmarshal(body, &again); err != nil {
		t.Fatal(err)
	}
	if again.ID != created.ID {
		t.Fatalf("second create made case %d, want %d", again.ID, created.ID)
	}

	res, body = call(t, srv, http.MethodGet, "/api/lineup/cases?app="+testID(app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("list status = %d: %s", res.StatusCode, body)
	}
	var rows []lineupCaseRow
	if err := json.Unmarshal(body, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != created.ID {
		t.Fatalf("rows = %+v", rows)
	}

	// The detail carries the lists and the marks preview the form shows.
	res, body = call(t, srv, http.MethodGet, "/api/lineup/cases/"+testID(created.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("detail status = %d: %s", res.StatusCode, body)
	}
	var detail lineupCaseDetail
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Reports == nil || detail.NoticeRows == nil || detail.Notes == nil {
		t.Errorf("detail lists are not arrays: %+v", detail)
	}
	if detail.Marks.Marks != 0 {
		t.Errorf("marksSearched = %+v, want none", detail.Marks)
	}

	// A missing suspect is a 400, not an empty case.
	if res, _ = call(t, srv, http.MethodPost, "/api/lineup/cases", map[string]any{"appId": app.ID}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("empty suspect status = %d, want 400", res.StatusCode)
	}

	// The case folder belongs to the case: deleting it removes what an agent
	// fetched there, not only the rows.
	if err := os.MkdirAll(lineupCaseDir(created.ID), 0o700); err != nil {
		t.Fatal(err)
	}
	// Delete removes the case.
	res, body = call(t, srv, http.MethodDelete, "/api/lineup/cases/"+testID(created.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("delete status = %d: %s", res.StatusCode, body)
	}
	if _, err := os.Stat(lineupCaseRoot(created.ID)); !os.IsNotExist(err) {
		t.Errorf("case folder survived delete: %v", err)
	}
	if res, _ = call(t, srv, http.MethodGet, "/api/lineup/cases/"+testID(created.ID), nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("deleted case status = %d, want 404", res.StatusCode)
	}
}

// TestLineupRunDecodeOnlyFindsStrongMark: a folder carrying a record mark is
// proof, with screens not compared and no browser started.
func TestLineupRunDecodeOnlyFindsStrongMark(t *testing.T) {
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	srv, st := newCore(t)
	ctx := context.Background()
	app := lineupTestApp(t, st, "decoded")
	const mark = "REC-7F3K-9QZ2"
	if err := st.SaveCanaries(ctx, app.ID, []store.Canary{{Value: mark, Kind: "record"}}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "orders.json"), []byte(`{"id":"`+mark+`","total":42}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// The form's preview names how much a comparison would search.
	res, body := call(t, srv, http.MethodGet, "/api/lineup/marks?app="+testID(app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("marks status = %d: %s", res.StatusCode, body)
	}
	var marks struct {
		Marks  int `json:"marks"`
		Strong int `json:"strong"`
		Apps   []struct {
			Name  string `json:"name"`
			Count int    `json:"count"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(body, &marks); err != nil {
		t.Fatal(err)
	}
	if marks.Marks != 1 || marks.Strong != 1 || len(marks.Apps) != 1 || marks.Apps[0].Count != 1 {
		t.Fatalf("marks preview = %+v, want 1 strong of 1 for one app", marks)
	}

	res, body = call(t, srv, http.MethodPost, "/api/lineup/run", map[string]any{
		"appId": app.ID, "suspect": map[string]string{"root": dir},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("run status = %d: %s", res.StatusCode, body)
	}
	var rep lineup.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Verdict.Strength != lineup.StrengthProof {
		t.Fatalf("strength = %q, want proof (hits %d)", rep.Verdict.Strength, len(rep.Tripwire.Hits))
	}
	if len(rep.Tripwire.Hits) == 0 {
		t.Error("no mark was found in the planted folder")
	}
	if len(rep.Steps) != 0 {
		t.Errorf("decode-only run captured %d steps", len(rep.Steps))
	}
	if rep.CaseID == 0 {
		t.Error("the report is not tied to a case")
	}

	// The desk reads the case's strength from the row the run updated.
	res, body = call(t, srv, http.MethodGet, "/api/lineup/cases/"+testID(rep.CaseID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("case status = %d: %s", res.StatusCode, body)
	}
	var detail lineupCaseDetail
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Strength != string(lineup.StrengthProof) {
		t.Errorf("case strength = %q, want proof", detail.Strength)
	}
	if len(detail.Reports) != 1 || detail.LastReport == nil || detail.LastReport.ID != rep.ID {
		t.Errorf("case reports = %+v, last = %+v", detail.Reports, detail.LastReport)
	}
	if detail.Marks.Strong != 1 || detail.Marks.Marks != 1 {
		t.Errorf("marksSearched = %+v, want 1 strong of 1", detail.Marks)
	}

	// Running the same case again keeps one case and adds a report to it.
	res, body = call(t, srv, http.MethodPost, "/api/lineup/run", map[string]any{"caseId": rep.CaseID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("case run status = %d: %s", res.StatusCode, body)
	}
}

// TestLineupPendingOmitsCases: a Lineup case is never part of "Protect
// everything". The unified launcher must not offer an L- item beside other
// work, because the launch route works one case per session on its own.
func TestLineupPendingOmitsCases(t *testing.T) {
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	srv, st := newCore(t)
	ctx := context.Background()
	app := lineupTestApp(t, st, "pending")
	cs, err := st.CreateLineupCase(ctx, store.LineupCase{
		AppID: app.ID, Title: "Copy of pending: https://copy.example.com",
		SuspectURL: "https://copy.example.com", Source: lineupSourceManual, Status: lineupStatusOpen,
	})
	if err != nil {
		t.Fatal(err)
	}
	strength := string(lineup.StrengthSupport)
	if _, err := st.UpdateLineupCase(ctx, cs.ID, store.LineupCasePatch{Strength: &strength}); err != nil {
		t.Fatal(err)
	}

	res, body := call(t, srv, http.MethodGet, "/api/agent/pending?appId="+testID(app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("pending status = %d: %s", res.StatusCode, body)
	}
	var out struct {
		Items []pendingItem `json:"items"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	for _, item := range out.Items {
		if item.Section == "lineup" || strings.HasPrefix(item.ID, "L-") {
			t.Fatalf("pending offers Lineup work: %+v", item)
		}
	}
}

// TestLineupAgentLaunchDryRun: an L- item answers the case's prompt, which names
// the case folder and the tools the session can call.
func TestLineupAgentLaunchDryRun(t *testing.T) {
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	srv, st := newCore(t)
	ctx := context.Background()
	app := lineupTestApp(t, st, "agent-app")
	cs, err := st.CreateLineupCase(ctx, store.LineupCase{
		AppID: app.ID, SuspectURL: "https://copy.example.com", Source: lineupSourceManual, Status: lineupStatusOpen,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, body := call(t, srv, http.MethodPost, "/api/agent/launch", map[string]any{
		"appId": app.ID, "items": []string{"L-" + testID(cs.ID)}, "agent": "claude", "dryRun": true,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("launch status = %d: %s", res.StatusCode, body)
	}
	var out struct {
		Prompt   string   `json:"prompt"`
		Sections []string `json:"sections"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Sections) != 1 || out.Sections[0] != "lineup" {
		t.Errorf("sections = %v", out.Sections)
	}
	for _, want := range []string{
		"Lineup case " + testID(cs.ID),
		"L-" + testID(cs.ID),
		"copy.example.com",
		"lineup_compare",
		"lineup_note",
		"lineup_host",
		"lineup_draft_notice",
		lineupCaseDir(cs.ID),
	} {
		if !strings.Contains(out.Prompt, want) {
			t.Errorf("prompt does not mention %q", want)
		}
	}
	// The case folder exists, because the prompt tells the agent to work in it.
	if fi, err := os.Stat(lineupCaseDir(cs.ID)); err != nil || !fi.IsDir() {
		t.Errorf("case folder was not created: %v", err)
	}

	// Work one case per session: mixing it with another section is refused.
	res, body = call(t, srv, http.MethodPost, "/api/agent/launch", map[string]any{
		"appId": app.ID, "items": []string{"L-" + testID(cs.ID), "D-1"}, "agent": "claude", "dryRun": true,
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("mixed items status = %d: %s", res.StatusCode, body)
	}
}

// TestMCPLineupCompareRefusesOutsideCaseDir: the comparison reads only the case
// folder or the case's own suspect folder, never the rest of the disk, and a
// symlink out of the case is refused too.
func TestMCPLineupCompareRefusesOutsideCaseDir(t *testing.T) {
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	_, st := newCore(t)
	ctx := context.Background()
	app := lineupTestApp(t, st, "mcp-case")
	cs, err := st.CreateLineupCase(ctx, store.LineupCase{
		AppID: app.ID, SuspectURL: "https://copy.example.com", Source: lineupSourceManual, Status: lineupStatusOpen,
	})
	if err != nil {
		t.Fatal(err)
	}
	env := &mcpEnv{st: st}
	args := func(dir string) json.RawMessage {
		b, _ := json.Marshal(map[string]any{"caseId": cs.ID, "suspectDir": dir})
		return b
	}

	outside := t.TempDir()
	_, err = env.toolLineupCompare(ctx, args(outside))
	var te *mcp.ToolError
	if !errors.As(err, &te) || te.Code != "invalid_input" {
		t.Fatalf("outside dir error = %v, want invalid_input", err)
	}

	// A symlink inside the case folder that points outside is the same escape.
	if err := os.MkdirAll(lineupCaseDir(cs.ID), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(lineupCaseDir(cs.ID), "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if _, err := env.toolLineupCompare(ctx, args(link)); !errors.As(err, &te) || te.Code != "invalid_input" {
		t.Fatalf("symlink escape error = %v, want invalid_input", err)
	}

	// A folder inside the case is accepted by the check itself.
	inside := filepath.Join(lineupCaseDir(cs.ID), "pages")
	if err := os.MkdirAll(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkLineupSuspectDir(cs, inside); err != nil {
		t.Errorf("inside folder refused: %v", err)
	}
}

// TestMCPLineupToolsRegistered: the launched session is offered the case tools.
func TestMCPLineupToolsRegistered(t *testing.T) {
	_, st := newCore(t)
	env := &mcpEnv{st: st}
	names := map[string]bool{}
	for _, tool := range env.allToolsWithLineup() {
		names[tool.Name] = true
	}
	for _, want := range []string{"lineup_case", "lineup_compare", "lineup_note", "lineup_host", "lineup_draft_notice"} {
		if !names[want] {
			t.Errorf("tool %s is not registered", want)
		}
	}
}

// TestMCPLineupCompareRefusesLoopback: the agent may compare what a visitor can
// reach. A loopback address would turn the tool into a probe of this machine,
// so it is refused before any request is made.
func TestMCPLineupCompareRefusesLoopback(t *testing.T) {
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	_, st := newCore(t)
	ctx := context.Background()
	app := lineupTestApp(t, st, "loopback-case")
	cs, err := st.CreateLineupCase(ctx, store.LineupCase{
		AppID: app.ID, SuspectURL: "https://copy.example.com", Source: lineupSourceManual, Status: lineupStatusOpen,
	})
	if err != nil {
		t.Fatal(err)
	}
	env := &mcpEnv{st: st}
	args, _ := json.Marshal(map[string]any{"caseId": cs.ID, "suspectUrl": "http://127.0.0.1:7701/"})
	_, err = env.toolLineupCompare(ctx, args)
	var te *mcp.ToolError
	if !errors.As(err, &te) || te.Code != "invalid_input" {
		t.Fatalf("loopback suspectUrl = %v, want invalid_input", err)
	}
}

// TestLineupMigratedStrengthFromReport: the migration that added cases left the
// strength column empty beside real reports. The row builders read the newest
// report's own verdict and the startup backfill stores it, so a migrated proof
// is not shown as "no comparison yet".
func TestLineupMigratedStrengthFromReport(t *testing.T) {
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	_, st := newCore(t)
	ctx := context.Background()
	app := lineupTestApp(t, st, "migrated")
	cs, err := st.CreateLineupCase(ctx, store.LineupCase{
		AppID: app.ID, SuspectURL: "https://copy.example.com", Source: lineupSourceManual, Status: lineupStatusOpen,
	})
	if err != nil {
		t.Fatal(err)
	}
	// A pre-v2 body: no "v", one strong hit, the shape the migration copied.
	body := []byte(`{"appId":` + testID(app.ID) + `,"created":"2026-12-01T10:00:00Z",` +
		`"suspect":{"url":"https://copy.example.com"},` +
		`"tripwire":{"hits":[{"canary":"REC-7F3K-9QZ2","kind":"record","where":"orders.json","strong":true}]}}`)
	id, err := st.SaveLineupReport(ctx, store.LineupRecord{
		AppID: app.ID, CaseID: cs.ID, SuspectURL: "https://copy.example.com", Body: body,
	})
	if err != nil {
		t.Fatal(err)
	}

	// The row builder derives the headline from the report body.
	row, err := lineupCaseRowOf(ctx, st, cs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if row.Strength != string(lineup.StrengthProof) {
		t.Errorf("case row strength = %q, want proof", row.Strength)
	}
	if row.LastReport == nil || row.LastReport.Strength != string(lineup.StrengthProof) {
		t.Errorf("last report = %+v, want strength proof", row.LastReport)
	}

	// The one-time backfill writes it to both columns.
	if err := backfillLineupStrength(ctx, st); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetLineupCase(ctx, cs.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Strength != string(lineup.StrengthProof) {
		t.Errorf("backfilled case strength = %q, want proof", got.Strength)
	}
	reports, err := st.ListLineupReports(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 || reports[0].ID != id || reports[0].Strength != string(lineup.StrengthProof) {
		t.Errorf("backfilled reports = %+v, want report %d at proof", reports, id)
	}
}

// TestLineupRunUsesCaseCommitAndPath: a case keeps the revision and the file set
// a Nightscope hit named, and a re-run from the case view compares them even
// when the request carries only the case id.
func TestLineupRunUsesCaseCommitAndPath(t *testing.T) {
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	srv, st := newCore(t)
	ctx := context.Background()
	app := lineupTestApp(t, st, "revision")
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "src", "orders.json"), []byte(`{"id":"one"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cs, err := st.CreateLineupCase(ctx, store.LineupCase{
		AppID: app.ID, SuspectRoot: dir, Commit: "abc1234", Path: "src/orders.json",
		Source: lineupSourceNightscope, Status: lineupStatusOpen,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, body := call(t, srv, http.MethodPost, "/api/lineup/run", map[string]any{"caseId": cs.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("run status = %d: %s", res.StatusCode, body)
	}
	var rep lineup.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Suspect.Commit != "abc1234" {
		t.Errorf("report commit = %q, want the case's", rep.Suspect.Commit)
	}
	if rep.Suspect.Path != "src/orders.json" {
		t.Errorf("report path = %q, want the case's", rep.Suspect.Path)
	}

	res, body = call(t, srv, http.MethodGet, "/api/lineup/cases/"+testID(cs.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("case status = %d: %s", res.StatusCode, body)
	}
	var detail lineupCaseDetail
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Suspect.Commit != "abc1234" || detail.Suspect.Path != "src/orders.json" {
		t.Errorf("case suspect = %+v, want the hit's commit and path", detail.Suspect)
	}
}

// TestLineupWitnessChronology: a snapshot created after a comparison started is
// not cited as proof that the work existed first, and a report that proves
// nothing does not count as a use of its snapshot.
func TestLineupWitnessChronology(t *testing.T) {
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	srv, st := newCore(t)
	ctx := context.Background()
	app := lineupTestApp(t, st, "witness-case")
	if _, err := st.SaveWitness(ctx, app.ID, "bundle-digest", []byte(`{"created":"2026-12-08T10:00:00Z"}`)); err != nil {
		t.Fatal(err)
	}
	reports, err := st.ListWitness(ctx, app.ID)
	if err != nil || len(reports) != 1 {
		t.Fatalf("witness = %+v, %v", reports, err)
	}
	bundleTime := reports[0].Created

	mkReport := func(cs store.LineupCase, started time.Time, strength lineup.Strength) int64 {
		rep := lineup.Report{
			V: lineup.ReportVersion, CaseID: cs.ID, AppID: app.ID, App: app.Name,
			Suspect: lineup.Suspect{URL: cs.SuspectURL},
			Created: started.Format(time.RFC3339),
			Inputs:  lineup.Inputs{StartedAt: started.Format(time.RFC3339)},
			Verdict: lineup.Verdict{Strength: strength, Why: []string{"the copy serves your record id"}},
		}
		b, _ := json.Marshal(rep)
		id, err := st.SaveLineupReport(ctx, store.LineupRecord{
			AppID: app.ID, CaseID: cs.ID, Strength: string(strength), SuspectURL: cs.SuspectURL, Body: b,
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	// Started before the snapshot existed: the snapshot must not be shown.
	early, err := st.CreateLineupCase(ctx, store.LineupCase{
		AppID: app.ID, SuspectURL: "https://early.example.com", Source: lineupSourceManual, Status: lineupStatusOpen,
	})
	if err != nil {
		t.Fatal(err)
	}
	earlyID := mkReport(early, bundleTime.Add(-time.Hour), lineup.StrengthProof)

	res, body := call(t, srv, http.MethodGet, "/api/lineup/report?id="+testID(earlyID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("report status = %d: %s", res.StatusCode, body)
	}
	var rep lineup.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Witness != nil {
		t.Errorf("report before the snapshot cites witness %+v", rep.Witness)
	}

	// Started after it: the snapshot is contemporaneous and counts.
	late, err := st.CreateLineupCase(ctx, store.LineupCase{
		AppID: app.ID, SuspectURL: "https://late.example.com", Source: lineupSourceManual, Status: lineupStatusOpen,
	})
	if err != nil {
		t.Fatal(err)
	}
	lateID := mkReport(late, bundleTime.Add(time.Hour), lineup.StrengthProof)

	res, body = call(t, srv, http.MethodGet, "/api/lineup/cases/"+testID(late.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("case status = %d: %s", res.StatusCode, body)
	}
	var detail lineupCaseDetail
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatal(err)
	}
	if len(detail.Reports) != 1 || detail.Reports[0].ID != lateID {
		t.Fatalf("reports = %+v, want report %d", detail.Reports, lateID)
	}
	if detail.Reports[0].WitnessID == nil || *detail.Reports[0].WitnessID != reports[0].ID {
		t.Errorf("witnessId = %v, want %d", detail.Reports[0].WitnessID, reports[0].ID)
	}

	// A report that proves nothing never counts as a use of its snapshot.
	weak, err := st.CreateLineupCase(ctx, store.LineupCase{
		AppID: app.ID, SuspectURL: "https://weak.example.com", Source: lineupSourceManual, Status: lineupStatusOpen,
	})
	if err != nil {
		t.Fatal(err)
	}
	mkReport(weak, bundleTime.Add(time.Hour), lineup.StrengthNotEnough)

	res, body = call(t, srv, http.MethodGet, "/api/lineup/cases/"+testID(weak.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("case status = %d: %s", res.StatusCode, body)
	}
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatal(err)
	}
	if len(detail.Reports) != 1 || detail.Reports[0].WitnessID != nil {
		t.Errorf("not-enough report witnessId = %+v, want none", detail.Reports)
	}
}

// TestLineupCLISavesACase: a report produced from a shell is a case like any
// other, so the desk shows it and the agent can work it.
func TestLineupCLISavesACase(t *testing.T) {
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	t.Setenv("SENTINEL_DB", filepath.Join(t.TempDir(), "sentinel.db"))
	ctx := context.Background()
	st, err := store.Open(store.DefaultPath())
	if err != nil {
		t.Fatal(err)
	}
	app, err := st.CreateApp(ctx, store.App{Name: "cli-app", Kind: "web", URL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "orders.json"), []byte(`{"id":"one"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	if code := runLineupCLI([]string{"run", "--app", "cli-app", "--root", dir}); code != 0 {
		t.Fatalf("lineup CLI exit = %d", code)
	}

	st, err = store.Open(store.DefaultPath())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cases, err := st.ListLineupCases(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 1 {
		t.Fatalf("cases = %+v, want the CLI comparison's case", cases)
	}
	reports, err := st.ListLineupReports(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 || reports[0].CaseID != cases[0].ID {
		t.Errorf("reports = %+v, want one tied to case %d", reports, cases[0].ID)
	}
}

// testID renders an id in the shape the routes take.
func testID(n int64) string { return strconv.FormatInt(n, 10) }
