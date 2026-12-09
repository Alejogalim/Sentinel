package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/lineup"
	"github.com/Alejogalim/sentinel/internal/notice"
	"github.com/Alejogalim/sentinel/internal/store"
)

// seedLineupCaseWithReport stores a case and a v2 report of the given strength,
// so a test can check the act half without running the comparison pipeline.
func seedLineupCaseWithReport(t *testing.T, st *store.Store, app store.App, strength lineup.Strength, next []string) (store.LineupCase, lineup.Report) {
	t.Helper()
	ctx := context.Background()
	cs, err := st.CreateLineupCase(ctx, store.LineupCase{
		AppID: app.ID, Title: "Copy of " + app.Name + ": https://copy.example.com",
		SuspectURL: "https://copy.example.com", Source: lineupSourceManual, Status: lineupStatusOpen,
	})
	if err != nil {
		t.Fatalf("CreateLineupCase: %v", err)
	}
	s := string(strength)
	if _, err := st.UpdateLineupCase(ctx, cs.ID, store.LineupCasePatch{Strength: &s}); err != nil {
		t.Fatalf("UpdateLineupCase: %v", err)
	}
	rep := lineup.Report{
		V: lineup.ReportVersion, CaseID: cs.ID, AppID: app.ID, App: app.Name,
		Suspect: lineup.Suspect{URL: "https://copy.example.com"},
		Created: time.Now().UTC().Format(time.RFC3339),
		Verdict: lineup.Verdict{
			Strength: strength,
			Why:      []string{"the same record id is served by the copy"},
			Next:     next,
		},
	}
	body, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.SaveLineupReport(ctx, store.LineupRecord{
		AppID: app.ID, CaseID: cs.ID, Strength: s, SuspectURL: rep.Suspect.URL,
		Created: time.Now().UTC(), Body: body,
	})
	if err != nil {
		t.Fatalf("SaveLineupReport: %v", err)
	}
	rep.ID = id
	return cs, rep
}

// TestLineupNoticeRefusesSupport: below strong there is no notice, and the 409
// says what would raise the comparison instead of inviting a retry.
func TestLineupNoticeRefusesSupport(t *testing.T) {
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	srv, st := newCore(t)
	app := lineupTestApp(t, st, "support-app")
	next := []string{"Put record marks in your data with Tripwire", "Put Perimeter in front of your app"}
	cs, rep := seedLineupCaseWithReport(t, st, app, lineup.StrengthSupport, next)

	res, body := call(t, srv, http.MethodPost, "/api/lineup/notice", map[string]any{
		"caseId": cs.ID, "reportId": rep.ID, "channel": notice.DMCA,
	})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want 409: %s", res.StatusCode, body)
	}
	var refusal struct {
		Error string   `json:"error"`
		Next  []string `json:"next"`
	}
	if err := json.Unmarshal(body, &refusal); err != nil {
		t.Fatal(err)
	}
	if refusal.Error == "" {
		t.Error("the refusal has no message")
	}
	if len(refusal.Next) != len(next) || refusal.Next[0] != next[0] {
		t.Errorf("next = %v, want %v", refusal.Next, next)
	}

	// A channel this build cannot draft for is the caller's mistake, not a 409.
	res, _ = call(t, srv, http.MethodPost, "/api/lineup/notice", map[string]any{
		"caseId": cs.ID, "reportId": rep.ID, "channel": "carrier_pigeon",
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown channel status = %d, want 400", res.StatusCode)
	}
}

// TestLineupNoticeDraftWithMissingProfile: a proven comparison drafts, and the
// answer names the profile fields that are still empty.
func TestLineupNoticeDraftWithMissingProfile(t *testing.T) {
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	srv, st := newCore(t)
	app := lineupTestApp(t, st, "draft-app")
	cs, rep := seedLineupCaseWithReport(t, st, app, lineup.StrengthProof, nil)

	res, body := call(t, srv, http.MethodPost, "/api/lineup/notice", map[string]any{
		"caseId": cs.ID, "reportId": rep.ID, "channel": notice.DMCA,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", res.StatusCode, body)
	}
	var answer lineupDraftAnswer
	if err := json.Unmarshal(body, &answer); err != nil {
		t.Fatal(err)
	}
	if answer.ID == 0 {
		t.Error("no notice was stored")
	}
	if len(answer.Missing) == 0 {
		t.Fatal("an empty profile produced no missing fields")
	}
	var missingName, missingEmail bool
	for _, m := range answer.Missing {
		switch m.Key {
		case notice.FieldName:
			missingName = true
		case notice.FieldEmail:
			missingEmail = true
		}
		if m.Label == "" {
			t.Errorf("missing field %q has no label", m.Key)
		}
	}
	if !missingName || !missingEmail {
		t.Errorf("missing = %+v, want the name and email", answer.Missing)
	}
	if !strings.Contains(answer.Draft.Body, notice.Disclaimer) {
		t.Errorf("draft does not end with the disclaimer:\n%s", answer.Draft.Body)
	}
	if answer.Draft.Channel != notice.DMCA {
		t.Errorf("draft channel = %q", answer.Draft.Channel)
	}

	// The draft is stored on the case and the case is ready to send.
	res, body = call(t, srv, http.MethodGet, "/api/lineup/cases/"+testID(cs.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("case status = %d: %s", res.StatusCode, body)
	}
	var detail lineupCaseDetail
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatal(err)
	}
	if len(detail.NoticeRows) != 1 || detail.NoticeRows[0].ID != answer.ID {
		t.Fatalf("case notices = %+v", detail.NoticeRows)
	}
	if detail.Status != lineupStatusNoticeReady {
		t.Errorf("case status = %q, want notice_ready", detail.Status)
	}

	// Marking it sent moves the case to notice_sent.
	res, body = call(t, srv, http.MethodPost, "/api/lineup/notice/"+testID(answer.ID)+"/sent", map[string]any{})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("sent status = %d: %s", res.StatusCode, body)
	}
	res, body = call(t, srv, http.MethodGet, "/api/lineup/cases/"+testID(cs.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("case status = %d: %s", res.StatusCode, body)
	}
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Status != lineupStatusNoticeSent {
		t.Errorf("case status = %q, want notice_sent", detail.Status)
	}
	if detail.NoticeRows[0].SentAt == "" {
		t.Error("the notice has no sent time")
	}
}

// TestLineupNoticeEditPersists: the text the user edits is what is stored and
// what Mark as sent carries, and the missing list is recomputed from the edited
// body, including a bracketed blank the user left behind.
func TestLineupNoticeEditPersists(t *testing.T) {
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	srv, st := newCore(t)
	app := lineupTestApp(t, st, "edit-app")
	cs, rep := seedLineupCaseWithReport(t, st, app, lineup.StrengthProof, nil)

	res, body := call(t, srv, http.MethodPost, "/api/lineup/notice", map[string]any{
		"caseId": cs.ID, "reportId": rep.ID, "channel": notice.DMCA,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("draft status = %d: %s", res.StatusCode, body)
	}
	var answer lineupDraftAnswer
	if err := json.Unmarshal(body, &answer); err != nil {
		t.Fatal(err)
	}
	if answer.ID == 0 {
		t.Fatal("no notice was stored")
	}

	// An edited body with a placeholder and an empty profile: the placeholder
	// and the profile fields are both missing.
	res, body = call(t, srv, http.MethodPatch, "/api/lineup/notice/"+testID(answer.ID), map[string]any{
		"subject": "Edited subject",
		"body":    "Dear agent,\n\nPlease remove the copy published [date].\n\nThank you.\n",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("edit status = %d: %s", res.StatusCode, body)
	}
	var edited lineupDraftAnswer
	if err := json.Unmarshal(body, &edited); err != nil {
		t.Fatal(err)
	}
	if edited.Draft.Subject != "Edited subject" {
		t.Errorf("edited subject = %q", edited.Draft.Subject)
	}
	if !strings.Contains(edited.Draft.Body, "[date]") {
		t.Errorf("edited body was not returned:\n%s", edited.Draft.Body)
	}
	var missingName, missingPlaceholder bool
	for _, m := range edited.Missing {
		switch {
		case m.Key == notice.FieldName:
			missingName = true
		case strings.Contains(m.Key, "placeholder") && strings.Contains(m.Label, "[date]"):
			missingPlaceholder = true
		}
	}
	if !missingName {
		t.Errorf("missing = %+v, want the profile name", edited.Missing)
	}
	if !missingPlaceholder {
		t.Errorf("missing = %+v, want the [date] placeholder", edited.Missing)
	}

	// With the profile filled and the placeholder replaced, nothing is missing.
	res, body = call(t, srv, http.MethodPut, "/api/lineup/profile", map[string]string{
		"name": "Ada", "email": "ada@example.com", "address": "1 Road", "phone": "555",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("profile status = %d: %s", res.StatusCode, body)
	}
	res, body = call(t, srv, http.MethodPatch, "/api/lineup/notice/"+testID(answer.ID), map[string]any{
		"subject": "Final subject",
		"body":    "Dear agent,\n\nPlease remove the copy.\n",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("final edit status = %d: %s", res.StatusCode, body)
	}
	if err := json.Unmarshal(body, &edited); err != nil {
		t.Fatal(err)
	}
	if len(edited.Missing) != 0 {
		t.Errorf("missing = %+v, want none", edited.Missing)
	}

	// Mark as sent with the latest text saves that text first.
	res, body = call(t, srv, http.MethodPost, "/api/lineup/notice/"+testID(answer.ID)+"/sent", map[string]any{
		"subject": "Sent subject", "body": "Sent body\n",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("sent status = %d: %s", res.StatusCode, body)
	}
	res, body = call(t, srv, http.MethodGet, "/api/lineup/cases/"+testID(cs.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("case status = %d: %s", res.StatusCode, body)
	}
	var detail lineupCaseDetail
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatal(err)
	}
	if len(detail.NoticeRows) != 1 {
		t.Fatalf("notices = %+v", detail.NoticeRows)
	}
	if detail.NoticeRows[0].Subject != "Sent subject" || detail.NoticeRows[0].Body != "Sent body\n" {
		t.Errorf("stored notice = %+v, want the text that was sent", detail.NoticeRows[0])
	}
	if detail.NoticeRows[0].SentAt == "" {
		t.Error("the notice has no sent time")
	}
}

// TestLineupChannelsAndProfile: the channel list is the contract's, and the
// profile round-trips.
func TestLineupChannelsAndProfile(t *testing.T) {
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	srv, _ := newCore(t)

	res, body := call(t, srv, http.MethodGet, "/api/lineup/channels", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("channels status = %d: %s", res.StatusCode, body)
	}
	var channels []notice.Channel
	if err := json.Unmarshal(body, &channels); err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, ch := range channels {
		have[ch.ID] = true
	}
	for _, want := range []string{notice.DMCA, notice.GitHubDMCA, notice.Vercel, notice.Cloudflare, notice.AWS, notice.HostAbuse, notice.AppleStore, notice.GooglePlay} {
		if !have[want] {
			t.Errorf("channel %s is missing", want)
		}
	}

	res, body = call(t, srv, http.MethodPut, "/api/lineup/profile", map[string]string{
		"name": "Ada", "email": "ada@example.com", "address": "1 Road", "phone": "555", "company": "Ada Ltd", "signature": "Ada",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("profile put status = %d: %s", res.StatusCode, body)
	}
	res, body = call(t, srv, http.MethodGet, "/api/lineup/profile", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("profile get status = %d: %s", res.StatusCode, body)
	}
	var p store.LineupProfile
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatal(err)
	}
	if p.Name != "Ada" || p.Email != "ada@example.com" {
		t.Errorf("profile = %+v", p)
	}

	// A host lookup without an address is the caller's mistake; it never sends
	// a request to look up nothing.
	if res, _ = call(t, srv, http.MethodGet, "/api/lineup/host", nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("host without url status = %d, want 400", res.StatusCode)
	}

	// A malformed address is refused before it becomes the signature on a notice.
	res, _ = call(t, srv, http.MethodPut, "/api/lineup/profile", map[string]string{"name": "Ada", "email": "not-an-address"})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("bad email status = %d, want 400", res.StatusCode)
	}
}

// TestLineupActLockedOnFree: drafting a notice and launching a case session are
// as gated as a comparison, and the 402 says what unlocks them in plain words.
func TestLineupActLockedOnFree(t *testing.T) {
	useRealGate(t)
	base := startTestCore(t)
	for _, tc := range []struct{ path, body string }{
		{"/api/lineup/notice", "{}"},
		{"/api/agent/launch", `{"items":["L-1"],"agent":"claude","dryRun":true}`},
	} {
		code, body := doJSON(t, http.MethodPost, base+tc.path, tc.body)
		if code != http.StatusPaymentRequired {
			t.Fatalf("%s = %d, want 402: %s", tc.path, code, body)
		}
		var got map[string]string
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("decode 402 body %s: %v", body, err)
		}
		if got["unlock"] == "" {
			t.Errorf("%s 402 has no unlock sentence: %s", tc.path, body)
		}
		if got["error"] == "" || got["plan"] == "" {
			t.Errorf("%s 402 lacks error/plan: %s", tc.path, body)
		}
	}
}
