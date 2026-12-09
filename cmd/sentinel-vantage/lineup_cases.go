package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/handoff"
	"github.com/Alejogalim/sentinel/internal/lineup"
	"github.com/Alejogalim/sentinel/internal/nightscope"
	"github.com/Alejogalim/sentinel/internal/notice"
	"github.com/Alejogalim/sentinel/internal/overclock"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// Lineup cases: one suspect per case, the comparisons that fill it, the
// evidence it holds and the notices drafted from it. The desk, the case page and
// the agent all read this one shape, so they cannot disagree about a case.

// Case statuses, as the schema stores them.
const (
	lineupStatusOpen        = "open"
	lineupStatusNoticeReady = "notice_ready"
	lineupStatusNoticeSent  = "notice_sent"
	lineupStatusResolved    = "resolved"
	lineupStatusDismissed   = "dismissed"
)

// Case sources: where a case came from.
const (
	lineupSourceManual     = "manual"
	lineupSourceNightscope = "nightscope"
	lineupSourcePerimeter  = "perimeter"
	lineupSourceAgent      = "agent"
)

// lineupUnlock is what a 402 says in plain words: what the licence buys, not
// "try again".
const lineupUnlock = "An Overclock licence unlocks Lineup: compare a suspected copy, draft the notice for whoever hosts it, and work the case with your agent."

// writeLineupLocked answers a locked Lineup call with 402 and the plan plus what
// unlocks it, and reports whether it wrote the response. Every other error is
// left to the caller.
func writeLineupLocked(w http.ResponseWriter, err error) bool {
	var locked errLocked
	if !errors.As(err, &locked) {
		return false
	}
	writeJSON(w, http.StatusPaymentRequired, map[string]string{
		"error":   locked.Error(),
		"feature": string(locked.Feature),
		"plan":    locked.Plan,
		"unlock":  lineupUnlock,
	})
	return true
}

// lineupSuspect is the suspect half of a case: an address, a folder or a public
// repository, with the commit and path when the hit named them.
type lineupSuspect struct {
	URL    string `json:"url,omitempty"`
	Root   string `json:"root,omitempty"`
	Repo   string `json:"repo,omitempty"`
	Commit string `json:"commit,omitempty"`
	Path   string `json:"path,omitempty"`
}

// empty reports whether the suspect names nothing to compare.
func (s lineupSuspect) empty() bool {
	return strings.TrimSpace(s.URL) == "" && strings.TrimSpace(s.Root) == "" && strings.TrimSpace(s.Repo) == ""
}

// lineupLabel is the one-line name of a suspect, used for a title and in the
// pending list.
func (s lineupSuspect) label() string {
	switch {
	case strings.TrimSpace(s.URL) != "":
		return strings.TrimSpace(s.URL)
	case strings.TrimSpace(s.Repo) != "":
		return strings.TrimSpace(s.Repo)
	case strings.TrimSpace(s.Root) != "":
		return filepath.Base(strings.TrimSpace(s.Root))
	}
	return "an unnamed suspect"
}

// lineupReportRow is one comparison in a case, without its screenshots.
type lineupReportRow struct {
	ID         int64   `json:"id"`
	CaseID     int64   `json:"caseId"`
	AppID      int64   `json:"appId"`
	Created    string  `json:"created"`
	Strength   string  `json:"strength"`
	Similarity float64 `json:"similarity"`
	Hits       int     `json:"hits"`
	Legacy     bool    `json:"legacy,omitempty"`
	// WitnessID is the contemporaneous bundle the report cites, so the Witness
	// screen can count the cases a snapshot is used as proof in. Null when no
	// snapshot predates the comparison or the comparison proves nothing.
	WitnessID *int64 `json:"witnessId"`
}

// lineupLastReport is the newest comparison, with the top reason in the report's
// own words so the desk can show it without loading the whole report.
type lineupLastReport struct {
	lineupReportRow
	Why  string   `json:"why"`
	Next []string `json:"next,omitempty"`
}

// lineupCaseRow is one case as the desk and the case page read it.
type lineupCaseRow struct {
	ID         int64             `json:"id"`
	AppID      int64             `json:"appId"`
	Title      string            `json:"title"`
	Suspect    lineupSuspect     `json:"suspect"`
	Source     string            `json:"source"`
	SourceRef  string            `json:"sourceRef,omitempty"`
	Status     string            `json:"status"`
	Strength   string            `json:"strength"`
	Host       string            `json:"host"`
	LastReport *lineupLastReport `json:"lastReport"`
	Reports    int               `json:"reports"`
	Notices    int               `json:"notices"`
	Created    string            `json:"created"`
	Updated    string            `json:"updated"`
}

// lineupNoticeRow is one drafted notice.
type lineupNoticeRow struct {
	ID        int64  `json:"id"`
	CaseID    int64  `json:"caseId"`
	ReportID  int64  `json:"reportId"`
	Channel   string `json:"channel"`
	Recipient string `json:"recipient"`
	Subject   string `json:"subject"`
	Body      string `json:"body"`
	Created   string `json:"created"`
	SentAt    string `json:"sentAt,omitempty"`
}

// lineupNoteRow is one note on a case: the user's, the agent's or Sentinel's.
type lineupNoteRow struct {
	ID     int64  `json:"id"`
	CaseID int64  `json:"caseId"`
	At     string `json:"at"`
	Author string `json:"author"`
	Text   string `json:"text"`
}

// lineupMarksPreview is how much searching a comparison would do for an app.
type lineupMarksPreview struct {
	Marks  int      `json:"marks"`
	Strong int      `json:"strong"`
	Apps   []string `json:"apps"`
}

// lineupCaseDetail is the case page's answer: the case, its comparisons, its
// notices, its notes and what a new comparison would search.
type lineupCaseDetail struct {
	lineupCaseRow
	Reports    []lineupReportRow  `json:"reports"`
	NoticeRows []lineupNoticeRow  `json:"notices"`
	Notes      []lineupNoteRow    `json:"notes"`
	Marks      lineupMarksPreview `json:"marksSearched"`
}

// registerLineupRoutes serves the Lineup desk. appByID is the core's own app
// loader, so a case and the app the rest of the app shows cannot disagree.
func registerLineupRoutes(mux *http.ServeMux, st *store.Store, bus *events.Bus, loadAISettings func(context.Context) (store.AISettings, error), appByID func(http.ResponseWriter, *http.Request, int64) (store.App, bool)) {
	// A database migrated from before Lineup cases carries reports and cases
	// whose strength column is empty. Fill it once at startup from each body's
	// own verdict, so the desk never shows "No comparison yet" beside a proof.
	if err := backfillLineupStrength(context.Background(), st); err != nil {
		log.Printf("lineup: strength backfill: %v", err)
	}
	mux.HandleFunc("GET /api/lineup/cases", func(w http.ResponseWriter, r *http.Request) {
		appID, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("app")), 10, 64)
		if err != nil || appID <= 0 {
			writeError(w, http.StatusBadRequest, errors.New("app must be an app id"))
			return
		}
		rows, err := st.ListLineupCases(r.Context(), appID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		reports, err := st.ListLineupReports(r.Context(), appID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		out := make([]lineupCaseRow, 0, len(rows))
		for _, cs := range rows {
			row, err := lineupCaseRowOf(r.Context(), st, cs, reports)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			out = append(out, row)
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("POST /api/lineup/cases", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID     int64         `json:"appId"`
			Suspect   lineupSuspect `json:"suspect"`
			Title     string        `json:"title"`
			Source    string        `json:"source"`
			SourceRef string        `json:"sourceRef"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, ok := appByID(w, r, body.AppID)
		if !ok {
			return
		}
		if body.Suspect.empty() {
			writeError(w, http.StatusBadRequest, errors.New("a case needs a suspect: an address, a folder or a repository"))
			return
		}
		source := strings.TrimSpace(body.Source)
		if source == "" {
			source = lineupSourceManual
		}
		if !validLineupSource(source) {
			writeError(w, http.StatusBadRequest, errors.New(`source must be "manual", "nightscope", "perimeter" or "agent"`))
			return
		}
		title := strings.TrimSpace(body.Title)
		if title == "" {
			title = "Copy of " + app.Name + ": " + body.Suspect.label()
		}
		cs, created, err := ensureLineupCase(r.Context(), st, store.LineupCase{
			AppID: app.ID, Title: title, SuspectURL: body.Suspect.URL, SuspectRoot: body.Suspect.Root,
			RepoURL: body.Suspect.Repo, Commit: body.Suspect.Commit, Path: body.Suspect.Path,
			Source: source, SourceRef: body.SourceRef, Status: lineupStatusOpen,
		})
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		reports, err := st.ListLineupReports(r.Context(), app.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		row, err := lineupCaseRowOf(r.Context(), st, cs, reports)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		code := http.StatusOK
		if created {
			code = http.StatusCreated
		}
		writeJSON(w, code, row)
	})

	mux.HandleFunc("GET /api/lineup/cases/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, errors.New("the case id is a number"))
			return
		}
		cs, err := st.GetLineupCase(r.Context(), id)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		row, err := lineupCaseRowOf(r.Context(), st, cs, nil)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		detail, err := lineupCaseDetailOf(r.Context(), st, cs, row)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, detail)
	})

	mux.HandleFunc("PATCH /api/lineup/cases/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, errors.New("the case id is a number"))
			return
		}
		var body struct {
			Status *string `json:"status"`
			Title  *string `json:"title"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		patch := store.LineupCasePatch{}
		if body.Status != nil {
			status := strings.TrimSpace(*body.Status)
			if !validLineupStatus(status) {
				writeError(w, http.StatusBadRequest, errors.New("status must be open, notice_ready, notice_sent, resolved or dismissed"))
				return
			}
			patch.Status = &status
		}
		if body.Title != nil {
			title := strings.TrimSpace(*body.Title)
			if title == "" {
				writeError(w, http.StatusBadRequest, errors.New("a title cannot be empty"))
				return
			}
			patch.Title = &title
		}
		if patch.Status == nil && patch.Title == nil {
			writeError(w, http.StatusBadRequest, errors.New("nothing to change: give a status or a title"))
			return
		}
		cs, err := st.UpdateLineupCase(r.Context(), id, patch)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		row, err := lineupCaseRowOf(r.Context(), st, cs, nil)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, row)
	})

	mux.HandleFunc("DELETE /api/lineup/cases/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, errors.New("the case id is a number"))
			return
		}
		reportIDs, err := st.DeleteLineupCase(r.Context(), id)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		// The rows are gone; the screenshots are files beside them, and a report
		// id that no longer exists must not leave its images behind.
		for _, rid := range reportIDs {
			_ = lineup.RemoveShots(rid)
		}
		// The case folder holds what an agent fetched. It belongs to the case,
		// so deleting the case deletes it too.
		_ = os.RemoveAll(lineupCaseRoot(id))
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id, "reports": len(reportIDs)})
	})

	mux.HandleFunc("POST /api/lineup/run", func(w http.ResponseWriter, r *http.Request) {
		if err := entitlementCheck(r.Context(), st, overclock.FeatureLineup); err != nil {
			if !writeLineupLocked(w, err) {
				writeError(w, http.StatusInternalServerError, err)
			}
			return
		}
		var body struct {
			AppID   int64         `json:"appId"`
			CaseID  int64         `json:"caseId"`
			Suspect lineupSuspect `json:"suspect"`
			// OriginalURL is the original app's live address when it is a folder
			// app with no URL of its own.
			OriginalURL string `json:"originalUrl"`
			AI          bool   `json:"ai"`
			Consent     bool   `json:"consent"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		// A run names its case, or names an app and a suspect the case is found
		// from. Either way the case is created before the browser starts, so a
		// failed comparison still leaves the suspect on the desk.
		var (
			cs  store.LineupCase
			app store.App
			err error
		)
		if body.CaseID > 0 {
			cs, err = st.GetLineupCase(r.Context(), body.CaseID)
			if err != nil {
				writeError(w, appErrorStatus(err), err)
				return
			}
			app, err = st.GetApp(r.Context(), cs.AppID)
			if err != nil {
				writeError(w, appErrorStatus(err), err)
				return
			}
			// The case carries the revision and path a Nightscope hit named, so a
			// re-run from the case view compares the same evidence even though
			// the screen's own suspect shape does not repeat them. A request that
			// names a different suspect keeps its own, or the case's path would
			// scope a copy it does not belong to.
			if body.Suspect.empty() {
				body.Suspect = lineupSuspect{URL: cs.SuspectURL, Root: cs.SuspectRoot, Repo: cs.RepoURL}
			}
			if sameLineupSuspect(body.Suspect, cs) {
				if strings.TrimSpace(body.Suspect.Commit) == "" {
					body.Suspect.Commit = cs.Commit
				}
				if strings.TrimSpace(body.Suspect.Path) == "" {
					body.Suspect.Path = cs.Path
				}
			}
		} else {
			var ok bool
			app, ok = appByID(w, r, body.AppID)
			if !ok {
				return
			}
			if body.Suspect.empty() {
				writeError(w, http.StatusBadRequest, errors.New("suspect needs a url, a folder or a repository"))
				return
			}
			cs, _, err = ensureLineupCase(r.Context(), st, store.LineupCase{
				AppID: app.ID, Title: "Copy of " + app.Name + ": " + body.Suspect.label(),
				SuspectURL: body.Suspect.URL, SuspectRoot: body.Suspect.Root, RepoURL: body.Suspect.Repo,
				Commit: body.Suspect.Commit, Path: body.Suspect.Path,
				Source: lineupSourceManual, Status: lineupStatusOpen,
			})
			if err != nil {
				writeError(w, appErrorStatus(err), err)
				return
			}
		}

		marks, _, err := lineup.FamilyMarks(r.Context(), st, app.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}

		opts := lineup.Options{
			App:         app,
			CaseID:      cs.ID,
			Suspect:     lineup.Suspect{URL: body.Suspect.URL, Root: body.Suspect.Root, Repo: body.Suspect.Repo, Commit: body.Suspect.Commit, Path: body.Suspect.Path},
			OriginalURL: firstNonEmpty(strings.TrimSpace(body.OriginalURL), strings.TrimSpace(app.URL)),
			Store:       st,
			Marks:       marks,
			Ledger:      tripwire.LedgerPath(),
			Ledgers:     tripwire.LedgerPaths(),
		}
		if body.AI {
			set, err := loadAISettings(r.Context())
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			p, usable := providerFromSettings(set)
			if !usable {
				// Asked for the judge with nothing that can judge: the caller
				// would otherwise get a 200 carrying a stage-1-only report and
				// believe stage 2 ran and found nothing.
				writeError(w, http.StatusConflict, errNoProvider)
				return
			}
			// Same rule as Dragnet: a local model runs in place, a cloud one
			// needs this request's consent and the install's preview setting.
			if !p.Local && !(body.Consent && set.ConsentPreview) {
				writeError(w, http.StatusConflict, errNoConsent)
				return
			}
			opts.Client = ai.New(p)
			opts.Model = p.Model
		}

		ctx, cancel := context.WithTimeout(r.Context(), lineupTimeout)
		defer cancel()
		rep, err := lineup.Run(ctx, opts)
		if err != nil {
			writeLineupError(w, err)
			return
		}
		// The desk reads the case's strength from its row, so a completed
		// comparison moves it there once, here, rather than on every read.
		if strength := string(rep.Verdict.Strength); strength != "" {
			if _, err := st.UpdateLineupCase(ctx, cs.ID, store.LineupCasePatch{Strength: &strength}); err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
		}

		// The desk shows who hosts the copy: the comparison already reached the
		// suspect, so the lookup runs once here, bounded and best-effort, rather
		// than on every read of the desk.
		if strings.TrimSpace(cs.Host) == "" {
			if raw := firstNonEmpty(body.Suspect.URL, cs.SuspectURL); raw != "" {
				hctx, hcancel := context.WithTimeout(r.Context(), 3*time.Second)
				if host, herr := notice.DetectHost(hctx, raw); herr == nil && host.Provider != "" {
					provider := host.Provider
					_, _ = st.UpdateLineupCase(context.WithoutCancel(r.Context()), cs.ID, store.LineupCasePatch{Host: &provider})
				}
				hcancel()
			}
		}

		bus.Publish(events.Event{
			TS:      time.Now().UTC(),
			Session: "lineup",
			Kind:    events.KindScore,
			Path:    firstNonEmpty(body.Suspect.URL, body.Suspect.Root, body.Suspect.Repo),
			Risk:    rep.Verdict.Similarity,
			Reason: fmt.Sprintf("lineup: %s vs %s strength %s, %d mark(s), %d session(s)",
				app.Name, firstNonEmpty(body.Suspect.URL, body.Suspect.Root, body.Suspect.Repo), rep.Verdict.Strength, len(rep.Tripwire.Hits), len(rep.Tripwire.Sessions)),
		})
		writeJSON(w, http.StatusOK, rep)
	})

	mux.HandleFunc("GET /api/lineup/reports", func(w http.ResponseWriter, r *http.Request) {
		appID, err := strconv.ParseInt(r.URL.Query().Get("appId"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("appId is required"))
			return
		}
		rows, err := st.ListLineupReports(r.Context(), appID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		// The list carries the suspect and the numbers but not the screenshots,
		// so the screen can show every run without loading every report body.
		out := make([]map[string]any, 0, len(rows))
		for _, row := range rows {
			out = append(out, map[string]any{
				"id":         row.ID,
				"appId":      row.AppID,
				"caseId":     row.CaseID,
				"suspect":    lineupSuspect{URL: row.SuspectURL, Root: row.SuspectRoot},
				"created":    row.Created.UTC().Format(time.RFC3339),
				"similarity": row.Similarity,
				"strength":   lineupReportStrength(r.Context(), st, row.ID, row.Strength),
				"hits":       row.Hits,
				"witnessId":  lineupWitnessID(r.Context(), st, row.ID),
			})
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("GET /api/lineup/report", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("id is required"))
			return
		}
		rep, err := loadLineupReport(r.Context(), st, id)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		writeJSON(w, http.StatusOK, rep)
	})

	mux.HandleFunc("GET /api/lineup/shot", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("id is required"))
			return
		}
		// The report must exist: a screenshot is served for a comparison this
		// install made, not for any number a caller guesses.
		if _, err := st.LoadLineupReport(r.Context(), id); err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		path, err := lineup.ShotPath(id, r.URL.Query().Get("name"))
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		f, err := os.Open(path)
		if err != nil {
			writeError(w, http.StatusNotFound, errors.New("no such screenshot"))
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "image/png")
		// The bytes are a screenshot this install captured, but a scanner that
		// sniffs them as HTML must not be able to make the browser run them.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "private, max-age=3600")
		http.ServeContent(w, r, path, time.Time{}, f)
	})

	mux.HandleFunc("GET /api/lineup/marks", func(w http.ResponseWriter, r *http.Request) {
		appID, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("app")), 10, 64)
		if err != nil || appID <= 0 {
			writeError(w, http.StatusBadRequest, errors.New("app must be an app id"))
			return
		}
		marks, apps, err := lineup.FamilyMarks(r.Context(), st, appID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		out := make([]map[string]any, 0, len(apps))
		for _, a := range apps {
			count := 0
			for _, m := range marks {
				if m.AppID == a.ID {
					count++
				}
			}
			out = append(out, map[string]any{"id": a.ID, "name": a.Name, "count": count})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"marks":  len(marks),
			"strong": countStrongMarks(marks),
			"apps":   out,
		})
	})

	mux.HandleFunc("GET /api/lineup/cases/{id}/notes", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, errors.New("the case id is a number"))
			return
		}
		notes, err := st.ListLineupCaseNotes(r.Context(), id)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		writeJSON(w, http.StatusOK, lineupNoteRows(notes))
	})

	mux.HandleFunc("POST /api/lineup/cases/{id}/notes", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, errors.New("the case id is a number"))
			return
		}
		var body struct {
			Text   string `json:"text"`
			Author string `json:"author"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<15)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		text := strings.TrimSpace(body.Text)
		if text == "" {
			writeError(w, http.StatusBadRequest, errors.New("a note needs text"))
			return
		}
		author := strings.TrimSpace(body.Author)
		if author == "" {
			author = "you"
		}
		if author != "you" && author != "agent" && author != "sentinel" {
			writeError(w, http.StatusBadRequest, errors.New(`author must be "you", "agent" or "sentinel"`))
			return
		}
		if _, err := st.GetLineupCase(r.Context(), id); err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		note, err := st.AddLineupCaseNote(r.Context(), store.LineupCaseNote{CaseID: id, Author: author, Text: text})
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		writeJSON(w, http.StatusCreated, lineupNoteRowOf(note))
	})

	registerLineupNoticeRoutes(mux, st)
}

// loadLineupReport loads and decodes one stored report, filling the id and the
// Witness bundle when a stored snapshot really predates the comparison.
func loadLineupReport(ctx context.Context, st *store.Store, id int64) (lineup.Report, error) {
	body, err := st.LoadLineupReport(ctx, id)
	if err != nil {
		return lineup.Report{}, err
	}
	rep, err := lineup.Load(body)
	if err != nil {
		return lineup.Report{}, fmt.Errorf("lineup: stored report %d: %w", id, err)
	}
	rep.ID = id
	// A report from before the run recorded its bundle is shown with the app's
	// newest bundle only when that bundle existed before the comparison started;
	// the pack makes the same check, so the screen and the evidence agree. A
	// bundle created later is not proof that the work existed first.
	w := rep.Witness
	if w == nil {
		w = lineup.WitnessFor(ctx, st, rep.AppID)
	}
	if w != nil {
		started, ok := lineupReportStarted(rep)
		if !ok || w.Created.After(started) {
			w = nil
		}
	}
	rep.Witness = w
	return rep, nil
}

// lineupReportStarted is when a comparison began: the recorded start, else the
// report's own creation string. The pack reads the same two fields.
func lineupReportStarted(rep lineup.Report) (time.Time, bool) {
	for _, s := range []string{rep.Inputs.StartedAt, rep.Created} {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		for _, layout := range []string{time.RFC3339, "2006-01-02 15:04", "2006-01-02T15:04:05"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t.UTC(), true
			}
		}
	}
	return time.Time{}, false
}

// ensureLineupCase finds the case for a suspect or creates it. The same suspect
// compared twice is one case: a desk with one row per re-run is how the old
// Lineup hid the copy it had already found.
func ensureLineupCase(ctx context.Context, st *store.Store, want store.LineupCase) (store.LineupCase, bool, error) {
	if cs, err := st.FindLineupCase(ctx, want.AppID, want.SuspectURL, want.SuspectRoot, want.RepoURL); err == nil {
		return cs, false, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return store.LineupCase{}, false, err
	}
	cs, err := st.CreateLineupCase(ctx, want)
	if err != nil {
		return store.LineupCase{}, false, err
	}
	return cs, true, nil
}

// lineupCaseRowOf renders one case. reports is the app's report list when the
// caller already has it; nil loads it.
func lineupCaseRowOf(ctx context.Context, st *store.Store, cs store.LineupCase, reports []store.LineupSummary) (lineupCaseRow, error) {
	row := lineupCaseRow{
		ID: cs.ID, AppID: cs.AppID, Title: cs.Title,
		Suspect: lineupSuspect{URL: cs.SuspectURL, Root: cs.SuspectRoot, Repo: cs.RepoURL, Commit: cs.Commit, Path: cs.Path},
		Source:  cs.Source, SourceRef: cs.SourceRef, Status: cs.Status, Strength: cs.Strength, Host: cs.Host,
		Created: cs.Created.UTC().Format(time.RFC3339), Updated: cs.Updated.UTC().Format(time.RFC3339),
	}
	if reports == nil {
		all, err := st.ListLineupReports(ctx, cs.AppID)
		if err != nil {
			return row, err
		}
		reports = all
	}
	var newest *store.LineupSummary
	for i := range reports {
		if reports[i].CaseID != cs.ID {
			continue
		}
		row.Reports++
		if newest == nil {
			newest = &reports[i]
		}
	}
	notices, err := st.ListLineupNotices(ctx, cs.ID)
	if err != nil {
		return row, err
	}
	row.Notices = len(notices)
	if newest != nil {
		last := &lineupLastReport{lineupReportRow: lineupReportRowOf(*newest)}
		last.WitnessID = lineupWitnessID(ctx, st, newest.ID)
		// The desk shows the top reason; it comes from the report body, so it is
		// loaded here rather than guessed from the summary.
		if rep, err := loadLineupReport(ctx, st, newest.ID); err == nil {
			last.Legacy = rep.Legacy
			if len(rep.Verdict.Why) > 0 {
				last.Why = rep.Verdict.Why[0]
			}
			last.Next = rep.Verdict.Next
			// A case migrated from a pre-strength database has an empty column;
			// the newest comparison is the one truth to show.
			if last.Strength == "" {
				last.Strength = string(rep.Verdict.Strength)
			}
		}
		if row.Strength == "" {
			row.Strength = last.Strength
		}
		row.LastReport = last
	}
	return row, nil
}

// lineupCaseDetailOf adds the case page's lists to a rendered case.
func lineupCaseDetailOf(ctx context.Context, st *store.Store, cs store.LineupCase, row lineupCaseRow) (lineupCaseDetail, error) {
	detail := lineupCaseDetail{lineupCaseRow: row, Reports: []lineupReportRow{}, NoticeRows: []lineupNoticeRow{}, Notes: []lineupNoteRow{}}

	reports, err := st.ListLineupReports(ctx, cs.AppID)
	if err != nil {
		return detail, err
	}
	for _, r := range reports {
		if r.CaseID == cs.ID {
			row := lineupReportRowOf(r)
			row.Strength = lineupReportStrength(ctx, st, r.ID, row.Strength)
			row.WitnessID = lineupWitnessID(ctx, st, r.ID)
			detail.Reports = append(detail.Reports, row)
		}
	}

	notices, err := st.ListLineupNotices(ctx, cs.ID)
	if err != nil {
		return detail, err
	}
	detail.NoticeRows = lineupNoticeRows(notices)

	notes, err := st.ListLineupCaseNotes(ctx, cs.ID)
	if err != nil {
		return detail, err
	}
	detail.Notes = lineupNoteRows(notes)

	marks, apps, err := lineup.FamilyMarks(ctx, st, cs.AppID)
	if err != nil {
		return detail, err
	}
	detail.Marks = lineupMarksPreview{Marks: len(marks), Strong: countStrongMarks(marks), Apps: make([]string, 0, len(apps))}
	for _, a := range apps {
		detail.Marks.Apps = append(detail.Marks.Apps, a.Name)
	}
	return detail, nil
}

// lineupReportRowOf renders one stored comparison summary.
func lineupReportRowOf(r store.LineupSummary) lineupReportRow {
	return lineupReportRow{
		ID: r.ID, CaseID: r.CaseID, AppID: r.AppID,
		Created: r.Created.UTC().Format(time.RFC3339), Strength: r.Strength,
		Similarity: r.Similarity, Hits: r.Hits,
	}
}

// backfillLineupStrength fills the strength of reports and cases written before
// the column existed. lineup.Load is the one scorer, so a migrated proof keeps
// proving and a migrated "nothing found" keeps saying so.
func backfillLineupStrength(ctx context.Context, st *store.Store) error {
	return st.BackfillLineupStrength(ctx, func(body []byte) (string, error) {
		rep, err := lineup.Load(body)
		if err != nil {
			return "", err
		}
		return string(rep.Verdict.Strength), nil
	})
}

// lineupReportStrength is a comparison's headline: the stored column when it is
// set, else the report's own verdict, read through lineup.Load.
func lineupReportStrength(ctx context.Context, st *store.Store, id int64, stored string) string {
	if stored != "" {
		return stored
	}
	if rep, err := loadLineupReport(ctx, st, id); err == nil {
		return string(rep.Verdict.Strength)
	}
	return stored
}

// lineupNoticeRows maps stored notices to the API shape.
func lineupNoticeRows(notices []store.LineupNotice) []lineupNoticeRow {
	out := make([]lineupNoticeRow, 0, len(notices))
	for _, n := range notices {
		out = append(out, lineupNoticeRowOf(n))
	}
	return out
}

func lineupNoticeRowOf(n store.LineupNotice) lineupNoticeRow {
	row := lineupNoticeRow{
		ID: n.ID, CaseID: n.CaseID, ReportID: n.ReportID, Channel: n.Channel,
		Recipient: n.Recipient, Subject: n.Subject, Body: n.Body,
		Created: n.Created.UTC().Format(time.RFC3339),
	}
	if n.SentAt != nil {
		row.SentAt = n.SentAt.UTC().Format(time.RFC3339)
	}
	return row
}

// lineupNoteRows maps stored notes to the API shape.
func lineupNoteRows(notes []store.LineupCaseNote) []lineupNoteRow {
	out := make([]lineupNoteRow, 0, len(notes))
	for _, n := range notes {
		out = append(out, lineupNoteRowOf(n))
	}
	return out
}

func lineupNoteRowOf(n store.LineupCaseNote) lineupNoteRow {
	return lineupNoteRow{ID: n.ID, CaseID: n.CaseID, At: n.At.UTC().Format(time.RFC3339), Author: n.Author, Text: n.Text}
}

// countStrongMarks counts the marks that can prove copying on their own.
func countStrongMarks(marks []lineup.Mark) int {
	n := 0
	for _, m := range marks {
		if lineup.StrongMark(m) {
			n++
		}
	}
	return n
}

// validLineupStatus reports whether status is one a case may hold.
func validLineupStatus(status string) bool {
	switch status {
	case lineupStatusOpen, lineupStatusNoticeReady, lineupStatusNoticeSent, lineupStatusResolved, lineupStatusDismissed:
		return true
	}
	return false
}

// validLineupSource reports whether source is one the schema names.
func validLineupSource(source string) bool {
	switch source {
	case lineupSourceManual, lineupSourceNightscope, lineupSourcePerimeter, lineupSourceAgent:
		return true
	}
	return false
}

// sameLineupSuspect reports whether s names the case's own suspect. An empty
// field is not a disagreement: the caller left it to the case. A field that is
// set differently makes it another suspect, whose revision and path the case
// must not lend.
func sameLineupSuspect(s lineupSuspect, cs store.LineupCase) bool {
	if u := strings.TrimSpace(s.URL); u != "" && u != strings.TrimSpace(cs.SuspectURL) {
		return false
	}
	if r := strings.TrimSpace(s.Root); r != "" && filepath.Clean(r) != filepath.Clean(strings.TrimSpace(cs.SuspectRoot)) {
		return false
	}
	if r := strings.TrimSpace(s.Repo); r != "" && r != strings.TrimSpace(cs.RepoURL) {
		return false
	}
	return true
}

// lineupCaseRoot is a case's own folder under the Sentinel data dir. The agent
// works in its "agent" child; deleting the case removes the whole folder.
func lineupCaseRoot(caseID int64) string {
	return filepath.Join(nightscopeDataDir(), "lineup", "cases", strconv.FormatInt(caseID, 10))
}

// lineupCaseDir is where a case's agent works: a folder of its own under the
// Sentinel data dir, never inside the app's source.
func lineupCaseDir(caseID int64) string {
	return filepath.Join(lineupCaseRoot(caseID), "agent")
}

// lineupCaseItem reads the one L- item a lineup launch carries. A launch that
// mixes a case with other sections is refused: a case needs its own folder and
// its own read-only tool set.
func lineupCaseItem(items []string) (int64, bool, error) {
	var caseID int64
	lineupItems := 0
	for _, raw := range items {
		id := strings.TrimSpace(raw)
		if !strings.HasPrefix(id, "L-") {
			continue
		}
		lineupItems++
		if lineupItems > 1 || len(items) > 1 {
			return 0, false, errors.New("work one Lineup case per agent session, on its own")
		}
		n, err := strconv.ParseInt(strings.TrimPrefix(id, "L-"), 10, 64)
		if err != nil || n <= 0 {
			return 0, false, fmt.Errorf("%q is not a case id", id)
		}
		caseID = n
	}
	return caseID, lineupItems > 0, nil
}

// launchLineupCase answers "Work this case with my agent": the agent starts in
// the case folder, with the Lineup tools attached and no write root, because it
// changes no app.
func launchLineupCase(w http.ResponseWriter, r *http.Request, st *store.Store, caseID int64, agent, model string, dryRun bool) {
	if err := entitlementCheck(r.Context(), st, overclock.FeatureLineup); err != nil {
		if !writeLineupLocked(w, err) {
			writeError(w, http.StatusInternalServerError, err)
		}
		return
	}
	ctx := r.Context()
	cs, err := st.GetLineupCase(ctx, caseID)
	if err != nil {
		writeError(w, appErrorStatus(err), err)
		return
	}
	app, err := st.GetApp(ctx, cs.AppID)
	if err != nil {
		writeError(w, appErrorStatus(err), err)
		return
	}
	dir := lineupCaseDir(cs.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Errorf("create the case folder: %w", err))
		return
	}
	strength, next := cs.Strength, []string(nil)
	if reports, err := st.ListLineupReports(ctx, cs.AppID); err == nil {
		for _, row := range reports {
			if row.CaseID != cs.ID {
				continue
			}
			// Newest first: the first report of this case is the one to read.
			if rep, err := loadLineupReport(ctx, st, row.ID); err == nil {
				strength = string(rep.Verdict.Strength)
				next = rep.Verdict.Next
			}
			break
		}
	}
	prompt := handoff.BuildLineupPrompt(handoff.LineupPromptInput{
		AppID: app.ID, AppName: app.Name, CaseID: cs.ID,
		Suspect:     lineupSuspect{URL: cs.SuspectURL, Root: cs.SuspectRoot, Repo: cs.RepoURL}.label(),
		OriginalURL: app.URL, Strength: strength, Next: next, CaseDir: dir,
	})
	answerLaunchHandoff(w, agent, model, dir, prompt, dryRun, 0, []string{"lineup"}, true)
}

// nightscopeOpenInLineup is the Nightscope hand-off: a GitHub hit is cloned
// shallowly and carried into a case with its public repository, commit and path;
// any other hit becomes a case on its address. The case is found or created, so
// pressing the button twice does not duplicate the copy.
func nightscopeOpenInLineup(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		var body struct {
			HitID int64 `json:"hitId"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		hit, err := st.GetNightscopeHit(r.Context(), body.HitID)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		app, err := st.GetApp(r.Context(), hit.AppID)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		want := store.LineupCase{
			AppID: app.ID, Source: lineupSourceNightscope, SourceRef: hit.URL, Status: lineupStatusOpen,
			Title: "Copy of " + app.Name + ": " + hit.Title,
		}
		suspect := lineupSuspect{URL: hit.URL, Path: hit.Path}
		if (hit.Source == nightscope.SourceGitHub || hit.Source == nightscope.SourceGitHubRepos) && strings.TrimSpace(hit.Repo) != "" {
			root, err := cloneSuspect(r.Context(), hit.Repo)
			if err != nil {
				writeError(w, http.StatusBadGateway, err)
				return
			}
			suspect = lineupSuspect{Root: root, Repo: "https://github.com/" + hit.Repo, Path: hit.Path}
			if commit, err := gitHEAD(r.Context(), root); err == nil {
				suspect.Commit = commit
			}
			want.SuspectRoot = root
			want.RepoURL = "https://github.com/" + hit.Repo
		} else {
			want.SuspectURL = hit.URL
		}
		if strings.TrimSpace(want.Title) == "Copy of "+app.Name+": " {
			want.Title = "Copy of " + app.Name + ": " + suspect.label()
		}
		// The hit's exact revision and path ride on the case: every later
		// comparison must measure the same evidence, even when the screen runs it
		// again without repeating them.
		want.Commit = suspect.Commit
		want.Path = suspect.Path
		cs, _, err := ensureLineupCase(r.Context(), st, want)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		// A case already tracking this suspect takes the newer hit's revision and
		// path, because that is what the hit points at now.
		patch := store.LineupCasePatch{}
		if suspect.Commit != "" && suspect.Commit != cs.Commit {
			commit := suspect.Commit
			patch.Commit = &commit
		}
		if suspect.Path != "" && suspect.Path != cs.Path {
			path := suspect.Path
			patch.Path = &path
		}
		if patch.Commit != nil || patch.Path != nil {
			if updated, uerr := st.UpdateLineupCase(r.Context(), cs.ID, patch); uerr == nil {
				cs = updated
			}
		}
		row, err := lineupCaseRowOf(r.Context(), st, cs, nil)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"caseId": cs.ID, "case": row, "suspect": suspect})
	}
}

// gitHEAD reads the commit a shallow clone is at, so a Nightscope hit carries
// the exact revision its path was found in.
func gitHEAD(ctx context.Context, dir string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "HEAD")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git rev-parse in %s: %w", dir, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// lineupWitnessID is the Witness bundle a report recorded, or nil. It reads the
// stored body as it was written and credits only a comparison that proves
// copying (proof or strong): a snapshot pinned by "looked, found nothing" is not
// proof of authorship used in a case.
func lineupWitnessID(ctx context.Context, st *store.Store, reportID int64) *int64 {
	rep, err := loadLineupReport(ctx, st, reportID)
	if err != nil || rep.Witness == nil || rep.Witness.ID == 0 {
		return nil
	}
	switch rep.Verdict.Strength {
	case lineup.StrengthProof, lineup.StrengthStrong:
	default:
		return nil
	}
	id := rep.Witness.ID
	return &id
}
