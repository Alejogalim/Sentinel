package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Alejogalim/sentinel/internal/adversary"
	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/report"
	"github.com/Alejogalim/sentinel/internal/store"
)

// vantageAPI is the attack-simulation section of the core: one in-memory
// registry for runs that are still going, and the stored report for every run
// that finished.
type vantageAPI struct {
	st             *store.Store
	bus            *events.Bus
	loadAISettings func(context.Context) (store.AISettings, error)
	auth           *authAPI

	mu    sync.Mutex
	runs  map[string]*vantageRun
	order []string
}

type vantageRun struct {
	ID       string
	AppID    int64
	Target   string
	Kind     string
	Status   string // "running" | "done" | "error"
	Steps    []adversary.Step
	Report   *adversary.Report
	Error    string
	Warning  string
	StoredID int64
	Started  time.Time
	Diff     *store.DiffCount
	HasAuth  bool
}

// vantageStatus is the polling answer. Report is absent until the run ends.
type vantageStatus struct {
	ID     string           `json:"id"`
	AppID  int64            `json:"appId"`
	Status string           `json:"status"`
	Steps  []adversary.Step `json:"steps"`
	// HasAuth is whether the app had a credential when this run started, so the
	// screen can label the run without asking a second route.
	HasAuth  bool              `json:"hasAuth,omitempty"`
	Report   *adversary.Report `json:"report,omitempty"`
	Error    string            `json:"error,omitempty"`
	Warning  string            `json:"warning,omitempty"`
	StoredID int64             `json:"storedId,omitempty"`
	// Diff is what this run changed in the app's finding set. Absent while the
	// run is going, and absent when the store could not record it.
	Diff *store.DiffCount `json:"diff,omitempty"`
}

// maxVantageRuns is how many runs the hub remembers. The store holds every
// finished run; this cap only bounds the live cache.
const maxVantageRuns = 30

// vantageTimeout bounds one simulation end to end.
const vantageTimeout = 3 * time.Minute

func newVantageAPI(st *store.Store, bus *events.Bus, loadAISettings func(context.Context) (store.AISettings, error), auth *authAPI) *vantageAPI {
	return &vantageAPI{
		st:             st,
		bus:            bus,
		loadAISettings: loadAISettings,
		auth:           auth,
		runs:           map[string]*vantageRun{},
	}
}

// register adds every Vantage route. appByID is the core's own lookup, so an
// unknown app is the same 404 everywhere.
func (v *vantageAPI) register(mux *http.ServeMux, appByID func(http.ResponseWriter, *http.Request, int64) (store.App, bool)) {
	mux.HandleFunc("POST /api/vantage/run", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID     int64 `json:"appId"`
			AI        bool  `json:"ai"`
			Consent   bool  `json:"consent"`
			Deep      bool  `json:"deep"`
			Intrusive bool  `json:"intrusive"`
			Browser   bool  `json:"browser"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<15)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, ok := appByID(w, r, body.AppID)
		if !ok {
			return
		}
		if strings.TrimSpace(app.URL) == "" && strings.TrimSpace(app.Root) == "" {
			writeError(w, http.StatusBadRequest, errors.New("app has no url or folder to test"))
			return
		}
		if strings.TrimSpace(app.URL) != "" {
			u, err := adversary.CheckURL(r.Context(), app.URL, body.Consent)
			if err != nil {
				writeError(w, http.StatusBadRequest, err)
				return
			}
			// A public address has to prove itself. The env var says this install
			// may test remote targets at all; the token says this operator owns
			// this one. Both, or the run does not start.
			if body.Consent && adversary.NeedsOwnership(u.Hostname()) {
				if err := adversary.VerifyOwnership(r.Context(), app.URL, app.OwnershipToken, nil); err != nil {
					writeError(w, http.StatusForbidden, err)
					return
				}
			}
		}

		if body.Deep && !body.Consent {
			writeError(w, http.StatusBadRequest, errors.New("deep mode needs the authorization checkbox: it runs active exploitation checks"))
			return
		}
		if body.Intrusive && (!body.Deep || !body.Consent) {
			writeError(w, http.StatusBadRequest, errors.New("intrusive mode needs deep mode and the authorization checkbox: it writes test records"))
			return
		}
		opts := adversary.Options{
			AllowRemote: body.Consent, Deep: body.Deep, Intrusive: body.Intrusive,
			Browser: body.Browser,
		}
		if v.auth != nil {
			if cred, ok := v.auth.credential(r.Context(), app.ID); ok {
				opts.Auth = cred
			}
		}
		if body.AI {
			set, err := v.loadAISettings(r.Context())
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			if p, ok := providerFromSettings(set); ok {
				// The same rule Dragnet uses: a local model needs nothing, a
				// cloud one needs this request's consent and the install's
				// preview setting. A cloud call without either leaves the run
				// rules-only instead of failing it.
				if p.Local || (body.Consent && set.ConsentPreview) {
					opts.AI = ai.New(p)
					opts.Model = p.Model
				}
			}
		}

		st, err := v.start(app, opts)
		if errors.Is(err, errTooManyRuns) {
			writeError(w, http.StatusConflict, err)
			return
		}
		writeJSON(w, http.StatusAccepted, st)
	})

	mux.HandleFunc("GET /api/vantage/run", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeError(w, http.StatusBadRequest, errors.New("id is required"))
			return
		}
		if st := v.status(id); st != nil {
			writeJSON(w, http.StatusOK, *st)
			return
		}
		// Not in memory: a finished run survives a restart in the store.
		n, err := strconv.ParseInt(id, 10, 64)
		if err != nil {
			writeError(w, http.StatusNotFound, errors.New("unknown run"))
			return
		}
		rec, err := v.st.LoadVantageRun(r.Context(), n)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		var rep adversary.Report
		if err := json.Unmarshal(rec.Body, &rep); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, vantageStatus{
			ID:       strconv.FormatInt(rec.ID, 10),
			AppID:    rec.AppID,
			Status:   "done",
			Steps:    rep.Steps,
			Report:   &rep,
			StoredID: rec.ID,
		})
	})

	mux.HandleFunc("GET /api/vantage/runs", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("appId"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("appId is required"))
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		runs, err := v.st.ListVantageRuns(r.Context(), id, limit)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, runs)
	})

	// The lifetime view: one row per weakness, not per run. The screen asks for
	// it after a run, and the operator's decisions live here.
	mux.HandleFunc("GET /api/vantage/findings", func(w http.ResponseWriter, r *http.Request) {
		appID, err := strconv.ParseInt(r.URL.Query().Get("appId"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("appId is required"))
			return
		}
		if _, ok := appByID(w, r, appID); !ok {
			return
		}
		rows, err := v.st.ListVantageFindings(r.Context(), appID, r.URL.Query().Get("status"))
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	})

	mux.HandleFunc("PATCH /api/vantage/findings/{id}", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID  int64  `json:"appId"`
			Status string `json:"status"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<13)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if _, ok := appByID(w, r, body.AppID); !ok {
			return
		}
		fid, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("finding id must be a number"))
			return
		}
		row, err := v.st.SetFindingStatus(r.Context(), body.AppID, fid, strings.TrimSpace(body.Status))
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		writeJSON(w, http.StatusOK, row)
	})

	v.registerVerify(mux, appByID)

	// A report is a file the operator can send: self-contained HTML, no external
	// asset, so it survives a mail attachment and opens on a machine that has
	// never heard of Sentinel.
	mux.HandleFunc("GET /api/vantage/report", func(w http.ResponseWriter, r *http.Request) {
		appID, err := strconv.ParseInt(r.URL.Query().Get("appId"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("appId is required"))
			return
		}
		app, ok := appByID(w, r, appID)
		if !ok {
			return
		}
		rep, owner, err := v.report(r.Context(), r.URL.Query().Get("runId"))
		if err != nil {
			// A report of a run that does not exist, has not finished, or belongs to
			// a deleted app is a 404; anything else is the store failing, which is
			// ours to own.
			status := http.StatusNotFound
			if !errors.Is(err, store.ErrNotFound) &&
				!strings.Contains(err.Error(), "unknown run") &&
				!strings.Contains(err.Error(), "still going") {
				status = appErrorStatus(err)
			}
			writeError(w, status, err)
			return
		}
		if owner != 0 && owner != appID {
			writeError(w, http.StatusConflict, errors.New("that run tested a different app"))
			return
		}
		body := report.Render(report.Document{AppName: app.Name, Report: rep})
		name := reportFilename(app.Name, rep)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	})

	// Minting the token an app publishes. It is not a secret, so it is returned:
	// the operator has to copy it into a file or a DNS record.
	mux.HandleFunc("POST /api/vantage/ownership/{appId}", func(w http.ResponseWriter, r *http.Request) {
		app, ok := appByIDPath(w, r, appByID)
		if !ok {
			return
		}
		token := strings.TrimSpace(app.OwnershipToken)
		if token == "" {
			minted, err := adversary.NewOwnershipToken()
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			token = minted
			if _, err := v.st.UpdateApp(r.Context(), app.ID, store.AppPatch{OwnershipToken: &token}); err != nil {
				writeError(w, appErrorStatus(err), err)
				return
			}
		}
		writeJSON(w, http.StatusOK, ownershipInstructions(app, token))
	})

	// Checking a proof without starting a run: the operator publishes, clicks
	// verify, and only then sends the red team.
	mux.HandleFunc("GET /api/vantage/ownership/{appId}", func(w http.ResponseWriter, r *http.Request) {
		app, ok := appByIDPath(w, r, appByID)
		if !ok {
			return
		}
		status := ownershipInstructions(app, app.OwnershipToken)
		if strings.TrimSpace(app.URL) == "" {
			status.Verified = false
			status.Reason = "this app has no address, so there is nothing to prove"
			writeJSON(w, http.StatusOK, status)
			return
		}
		u, err := adversary.CheckURL(r.Context(), app.URL, true)
		if err != nil {
			status.Reason = err.Error()
			writeJSON(w, http.StatusOK, status)
			return
		}
		if !adversary.NeedsOwnership(u.Hostname()) {
			status.Verified = true
			status.Reason = "a loopback or private address needs no proof: reaching it already means you are on that machine or network"
			writeJSON(w, http.StatusOK, status)
			return
		}
		if strings.TrimSpace(app.OwnershipToken) == "" {
			status.Reason = "no token has been minted for this app yet"
			writeJSON(w, http.StatusOK, status)
			return
		}
		if err := adversary.VerifyOwnership(r.Context(), app.URL, app.OwnershipToken, nil); err != nil {
			status.Reason = err.Error()
			writeJSON(w, http.StatusOK, status)
			return
		}
		status.Verified = true
		status.Reason = "the proof was found at " + app.URL
		writeJSON(w, http.StatusOK, status)
	})

	mux.HandleFunc("POST /api/vantage/fix/preview", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID int64  `json:"appId"`
			RunID string `json:"runId"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<15)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, ok := appByID(w, r, body.AppID)
		if !ok {
			return
		}
		rep, owner, err := v.report(r.Context(), body.RunID)
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		if owner != 0 && owner != app.ID {
			writeError(w, http.StatusConflict, errors.New("that run tested a different app; start a run for this one"))
			return
		}
		if strings.TrimSpace(app.Root) == "" {
			writeError(w, http.StatusConflict, errors.New("this app has no folder, so Vantage has nothing to patch"))
			return
		}
		fixes, err := adversary.Suggest(app.Root, rep)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if fixes == nil {
			fixes = []adversary.Fix{} // the contract's array, never null
		}
		writeJSON(w, http.StatusOK, map[string]any{"fixes": fixes})
	})

	mux.HandleFunc("POST /api/vantage/fix/apply", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID  int64  `json:"appId"`
			RunID  string `json:"runId"`
			Branch bool   `json:"branch"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<15)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, ok := appByID(w, r, body.AppID)
		if !ok {
			return
		}
		rep, owner, err := v.report(r.Context(), body.RunID)
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		if owner != 0 && owner != app.ID {
			writeError(w, http.StatusConflict, errors.New("that run tested a different app; start a run for this one"))
			return
		}
		if strings.TrimSpace(app.Root) == "" {
			writeError(w, http.StatusConflict, errors.New("this app has no folder, so Vantage has nothing to patch"))
			return
		}
		fixes, err := adversary.Suggest(app.Root, rep)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if len(fixes) == 0 {
			writeError(w, http.StatusConflict, errors.New("this run produced no automatic fixes"))
			return
		}
		res, err := adversary.ApplyAll(app.Root, fixes, body.Branch)
		if err != nil {
			writeError(w, http.StatusConflict, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
}

// start launches one run and answers its initial status. The goroutine owns the
// report; readers only see it after Status flips off "running" under the lock.
//
// The concurrency check and the insert happen under one lock acquisition: a
// check-then-act pair let simultaneous starts exceed the cap.
func (v *vantageAPI) start(app store.App, opts adversary.Options) (vantageStatus, error) {
	id := runToken()
	run := &vantageRun{
		ID:      id,
		AppID:   app.ID,
		HasAuth: opts.Auth.Value != "",
		Target:  firstNonEmpty(app.URL, app.Root),
		Kind:    app.Kind,
		Status:  "running",
		Steps:   []adversary.Step{},
		Started: time.Now().UTC(),
	}
	v.mu.Lock()
	if v.runningLocked() >= maxLiveRuns {
		v.mu.Unlock()
		return vantageStatus{}, errTooManyRuns
	}
	v.runs[id] = run
	v.order = append(v.order, id)
	// Evict the oldest finished run, never one that is still going: its goroutine
	// still writes through this pointer, and dropping it would lose the report
	// and leave a poller waiting for a run that no longer exists.
	for len(v.order) > maxVantageRuns {
		oldest := v.order[0]
		if r, ok := v.runs[oldest]; ok && r.Status == "running" {
			break
		}
		delete(v.runs, oldest)
		v.order = v.order[1:]
	}
	v.mu.Unlock()

	opts.OnStep = func(step adversary.Step) {
		v.mu.Lock()
		defer v.mu.Unlock()
		run.Steps = append(run.Steps, step)
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), vantageTimeout)
		defer cancel()

		rep, err := adversary.Run(ctx, adversary.Target{Kind: app.Kind, URL: app.URL, Root: app.Root}, opts)
		if err != nil {
			v.mu.Lock()
			run.Status, run.Error = "error", err.Error()
			v.mu.Unlock()
			return
		}

		body, err := json.Marshal(rep)
		if err != nil {
			v.mu.Lock()
			run.Status, run.Error = "error", err.Error()
			v.mu.Unlock()
			return
		}
		storedID, err := v.st.SaveVantageRun(context.Background(), store.VantageRecord{
			AppID: app.ID, Target: rep.Target, Kind: rep.Kind, Created: rep.Started,
			Score: rep.Score, Findings: len(rep.Findings), Body: body,
		})

		// Reconcile against the app's finding history: what is new, what is still
		// open, what this run proved gone. Kind says which sides of the app were
		// actually looked at, and a side that was not looked at can never retire
		// a finding.
		var diff store.FindingDiff
		if err == nil {
			sawURL := rep.Kind == "url" || rep.Kind == "url+folder"
			sawFile := rep.Kind == "folder" || rep.Kind == "url+folder"
			diff, err = v.st.ReconcileFindings(context.Background(), app.ID, storedID, rep.Findings,
				sawURL, sawFile, adversary.ModeDepth(rep.Mode))
		}
		if err == nil {
			stampStatuses(rep.Findings, diff)
		}

		v.mu.Lock()
		run.Report = &rep
		run.StoredID = storedID
		run.Status = "done"
		if err != nil {
			// The run succeeded; only persisting it failed. The screen shows the
			// report, so this is a warning beside it, never "the run failed".
			run.Warning = "could not save the run: " + err.Error()
		}
		if err == nil {
			count := diff.Count()
			run.Diff = &count
		}
		v.mu.Unlock()

		v.bus.Publish(events.Event{
			TS:      time.Now().UTC(),
			Session: "vantage",
			Kind:    events.KindAttack,
			Path:    rep.Target,
			Risk:    float64(100-rep.Score) / 100,
			Reason:  fmt.Sprintf("vantage: %s scored %d/100 with %d finding(s)", app.Name, rep.Score, len(rep.Findings)),
		})
	}()

	return v.snapshot(run), nil
}

// runningLocked counts simulations in flight. The caller holds v.mu.
func (v *vantageAPI) runningLocked() int {
	n := 0
	for _, r := range v.runs {
		if r.Status == "running" {
			n++
		}
	}
	return n
}

// errTooManyRuns is the 409 the route answers while three simulations are in
// flight.
var errTooManyRuns = errors.New("three simulations are already running; wait for one to finish")

// maxLiveRuns caps concurrent simulations: each one is a request budget aimed at
// the operator's own app.
const maxLiveRuns = 3

// status returns a snapshot of a live run, or nil when the hub never saw it.
func (v *vantageAPI) status(id string) *vantageStatus {
	v.mu.Lock()
	defer v.mu.Unlock()
	run, ok := v.runs[id]
	if !ok {
		return nil
	}
	st := v.snapshotLocked(run)
	return &st
}

func (v *vantageAPI) snapshot(run *vantageRun) vantageStatus {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.snapshotLocked(run)
}

func (v *vantageAPI) snapshotLocked(run *vantageRun) vantageStatus {
	steps := make([]adversary.Step, len(run.Steps))
	copy(steps, run.Steps)
	st := vantageStatus{
		ID:       run.ID,
		AppID:    run.AppID,
		Status:   run.Status,
		Steps:    steps,
		Error:    run.Error,
		Warning:  run.Warning,
		StoredID: run.StoredID,
		Diff:     run.Diff,
		HasAuth:  run.HasAuth,
	}
	if run.Report != nil {
		cp := *run.Report
		st.Report = &cp
	}
	return st
}

// report resolves a run id to its report, live or stored.
// The second result is the app the run belongs to, so a fix route can refuse a
// mismatched pair instead of patching one app with another app's findings.
func (v *vantageAPI) report(ctx context.Context, id string) (adversary.Report, int64, error) {
	if st := v.status(id); st != nil {
		if st.Report == nil {
			return adversary.Report{}, 0, errors.New("the run is still going")
		}
		return *st.Report, st.AppID, nil
	}
	n, err := strconv.ParseInt(strings.TrimSpace(id), 10, 64)
	if err != nil {
		return adversary.Report{}, 0, errors.New("unknown run")
	}
	rec, err := v.st.LoadVantageRun(ctx, n)
	if err != nil {
		return adversary.Report{}, 0, err
	}
	var rep adversary.Report
	if err := json.Unmarshal(rec.Body, &rep); err != nil {
		return adversary.Report{}, 0, err
	}
	return rep, rec.AppID, nil
}

// runToken is the polling id of one live run. It is not a capability: the core
// API is loopback-only and guarded.
func runToken() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b)
}

// stampStatuses writes each report row's life into the row itself, so the
// screen can mark it without a second request. The status comes from the
// reconciliation the store just did: new, open, reopened, or the operator's
// verdict for a row they set aside.
func stampStatuses(fs []adversary.Finding, diff store.FindingDiff) {
	type marked struct {
		status   string
		reopened bool
	}
	byFingerprint := make(map[string]marked, len(diff.New)+len(diff.Open)+len(diff.Reopened)+len(diff.Suppressed))
	for _, f := range diff.New {
		byFingerprint[f.Fingerprint] = marked{status: "new"}
	}
	for _, f := range diff.Open {
		byFingerprint[f.Fingerprint] = marked{status: "open"}
	}
	for _, f := range diff.Reopened {
		byFingerprint[f.Fingerprint] = marked{status: "open", reopened: true}
	}
	for _, f := range diff.Suppressed {
		byFingerprint[f.Fingerprint] = marked{status: f.Status}
	}
	for i := range fs {
		m, ok := byFingerprint[fs[i].Fingerprint]
		if !ok {
			continue
		}
		if m.reopened {
			fs[i].Status = "reopened"
			continue
		}
		fs[i].Status = m.status
	}
}

// reportFilename is the download name: the app, sanitized, and the run's date, so
// two reports for one app do not overwrite each other in a downloads folder.
func reportFilename(appName string, rep adversary.Report) string {
	base := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		case r == ' ' || r == '-' || r == '_':
			return '-'
		}
		return -1
	}, strings.TrimSpace(appName))
	base = strings.Trim(base, "-")
	if base == "" {
		base = "app"
	}
	when := rep.Finished
	if when.IsZero() {
		when = time.Now().UTC()
	}
	return "vantage-" + base + "-" + when.UTC().Format("20060102-1504") + ".html"
}

// ownershipView is what the screen needs to walk an operator through proving a
// target: the token to publish, where to put it, and whether it was found.
type ownershipView struct {
	AppID      int64  `json:"appId"`
	Token      string `json:"token,omitempty"`
	FilePath   string `json:"filePath"`
	FileBody   string `json:"fileBody,omitempty"`
	DNSName    string `json:"dnsName,omitempty"`
	DNSValue   string `json:"dnsValue,omitempty"`
	Verified   bool   `json:"verified"`
	Reason     string `json:"reason,omitempty"`
	NeedsProof bool   `json:"needsProof"`
}

// ownershipInstructions builds the view for an app and its token.
func ownershipInstructions(app store.App, token string) ownershipView {
	host := ""
	if u, err := url.Parse(strings.TrimSpace(app.URL)); err == nil {
		host = u.Hostname()
	}
	v := ownershipView{AppID: app.ID, Token: token, FilePath: adversary.WellKnownPath}
	v.NeedsProof = host != "" && adversary.NeedsOwnership(host)
	if token != "" {
		v.FileBody = "sentinel-vantage ownership proof\n" + token + "\n"
		v.DNSName = adversary.TXTRecordPrefix + host
		v.DNSValue = token
	}
	return v
}

// appByIDPath is appByID for a route that carries the id in the path.
func appByIDPath(w http.ResponseWriter, r *http.Request, appByID func(http.ResponseWriter, *http.Request, int64) (store.App, bool)) (store.App, bool) {
	id, ok := pathAppID(w, r, appByID)
	if !ok {
		return store.App{}, false
	}
	return appByID(w, r, id)
}
