package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Alejogalim/sentinel/internal/adversary"
	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/store"
)

// vantageAPI is the attack-simulation section of the core: one in-memory
// registry for runs that are still going, and the stored report for every run
// that finished.
type vantageAPI struct {
	st             *store.Store
	bus            *events.Bus
	loadAISettings func(context.Context) (store.AISettings, error)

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
	StoredID int64
	Started  time.Time
}

// vantageStatus is the polling answer. Report is absent until the run ends.
type vantageStatus struct {
	ID       string            `json:"id"`
	AppID    int64             `json:"appId"`
	Status   string            `json:"status"`
	Steps    []adversary.Step  `json:"steps"`
	Report   *adversary.Report `json:"report,omitempty"`
	Error    string            `json:"error,omitempty"`
	StoredID int64             `json:"storedId,omitempty"`
}

// maxVantageRuns is how many runs the hub remembers. The store holds every
// finished run; this cap only bounds the live cache.
const maxVantageRuns = 30

// vantageTimeout bounds one simulation end to end.
const vantageTimeout = 3 * time.Minute

func newVantageAPI(st *store.Store, bus *events.Bus, loadAISettings func(context.Context) (store.AISettings, error)) *vantageAPI {
	return &vantageAPI{
		st:             st,
		bus:            bus,
		loadAISettings: loadAISettings,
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
			if _, err := adversary.CheckURL(r.Context(), app.URL, body.Consent); err != nil {
				writeError(w, http.StatusBadRequest, err)
				return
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
		opts := adversary.Options{AllowRemote: body.Consent, Deep: body.Deep, Intrusive: body.Intrusive}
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

		if v.running() >= 3 {
			writeError(w, http.StatusConflict, errors.New("three simulations are already running; wait for one to finish"))
			return
		}
		st := v.start(app, opts)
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
func (v *vantageAPI) start(app store.App, opts adversary.Options) vantageStatus {
	id := runToken()
	run := &vantageRun{
		ID:      id,
		AppID:   app.ID,
		Target:  firstNonEmpty(app.URL, app.Root),
		Kind:    app.Kind,
		Status:  "running",
		Steps:   []adversary.Step{},
		Started: time.Now().UTC(),
	}
	v.mu.Lock()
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

		v.mu.Lock()
		run.Report = &rep
		run.StoredID = storedID
		run.Status = "done"
		if err != nil {
			// The run itself succeeded; only persisting it failed. Keep the
			// report so the screen still works, and say what happened.
			run.Error = "could not save the run: " + err.Error()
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

	return v.snapshot(run)
}

// running reports how many simulations are in flight.
func (v *vantageAPI) running() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	n := 0
	for _, r := range v.runs {
		if r.Status == "running" {
			n++
		}
	}
	return n
}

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
		StoredID: run.StoredID,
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
