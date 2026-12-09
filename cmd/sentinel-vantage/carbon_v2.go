package main

// Carbon v2's routes: the scan that writes a hardening plan, the measurement of
// what the app ships, and the verification of an agent's commits. Each one is a
// long job — a build on a throwaway copy, the project's own test command — so
// none of them answers inside the request. The route validates, starts the job
// in the per-app registry (internal/carbon/job.go), answers 202 with the job's
// first snapshot, and the screen polls GET /api/carbon/job. A second start while
// one runs answers 409 with the running job attached, never two builds racing.
//
// The lab benchmark routes (GET /api/carbon/results, POST /api/carbon/run) stay
// as they were: they measure Sentinel's own code, not the selected app.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/carbon"
	"github.com/Alejogalim/sentinel/internal/store"
)

// carbonMeasurementLimit caps GET /api/carbon/measurements: the screen's history
// sparkline reads the tail, and an install should not grow a response without end.
const carbonMeasurementLimit = 100

// registerCarbonV2Routes serves Carbon v2 over the apps the store holds.
func registerCarbonV2Routes(mux *http.ServeMux, st *store.Store, loadAISettings func(context.Context) (store.AISettings, error)) {
	mux.HandleFunc("POST /api/carbon/scan", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID int64 `json:"appId"`
			// Consent is this request's permission to call a hosted model, the
			// same rule Tripwire, Dragnet and Lineup follow: a cloud provider runs
			// only with it and the install's consentPreview. A local model needs
			// neither; with no consent the scan falls back to the templates and
			// says so in plan.aiError.
			Consent bool `json:"consent"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, ok := carbonApp(w, r, st, body.AppID)
		if !ok {
			return
		}
		if _, ok := carbonFolder(w, app); !ok {
			return
		}

		var client ai.Client
		model := ""
		refusal := ""
		set, err := loadAISettings(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if p, usable := providerFromSettings(set); usable {
			switch {
			case p.Local:
				client, model = ai.New(p), p.Model
			case body.Consent && set.ConsentPreview:
				client, model = ai.New(p), p.Model
			default:
				// One plain sentence chosen by cause; the scan still runs on the
				// catalog templates and the plan carries this reason.
				refusal = carbon.ConsentRefusedReason
			}
		}

		job, err := carbon.Start(app.ID, carbon.JobKindScan, func(ctx context.Context, progress carbon.Progress) error {
			plan, err := carbon.Scan(ctx, app, client, model, progress)
			if err != nil {
				return err
			}
			// Scan reports its own template reason; the consent refusal is the
			// newer fact this request holds, so it wins when it applies.
			if refusal != "" {
				plan.AIError = refusal
			}
			if err := carbon.SavePlan(ctx, st, plan); err != nil {
				return err
			}
			// The "before" measurement is what every later number is compared
			// with. A project that cannot build is not a failed scan: its plan is
			// still the deliverable, so the reason is a step and the plan stays.
			measurement, err := carbon.Measure(ctx, app, plan, plan.Commit, progress)
			if err != nil {
				progress("measure", "measurement skipped: "+err.Error())
				return nil
			}
			return carbon.SaveMeasurement(ctx, st, &measurement)
		})
		carbonJobAnswer(w, job, err)
	})

	mux.HandleFunc("POST /api/carbon/measure", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID int64 `json:"appId"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, ok := carbonApp(w, r, st, body.AppID)
		if !ok {
			return
		}
		if _, ok := carbonFolder(w, app); !ok {
			return
		}
		plan, ok, err := carbon.LoadPlan(r.Context(), st, app.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, errors.New("carbon: this app has no plan yet: scan it first, the measurement needs the spot's crown jewels"))
			return
		}
		job, err := carbon.Start(app.ID, carbon.JobKindMeasure, carbonMeasureRun(st, app, plan))
		carbonJobAnswer(w, job, err)
	})

	mux.HandleFunc("POST /api/carbon/verify", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID int64    `json:"appId"`
			IDs   []string `json:"ids"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, ok := carbonApp(w, r, st, body.AppID)
		if !ok {
			return
		}
		if _, ok := carbonFolder(w, app); !ok {
			return
		}
		plan, ok, err := carbon.LoadPlan(r.Context(), st, app.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, errors.New("carbon: this app has no plan yet: scan it first"))
			return
		}
		// The pre-check answers 404 for an unknown id before a job starts; the
		// plan the verdicts move is loaded again inside the job, so a scan that
		// wrote a newer plan meanwhile is not overwritten with this snapshot.
		if _, err := carbonVerifyIDs(plan, body.IDs); err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		job, err := carbon.Start(app.ID, carbon.JobKindVerify, func(ctx context.Context, progress carbon.Progress) error {
			_, err := carbonVerifyRun(ctx, st, app, body.IDs, progress)
			return err
		})
		carbonJobAnswer(w, job, err)
	})

	mux.HandleFunc("GET /api/carbon/job", func(w http.ResponseWriter, r *http.Request) {
		id, ok := carbonQueryID(w, r)
		if !ok {
			return
		}
		job, found := carbon.Get(id)
		if !found {
			writeError(w, http.StatusNotFound, errors.New("carbon: this app has no job"))
			return
		}
		writeJSON(w, http.StatusOK, job)
	})

	mux.HandleFunc("GET /api/carbon/plan", func(w http.ResponseWriter, r *http.Request) {
		id, ok := carbonQueryID(w, r)
		if !ok {
			return
		}
		plan, found, err := carbon.LoadPlan(r.Context(), st, id)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if !found {
			writeError(w, http.StatusNotFound, errors.New("carbon: this app has no plan yet: scan it first"))
			return
		}
		writeJSON(w, http.StatusOK, plan)
	})

	mux.HandleFunc("GET /api/carbon/measurements", func(w http.ResponseWriter, r *http.Request) {
		id, ok := carbonQueryID(w, r)
		if !ok {
			return
		}
		list, err := carbon.Measurements(r.Context(), st, id, carbonMeasurementLimit)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if list == nil {
			list = []carbon.Measurement{}
		}
		writeJSON(w, http.StatusOK, list)
	})

	mux.HandleFunc("GET /api/carbon/verify", func(w http.ResponseWriter, r *http.Request) {
		id, ok := carbonQueryID(w, r)
		if !ok {
			return
		}
		result, found, err := carbon.LastVerify(r.Context(), st, id)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if !found {
			writeError(w, http.StatusNotFound, errors.New("carbon: this app has no verification yet"))
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
}

// carbonMeasureRun is the measure job's body, shared by POST /api/carbon/measure
// and MCP submit_hardening_plan: it measures the working tree ("" ref) against
// plan and stores the result.
func carbonMeasureRun(st *store.Store, app store.App, plan carbon.Plan) func(context.Context, carbon.Progress) error {
	return func(ctx context.Context, progress carbon.Progress) error {
		measurement, err := carbon.Measure(ctx, app, plan, "", progress)
		if err != nil {
			return err
		}
		return carbon.SaveMeasurement(ctx, st, &measurement)
	}
}

// carbonVerifyRun is the verify job's body, shared by POST /api/carbon/verify
// and MCP verify_fix so both store the same rows in the same order. It loads the
// plan inside the job — the latest one, not a snapshot a route read before
// queueing — runs the gates for requested ids (nil means every item), saves the
// verification, moves the plan's statuses to the verdicts, and saves the after
// measurement the hardened build produced.
func carbonVerifyRun(ctx context.Context, st *store.Store, app store.App, requested []string, progress carbon.Progress) (carbon.VerifyResult, error) {
	plan, ok, err := carbon.LoadPlan(ctx, st, app.ID)
	if err != nil {
		return carbon.VerifyResult{}, err
	}
	if !ok {
		return carbon.VerifyResult{}, errors.New("carbon: this app has no plan yet: scan it first")
	}
	ids, err := carbonVerifyIDs(plan, requested)
	if err != nil {
		return carbon.VerifyResult{}, err
	}
	result, err := carbon.Verify(ctx, app, plan, ids, progress)
	if err != nil {
		return carbon.VerifyResult{}, err
	}
	if err := carbon.SaveVerify(ctx, st, result); err != nil {
		return carbon.VerifyResult{}, err
	}
	// The plan follows the verdicts: an item that closed says verified, a
	// broken app says broke_app, and a change that is not there yet stays
	// open. cannot_verify says nothing about the code, so its status is
	// left where it was and only the detail is updated.
	carbonApplyVerdicts(&plan, result)
	if err := carbon.SavePlan(ctx, st, plan); err != nil {
		return carbon.VerifyResult{}, err
	}
	if result.Measurement != nil {
		if err := carbon.SaveMeasurement(ctx, st, result.Measurement); err != nil {
			return carbon.VerifyResult{}, err
		}
	}
	return result, nil
}

// carbonApp reads the app a request names, answering 404 or 500 on the way.
func carbonApp(w http.ResponseWriter, r *http.Request, st *store.Store, id int64) (store.App, bool) {
	if id <= 0 {
		writeError(w, http.StatusBadRequest, errors.New("appId is required"))
		return store.App{}, false
	}
	app, err := st.GetApp(r.Context(), id)
	if err != nil {
		writeError(w, appErrorStatus(err), err)
		return store.App{}, false
	}
	return app, true
}

// carbonFolder is the absolute source folder a job builds, or 409 when the app
// has none or it is not on disk. A folder app whose directory vanished is the
// same conflict as one that never had a folder: the job cannot run.
func carbonFolder(w http.ResponseWriter, app store.App) (string, bool) {
	folder := strings.TrimSpace(app.Root)
	if folder == "" {
		writeError(w, http.StatusConflict, errors.New("carbon: this app has no source folder"))
		return "", false
	}
	if fi, err := os.Stat(folder); err != nil || !fi.IsDir() {
		writeError(w, http.StatusConflict, errors.New("carbon: this app's source folder is not an existing directory"))
		return "", false
	}
	return folder, true
}

// carbonQueryID reads ?appId= and writes the 400 itself when it is missing.
func carbonQueryID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("appId")), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, errors.New("appId is required"))
		return 0, false
	}
	return id, true
}

// carbonJobAnswer turns the registry's answer into the route's: 409 with the
// running job when another job holds the app, 500 when Start itself failed,
// 202 with the new job otherwise. The 409 body carries the job so the caller
// can poll it instead of guessing what is running.
func carbonJobAnswer(w http.ResponseWriter, job carbon.Job, err error) {
	switch {
	case errors.Is(err, carbon.ErrJobRunning):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "job": job})
	case err != nil:
		writeError(w, http.StatusInternalServerError, err)
	default:
		writeJSON(w, http.StatusAccepted, job)
	}
}

// carbonVerifyIDs resolves the ids a verify request names against the stored
// plan. Absent ids mean the whole plan; an id the plan does not have is a 404
// naming it, never a silent empty verification.
func carbonVerifyIDs(plan carbon.Plan, requested []string) ([]string, error) {
	known := make(map[string]bool, len(plan.Items))
	for _, item := range plan.Items {
		known[item.ID] = true
	}
	seen := map[string]bool{}
	var ids []string
	add := func(id string) error {
		if !known[id] {
			return fmt.Errorf("carbon: hardening item %s is not in this app's plan", id)
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
		return nil
	}
	if len(requested) == 0 {
		for _, item := range plan.Items {
			if err := add(item.ID); err != nil {
				return nil, err
			}
		}
		return ids, nil
	}
	for _, raw := range requested {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if err := add(id); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// carbonApplyVerdicts writes each item's verdict back into the plan.
func carbonApplyVerdicts(plan *carbon.Plan, result carbon.VerifyResult) {
	for _, verdict := range result.Items {
		i := -1
		for j := range plan.Items {
			if plan.Items[j].ID == verdict.ID {
				i = j
				break
			}
		}
		if i < 0 {
			continue
		}
		plan.Items[i].Detail = verdict.Detail
		switch verdict.Verdict {
		case carbon.VerdictClosed:
			plan.Items[i].Status = carbon.ItemVerified
		case carbon.VerdictBrokeApp:
			plan.Items[i].Status = carbon.ItemBrokeApp
		case carbon.VerdictStillOpen:
			plan.Items[i].Status = carbon.ItemStillOpen
		}
	}
}
