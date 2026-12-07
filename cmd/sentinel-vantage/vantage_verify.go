package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/adversary"
	"github.com/Alejogalim/sentinel/internal/store"
)

// Verify after fix: the loop the product was missing.
//
// A scanner can tell you a weakness exists. The question a developer actually
// asks is "did my fix work", and until Vantage could answer it, the answer was
// "run everything again and compare by eye". A full run costs requests and time;
// what is needed is the one check behind the finding that was fixed.
//
// A verification re-runs the whole simulation (there is no cheaper honest way:
// a check's result depends on the app's current state, and a single probe in
// isolation can be fooled by a page that changed elsewhere). It is read-only and
// budgeted like any standard run, and it records a verdict per finding:
//
//   - closed: the fingerprint is no longer in the report;
//   - still_open: it is;
//   - error: the run could not complete, so nothing is proven either way.
//
// The verdict is stored on the finding row, so the screen can show a check mark
// beside a fix and the history remembers when it was last proven.

// verdictClosed is the verdict for a finding a verification could not reproduce.
const (
	verdictClosed    = "closed"
	verdictStillOpen = "still_open"
	verdictError     = "error"
)

// verifyRequest is one verification: which app, and optionally which findings.
type verifyRequest struct {
	AppID        int64    `json:"appId"`
	Fingerprints []string `json:"fingerprints,omitempty"`
	Consent      bool     `json:"consent,omitempty"`
}

// verifyResult is what the route answers: one verdict per fingerprint asked for.
type verifyResult struct {
	RunID    string          `json:"runId"`
	Target   string          `json:"target"`
	Mode     string          `json:"mode"`
	Requests int             `json:"requests"`
	Duration time.Duration   `json:"duration"`
	Verdicts []verifyVerdict `json:"verdicts"`
	Summary  string          `json:"summary"`
}

// verifyVerdict is one finding's answer.
type verifyVerdict struct {
	Fingerprint string `json:"fingerprint"`
	Title       string `json:"title"`
	Verdict     string `json:"verdict"`
	Detail      string `json:"detail,omitempty"`
}

// registerVerify adds the verify route.
func (v *vantageAPI) registerVerify(mux *http.ServeMux, appByID func(http.ResponseWriter, *http.Request, int64) (store.App, bool)) {
	mux.HandleFunc("POST /api/vantage/verify", func(w http.ResponseWriter, r *http.Request) {
		var body verifyRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<15)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, ok := appByID(w, r, body.AppID)
		if !ok {
			return
		}
		if strings.TrimSpace(app.URL) == "" {
			writeError(w, http.StatusConflict,
				errors.New("verification needs a live address: a fixed source folder proves nothing until it is served"))
			return
		}
		if _, err := adversary.CheckURL(r.Context(), app.URL, body.Consent); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}

		// Which findings to verify: the ones asked for, or every open one. A
		// verification of a fingerprint the app never had is refused rather than
		// answered "closed", which would be a lie about a finding nobody proved.
		targets, err := v.verifyTargets(r.Context(), app.ID, body.Fingerprints)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		if len(targets) == 0 {
			writeError(w, http.StatusConflict, errors.New("nothing to verify: this app has no open finding"))
			return
		}

		mode := verifyMode(targets)
		opts := adversary.Options{AllowRemote: body.Consent, Deep: mode >= 1, Intrusive: mode >= 2}
		if v.auth != nil {
			if cred, ok := v.auth.credential(r.Context(), app.ID); ok {
				opts.Auth = cred
			}
		}

		ctx, cancel := context.WithTimeout(r.Context(), vantageTimeout)
		defer cancel()

		rep, err := adversary.Run(ctx, adversary.Target{Kind: app.Kind, URL: app.URL, Root: app.Root}, opts)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}

		present := make(map[string]bool, len(rep.Findings))
		for _, f := range rep.Findings {
			present[f.Fingerprint] = true
		}
		res := verifyResult{
			RunID:    runToken(),
			Target:   rep.Target,
			Mode:     rep.Mode,
			Requests: rep.Requests,
			Duration: rep.Duration,
			Verdicts: make([]verifyVerdict, 0, len(targets)),
		}
		var closed int
		for _, t := range targets {
			verdict := verdictStillOpen
			detail := "the check still proves it"
			if !present[t.Fingerprint] {
				verdict = verdictClosed
				detail = "the check no longer proves it"
				closed++
			}
			res.Verdicts = append(res.Verdicts, verifyVerdict{
				Fingerprint: t.Fingerprint, Title: t.Title, Verdict: verdict, Detail: detail,
			})
			// Record the verdict on the row, so the history knows it was proven.
			if _, err := v.st.SetFindingVerdict(r.Context(), app.ID, t.Fingerprint, verdict, rep.Started); err != nil {
				// A verdict that cannot be stored is worth a note, not a failure:
				// the answer is still correct, it just will not persist.
				res.Summary = "stored verdict failed: " + err.Error()
			}
		}
		res.Summary = verifySummary(len(targets), closed)
		writeJSON(w, http.StatusOK, res)
	})
}

// verifyTargets resolves what to verify. An empty list means "every open row";
// a named fingerprint must exist on the app.
func (v *vantageAPI) verifyTargets(ctx context.Context, appID int64, fingerprints []string) ([]store.VantageFinding, error) {
	rows, err := v.st.ListVantageFindings(ctx, appID, store.StatusOpen)
	if err != nil {
		return nil, err
	}
	if len(fingerprints) == 0 {
		return rows, nil
	}
	byPrint := make(map[string]store.VantageFinding, len(rows))
	for _, r := range rows {
		byPrint[r.Fingerprint] = r
	}
	out := make([]store.VantageFinding, 0, len(fingerprints))
	for _, fp := range fingerprints {
		row, ok := byPrint[strings.TrimSpace(fp)]
		if !ok {
			// A closed or unknown row: a verification of it is meaningless.
			return nil, store.InvalidError("no open finding with that fingerprint on this app")
		}
		out = append(out, row)
	}
	return out, nil
}

// verifyMode is the shallowest run that can observe every target: a depth-2
// finding cannot be re-proven by a standard scan, so the verification runs as
// deep as the deepest thing it is checking.
func verifyMode(rows []store.VantageFinding) int {
	mode := 0
	for _, r := range rows {
		if r.Depth > mode {
			mode = r.Depth
		}
	}
	return mode
}

// verifySummary is the one line the screen shows.
func verifySummary(total, closed int) string {
	switch {
	case closed == 0:
		return "Nothing closed: every check still proves its finding."
	case closed == total:
		return strconv.Itoa(closed) + " of " + strconv.Itoa(total) + " closed. Every fix holds: no check proves its finding any more."
	default:
		return strconv.Itoa(closed) + " of " + strconv.Itoa(total) + " closed; the rest still prove their finding."
	}
}
