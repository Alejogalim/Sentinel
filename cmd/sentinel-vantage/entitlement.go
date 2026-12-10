package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/Alejogalim/sentinel/internal/nightscope"
	"github.com/Alejogalim/sentinel/internal/overclock"
	"github.com/Alejogalim/sentinel/internal/store"
)

// licenseKey verifies stored licences; tests swap it for a key they hold.
var licenseKey = overclock.PublicKey

// licenseStatusFor reads what the license row says and describes it at now.
// Free is the absence of a row, not an error.
func licenseStatusFor(ctx context.Context, st *store.Store, now time.Time) (overclock.Status, error) {
	token, claims, found, err := st.LoadLicense(ctx)
	if err != nil {
		return overclock.Status{}, err
	}
	if !found {
		return overclock.Describe(overclock.Claims{Plan: overclock.PlanFree}, now), nil
	}
	// The row is a cache, not the source of truth: describe what the signed
	// token says. An expired token keeps its stored claims so Describe can
	// show the date and lock the features; anything else that does not
	// verify (a hand-edited row, a token from another product) degrades to
	// Free rather than unlocking gated features.
	verified, err := overclock.Verify(licenseKey, token, now)
	switch {
	case err == nil:
		claims = verified
	case errors.Is(err, overclock.ErrExpired):
		// keep claims; Describe reports them as expired
	default:
		claims = overclock.Claims{Plan: overclock.PlanFree}
	}
	return overclock.Describe(claims, now), nil
}

// errLocked is returned when the stored licence does not unlock a feature.
type errLocked struct {
	Feature overclock.Feature
	Plan    string
}

func (e errLocked) Error() string {
	return string(e.Feature) + " needs an Overclock licence (current plan: " + e.Plan + ")"
}

// entitlementCheck is the gate; a package var so the package's TestMain can open it for
// tests that are not about licensing. Production never reassigns it.
var entitlementCheck = requireFeature

// requireFeature returns nil when f is unlocked by the stored licence, else errLocked.
func requireFeature(ctx context.Context, st *store.Store, f overclock.Feature) error {
	status, err := licenseStatusFor(ctx, st, time.Now())
	if err != nil {
		return err
	}
	for _, u := range status.Unlocked {
		if u == string(f) {
			return nil
		}
	}
	return errLocked{Feature: f, Plan: status.Plan}
}

// nightscopeEntitled reports whether Nightscope may run: a live local trial or
// an Overclock licence. It is separate from requireFeature because the trial is
// a per-install state, not a signed claim, and because the settings view needs a
// boolean without turning a normal lock into an error page.
func nightscopeEntitled(ctx context.Context, st *store.Store, now time.Time) (bool, error) {
	set, _, err := st.LoadNightscopeSettings(ctx)
	if err != nil {
		return false, err
	}
	if nightscope.TrialActive(set.TrialStarted, now) {
		return true, nil
	}
	err = entitlementCheck(ctx, st, overclock.FeatureNightscope)
	if err == nil {
		return true, nil
	}
	var locked errLocked
	if errors.As(err, &locked) {
		return false, nil
	}
	return false, err
}

// nightscopeCheck is the route/CLI gate: a trial opens it exactly like a
// licence does, and a lock keeps the feature name and current plan.
func nightscopeCheck(ctx context.Context, st *store.Store, now time.Time) error {
	ok, err := nightscopeEntitled(ctx, st, now)
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	status, err := licenseStatusFor(ctx, st, now)
	if err != nil {
		return err
	}
	return errLocked{Feature: overclock.FeatureNightscope, Plan: status.Plan}
}

// writeLocked answers a locked feature with 402 JSON {error,feature,plan} and reports
// whether it wrote the response. Any other error is left to the caller.
func writeLocked(w http.ResponseWriter, err error) bool {
	var locked errLocked
	if !errors.As(err, &locked) {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusPaymentRequired)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   locked.Error(),
		"feature": string(locked.Feature),
		"plan":    locked.Plan,
	})
	return true
}
