package carbon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
)

// Persistence for Carbon v2. The store keeps the JSON the API returns, so the
// types live here and the store never imports this package. Reading a row also
// fills in the identity the body cannot carry (a measurement's id is assigned by
// the insert after its body was written), so a caller never sees a half-filled
// value.

// SavePlan stores a plan for its app, replacing the previous plan. A plan is one
// per app: Scan always rewrites it whole.
func SavePlan(ctx context.Context, st *store.Store, p Plan) error {
	if st == nil {
		return errors.New("carbon: save plan: no store")
	}
	if p.AppID <= 0 {
		return errors.New("carbon: save plan: plan has no app")
	}
	if p.Created.IsZero() {
		p.Created = time.Now().UTC()
	}
	body, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("carbon: save plan: %w", err)
	}
	if err := st.SaveCarbonPlan(ctx, p.AppID, body); err != nil {
		return fmt.Errorf("carbon: save plan: %w", err)
	}
	return nil
}

// LoadPlan returns an app's stored plan, or ok=false when Scan has never run for
// it.
func LoadPlan(ctx context.Context, st *store.Store, appID int64) (Plan, bool, error) {
	var p Plan
	if st == nil {
		return p, false, errors.New("carbon: load plan: no store")
	}
	body, ok, err := st.CarbonPlan(ctx, appID)
	if err != nil {
		return p, false, fmt.Errorf("carbon: load plan: %w", err)
	}
	if !ok {
		return p, false, nil
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return Plan{}, false, fmt.Errorf("carbon: load plan: %w", err)
	}
	if p.AppID == 0 {
		p.AppID = appID
	}
	return p, true, nil
}

// SaveMeasurement appends a measurement and fills in its id.
func SaveMeasurement(ctx context.Context, st *store.Store, m *Measurement) error {
	if st == nil {
		return errors.New("carbon: save measurement: no store")
	}
	if m == nil {
		return errors.New("carbon: save measurement: nothing to save")
	}
	if m.AppID <= 0 {
		return errors.New("carbon: save measurement: measurement has no app")
	}
	if m.Created.IsZero() {
		m.Created = time.Now().UTC()
	}
	body, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("carbon: save measurement: %w", err)
	}
	id, err := st.SaveCarbonMeasurement(ctx, m.AppID, m.Commit, body)
	if err != nil {
		return fmt.Errorf("carbon: save measurement: %w", err)
	}
	m.ID = id
	return nil
}

// Measurements returns an app's measurements, oldest first. limit <= 0 means
// every row, because a before/after pair must not be cut in half.
func Measurements(ctx context.Context, st *store.Store, appID int64, limit int) ([]Measurement, error) {
	if st == nil {
		return nil, errors.New("carbon: measurements: no store")
	}
	rows, err := st.CarbonMeasurements(ctx, appID, limit)
	if err != nil {
		return nil, fmt.Errorf("carbon: measurements: %w", err)
	}
	out := make([]Measurement, 0, len(rows))
	for _, row := range rows {
		var m Measurement
		if err := json.Unmarshal(row.Body, &m); err != nil {
			return nil, fmt.Errorf("carbon: measurements: row %d: %w", row.ID, err)
		}
		m.ID = row.ID
		if m.AppID == 0 {
			m.AppID = row.AppID
		}
		if m.Commit == "" {
			m.Commit = row.Commit
		}
		if m.Created.IsZero() {
			m.Created = row.Created
		}
		out = append(out, m)
	}
	return out, nil
}

// SaveVerify appends one verification. Earlier runs are kept: they are the
// record of what was already checked.
func SaveVerify(ctx context.Context, st *store.Store, v VerifyResult) error {
	if st == nil {
		return errors.New("carbon: save verify: no store")
	}
	if v.AppID <= 0 {
		return errors.New("carbon: save verify: result has no app")
	}
	if v.Created.IsZero() {
		v.Created = time.Now().UTC()
	}
	body, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("carbon: save verify: %w", err)
	}
	if _, err := st.SaveCarbonVerification(ctx, v.AppID, body); err != nil {
		return fmt.Errorf("carbon: save verify: %w", err)
	}
	return nil
}

// LastVerify returns the latest verification for an app, or ok=false when Verify
// has never run for it.
func LastVerify(ctx context.Context, st *store.Store, appID int64) (VerifyResult, bool, error) {
	var v VerifyResult
	if st == nil {
		return v, false, errors.New("carbon: last verify: no store")
	}
	body, ok, err := st.CarbonVerification(ctx, appID)
	if err != nil {
		return v, false, fmt.Errorf("carbon: last verify: %w", err)
	}
	if !ok {
		return v, false, nil
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return VerifyResult{}, false, fmt.Errorf("carbon: last verify: %w", err)
	}
	if v.AppID == 0 {
		v.AppID = appID
	}
	return v, true, nil
}
