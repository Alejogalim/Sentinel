package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The providers a scan can use. The set repeats the schema's CHECK list so a
// caller gets a sentence instead of a SQLite constraint error.
const (
	AIProviderCloud  = "cloud"  // Sentinel Cloud, needs a key
	AIProviderBYO    = "byo"    // any OpenAI-compatible endpoint
	AIProviderOllama = "ollama" // a local Ollama, needs no key
)

// AISettings is the install's AI configuration: which provider a scan may call,
// how to reach it, and whether a cloud call needs a preview first.
//
// It has no JSON tags on purpose. APIKey lives in it, and the only shape that may
// be marshalled for the UI is the core's settings view, which carries hasKey
// instead of the key.
type AISettings struct {
	Provider       string
	BaseURL        string
	APIKey         string
	Model          string
	VisionModel    string
	ConsentPreview bool
	Updated        time.Time
}

// ValidAIProvider reports whether p is one of the providers a scan can use.
func ValidAIProvider(p string) bool {
	switch p {
	case AIProviderCloud, AIProviderBYO, AIProviderOllama:
		return true
	}
	return false
}

// SaveAISettings stores the one settings row, replacing whatever was there.
//
// An empty APIKey means "keep the stored key": the UI never receives the key, so
// it cannot echo one back, and reading the empty field as "delete the key" would
// wipe it every time someone changes the model.
//
// Only the provider is validated here. Whether cloud can actually run depends on
// a key that may live in the environment, which is the API's call, not the
// store's.
func (s *Store) SaveAISettings(ctx context.Context, a AISettings) error {
	if !ValidAIProvider(a.Provider) {
		return fmt.Errorf("store: ai provider must be cloud, byo or ollama, got %q", a.Provider)
	}
	a.BaseURL = strings.TrimSpace(a.BaseURL)
	a.APIKey = strings.TrimSpace(a.APIKey)
	a.Model = strings.TrimSpace(a.Model)
	a.VisionModel = strings.TrimSpace(a.VisionModel)
	a.Updated = time.Now().UTC().Truncate(time.Second)

	// One statement, so "replace the row" and "keep the old key" cannot be
	// observed half-applied by a concurrent GET.
	if _, err := s.DB.ExecContext(ctx,
		`INSERT INTO settings (id, provider, base_url, api_key, model, vision_model, consent_preview, updated)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (id) DO UPDATE SET
		     provider        = excluded.provider,
		     base_url        = excluded.base_url,
		     api_key         = COALESCE(NULLIF(excluded.api_key, ''), settings.api_key),
		     model           = excluded.model,
		     vision_model    = excluded.vision_model,
		     consent_preview = excluded.consent_preview,
		     updated         = excluded.updated`,
		a.Provider, nullIfEmpty(a.BaseURL), a.APIKey, nullIfEmpty(a.Model), nullIfEmpty(a.VisionModel),
		boolInt(a.ConsentPreview), formatTime(a.Updated),
	); err != nil {
		return fmt.Errorf("store: save ai settings: %w", err)
	}
	return nil
}

// LoadAISettings returns the stored settings and whether a row exists. No row is
// the normal first-run state, not an error: the caller falls back to the
// environment so the settings screen shows the provider scans already use.
func (s *Store) LoadAISettings(ctx context.Context) (AISettings, bool, error) {
	var (
		a              AISettings
		baseURL        sql.NullString
		apiKey         sql.NullString
		model          sql.NullString
		visionModel    sql.NullString
		consentPreview int
		updated        sql.NullString
	)
	err := s.DB.QueryRowContext(ctx,
		`SELECT provider, base_url, api_key, model, vision_model, consent_preview, updated
		 FROM settings WHERE id = 1`).
		Scan(&a.Provider, &baseURL, &apiKey, &model, &visionModel, &consentPreview, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return AISettings{}, false, nil
	}
	if err != nil {
		return AISettings{}, false, fmt.Errorf("store: load ai settings: %w", err)
	}

	// A NULL column is an empty string here: absent and empty mean the same
	// thing to every caller (fall back to the default).
	a.BaseURL = baseURL.String
	a.APIKey = apiKey.String
	a.Model = model.String
	a.VisionModel = visionModel.String
	a.ConsentPreview = consentPreview != 0
	if updated.Valid && updated.String != "" {
		if a.Updated, err = time.Parse(time.RFC3339, updated.String); err != nil {
			return AISettings{}, false, fmt.Errorf("store: parse ai settings time: %w", err)
		}
	}
	return a, true, nil
}
