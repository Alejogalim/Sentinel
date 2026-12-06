package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestSettingsMigrationFreshDB covers the first install: Open applies every
// migration including 0003, so the table is usable straight away.
func TestSettingsMigrationFreshDB(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:): %v", err)
	}
	defer s.Close()
	ctx := context.Background()

	if v, want := userVersion(t, s), len(mustMigrationNames(t)); v != want {
		t.Fatalf("user_version = %d, want %d", v, want)
	}
	if _, found, err := s.LoadAISettings(ctx); err != nil {
		t.Fatalf("LoadAISettings on a fresh DB: %v", err)
	} else if found {
		t.Fatal("LoadAISettings found a row on a fresh DB, want none")
	}
	if err := s.SaveAISettings(ctx, AISettings{Provider: AIProviderOllama, Model: "qwen2.5:3b"}); err != nil {
		t.Fatalf("SaveAISettings on a fresh DB: %v", err)
	}
}

// TestSettingsMigrationFromV2 builds a database as an older install left it
// (0001 and 0002 applied, user_version 2) and opens it twice: the upgrade must
// add only 0003 once, because a migration that ran twice would fail on CREATE
// TABLE and take the app down on the second launch.
func TestSettingsMigrationFromV2(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sentinel.db")
	names := mustMigrationNames(t)
	if len(names) < 3 {
		t.Fatalf("migrations = %v, want at least 0001..0003", names)
	}

	db, err := sql.Open("sqlite", path+"?_foreign_keys=on&_journal_mode=WAL")
	if err != nil {
		t.Fatalf("open v2 db: %v", err)
	}
	for i, name := range names[:2] {
		body, err := migrations.ReadFile(migrationsDir + "/" + name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if _, err := db.Exec(string(body)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
		if _, err := db.Exec("PRAGMA user_version = " + strconv.Itoa(i+1)); err != nil {
			t.Fatalf("record %s: %v", name, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close v2 db: %v", err)
	}

	ctx := context.Background()
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open a v2 DB: %v", err)
	}
	if v, want := userVersion(t, s), len(names); v != want {
		t.Fatalf("user_version after upgrade = %d, want %d", v, want)
	}
	if err := s.SaveAISettings(ctx, AISettings{Provider: AIProviderBYO, BaseURL: "https://api.example.test/v1", Model: "m"}); err != nil {
		t.Fatalf("SaveAISettings after upgrade: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	if v, want := userVersion(t, s2), len(names); v != want {
		t.Fatalf("user_version after reopen = %d, want %d", v, want)
	}
	if got, found, err := s2.LoadAISettings(ctx); err != nil {
		t.Fatalf("LoadAISettings after reopen: %v", err)
	} else if !found || got.Provider != AIProviderBYO {
		t.Fatalf("settings after reopen = %+v found %v, want the saved byo row", got, found)
	}
}

func TestAISettingsRoundTrip(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	ctx := context.Background()

	saved := AISettings{
		Provider:       AIProviderBYO,
		BaseURL:        "https://api.example.test/v1",
		APIKey:         "sk-byo-0123456789",
		Model:          "gpt-4o-mini",
		VisionModel:    "gpt-4o",
		ConsentPreview: false,
	}
	if err := s.SaveAISettings(ctx, saved); err != nil {
		t.Fatalf("SaveAISettings: %v", err)
	}

	got, found, err := s.LoadAISettings(ctx)
	if err != nil {
		t.Fatalf("LoadAISettings: %v", err)
	}
	if !found {
		t.Fatal("LoadAISettings: found = false, want true after saving")
	}
	if got.Provider != saved.Provider || got.BaseURL != saved.BaseURL || got.APIKey != saved.APIKey ||
		got.Model != saved.Model || got.VisionModel != saved.VisionModel || got.ConsentPreview != saved.ConsentPreview {
		t.Fatalf("settings = %+v, want %+v", got, saved)
	}
	if got.Updated.IsZero() {
		t.Fatal("Updated is zero, want the save time")
	}
	if d := time.Since(got.Updated); d < -time.Minute || d > time.Minute {
		t.Fatalf("Updated = %v, want about now", got.Updated)
	}
}

// TestAISettingsSaveReplacesOneRow pins the single-row rule: a second save must
// replace the first, not add a row the loader could prefer or ignore.
func TestAISettingsSaveReplacesOneRow(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	ctx := context.Background()

	if err := s.SaveAISettings(ctx, AISettings{Provider: AIProviderCloud, APIKey: "sk-first", Model: "one"}); err != nil {
		t.Fatalf("first SaveAISettings: %v", err)
	}
	second := AISettings{Provider: AIProviderOllama, Model: "llama3:8b", ConsentPreview: true}
	if err := s.SaveAISettings(ctx, second); err != nil {
		t.Fatalf("second SaveAISettings: %v", err)
	}

	var rows int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings`).Scan(&rows); err != nil {
		t.Fatalf("count settings: %v", err)
	}
	if rows != 1 {
		t.Fatalf("settings rows = %d, want 1", rows)
	}

	got, found, err := s.LoadAISettings(ctx)
	if err != nil {
		t.Fatalf("LoadAISettings: %v", err)
	}
	if !found || got.Provider != AIProviderOllama || got.Model != "llama3:8b" {
		t.Fatalf("settings = %+v found %v, want the second save", got, found)
	}
	// Switching to a local provider keeps the row's key rather than silently
	// deleting it: switching back must not need the key pasted in again.
	if got.APIKey != "sk-first" {
		t.Fatalf("api key = %q, want the previous key to survive a provider change", got.APIKey)
	}
}

// TestAISettingsEmptyKeyKeepsStored covers the PUT rule: the UI never receives
// the key, so an empty apiKey must mean "keep", never "clear".
func TestAISettingsEmptyKeyKeepsStored(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	ctx := context.Background()

	if err := s.SaveAISettings(ctx, AISettings{Provider: AIProviderCloud, APIKey: "sk-keep-me"}); err != nil {
		t.Fatalf("first SaveAISettings: %v", err)
	}
	if err := s.SaveAISettings(ctx, AISettings{Provider: AIProviderCloud, Model: "deepseek/deepseek-v4.1-flash"}); err != nil {
		t.Fatalf("second SaveAISettings with no key: %v", err)
	}
	got, _, err := s.LoadAISettings(ctx)
	if err != nil {
		t.Fatalf("LoadAISettings: %v", err)
	}
	if got.APIKey != "sk-keep-me" {
		t.Fatalf("api key = %q, want the stored key kept", got.APIKey)
	}
	if got.Model != "deepseek/deepseek-v4.1-flash" {
		t.Fatalf("model = %q, want the new model", got.Model)
	}

	// A new key does replace the old one; otherwise there would be no way to
	// rotate it.
	if err := s.SaveAISettings(ctx, AISettings{Provider: AIProviderCloud, APIKey: "sk-new"}); err != nil {
		t.Fatalf("third SaveAISettings: %v", err)
	}
	got, _, err = s.LoadAISettings(ctx)
	if err != nil {
		t.Fatalf("LoadAISettings: %v", err)
	}
	if got.APIKey != "sk-new" {
		t.Fatalf("api key = %q, want the rotated key", got.APIKey)
	}
}

func TestAISettingsRejectsUnknownProvider(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	for _, provider := range []string{"", "openai", "CLOUD"} {
		if err := s.SaveAISettings(context.Background(), AISettings{Provider: provider}); err == nil {
			t.Fatalf("provider %q accepted, want an error", provider)
		}
	}
}
