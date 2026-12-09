package nightscope

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func useTempSecrets(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nightscope-secrets.json")
	t.Setenv("SENTINEL_NIGHTSCOPE_SECRETS", path)
	t.Setenv("SENTINEL_GITHUB_TOKEN", "")
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("SENTINEL_BRAVE_KEY", "")
	return path
}

func TestSecretsRoundTripAndMode(t *testing.T) {
	path := useTempSecrets(t)
	if err := SaveCredentials(Credentials{GitHubToken: "ghp_test", BraveKey: "brave-test"}); err != nil {
		t.Fatalf("SaveCredentials: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("mode = %o, want 600", got)
	}

	creds, status, err := LoadCredentials()
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	if creds.GitHubToken != "ghp_test" || creds.BraveKey != "brave-test" {
		t.Fatalf("creds = %+v", creds)
	}
	if !status.HasGitHubToken || !status.HasBraveKey || status.GitHubFromEnv || status.BraveFromEnv {
		t.Fatalf("status = %+v", status)
	}
}

func TestSecretsFileWinsOverEnvironment(t *testing.T) {
	useTempSecrets(t)
	t.Setenv("GITHUB_TOKEN", "env-token")
	t.Setenv("SENTINEL_BRAVE_KEY", "env-brave")
	if err := SaveCredentials(Credentials{GitHubToken: "stored-token"}); err != nil {
		t.Fatal(err)
	}
	creds, status, err := LoadCredentials()
	if err != nil {
		t.Fatal(err)
	}
	if creds.GitHubToken != "stored-token" {
		t.Fatalf("GitHub token = %q", creds.GitHubToken)
	}
	if creds.BraveKey != "env-brave" || !status.BraveFromEnv {
		t.Fatalf("Brave fallback = %q, status = %+v", creds.BraveKey, status)
	}
	if status.GitHubFromEnv || !status.HasGitHubToken || !status.HasBraveKey {
		t.Fatalf("status = %+v", status)
	}
}

func TestSecretsClearFallsBackToEnvironment(t *testing.T) {
	path := useTempSecrets(t)
	t.Setenv("GITHUB_TOKEN", "env-token")
	if err := SaveCredentials(Credentials{GitHubToken: "stored-token"}); err != nil {
		t.Fatal(err)
	}
	if err := SaveCredentials(Credentials{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("empty save left a file: %v", err)
	}
	creds, status, err := LoadCredentials()
	if err != nil {
		t.Fatal(err)
	}
	if creds.GitHubToken != "env-token" || !status.GitHubFromEnv {
		t.Fatalf("fallback = %+v, status = %+v", creds, status)
	}
}

func TestSecretsRejectWhitespace(t *testing.T) {
	useTempSecrets(t)
	if err := SaveCredentials(Credentials{GitHubToken: "two words"}); err == nil {
		t.Fatal("a token with whitespace was accepted")
	}
}

func TestTrialWindow(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	if TrialActive(time.Time{}, now) {
		t.Fatal("zero start reported active")
	}
	start := now.Add(-13 * 24 * time.Hour)
	if !TrialActive(start, now) {
		t.Fatal("day 13 of 14 should be active")
	}
	if left := TrialDaysLeft(start, now); left != 1 {
		t.Fatalf("days left = %d, want 1", left)
	}
	if TrialActive(now.Add(-15*24*time.Hour), now) {
		t.Fatal("day 15 should be expired")
	}
}
