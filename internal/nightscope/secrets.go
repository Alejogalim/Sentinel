package nightscope

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Alejogalim/sentinel/internal/store"
)

// Credentials is what the sweeps need from an operator: a GitHub token for
// code/repository search and a Brave key for the optional web source. It is
// deliberately not part of Settings: Settings is passed through code that
// marshals it, and a token must never be serialized by accident.
type Credentials struct {
	GitHubToken string
	BraveKey    string
}

// CredentialStatus is everything the UI may know about the stored credentials:
// whether one exists, never the value.
type CredentialStatus struct {
	HasGitHubToken bool `json:"hasGitHubToken"`
	HasBraveKey    bool `json:"hasBraveKey"`
	// GitHubFromEnv/BraveFromEnv are true when the value came from the process
	// environment because no value is stored. They let the settings screen say
	// "using the environment" without ever showing the value.
	GitHubFromEnv bool `json:"githubTokenFromEnv"`
	BraveFromEnv  bool `json:"braveKeyFromEnv"`
}

// secretsVersion is the on-disk format version. A future format can be read
// without guessing what an old file meant.
const secretsVersion = 1

// secretsFile is the one file the core and Nucleus share. It sits beside the
// SQLite database (or under $SENTINEL_DATA_DIR), is written atomically and is
// readable only by the operator (0600).
const secretsFile = "nightscope-secrets.json"

// secretsMu serialises writes from the core. Reads from Nucleus are protected
// by the atomic rename: a reader sees the old file or the new one, never half
// of either.
var secretsMu sync.Mutex

// DataDir follows the store's convention: $SENTINEL_DATA_DIR first, else the
// directory that holds the SQLite database.
func DataDir() string {
	if d := strings.TrimSpace(os.Getenv("SENTINEL_DATA_DIR")); d != "" {
		return d
	}
	p := store.DefaultPath()
	if p == "" || p == ":memory:" {
		return "."
	}
	return filepath.Dir(p)
}

// SecretsPath is the file the core writes and Nucleus reads. An explicit
// SENTINEL_NIGHTSCOPE_SECRETS wins, which is what tests and headless deploys
// use.
func SecretsPath() string {
	if p := strings.TrimSpace(os.Getenv("SENTINEL_NIGHTSCOPE_SECRETS")); p != "" {
		return p
	}
	return filepath.Join(DataDir(), secretsFile)
}

// fileCredentials is the on-disk shape. It is not exported: callers get the
// value-free CredentialStatus or the Credentials they need for a sweep.
type fileCredentials struct {
	Version     int    `json:"version"`
	GitHubToken string `json:"githubToken,omitempty"`
	BraveKey    string `json:"braveKey,omitempty"`
}

// readStoredCredentials reads only the shared file. An absent file is the
// normal first run, not an error.
func readStoredCredentials() (Credentials, error) {
	var c Credentials
	body, err := os.ReadFile(SecretsPath())
	switch {
	case err == nil:
		var f fileCredentials
		if err := json.Unmarshal(body, &f); err != nil {
			return c, fmt.Errorf("nightscope: %s is not valid JSON: %w", SecretsPath(), err)
		}
		if f.Version != 0 && f.Version != secretsVersion {
			return c, fmt.Errorf("nightscope: %s has unsupported version %d", SecretsPath(), f.Version)
		}
		c.GitHubToken = strings.TrimSpace(f.GitHubToken)
		c.BraveKey = strings.TrimSpace(f.BraveKey)
	case errors.Is(err, os.ErrNotExist):
		// First run: no file is normal.
	default:
		return c, fmt.Errorf("nightscope: read %s: %w", SecretsPath(), err)
	}
	return c, nil
}

// LoadStoredCredentials returns only the values in the shared file. A settings
// patch uses this so saving a GitHub token cannot copy an environment Brave key
// into the file.
func LoadStoredCredentials() (Credentials, error) {
	return readStoredCredentials()
}

// LoadCredentials reads the shared file and then falls back to the process
// environment. The file wins: a token saved in the UI must not be silently
// replaced by a stale shell export. The second result says which values came
// from the environment, for the settings screen.
func LoadCredentials() (Credentials, CredentialStatus, error) {
	var state CredentialStatus
	c, err := readStoredCredentials()
	if err != nil {
		return c, state, err
	}

	if c.GitHubToken == "" {
		c.GitHubToken = tokenFromEnv("SENTINEL_GITHUB_TOKEN", "GITHUB_TOKEN")
		state.GitHubFromEnv = c.GitHubToken != ""
	}
	if c.BraveKey == "" {
		c.BraveKey = tokenFromEnv("SENTINEL_BRAVE_KEY")
		state.BraveFromEnv = c.BraveKey != ""
	}
	state.HasGitHubToken = c.GitHubToken != ""
	state.HasBraveKey = c.BraveKey != ""
	return c, state, nil
}

// SaveCredentials writes both values atomically with 0600. An empty value is
// stored as empty; "keep the old one" is the caller's decision, not this
// function's, so a clear is explicit.
func SaveCredentials(c Credentials) error {
	c.GitHubToken = strings.TrimSpace(c.GitHubToken)
	c.BraveKey = strings.TrimSpace(c.BraveKey)
	if err := validSecret("GitHub token", c.GitHubToken); err != nil {
		return err
	}
	if err := validSecret("Brave key", c.BraveKey); err != nil {
		return err
	}

	secretsMu.Lock()
	defer secretsMu.Unlock()

	path := SecretsPath()
	if c.GitHubToken == "" && c.BraveKey == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("nightscope: clear %s: %w", path, err)
		}
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("nightscope: create secrets dir: %w", err)
	}
	body, err := json.Marshal(fileCredentials{
		Version:     secretsVersion,
		GitHubToken: c.GitHubToken,
		BraveKey:    c.BraveKey,
	})
	if err != nil {
		return fmt.Errorf("nightscope: encode secrets: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return fmt.Errorf("nightscope: write secrets: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("nightscope: commit secrets: %w", err)
	}
	return nil
}

// validSecret rejects whitespace and absurd lengths. Tokens are opaque, so
// there is no provider-specific shape to enforce; a newline or a megabyte is a
// paste accident, not a credential.
func validSecret(label, v string) error {
	if len(v) > 1024 {
		return fmt.Errorf("%s is too long", label)
	}
	if strings.ContainsAny(v, " \t\r\n") {
		return fmt.Errorf("%s must not contain whitespace", label)
	}
	return nil
}
