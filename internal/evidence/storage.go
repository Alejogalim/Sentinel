package evidence

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// DefaultDir is where packs are kept: $SENTINEL_EVIDENCE, else
// $XDG_DATA_HOME/sentinel/evidence (fallback ~/.local/share/sentinel/evidence).
// It sits next to the store and the ledger, not in the repo: a pack names
// addresses, and the repository is public.
func DefaultDir() string {
	if p := strings.TrimSpace(os.Getenv("SENTINEL_EVIDENCE")); p != "" {
		return p
	}
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return filepath.Join(".local", "share", "sentinel", "evidence")
		}
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(base, "sentinel", "evidence")
}

// Summary is a pack as a list shows it: enough to choose one, not enough to
// leak the evidence into a log.
type Summary struct {
	ID       string `json:"id"` // the file name without .zip
	File     string `json:"file"`
	App      string `json:"app"`
	AppID    int64  `json:"appId"`
	Created  string `json:"created"`
	Sessions int    `json:"sessions"`
	Hits     int    `json:"hits"`
	ChainOK  bool   `json:"chainOk"`
	Signed   bool   `json:"signed"`
}

// Save writes a pack into dir and returns its ID. The file name carries the app
// and the creation time, so a directory listing reads as a history. A pack is
// never overwritten: two packs in the same second get a suffix.
func Save(dir string, p Pack) (string, error) {
	if len(p.Zip) == 0 {
		return "", errors.New("evidence: empty pack")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("evidence: create %s: %w", dir, err)
	}
	base := fmt.Sprintf("%s-%s", slug(p.Manifest.App.Name), p.Manifest.Created)
	if t, err := time.Parse(time.RFC3339, p.Manifest.Created); err == nil {
		base = fmt.Sprintf("%s-%s", slug(p.Manifest.App.Name), t.UTC().Format("20060102T150405Z"))
	}
	if base == "" {
		base = "pack"
	}
	path := filepath.Join(dir, base+".zip")
	for n := 2; ; n++ {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			break
		}
		path = filepath.Join(dir, fmt.Sprintf("%s-%d.zip", base, n))
	}
	// 0600: a pack names client addresses. Only the operator needs to read it.
	if err := os.WriteFile(path, p.Zip, 0o600); err != nil {
		return "", fmt.Errorf("evidence: write pack: %w", err)
	}
	return strings.TrimSuffix(filepath.Base(path), ".zip"), nil
}

// Load reads one pack by ID. The ID is a file name in dir and is validated as
// one: a request must never be able to walk out of the directory.
func Load(dir, id string) ([]byte, error) {
	name := strings.TrimSpace(id)
	if name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return nil, errors.New("evidence: bad pack id")
	}
	return os.ReadFile(filepath.Join(dir, name+".zip"))
}

// List returns the packs in dir, newest first. A file that is not a readable
// pack is skipped rather than failing the listing: one corrupt zip must not hide
// every other piece of evidence.
func List(dir string, appID int64) ([]Summary, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []Summary{}, nil
		}
		return nil, fmt.Errorf("evidence: list %s: %w", dir, err)
	}
	out := []Summary{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".zip") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		m, _, err := Open(raw)
		if err != nil {
			continue
		}
		if appID != 0 && m.App.ID != appID {
			continue
		}
		out = append(out, Summary{
			ID:       strings.TrimSuffix(e.Name(), ".zip"),
			File:     e.Name(),
			App:      m.App.Name,
			AppID:    m.App.ID,
			Created:  m.Created,
			Sessions: len(m.Sessions),
			Hits:     len(m.Decoded.Hits),
			ChainOK:  m.Chain.OK,
			Signed:   m.Signer.Signature != "",
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created > out[j].Created })
	return out, nil
}

// slug turns an app name into a file-name-safe token.
func slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '_' || r == '.':
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}
