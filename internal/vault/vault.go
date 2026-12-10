// Package vault stores the one secret Vantage needs: the credential a simulated
// attack uses when the app being tested is behind a login.
//
// Two rules shape it.
//
// First, the OS is the right place for a credential. The desktop session has a
// secret service (Secret Service on Linux, Keychain on macOS, Credential Manager
// on Windows), so that is where the value goes; a 0600 file is the fallback for
// a machine with no unlocked keyring, and it says so instead of pretending.
//
// Second, the secret never comes back out. The store keeps it, the simulation
// reads it, and no route, report or log line ever returns it: the API answers
// "this app has a credential", never what it is. Has is the only question the
// outside world gets to ask.
package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Key is what a credential is for. The app id and the slot make one entry;
// separate slots keep a session cookie and a bearer token from overwriting each
// other, which is what would happen with one entry per app.
type Key struct {
	AppID int64
	Slot  string // "cookie" | "bearer"
}

// String is the id the vault uses. It is not a secret.
func (k Key) String() string {
	return fmt.Sprintf("app-%d-%s", k.AppID, k.Slot)
}

// Secret is the stored credential.
type Secret struct {
	Key     Key       `json:"-"`
	Value   string    `json:"-"` // never serialized: see the package comment
	Header  string    `json:"header,omitempty"`
	Created time.Time `json:"created"`
	// UpdatedAt is when the value last changed, so the screen can say "set 3
	// days ago" without ever holding the value.
	UpdatedAt time.Time `json:"updatedAt"`
}

// Meta is everything about a credential except the credential.
type Meta struct {
	AppID     int64     `json:"appId"`
	Slot      string    `json:"slot"`
	Header    string    `json:"header,omitempty"`
	Created   time.Time `json:"created"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// Meta reduces a secret to what may be shown or serialized.
func (s Secret) Meta() Meta {
	return Meta{AppID: s.Key.AppID, Slot: s.Key.Slot, Header: s.Header, Created: s.Created, UpdatedAt: s.UpdatedAt}
}

// Kind names where a value is stored, for the screen to say honestly.
type Kind string

const (
	KindKeyring Kind = "keyring" // the OS secret service
	KindFile    Kind = "file"    // an encrypted-at-rest-by-permissions file
)

// Backend is the storage the vault talks to. The keyring and the file fallback
// both implement it, and the vault does not care which it got.
type Backend interface {
	Kind() Kind
	// Get returns the stored string for name, or ErrNotFound.
	Get(name string) (string, error)
	Set(name, value string) error
	Delete(name string) error
}

// ErrNotFound is what a backend returns for a name it does not hold.
var ErrNotFound = errors.New("vault: no such secret")

// ErrNoBackend is returned when neither a keyring nor a writable directory
// could be established, which is a configuration failure, not a missing secret.
var ErrNoBackend = errors.New("vault: no storage available (no keyring, and no writable data directory)")

// Vault is the credential store: one backend, one index file, and the rules
// above enforced in one place.
type Vault struct {
	backend Backend
	// indexPath records the metadata (which slots exist, when they changed). The
	// values themselves live in the backend, never here.
	indexPath string

	mu sync.Mutex
}

// Open returns a vault backed by the OS keyring, or by a 0600 file when the
// keyring is not usable on this machine. The second result names the backend so
// the screen can say where the credential lives.
//
// A keyring that is present but refuses (a locked session, a headless CI box)
// degrades to the file backend rather than failing the feature: a credential in
// a 0600 file is still a credential, and refusing to store one would leave the
// operator with no way to test behind a login.
func Open(dir string) (*Vault, Kind, error) {
	// Headless CI and a locked-down server have no keyring prompt to answer.
	// SENTINEL_VAULT_BACKEND=file makes the file fallback explicit instead of
	// probing a secret service that would block the test or the service.
	if strings.EqualFold(strings.TrimSpace(os.Getenv("SENTINEL_VAULT_BACKEND")), "file") {
		v, err := newVault(&fileBackend{path: filepath.Join(dir, "vault.json")}, dir)
		if err != nil {
			return nil, "", err
		}
		return v, KindFile, nil
	}
	if keyringUsable() {
		v, err := newVault(&keyringBackend{}, dir)
		if err == nil {
			return v, KindKeyring, nil
		}
		// The index is the vault's own bookkeeping; if that fails, the keyring is
		// not the problem and the file backend would fail the same way.
		return nil, "", err
	}
	v, err := newVault(&fileBackend{path: filepath.Join(dir, "vault.json")}, dir)
	if err != nil {
		return nil, "", err
	}
	return v, KindFile, nil
}

// newVault wires a backend and reads its index.
func newVault(b Backend, dir string) (*Vault, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("vault: a directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("vault: create %s: %w", dir, err)
	}
	v := &Vault{backend: b, indexPath: filepath.Join(dir, "vault-index.json")}
	if _, err := v.loadIndex(); err != nil {
		return nil, err
	}
	return v, nil
}

// Kind names the backend in use.
func (v *Vault) Kind() Kind { return v.backend.Kind() }

// Put stores a credential. An empty value deletes instead, so "save nothing"
// and "forget it" are the same request.
func (v *Vault) Put(ctx context.Context, k Key, value, header string) (Meta, error) {
	if ctx.Err() != nil {
		return Meta{}, ctx.Err()
	}
	if err := validateKey(k); err != nil {
		return Meta{}, err
	}
	value = strings.TrimSpace(value)
	if value == "" {
		if err := v.Delete(ctx, k); err != nil && !errors.Is(err, ErrNotFound) {
			return Meta{}, err
		}
		return Meta{}, ErrNotFound
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	idx, err := v.loadIndex()
	if err != nil {
		return Meta{}, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	entry, existed := idx[k.String()]
	if !existed {
		entry = indexEntry{Created: now}
	}
	entry.Header = strings.TrimSpace(header)
	entry.UpdatedAt = now

	if err := v.backend.Set(k.String(), value); err != nil {
		// A keyring can be present and still refuse a write: a locked login
		// keychain, a session with no D-Bus, a container that was started
		// headless. The operator needs the credential stored, so degrade to the
		// 0600 file for the rest of this vault's life and let Kind() tell the
		// screen where it actually went.
		if v.backend.Kind() != KindKeyring {
			return Meta{}, fmt.Errorf("vault: store %s: %w", k, err)
		}
		v.backend = &fileBackend{path: filepath.Join(filepath.Dir(v.indexPath), "vault.json")}
		if ferr := v.backend.Set(k.String(), value); ferr != nil {
			return Meta{}, fmt.Errorf("vault: store %s: %w (the keyring also failed: %v)", k, ferr, err)
		}
	}
	idx[k.String()] = entry
	if err := v.saveIndex(idx); err != nil {
		// The value is stored but unindexed: remove it rather than leave a secret
		// nobody can find or delete through the product.
		_ = v.backend.Delete(k.String())
		return Meta{}, err
	}
	return Meta{AppID: k.AppID, Slot: k.Slot, Header: entry.Header, Created: entry.Created, UpdatedAt: entry.UpdatedAt}, nil
}

// Get returns the credential for a key. It is for the simulation and nothing
// else: no route calls it, and its result is never serialized.
func (v *Vault) Get(ctx context.Context, k Key) (Secret, error) {
	if ctx.Err() != nil {
		return Secret{}, ctx.Err()
	}
	if err := validateKey(k); err != nil {
		return Secret{}, err
	}
	v.mu.Lock()
	idx, err := v.loadIndex()
	v.mu.Unlock()
	if err != nil {
		return Secret{}, err
	}
	entry, ok := idx[k.String()]
	if !ok {
		return Secret{}, ErrNotFound
	}
	value, err := v.backend.Get(k.String())
	if errors.Is(err, ErrNotFound) {
		// The index says it exists but the backend lost it (a wiped keyring).
		// Delete the stale index row so the screen stops claiming a credential.
		v.mu.Lock()
		_ = v.dropIndex(k)
		v.mu.Unlock()
		return Secret{}, ErrNotFound
	}
	if err != nil {
		return Secret{}, fmt.Errorf("vault: read %s: %w", k, err)
	}
	return Secret{Key: k, Value: value, Header: entry.Header, Created: entry.Created, UpdatedAt: entry.UpdatedAt}, nil
}

// Has reports whether a credential is stored, without reading it: the screen
// only ever needs this answer.
func (v *Vault) Has(ctx context.Context, k Key) bool {
	if ctx.Err() != nil || validateKey(k) != nil {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	idx, err := v.loadIndex()
	if err != nil {
		return false
	}
	_, ok := idx[k.String()]
	return ok
}

// List returns the metadata for every app, newest first. Values are not read.
func (v *Vault) List(ctx context.Context) ([]Meta, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	idx, err := v.loadIndex()
	if err != nil {
		return nil, err
	}
	out := make([]Meta, 0, len(idx))
	for name, e := range idx {
		k, ok := parseName(name)
		if !ok {
			continue
		}
		out = append(out, Meta{AppID: k.AppID, Slot: k.Slot, Header: e.Header, Created: e.Created, UpdatedAt: e.UpdatedAt})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AppID != out[j].AppID {
			return out[i].AppID < out[j].AppID
		}
		return out[i].Slot < out[j].Slot
	})
	return out, nil
}

// Delete removes a credential. Deleting a name that is not there is ErrNotFound,
// so a route can answer 404 honestly.
func (v *Vault) Delete(ctx context.Context, k Key) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := validateKey(k); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	idx, err := v.loadIndex()
	if err != nil {
		return err
	}
	if _, ok := idx[k.String()]; !ok {
		return ErrNotFound
	}
	if err := v.backend.Delete(k.String()); err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("vault: delete %s: %w", k, err)
	}
	delete(idx, k.String())
	return v.saveIndex(idx)
}

// DropApp removes every credential for an app, for when the app is deleted.
// It answers ErrNotFound when there was nothing to remove, so a route can tell
// "forgotten" from "there was nothing there".
func (v *Vault) DropApp(ctx context.Context, appID int64) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var removed bool
	for _, slot := range Slots {
		err := v.Delete(ctx, Key{AppID: appID, Slot: slot})
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		removed = true
	}
	if !removed {
		return ErrNotFound
	}
	return nil
}

// Slots are the credential shapes Vantage knows how to send.
var Slots = []string{"cookie", "bearer"}

// validSlot reports whether a slot is one the simulation can use.
func validSlot(slot string) bool {
	for _, s := range Slots {
		if slot == s {
			return true
		}
	}
	return false
}

// validateKey refuses a key the rest of the product could not use.
func validateKey(k Key) error {
	if k.AppID <= 0 {
		return fmt.Errorf("vault: app id must be positive")
	}
	if !validSlot(k.Slot) {
		return fmt.Errorf("vault: slot must be one of %s", strings.Join(Slots, ", "))
	}
	return nil
}

// parseName reverses Key.String for List.
func parseName(name string) (Key, bool) {
	rest, ok := strings.CutPrefix(name, "app-")
	if !ok {
		return Key{}, false
	}
	idPart, slot, ok := strings.Cut(rest, "-")
	if !ok {
		return Key{}, false
	}
	var id int64
	for _, r := range idPart {
		if r < '0' || r > '9' {
			return Key{}, false
		}
		id = id*10 + int64(r-'0')
	}
	if id <= 0 || !validSlot(slot) {
		return Key{}, false
	}
	return Key{AppID: id, Slot: slot}, true
}

// indexEntry is the metadata the vault keeps next to the backend.
type indexEntry struct {
	Header    string    `json:"header,omitempty"`
	Created   time.Time `json:"created"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// loadIndex reads the metadata file. A missing file is an empty index; a corrupt
// one is an error, because silently starting fresh would orphan every stored
// secret in the keyring.
func (v *Vault) loadIndex() (map[string]indexEntry, error) {
	body, err := os.ReadFile(v.indexPath)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]indexEntry{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("vault: read index: %w", err)
	}
	if len(body) == 0 {
		return map[string]indexEntry{}, nil
	}
	var idx map[string]indexEntry
	if err := json.Unmarshal(body, &idx); err != nil {
		return nil, fmt.Errorf("vault: index %s is not valid JSON: %w", v.indexPath, err)
	}
	if idx == nil {
		idx = map[string]indexEntry{}
	}
	return idx, nil
}

// saveIndex writes the metadata atomically: a partial file would be read by the
// next process and lose every entry in it.
func (v *Vault) saveIndex(idx map[string]indexEntry) error {
	body, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	tmp := v.indexPath + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return fmt.Errorf("vault: write index: %w", err)
	}
	if err := os.Rename(tmp, v.indexPath); err != nil {
		return fmt.Errorf("vault: replace index: %w", err)
	}
	return nil
}

// dropIndex removes one entry from the metadata, used when the backend lost a
// value the index still claims.
func (v *Vault) dropIndex(k Key) error {
	idx, err := v.loadIndex()
	if err != nil {
		return err
	}
	if _, ok := idx[k.String()]; !ok {
		return nil
	}
	delete(idx, k.String())
	return v.saveIndex(idx)
}
