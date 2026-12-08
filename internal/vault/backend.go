package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/zalando/go-keyring"
)

// service is the keyring service name every entry lives under. It is part of the
// on-disk contract: changing it orphans every stored credential.
const service = "sentinel-vantage"

// keyringBackend stores values in the OS secret service.
type keyringBackend struct{}

func (keyringBackend) Kind() Kind { return KindKeyring }

func (keyringBackend) Get(name string) (string, error) {
	v, err := keyring.Get(service, name)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return v, nil
}

func (keyringBackend) Set(name, value string) error { return keyring.Set(service, name, value) }

func (keyringBackend) Delete(name string) error {
	err := keyring.Delete(service, name)
	if errors.Is(err, keyring.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

// probeName is the account name the usability probe reads. Nothing ever writes
// it: a probe that creates an entry is what made macOS answer "A keychain
// cannot be found to store "probe"" on a machine with no default keychain, and
// that dialog is not a question the operator can usefully answer.
const probeName = "sentinel-vault-probe"

// keyringUsable reports whether the OS secret service can be used.
//
// It asks by reading, never by writing. A read of a name that does not exist is
// non-interactive on every platform: a missing item is an answer, and an
// unreachable service is an error. A keyring that exists but refuses a write
// (a locked session, no D-Bus) is still caught later, in Put, which degrades to
// the file backend instead of failing the feature.
//
// SENTINEL_VAULT_BACKEND=file skips the keyring entirely. That is the escape
// hatch for a machine whose keychain is broken in a way this probe cannot see,
// and it changes no stored setting.
func keyringUsable() bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("SENTINEL_VAULT_BACKEND")), "file") {
		return false
	}
	// macOS keeps its search list outside the API go-keyring talks to; when the
	// list is empty, an add is what shows the modal alert.
	if !keychainExists() {
		return false
	}
	if _, err := keyring.Get(service, probeName); err == nil {
		return true // the name exists, so the service is plainly working
	} else if errors.Is(err, keyring.ErrNotFound) {
		return true // the service answered; it simply holds no such item
	}
	return false
}

// fileBackend is the fallback: one JSON file, readable only by this user. It is
// not encryption, and the code does not pretend it is — the file's protection is
// its mode, on a machine the operator already trusts with the source code.
type fileBackend struct {
	path string
}

func (f *fileBackend) Kind() Kind { return KindFile }

// fileContents is the on-disk shape. A map keeps the write simple; the vault
// never exposes this map.
type fileContents struct {
	Version int               `json:"version"`
	Secrets map[string]string `json:"secrets"`
}

func (f *fileBackend) read() (fileContents, error) {
	body, err := os.ReadFile(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return fileContents{Version: 1, Secrets: map[string]string{}}, nil
	}
	if err != nil {
		return fileContents{}, err
	}
	var c fileContents
	if err := json.Unmarshal(body, &c); err != nil {
		return fileContents{}, fmt.Errorf("vault: %s is not valid JSON: %w", f.path, err)
	}
	if c.Secrets == nil {
		c.Secrets = map[string]string{}
	}
	if c.Version == 0 {
		c.Version = 1
	}
	if c.Version != 1 {
		return fileContents{}, fmt.Errorf("vault: %s has unsupported version %d", f.path, c.Version)
	}
	return c, nil
}

func (f *fileBackend) write(c fileContents) error {
	body, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
		return err
	}
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	// Rename is atomic within a directory, and the mode is set before the rename,
	// so the file is never readable by another user even briefly.
	return os.Rename(tmp, f.path)
}

func (f *fileBackend) Get(name string) (string, error) {
	c, err := f.read()
	if err != nil {
		return "", err
	}
	v, ok := c.Secrets[name]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

func (f *fileBackend) Set(name, value string) error {
	c, err := f.read()
	if err != nil {
		return err
	}
	c.Secrets[name] = value
	return f.write(c)
}

func (f *fileBackend) Delete(name string) error {
	c, err := f.read()
	if err != nil {
		return err
	}
	if _, ok := c.Secrets[name]; !ok {
		return ErrNotFound
	}
	delete(c.Secrets, name)
	return f.write(c)
}

// Ensure the two backends keep implementing the interface.
var (
	_ Backend = (*keyringBackend)(nil)
	_ Backend = (*fileBackend)(nil)
)
