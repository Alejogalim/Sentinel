package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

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

// keyringUsable probes the OS secret service once, with a value it removes
// again. A keyring that exists but will not accept a write (a locked session, a
// container with no D-Bus) is not usable, and pretending otherwise would make
// every save fail later, at the worst moment.
func keyringUsable() bool {
	const probe = "probe"
	if err := keyring.Set(service, probe, "1"); err != nil {
		return false
	}
	_, err := keyring.Get(service, probe)
	_ = keyring.Delete(service, probe)
	return err == nil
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
