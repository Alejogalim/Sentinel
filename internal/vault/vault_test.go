package vault

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMain keeps the package's Open tests off the operator's real keychain. A
// macOS test process can block on a SecurityAgent prompt when no keychain is
// resolvable; the file backend is the same vault without the UI.
func TestMain(m *testing.M) {
	_ = os.Setenv("SENTINEL_VAULT_BACKEND", "file")
	os.Exit(m.Run())
}

// memBackend is an in-memory backend, so the vault's own rules (indexing,
// validation, deletion) are tested without a keyring or a file.
type memBackend struct {
	kind Kind
	vals map[string]string
	fail error // when set, every operation returns it
	lost bool  // when set, Get reports not-found while Set still works
}

func newMem() *memBackend { return &memBackend{kind: KindKeyring, vals: map[string]string{}} }

func (m *memBackend) Kind() Kind { return m.kind }
func (m *memBackend) Get(name string) (string, error) {
	if m.fail != nil {
		return "", m.fail
	}
	if m.lost {
		return "", ErrNotFound
	}
	v, ok := m.vals[name]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}
func (m *memBackend) Set(name, value string) error {
	if m.fail != nil {
		return m.fail
	}
	m.vals[name] = value
	return nil
}
func (m *memBackend) Delete(name string) error {
	if m.fail != nil {
		return m.fail
	}
	if _, ok := m.vals[name]; !ok {
		return ErrNotFound
	}
	delete(m.vals, name)
	return nil
}

// newTestVault wires the vault to a memory backend in a temp dir, so the index
// file is real.
func newTestVault(t *testing.T) (*Vault, *memBackend) {
	t.Helper()
	b := newMem()
	v, err := newVault(b, t.TempDir())
	if err != nil {
		t.Fatalf("newVault: %v", err)
	}
	return v, b
}

func TestPutGetRoundTrip(t *testing.T) {
	v, b := newTestVault(t)
	ctx := context.Background()
	k := Key{AppID: 7, Slot: "cookie"}

	meta, err := v.Put(ctx, k, "lab_session=abc123", "Cookie")
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if meta.AppID != 7 || meta.Slot != "cookie" || meta.Header != "Cookie" {
		t.Errorf("meta = %+v", meta)
	}
	if meta.Created.IsZero() || meta.UpdatedAt.IsZero() {
		t.Error("meta has no timestamps")
	}
	if b.vals["app-7-cookie"] != "lab_session=abc123" {
		t.Errorf("backend holds %q", b.vals["app-7-cookie"])
	}

	got, err := v.Get(ctx, k)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Value != "lab_session=abc123" || got.Header != "Cookie" {
		t.Errorf("secret = %+v", got)
	}
	if !v.Has(ctx, k) {
		t.Error("Has is false after a Put")
	}
}

// The one rule the product cannot break: a value never appears in anything that
// can be serialized or shown.
func TestValueNeverSerializes(t *testing.T) {
	v, _ := newTestVault(t)
	ctx := context.Background()
	k := Key{AppID: 1, Slot: "bearer"}
	const secret = "session-value-do-not-print-me"
	if _, err := v.Put(ctx, k, secret, "Authorization"); err != nil {
		t.Fatal(err)
	}

	sec, err := v.Get(ctx, k)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(sec)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), secret) {
		t.Fatalf("a Secret serialized its value: %s", body)
	}
	meta, err := json.Marshal(sec.Meta())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(meta), secret) {
		t.Fatalf("a Meta carries the value: %s", meta)
	}

	ms, err := v.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	list, err := json.Marshal(ms)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(list), secret) {
		t.Fatalf("List carries the value: %s", list)
	}
	// The index on disk holds metadata only.
	body, err = os.ReadFile(filepath.Join(filepath.Dir(v.indexPath), "vault-index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), secret) {
		t.Fatalf("the index file holds the secret: %s", body)
	}
}

func TestPutValidatesTheKey(t *testing.T) {
	v, _ := newTestVault(t)
	ctx := context.Background()
	for _, k := range []Key{
		{AppID: 0, Slot: "cookie"},
		{AppID: -1, Slot: "cookie"},
		{AppID: 1, Slot: ""},
		{AppID: 1, Slot: "password"},
		{AppID: 1, Slot: "COOKIE"},
	} {
		if _, err := v.Put(ctx, k, "x", ""); err == nil {
			t.Errorf("Put(%+v) succeeded, want a validation error", k)
		}
		if _, err := v.Get(ctx, k); err == nil {
			t.Errorf("Get(%+v) succeeded, want a validation error", k)
		}
		if v.Has(ctx, k) {
			t.Errorf("Has(%+v) is true for an invalid key", k)
		}
	}
}

// Putting an empty value is the same as forgetting: a control that clears a
// field must not leave an empty credential behind.
func TestPutEmptyDeletes(t *testing.T) {
	v, _ := newTestVault(t)
	ctx := context.Background()
	k := Key{AppID: 2, Slot: "cookie"}
	if _, err := v.Put(ctx, k, "value", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Put(ctx, k, "   ", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("Put(empty) = %v, want ErrNotFound (deleted)", err)
	}
	if v.Has(ctx, k) {
		t.Error("the credential survived an empty Put")
	}
}

func TestDeleteIsHonestAboutMissing(t *testing.T) {
	v, _ := newTestVault(t)
	ctx := context.Background()
	if err := v.Delete(ctx, Key{AppID: 1, Slot: "cookie"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("Delete(missing) = %v, want ErrNotFound", err)
	}
	k := Key{AppID: 1, Slot: "cookie"}
	if _, err := v.Put(ctx, k, "x", ""); err != nil {
		t.Fatal(err)
	}
	if err := v.Delete(ctx, k); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if v.Has(ctx, k) {
		t.Error("Has is true after Delete")
	}
}

// Two slots are two credentials: saving a bearer token must not lose the cookie
// from the same app.
func TestSlotsAreIndependent(t *testing.T) {
	v, _ := newTestVault(t)
	ctx := context.Background()
	cookie := Key{AppID: 4, Slot: "cookie"}
	bearer := Key{AppID: 4, Slot: "bearer"}
	if _, err := v.Put(ctx, cookie, "c=1", "Cookie"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Put(ctx, bearer, "tok", "Authorization"); err != nil {
		t.Fatal(err)
	}
	ms, err := v.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 {
		t.Fatalf("List = %+v, want two slots", ms)
	}
	if err := v.Delete(ctx, cookie); err != nil {
		t.Fatal(err)
	}
	if !v.Has(ctx, bearer) {
		t.Error("deleting the cookie removed the bearer token")
	}
}

func TestDropAppRemovesEverySlot(t *testing.T) {
	v, _ := newTestVault(t)
	ctx := context.Background()
	for _, slot := range Slots {
		if _, err := v.Put(ctx, Key{AppID: 9, Slot: slot}, "value-"+slot, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := v.Put(ctx, Key{AppID: 10, Slot: "cookie"}, "other", ""); err != nil {
		t.Fatal(err)
	}
	if err := v.DropApp(ctx, 9); err != nil {
		t.Fatalf("DropApp: %v", err)
	}
	ms, err := v.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 1 || ms[0].AppID != 10 {
		t.Fatalf("after DropApp(9), List = %+v", ms)
	}
}

// A keyring that lost a value (a wiped secret service) must not leave the screen
// claiming a credential exists.
func TestGetRecoversFromALostBackendValue(t *testing.T) {
	v, b := newTestVault(t)
	ctx := context.Background()
	k := Key{AppID: 3, Slot: "cookie"}
	if _, err := v.Put(ctx, k, "x", ""); err != nil {
		t.Fatal(err)
	}
	b.lost = true
	if _, err := v.Get(ctx, k); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after the backend lost it = %v, want ErrNotFound", err)
	}
	if v.Has(ctx, k) {
		t.Error("Has still reports a credential the backend lost")
	}
}

// A backend that refuses the write must not leave an index row for a value that
// was never stored.
func TestPutDoesNotIndexAFailedWrite(t *testing.T) {
	// A non-keyring backend that refuses the write is a real failure: there is
	// nothing to degrade to, and the index must not claim a credential that is
	// not stored. (A *keyring* that refuses degrades to the file backend — see
	// TestPutDegradesToTheFileBackendWhenTheKeyringRefuses.)
	v, b := newTestVault(t)
	b.kind = KindFile
	ctx := context.Background()
	b.fail = errors.New("disk full")
	k := Key{AppID: 5, Slot: "cookie"}
	if _, err := v.Put(ctx, k, "x", ""); err == nil {
		t.Fatal("Put succeeded against a failing backend")
	}
	if v.Has(ctx, k) {
		t.Error("the index claims a credential the backend refused")
	}
}

// The index is the vault's memory of what exists. A corrupt one is an error, not
// an empty start: silently forgetting would orphan every stored secret.
func TestCorruptIndexIsAnError(t *testing.T) {
	dir := t.TempDir()
	b := newMem()
	v, err := newVault(b, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Put(context.Background(), Key{AppID: 1, Slot: "cookie"}, "x", ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v.indexPath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newVault(b, dir); err == nil {
		t.Error("a corrupt index was accepted")
	}
}

// List must survive an entry whose name it cannot parse, rather than failing the
// whole screen on one bad row.
func TestListSkipsUnparseableNames(t *testing.T) {
	v, b := newTestVault(t)
	ctx := context.Background()
	if _, err := v.Put(ctx, Key{AppID: 6, Slot: "cookie"}, "x", ""); err != nil {
		t.Fatal(err)
	}
	// A stray entry, as a hand-edited index would have.
	b.vals["not-an-entry"] = "y"
	ms, err := v.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(ms) != 1 || ms[0].AppID != 6 {
		t.Fatalf("List = %+v, want just the parsed entry", ms)
	}
}

// List is ordered so the screen does not shuffle between renders.
func TestListIsOrdered(t *testing.T) {
	v, _ := newTestVault(t)
	ctx := context.Background()
	for _, k := range []Key{{AppID: 3, Slot: "bearer"}, {AppID: 1, Slot: "cookie"}, {AppID: 1, Slot: "bearer"}, {AppID: 2, Slot: "cookie"}} {
		if _, err := v.Put(ctx, k, "v", ""); err != nil {
			t.Fatal(err)
		}
	}
	ms, err := v.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"app-1-bearer", "app-1-cookie", "app-2-cookie", "app-3-bearer"}
	if len(ms) != len(want) {
		t.Fatalf("List = %d rows, want %d", len(ms), len(want))
	}
	for i, m := range ms {
		got := Key{AppID: m.AppID, Slot: m.Slot}.String()
		if got != want[i] {
			t.Errorf("row %d = %s, want %s", i, got, want[i])
		}
	}
}

// Updating a value keeps the creation time and moves the update time, which is
// what the screen reads to say "set three days ago".
func TestPutKeepsCreatedAndMovesUpdated(t *testing.T) {
	v, _ := newTestVault(t)
	ctx := context.Background()
	k := Key{AppID: 8, Slot: "cookie"}
	first, err := v.Put(ctx, k, "one", "")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond) // the vault records whole seconds
	second, err := v.Put(ctx, k, "two", "")
	if err != nil {
		t.Fatal(err)
	}
	if !second.Created.Equal(first.Created) {
		t.Errorf("Created moved: %v -> %v", first.Created, second.Created)
	}
	if !second.UpdatedAt.After(first.UpdatedAt) {
		t.Errorf("UpdatedAt did not move: %v -> %v", first.UpdatedAt, second.UpdatedAt)
	}
}

// The file backend is the fallback, and its one promise is that no other user can
// read the file.
func TestFileBackendWritesAPrivateFile(t *testing.T) {
	dir := t.TempDir()
	b := &fileBackend{path: filepath.Join(dir, "vault.json")}
	if err := b.Set("app-1-cookie", "value"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	info, err := os.Stat(b.path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("file mode = %o, want 600", mode)
	}
	got, err := b.Get("app-1-cookie")
	if err != nil || got != "value" {
		t.Errorf("Get = %q, %v", got, err)
	}
	if err := b.Delete("app-1-cookie"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Get("app-1-cookie"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get after Delete = %v, want ErrNotFound", err)
	}
}

func TestFileBackendRejectsAFutureFormat(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.json")
	if err := os.WriteFile(path, []byte(`{"version":9,"secrets":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	b := &fileBackend{path: path}
	if _, err := b.Get("app-1-cookie"); err == nil {
		t.Error("a vault file from a future version was read")
	}
}

// Open must always return a working vault on a machine with a directory: the
// keyring when it works, the file otherwise.
func TestOpenAlwaysGivesAWorkingVault(t *testing.T) {
	dir := t.TempDir()
	v, kind, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if kind != KindKeyring && kind != KindFile {
		t.Fatalf("kind = %q", kind)
	}
	if v.Kind() != kind {
		t.Errorf("Kind() = %q, Open said %q", v.Kind(), kind)
	}
	ctx := context.Background()
	k := Key{AppID: 11, Slot: "cookie"}
	if _, err := v.Put(ctx, k, "value", "Cookie"); err != nil {
		t.Fatalf("Put with the %s backend: %v", kind, err)
	}
	t.Cleanup(func() { _ = v.Delete(ctx, k) })
	got, err := v.Get(ctx, k)
	if err != nil || got.Value != "value" {
		t.Fatalf("Get = %+v, %v", got, err)
	}
}

func TestOpenRefusesAnEmptyDirectory(t *testing.T) {
	if _, _, err := Open(""); err == nil {
		t.Error("Open(\"\") succeeded")
	}
}

// A cancelled context stops the work rather than half-doing it.
func TestCancelledContext(t *testing.T) {
	v, _ := newTestVault(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	k := Key{AppID: 1, Slot: "cookie"}
	if _, err := v.Put(ctx, k, "x", ""); !errors.Is(err, context.Canceled) {
		t.Errorf("Put = %v, want context.Canceled", err)
	}
	if _, err := v.Get(ctx, k); !errors.Is(err, context.Canceled) {
		t.Errorf("Get = %v, want context.Canceled", err)
	}
	if err := v.Delete(ctx, k); !errors.Is(err, context.Canceled) {
		t.Errorf("Delete = %v, want context.Canceled", err)
	}
	if _, err := v.List(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("List = %v, want context.Canceled", err)
	}
}

// DropApp has to say whether there was anything to drop, or a route cannot tell
// "forgotten" from "there was nothing there".
func TestDropAppReportsNothingRemoved(t *testing.T) {
	v, _ := newTestVault(t)
	ctx := context.Background()
	if err := v.DropApp(ctx, 42); !errors.Is(err, ErrNotFound) {
		t.Errorf("DropApp with no credentials = %v, want ErrNotFound", err)
	}
	if _, err := v.Put(ctx, Key{AppID: 42, Slot: "cookie"}, "x", ""); err != nil {
		t.Fatal(err)
	}
	if err := v.DropApp(ctx, 42); err != nil {
		t.Errorf("DropApp with one credential = %v, want nil", err)
	}
}
