package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/store"
)

// gatedCore is a core whose vault lives in a temp dir, so a test never touches
// the operator's real keyring.
func gatedCore(t *testing.T) (*httptest.Server, *store.Store) {
	t.Helper()
	t.Setenv("SENTINEL_VAULT_DIR", t.TempDir())
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv := httptest.NewServer(guard("7710", coreHandler(st, events.NewBus(), nil)))
	t.Cleanup(srv.Close)
	return srv, st
}

func TestAuthRoutesStoreADerentialWithoutEchoingIt(t *testing.T) {
	core, st := gatedCore(t)
	ctx := context.Background()
	app, err := st.CreateApp(ctx, store.App{Name: "gated", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}
	const secret = "lab_session=do-not-print-this"

	res, payload := call(t, core, http.MethodPut, fmt.Sprintf("/api/vantage/auth/%d", app.ID),
		map[string]any{"slot": "cookie", "header": "Cookie", "value": secret})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("put = %d (%s)", res.StatusCode, payload)
	}
	if strings.Contains(string(payload), secret) {
		t.Fatalf("the PUT answer carries the value: %s", payload)
	}

	// hasAuth, without the value.
	res, payload = call(t, core, http.MethodGet, fmt.Sprintf("/api/vantage/auth/%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("get = %d (%s)", res.StatusCode, payload)
	}
	if strings.Contains(string(payload), secret) {
		t.Fatalf("the GET answer carries the value: %s", payload)
	}
	var view struct {
		HasAuth bool             `json:"hasAuth"`
		Slots   []map[string]any `json:"slots"`
		Backend string           `json:"backend"`
	}
	if err := json.Unmarshal(payload, &view); err != nil {
		t.Fatal(err)
	}
	if !view.HasAuth || len(view.Slots) != 1 {
		t.Fatalf("view = %+v", view)
	}
	if view.Slots[0]["header"] != "Cookie" {
		t.Errorf("slot header = %v", view.Slots[0]["header"])
	}
	if view.Backend != "keyring" && view.Backend != "file" {
		t.Errorf("backend = %q", view.Backend)
	}

	// The list route is metadata only too.
	res, payload = call(t, core, http.MethodGet, "/api/vantage/auth", nil)
	if res.StatusCode != http.StatusOK || strings.Contains(string(payload), secret) {
		t.Fatalf("list = %d (%s)", res.StatusCode, payload)
	}

	// Delete, then the app is anonymous again.
	res, payload = call(t, core, http.MethodDelete, fmt.Sprintf("/api/vantage/auth/%d", app.ID), nil)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("delete = %d (%s)", res.StatusCode, payload)
	}
	res, payload = call(t, core, http.MethodGet, fmt.Sprintf("/api/vantage/auth/%d", app.ID), nil)
	if res.StatusCode != http.StatusOK || strings.Contains(string(payload), `"hasAuth":true`) {
		t.Fatalf("after delete = %d (%s)", res.StatusCode, payload)
	}
}

func TestAuthRoutesRefuseBadInput(t *testing.T) {
	core, st := gatedCore(t)
	ctx := context.Background()
	app, err := st.CreateApp(ctx, store.App{Name: "a", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/vantage/auth/%d", app.ID)

	for _, c := range []struct {
		why  string
		path string
		body map[string]any
		want int
	}{
		{"bearer in Cookie", path, map[string]any{"slot": "bearer", "header": "Cookie", "value": "x"}, http.StatusBadRequest},
		{"cookie in Authorization", path, map[string]any{"slot": "cookie", "header": "Authorization", "value": "x"}, http.StatusBadRequest},
		{"unknown slot", path, map[string]any{"slot": "password", "value": "x"}, http.StatusBadRequest},
		{"unknown app", "/api/vantage/auth/999", map[string]any{"slot": "cookie", "value": "x"}, http.StatusNotFound},
		{"bad app id", "/api/vantage/auth/abc", map[string]any{"slot": "cookie", "value": "x"}, http.StatusBadRequest},
	} {
		res, payload := call(t, core, http.MethodPut, c.path, c.body)
		if res.StatusCode != c.want {
			t.Errorf("%s: status = %d, want %d (%s)", c.why, res.StatusCode, c.want, payload)
		}
	}

	// An empty value is a delete: saving nothing is the same as forgetting.
	res, _ := call(t, core, http.MethodPut, path, map[string]any{"slot": "cookie", "value": "   "})
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("empty value = %d, want 404 (nothing to forget)", res.StatusCode)
	}

	// Deleting a credential that was never stored is a 404, not a 500.
	res, _ = call(t, core, http.MethodDelete, path, nil)
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("delete missing = %d, want 404", res.StatusCode)
	}
}

func TestDeletingAnAppDropsItsSession(t *testing.T) {
	core, st := gatedCore(t)
	ctx := context.Background()
	app, err := st.CreateApp(ctx, store.App{Name: "gone", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}
	if res, payload := call(t, core, http.MethodPut, fmt.Sprintf("/api/vantage/auth/%d", app.ID),
		map[string]any{"slot": "cookie", "value": "sid=1"}); res.StatusCode != http.StatusOK {
		t.Fatalf("put = %d (%s)", res.StatusCode, payload)
	}
	if res, payload := call(t, core, http.MethodDelete, fmt.Sprintf("/api/apps/%d", app.ID), nil); res.StatusCode != http.StatusNoContent {
		t.Fatalf("delete app = %d (%s)", res.StatusCode, payload)
	}
	// The vault is a fresh instance per handler, so list through the route.
	res, payload := call(t, core, http.MethodGet, "/api/vantage/auth", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("list = %d", res.StatusCode)
	}
	if strings.Contains(string(payload), fmt.Sprintf(`"appId":%d`, app.ID)) {
		t.Errorf("a deleted app still has a credential: %s", payload)
	}
}

// The vault the core opens must land inside the temp dir, never the real one.
func TestVaultDirIsHonoured(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SENTINEL_VAULT_DIR", dir)
	a, err := newAuthAPI()
	if err != nil {
		t.Fatalf("newAuthAPI: %v", err)
	}
	if a == nil || a.vault == nil {
		t.Fatal("no vault")
	}
	if _, err := os.Stat(filepath.Join(dir, "vault")); err != nil {
		t.Errorf("the vault did not open under %s: %v", dir, err)
	}
}
