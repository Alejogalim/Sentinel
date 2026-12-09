package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/evidence"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// evidenceCore points the ledger and the pack directory at a temp dir before the
// mux is built, so the test never reads the operator's real ledger.
func evidenceCore(t *testing.T) (*httptest.Server, *store.Store, store.App, string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PERIMETER_TRIPWIRE_LEDGER", filepath.Join(dir, "ledger.jsonl"))
	t.Setenv("SENTINEL_EVIDENCE", filepath.Join(dir, "packs"))
	core, db := newCore(t)

	app, err := db.CreateApp(context.Background(), store.App{Name: "Tradequote source", Kind: "desktop", Root: t.TempDir()})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	ctx := context.Background()
	if err := tripwire.SaveCanaries(ctx, db, app.ID, []tripwire.Canary{
		{Value: "resolveTenantLedgerAliasV7", Kind: "function", Where: "src/api.ts", Created: time.Now().UTC()},
	}); err != nil {
		t.Fatalf("SaveCanaries: %v", err)
	}
	ledger := filepath.Join(dir, "ledger.jsonl")
	lines := `{"ts":"2026-12-08T10:44:59Z","session":"s_route0000001","type":"mark","mark":"ABCDEFGH","canary":"resolveTenantLedgerAliasV7","ip":"203.0.113.7","ua":"opencode/latest/2.4.5/cli","path":"/api/materials"}
{"ts":"2026-12-08T10:45:00Z","session":"s_route0000001","type":"served","ip":"203.0.113.7","ua":"opencode/latest/2.4.5/cli","path":"/api/materials","status":200,"body_sha":"a1b2c3","records":24}
`
	if err := os.WriteFile(ledger, []byte(lines), 0o600); err != nil {
		t.Fatalf("write ledger: %v", err)
	}
	return core, db, app, dir
}

func TestEvidenceRoutes(t *testing.T) {
	core, _, app, _ := evidenceCore(t)

	// 1. Build a pack from a pasted sample that carries the mark.
	res, payload := call(t, core, http.MethodPost, "/api/witness/evidence", map[string]any{
		"appId":   app.ID,
		"suspect": map[string]string{"text": `{"name":"resolveTenantLedgerAliasV7-ABCDEFGH"}`},
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d (%s)", res.StatusCode, payload)
	}
	var created struct {
		ID       string                `json:"id"`
		Manifest evidence.Manifest     `json:"manifest"`
		Verify   evidence.VerifyResult `json:"verify"`
	}
	if err := json.Unmarshal(payload, &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == "" {
		t.Fatal("no pack id")
	}
	if len(created.Manifest.Sessions) != 1 {
		t.Fatalf("sessions = %+v, want the one the mark names", created.Manifest.Sessions)
	}
	got := created.Manifest.Sessions[0]
	if got.Session != "s_route0000001" || got.IP != "203.0.113.7" || got.UA != "opencode/latest/2.4.5/cli" {
		t.Fatalf("session = %+v, want the client from the ledger", got)
	}
	// No witness bundle was supplied, so the pack is signed and internally
	// consistent but cannot claim that the marks predate the copy.
	if created.Verify.OK || !created.Verify.Sig || created.Verify.Witness {
		t.Fatalf("verify = %+v, want signed with no precedence proof", created.Verify)
	}
	foundWitnessWarning := false
	for _, p := range created.Verify.Problems {
		if strings.Contains(p, "witness bundle") {
			foundWitnessWarning = true
		}
	}
	if !foundWitnessWarning {
		t.Fatalf("problems = %v, want the missing witness explanation", created.Verify.Problems)
	}

	// 2. The list names it.
	_, listPayload := call(t, core, http.MethodGet, "/api/witness/evidence/list?appId="+itoa64(app.ID), nil)
	var list []evidence.Summary
	if err := json.Unmarshal(listPayload, &list); err != nil {
		t.Fatalf("list: %v (%s)", err, listPayload)
	}
	if len(list) != 1 || list[0].ID != created.ID || list[0].Sessions != 1 || !list[0].Signed {
		t.Fatalf("list = %+v", list)
	}

	// 3. The stored pack is downloadable and verifies through the route.
	res, zipBytes := call(t, core, http.MethodGet, "/api/witness/evidence?id="+created.ID, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("download = %d (%s)", res.StatusCode, zipBytes)
	}
	if got := res.Header.Get("Content-Type"); got != "application/zip" {
		t.Fatalf("content-type = %q", got)
	}
	if check, err := evidence.Verify(zipBytes); err != nil || check.OK || !check.Items || !check.Sig || check.Witness {
		t.Fatalf("downloaded pack = %+v %v, want consistent but no precedence proof", check, err)
	}
	_, verifyPayload := call(t, core, http.MethodPost, "/api/witness/evidence/verify", map[string]string{"id": created.ID})
	var check evidence.VerifyResult
	if err := json.Unmarshal(verifyPayload, &check); err != nil || check.OK {
		t.Fatalf("verify route = %s", verifyPayload)
	}

	// 4. An id is a file name, never a path.
	res, _ = call(t, core, http.MethodGet, "/api/witness/evidence?id=../../etc/passwd", nil)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("traversal id = %d, want 404", res.StatusCode)
	}

	// 5. A request with no suspect is refused rather than guessed.
	res, _ = call(t, core, http.MethodPost, "/api/witness/evidence", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty suspect = %d, want 400", res.StatusCode)
	}
}

func TestEvidencePackSurvivesAMissingLedger(t *testing.T) {
	core, _, app, dir := evidenceCore(t)
	if err := os.Remove(filepath.Join(dir, "ledger.jsonl")); err != nil {
		t.Fatal(err)
	}
	res, payload := call(t, core, http.MethodPost, "/api/witness/evidence", map[string]any{
		"appId":   app.ID,
		"suspect": map[string]string{"text": "resolveTenantLedgerAliasV7-ABCDEFGH"},
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create without a ledger = %d (%s)", res.StatusCode, payload)
	}
	if strings.Contains(string(payload), `"sessions":[{"`) {
		t.Fatal("attributed a session with no ledger to attribute from")
	}
}
