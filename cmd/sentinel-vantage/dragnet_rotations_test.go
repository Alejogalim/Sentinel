package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/events"
)

// pendingRow is one entry of GET /api/dragnet/rotations.
type pendingRow struct {
	Fingerprint string `json:"fingerprint"`
	File        string `json:"file"`
	Rule        string `json:"rule"`
	Evidence    string `json:"evidence"`
	FixedAt     string `json:"fixedAt"`
}

// rotationList reads the pending rotations of an app. A null list is a failure:
// the endpoint promises an empty array.
func rotationList(t *testing.T, srv *httptest.Server, appID int64) []pendingRow {
	t.Helper()
	res, body := call(t, srv, http.MethodGet, fmt.Sprintf("/api/dragnet/rotations?appId=%d", appID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("rotations: %d %s", res.StatusCode, body)
	}
	var out struct {
		Pending []pendingRow `json:"pending"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode rotations %s: %v", body, err)
	}
	if out.Pending == nil {
		t.Fatalf("pending is null, want []: %s", body)
	}
	return out.Pending
}

// rotationRow finds one secret in a pending list by its fingerprint.
func rotationRow(rows []pendingRow, fingerprint string) (pendingRow, bool) {
	for _, r := range rows {
		if r.Fingerprint == fingerprint {
			return r, true
		}
	}
	return pendingRow{}, false
}

// TestRotationListShowsSecretsUntilAPersonAttestsThem: the list names the secrets
// the app has scanned, with their file and rule, marks the ones a fresh scan no
// longer finds with a fixed time, and drops a secret once its rotation is attested.
func TestRotationListShowsSecretsUntilAPersonAttestsThem(t *testing.T) {
	srv, st := newCore(t)
	ctx := context.Background()
	root := dismissFolder(t)
	app := dismissApp(t, st, "Horus", root)

	if got := rotationList(t, srv, app.ID); len(got) != 0 {
		t.Fatalf("before any scan: %+v, want none", got)
	}

	dismissScan(t, srv, app.ID)
	rep, ok, err := st.LoadReport(ctx, app.ID)
	if err != nil || !ok {
		t.Fatalf("load report: ok=%v err=%v", ok, err)
	}
	aws, found := dismissFinding(rep, "src/config.js")
	if !found {
		t.Fatal("the scan found no key in src/config.js")
	}
	fp := dragnet.Fingerprint(aws)

	row, listed := rotationRow(rotationList(t, srv, app.ID), fp)
	if !listed || row.File != "src/config.js" || row.Rule == "" || row.FixedAt != "" {
		t.Fatalf("after the scan: %+v (listed=%v), want the still-present secret %s in src/config.js", row, listed, fp)
	}

	if err := os.WriteFile(filepath.Join(root, "src", "config.js"), []byte("export const aws = \"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dismissScan(t, srv, app.ID)
	row, listed = rotationRow(rotationList(t, srv, app.ID), fp)
	if !listed || row.FixedAt == "" {
		t.Fatalf("after the fix: %+v (listed=%v), want %s listed with a fixed time", row, listed, fp)
	}

	if code, body := dismissPost(t, srv, "/api/dragnet/rotated", map[string]any{"appId": app.ID, "fingerprint": fp}); code != http.StatusOK {
		t.Fatalf("attest rotation: %d %s", code, body)
	}
	if _, listed := rotationRow(rotationList(t, srv, app.ID), fp); listed {
		t.Fatalf("after attestation: %s is still pending", fp)
	}
}

// TestAttestRotationIsNotAnMCPTool: an agent cannot record a rotation for its own
// fix; only the person's HTTP route does.
func TestAttestRotationIsNotAnMCPTool(t *testing.T) {
	_, st := newCore(t)
	env := &mcpEnv{st: st, h: coreHandler(st, events.NewBus(), emptyFS{})}
	for _, tool := range env.allTools() {
		if tool.Name == "attest_rotation" {
			t.Fatal("attest_rotation is still offered over MCP")
		}
	}
}

// TestVerifyBuildNeedsWriteAccess: a build runs the project's own script, so a
// verify that asks for one on a folder the server may not write is refused before
// anything runs.
func TestVerifyBuildNeedsWriteAccess(t *testing.T) {
	srv, st := newCore(t)
	ctx := context.Background()
	root := dismissFolder(t)
	app := dismissApp(t, st, "Horus", root)
	dismissScan(t, srv, app.ID)
	rep, ok, err := st.LoadReport(ctx, app.ID)
	if err != nil || !ok {
		t.Fatalf("load report: ok=%v err=%v", ok, err)
	}
	aws, found := dismissFinding(rep, "src/config.js")
	if !found {
		t.Fatal("the scan found no key in src/config.js")
	}

	env := &mcpEnv{st: st, h: coreHandler(st, events.NewBus(), emptyFS{})}
	verdict, detail, err := env.verifyDragnet(ctx, app, "D-"+dragnet.Fingerprint(aws), true)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if verdict != "cannot_verify" {
		t.Fatalf("verdict = %q (%s), want cannot_verify without write access", verdict, detail)
	}
}
