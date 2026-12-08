package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/events"
)

// The rotation route refuses a fingerprint no secret scan has stored: attesting
// a credential the app never leaked would look like a closed finding.
func TestRotationRouteRefusesUnknownFingerprint(t *testing.T) {
	srv, st := newCore(t)
	app := dismissApp(t, st, "Horus", dismissFolder(t))
	code, body := dismissPost(t, srv, "/api/dragnet/rotated", map[string]any{"appId": app.ID, "fingerprint": "0123456789ab"})
	if code != http.StatusNotFound {
		t.Fatalf("attest an unknown fingerprint: %d %s, want 404", code, body)
	}
}

// A secret fixed in source is not closed until its credential is rotated; once
// rotated, the same fix closes as the source-only verdict (no build was asked).
func TestSecretFixedWaitsForRotation(t *testing.T) {
	srv, st := newCore(t)
	ctx := context.Background()
	root := dismissFolder(t)
	app := dismissApp(t, st, "Horus", root)
	dismissScan(t, srv, app.ID)

	// Read the finding back from the store: only the stored report carries the
	// value atom the secret fingerprint is built from.
	rep, ok, err := st.LoadReport(ctx, app.ID)
	if err != nil || !ok {
		t.Fatalf("load report: ok=%v err=%v", ok, err)
	}
	aws, found := dismissFinding(rep, "src/config.js")
	if !found {
		t.Fatal("the scan found no key in src/config.js")
	}
	fp := dragnet.Fingerprint(aws)
	item := "D-" + fp
	// apply_fix records the item in the ledger; a fixed item is only known to a
	// later verify through that row, since the fixed finding has left the report.
	if err := st.RecordApply(ctx, app.ID, item, "0123456789abcdef", ""); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(root, "src", "config.js"), []byte("export const aws = \"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	env := &mcpEnv{st: st, h: coreHandler(st, events.NewBus(), emptyFS{})}
	verdict, _, err := env.verifyDragnet(ctx, app, item, false)
	if err != nil {
		t.Fatalf("verify before rotation: %v", err)
	}
	if verdict != "closed_pending_rotation" {
		t.Fatalf("verdict before rotation = %q, want closed_pending_rotation", verdict)
	}

	if code, body := dismissPost(t, srv, "/api/dragnet/rotated", map[string]any{"appId": app.ID, "fingerprint": fp}); code != http.StatusOK {
		t.Fatalf("attest rotation: %d %s", code, body)
	}
	verdict, _, err = env.verifyDragnet(ctx, app, item, false)
	if err != nil {
		t.Fatalf("verify after rotation: %v", err)
	}
	if verdict != "closed_source_only" {
		t.Fatalf("verdict after rotation = %q, want closed_source_only (no build was asked for)", verdict)
	}
}
