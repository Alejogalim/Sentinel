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

	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/witness"
)

// witnessViewJSON is the shape GET /api/witness/bundles returns. The route's
// own view type is local to coreHandler, so the test decodes the fields it
// checks rather than importing a type the UI does not have either.
type witnessViewJSON struct {
	ID            int64  `json:"id"`
	Digest        string `json:"digest"`
	ContentDigest string `json:"contentDigest"`
	Created       string `json:"created"`
	SubjectName   string `json:"subjectName"`
	Kind          string `json:"kind"`
	FileCount     int    `json:"fileCount"`
	TSA           bool   `json:"tsa"`
	Rekor         bool   `json:"rekor"`
}

// witnessCore points every file the core might open at a temp dir before the
// mux is built. The store newCore opens is already in memory; SENTINEL_DB is
// set anyway because newAuthAPI derives its vault directory from it, and a test
// must not read or write the operator's data.
func witnessCore(t *testing.T) (*httptest.Server, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("SENTINEL_DB", filepath.Join(dir, "sentinel.db"))
	t.Setenv("SENTINEL_VAULT_DIR", filepath.Join(dir, "vault"))
	t.Setenv("PERIMETER_TRIPWIRE_LEDGER", filepath.Join(dir, "ledger.jsonl"))
	t.Setenv("SENTINEL_EVIDENCE", filepath.Join(dir, "packs"))
	return newCore(t)
}

// storeWitness writes a bundle the way the routes do: the marshaled bundle and
// its proof digest go into the store, and the new row id comes back.
func storeWitness(t *testing.T, db *store.Store, appID int64, b witness.Bundle) int64 {
	t.Helper()
	body, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}
	id, err := db.SaveWitness(context.Background(), appID, b.Digest, body)
	if err != nil {
		t.Fatalf("SaveWitness: %v", err)
	}
	return id
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// TestWitnessBundlesShareContentDigest is the history contract: the proof
// digest covers the recording time, so two recordings of an unchanged app have
// different proof digests. The content fingerprint is what the timeline groups
// by, and it must not move.
func TestWitnessBundlesShareContentDigest(t *testing.T) {
	core, db := witnessCore(t)
	ctx := context.Background()

	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "main.go"), "package main\n\nfunc main() {}\n")

	// Two recordings, each its own walk of the same files.
	subjectFirst, err := witness.SnapshotFolder(ctx, root)
	if err != nil {
		t.Fatalf("SnapshotFolder first: %v", err)
	}
	subjectSecond, err := witness.SnapshotFolder(ctx, root)
	if err != nil {
		t.Fatalf("SnapshotFolder second: %v", err)
	}
	if witness.SubjectDigest(subjectFirst) != witness.SubjectDigest(subjectSecond) {
		t.Fatal("two snapshots of unchanged files have different content digests")
	}

	first, err := witness.NewWith(subjectFirst, nil, nil, nil, time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("NewWith first: %v", err)
	}
	second, err := witness.NewWith(subjectSecond, nil, nil, nil, time.Date(2026, 12, 5, 21, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("NewWith second: %v", err)
	}
	if first.Digest == second.Digest {
		t.Fatal("different recording times produced the same proof digest; the test cannot prove the two digests are independent")
	}

	app, err := db.CreateApp(ctx, store.App{Name: "witnessed", Kind: "desktop", Root: root})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	firstID := storeWitness(t, db, app.ID, first)
	secondID := storeWitness(t, db, app.ID, second)

	res, payload := call(t, core, http.MethodGet, "/api/witness/bundles?appId="+itoa64(app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("list = %d (%s)", res.StatusCode, payload)
	}
	var list []witnessViewJSON
	if err := json.Unmarshal(payload, &list); err != nil {
		t.Fatalf("list decode: %v (%s)", err, payload)
	}
	if len(list) != 2 {
		t.Fatalf("list = %d views, want both stored bundles: %s", len(list), payload)
	}

	views := map[int64]witnessViewJSON{}
	for _, v := range list {
		views[v.ID] = v
	}
	firstView, firstOK := views[firstID]
	secondView, secondOK := views[secondID]
	if !firstOK || !secondOK {
		t.Fatalf("views = %+v, want bundle ids %d and %d", list, firstID, secondID)
	}

	if firstView.Digest != first.Digest || secondView.Digest != second.Digest {
		t.Fatalf("view digests = %q and %q, want the stored bundles' digests %q and %q",
			firstView.Digest, secondView.Digest, first.Digest, second.Digest)
	}
	if firstView.Digest == secondView.Digest {
		t.Fatal("the two views report the same proof digest, but the recordings were at different times")
	}
	wantContent := witness.SubjectDigest(subjectFirst)
	if firstView.ContentDigest != wantContent || secondView.ContentDigest != wantContent {
		t.Fatalf("contentDigest = %q and %q, want the stable fingerprint %q",
			firstView.ContentDigest, secondView.ContentDigest, wantContent)
	}
	if firstView.Kind != "folder" || firstView.FileCount != len(subjectFirst.Files) {
		t.Fatalf("view = %+v, want the snapshot's kind and file count", firstView)
	}
}

// TestWitnessBundleIsScopedToItsApp proves a bundle id is only meaningful next
// to the app that owns it: the same id under another app is a 404, not a leak.
func TestWitnessBundleIsScopedToItsApp(t *testing.T) {
	core, db := witnessCore(t)
	ctx := context.Background()

	rootA := t.TempDir()
	rootB := t.TempDir()
	writeTestFile(t, filepath.Join(rootA, "alpha.go"), "package alpha\n")
	writeTestFile(t, filepath.Join(rootB, "beta.go"), "package beta\n")

	subjectA, err := witness.SnapshotFolder(ctx, rootA)
	if err != nil {
		t.Fatalf("SnapshotFolder A: %v", err)
	}
	subjectB, err := witness.SnapshotFolder(ctx, rootB)
	if err != nil {
		t.Fatalf("SnapshotFolder B: %v", err)
	}
	bundleA, err := witness.NewWith(subjectA, nil, nil, nil, time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("NewWith A: %v", err)
	}
	bundleB, err := witness.NewWith(subjectB, nil, nil, nil, time.Date(2026, 12, 5, 20, 1, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("NewWith B: %v", err)
	}

	appA, err := db.CreateApp(ctx, store.App{Name: "alpha", Kind: "desktop", Root: rootA})
	if err != nil {
		t.Fatalf("CreateApp A: %v", err)
	}
	appB, err := db.CreateApp(ctx, store.App{Name: "beta", Kind: "desktop", Root: rootB})
	if err != nil {
		t.Fatalf("CreateApp B: %v", err)
	}
	idA := storeWitness(t, db, appA.ID, bundleA)
	idB := storeWitness(t, db, appB.ID, bundleB)

	res, payload := call(t, core, http.MethodGet,
		"/api/witness/bundle?appId="+itoa64(appA.ID)+"&bundleId="+itoa64(idA), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("own bundle = %d (%s)", res.StatusCode, payload)
	}
	var got witness.Bundle
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatalf("bundle decode: %v (%s)", err, payload)
	}
	if got.Digest != bundleA.Digest {
		t.Fatalf("digest = %q, want %q", got.Digest, bundleA.Digest)
	}
	if got.Subject.Name != subjectA.Name || len(got.Subject.Files) != len(subjectA.Files) {
		t.Fatalf("subject = %+v, want the stored snapshot %+v", got.Subject, subjectA)
	}

	res, payload = call(t, core, http.MethodGet,
		"/api/witness/bundle?appId="+itoa64(appA.ID)+"&bundleId="+itoa64(idB), nil)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("another app's bundle = %d (%s), want 404", res.StatusCode, payload)
	}
}

// TestWitnessVerifySeparatesProofFromCurrentFiles is the regression the truth
// split exists for: changing the app must make matchesCurrent false, never the
// bundle's digest. Neither proof is present (no TSA, no Rekor), so ok stays
// false while digest and the subject comparison stay true.
func TestWitnessVerifySeparatesProofFromCurrentFiles(t *testing.T) {
	core, db := witnessCore(t)
	ctx := context.Background()

	root := t.TempDir()
	mainGo := filepath.Join(root, "main.go")
	writeTestFile(t, mainGo, "package main\n\nfunc main() {}\n")

	subject, err := witness.SnapshotFolder(ctx, root)
	if err != nil {
		t.Fatalf("SnapshotFolder: %v", err)
	}
	bundle, err := witness.NewWith(subject, nil, nil, nil, time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("NewWith: %v", err)
	}
	app, err := db.CreateApp(ctx, store.App{Name: "unchanged then changed", Kind: "desktop", Root: root})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	bundleID := storeWitness(t, db, app.ID, bundle)

	verify := func() witness.VerifyResult {
		t.Helper()
		res, payload := call(t, core, http.MethodPost, "/api/witness/verify", map[string]any{
			"appId":    app.ID,
			"bundleId": bundleID,
		})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("verify = %d (%s)", res.StatusCode, payload)
		}
		var got witness.VerifyResult
		if err := json.Unmarshal(payload, &got); err != nil {
			t.Fatalf("verify decode: %v (%s)", err, payload)
		}
		return got
	}

	// The folder still matches. The proof is incomplete because no authority
	// and no log were asked, which is a fact about the proof, not the files.
	got := verify()
	if !got.Digest {
		t.Fatalf("digest = false on an untouched bundle: %+v", got)
	}
	if !got.SubjectChecked || !got.MatchesCurrent {
		t.Fatalf("subject = checked %v, matches %v, want a matching folder: %+v",
			got.SubjectChecked, got.MatchesCurrent, got)
	}
	if got.SubjectError != "" {
		t.Fatalf("subjectError = %q, want none on a matching folder", got.SubjectError)
	}
	if got.TSA || got.Rekor {
		t.Fatalf("proof = tsa %v, rekor %v, want both absent without a network call", got.TSA, got.Rekor)
	}
	if got.OK {
		t.Fatalf("ok = true without a timestamp and a log entry: %+v", got)
	}

	// One byte changed in the app. The bundle is still intact.
	writeTestFile(t, mainGo, "package main\n\nfunc main() { }\n")
	got = verify()
	if !got.Digest {
		t.Fatalf("digest = false after the app changed: a changed folder must not invalidate the stored proof: %+v", got)
	}
	if !got.SubjectChecked {
		t.Fatalf("subjectChecked = false, want the comparison to run: %+v", got)
	}
	if got.MatchesCurrent {
		t.Fatalf("matchesCurrent = true after a byte changed: %+v", got)
	}
	if len(got.Changed) != 1 || got.Changed[0] != "main.go" {
		t.Fatalf("changed = %v, want [main.go]", got.Changed)
	}
	if got.OK {
		t.Fatalf("ok = true without a timestamp and a log entry: %+v", got)
	}
}

// TestWitnessVerifyWithoutRoot checks the other half of the split: no folder to
// compare is a subject error, and the proof digest is still checked.
func TestWitnessVerifyWithoutRoot(t *testing.T) {
	core, db := witnessCore(t)
	ctx := context.Background()

	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "main.go"), "package main\n")
	subject, err := witness.SnapshotFolder(ctx, root)
	if err != nil {
		t.Fatalf("SnapshotFolder: %v", err)
	}
	bundle, err := witness.NewWith(subject, nil, nil, nil, time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("NewWith: %v", err)
	}

	// A web app may keep its source folder too; clearing the root must not turn
	// a valid proof into an invalid one.
	app, err := db.CreateApp(ctx, store.App{
		Name: "web app with a source folder",
		Kind: "web",
		URL:  "http://127.0.0.1:9",
		Root: root,
	})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	bundleID := storeWitness(t, db, app.ID, bundle)

	res, payload := call(t, core, http.MethodPatch, "/api/apps/"+itoa64(app.ID), map[string]string{"root": ""})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("clear root = %d (%s)", res.StatusCode, payload)
	}

	res, payload = call(t, core, http.MethodPost, "/api/witness/verify", map[string]any{
		"appId":    app.ID,
		"bundleId": bundleID,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("verify without a root = %d (%s)", res.StatusCode, payload)
	}
	var got witness.VerifyResult
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatalf("verify decode: %v (%s)", err, payload)
	}
	if !got.Digest {
		t.Fatalf("digest = false with no folder to compare: the proof must not depend on the app still being there: %+v", got)
	}
	if got.SubjectChecked {
		t.Fatalf("subjectChecked = true with no root: %+v", got)
	}
	if got.SubjectError == "" {
		t.Fatalf("subjectError = empty with no root: %+v", got)
	}
	if got.MatchesCurrent {
		t.Fatalf("matchesCurrent = true without a comparison: %+v", got)
	}
}

// TestWitnessBundlesUnknownAppIsEmpty keeps the list route's current behavior:
// an app that was never witnessed has no rows, which is an empty list and not
// an error.
func TestWitnessBundlesUnknownAppIsEmpty(t *testing.T) {
	core, _ := witnessCore(t)

	res, payload := call(t, core, http.MethodGet, "/api/witness/bundles?appId="+itoa64(999999), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("unknown app = %d (%s)", res.StatusCode, payload)
	}
	if got := strings.TrimSpace(string(payload)); got != "[]" {
		t.Fatalf("unknown app body = %s, want []", got)
	}
}
