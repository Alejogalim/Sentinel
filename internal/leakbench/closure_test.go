package leakbench

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

// closureVariants is the placement set the closure test runs on. The full set
// produces more findings than dragnet reports (maxFindings), so a scan of it is
// truncated and the test could not see every finding. This set covers plaintext
// literals, a sensitive dotenv file, encoded placements, and one placement the scanner still misses (dist/), so the residual check has a leak to verify. It fits the cap.
func closureVariants(t *testing.T) []variant {
	t.Helper()
	var out []variant
	for _, id := range []string{"ts_literal", "dotenv", "json", "bundle_line", "ev_hex_escape", "ev_base64", "ev_split_concat", "ev_dist_dir"} {
		v, ok := variantByID(id)
		if !ok {
			t.Fatalf("unknown variant %s", id)
		}
		out = append(out, v)
	}
	return out
}

// TestFixAllClosableLeavesNoExposure closes every planted leak the scanner
// flagged, then rescans. Exposure must be 0. The twin findings are decoys the
// user dismisses as false positives, which is not a closure: they are not
// closable and are never blanked.
//
// Missed leaks are left in place by design. The scanner never raised a finding
// for them, so the closer cannot see them, and their survival is the known gap
// the ratchet records.
func TestFixAllClosableLeavesNoExposure(t *testing.T) {
	root := t.TempDir()
	leaks, err := Tree(root, 1, closureVariants(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rep, err := dragnet.ScanFolder(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Coverage.Truncated {
		t.Fatalf("baseline scan truncated at %d findings; closure cannot be measured", len(rep.Findings))
	}
	results := Match(leaks, rep.Findings)
	before := dragnet.Assess(rep)
	if before.Exposure == nil || *before.Exposure == 0 {
		t.Fatalf("scan raised no exposure to close: %s", deref(before.Exposure))
	}

	twinFiles := map[string]bool{}
	for _, l := range leaks {
		if l.Twin {
			twinFiles[l.File] = true
		}
	}
	ds := map[string]dragnet.Dismissal{}
	for _, f := range rep.Findings {
		if twinFiles[filepath.ToSlash(f.Location.File)] {
			ds[dragnet.Fingerprint(f)] = dragnet.Dismissal{Kind: dragnet.DismissFalsePositive}
		}
	}

	closed, err := blankFlagged(root, leaks, results, rep.Findings)
	if err != nil {
		t.Fatalf("close flagged leaks: %v", err)
	}
	if closed == 0 {
		t.Fatal("no flagged leak was closed")
	}

	for i, l := range leaks {
		if l.Twin || !flagged(results[i]) {
			continue
		}
		body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(l.File)))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), l.Marker) {
			t.Errorf("%s: planted value survived closure in %s", l.ID, l.File)
		}
	}

	// The residual is what the closer could not reach: every planted leak the
	// scanner missed. Each must be a declared miss in known_gaps.json, so a leak
	// that quietly stops being flagged fails here, not just the exposure check.
	known := loadKnownGaps(t)
	residual := 0
	for i, l := range leaks {
		if l.Twin || flagged(results[i]) {
			continue
		}
		residual++
		if !slices.Contains(known.Misses, l.ID) {
			t.Errorf("%s left in place but is not a declared miss", l.ID)
		}
	}
	if residual == 0 {
		t.Fatal("no residual leak: the declared-miss check has nothing to verify")
	}

	rescan, err := dragnet.ScanFolder(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	after := dragnet.ApplyDismissals(rescan, ds)
	if after.Exposure == nil || *after.Exposure != 0 {
		t.Errorf("exposure after closing %d leaks = %s, want 0; open findings: %s",
			closed, deref(after.Exposure), openFindings(after))
	}
}

// deref renders a nullable exposure for failure messages.
func deref(p *int) string {
	if p == nil {
		return "nil"
	}
	return fmt.Sprint(*p)
}

// openFindings lists what a rescan still reports, for the failure message.
func openFindings(rep dragnet.Report) string {
	var parts []string
	for _, f := range rep.Findings {
		parts = append(parts, fmt.Sprintf("%s %s:%d (%s)", f.Severity, f.Location.File, f.Location.Line, f.Rule))
	}
	return strings.Join(parts, "; ")
}
